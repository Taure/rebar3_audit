# rebar3_audit

Audit rebar3 dependencies and the OTP they run on for known vulnerabilities,
using the [GitHub Advisory Database](https://github.com/advisories?query=ecosystem%3Aerlang)
and the [erlang/otp security advisories](https://github.com/erlang/otp/security/advisories).
Optionally checks whether the vulnerable code is reachable from your code and
writes the result as an [OpenVEX](https://openvex.dev) document.

## Quick start

Add to your `rebar.config`:

```erlang
{project_plugins, [
    {rebar3_audit, "~> 0.4"}
]}.
```

Then run:

```bash
rebar3 audit
```

## Options

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--token` | `-t` | `GITHUB_TOKEN` env | GitHub token for API access |
| `--level` | `-l` | `low` | Minimum severity to fail on: `critical`, `high`, `medium`, `low` |
| `--format` | `-f` | `human` | Output format: `human`, `json`, `openvex` or `sarif` |
| `--ignore` | `-i` | none | GHSA ID to skip (repeat for multiple) |
| `--otp` | | `false` | Also audit the OTP applications the project runs on |
| `--otp-version` | | installed OTP | Audit this OTP release (e.g. `29.1.3`) instead; implies `--otp` |
| `--reachability` | `-r` | `false` | Check whether vulnerable code is reachable; unreachable findings do not fail |
| `--provenance` | | `false` | Verify the build provenance attestations of Hex dependencies; one that does not verify fails |
| `--lock` | | `false` | Fail when a locked version does not satisfy a requirement declared anywhere in the dependency tree |
| `--cooldown` | | off | Flag locked Hex releases younger than this: `7d`, `2w`, `1mo`. Warns, or fails with `--base-lock` |
| `--base-lock` | | none | The lock before the change; releases already in it pass the cooldown, the rest fail it |
| `--advisory-severity` | | off | Fail on Hex advisories at or above `none`, `low`, `medium`, `high` or `critical` |
| `--retired` | | off | Fail on retired Hex releases: `all`, or reasons such as `security,invalid` |
| `--product` | | first app | Package URL of the product in OpenVEX output |
| `--output` | `-o` | stdout | Write `json`, `openvex` or `sarif` output to a file |

```bash
# Only fail on high and critical
rebar3 audit --level high

# JSON output for CI tooling
rebar3 audit --format json

# Ignore specific advisories
rebar3 audit -i GHSA-xxxx-yyyy-zzzz -i GHSA-aaaa-bbbb-cccc

# Include OTP itself (erts, ssl, ssh, ...)
rebar3 audit --otp

# Audit the OTP your Docker image ships, not the one running rebar3
rebar3 audit --otp-version 29.1.3

# Rule out findings your code cannot reach, and write an OpenVEX document
rebar3 audit --otp --reachability
rebar3 audit --otp --format openvex --output audit.vex.json

# Check that Hex tarballs were built by their own repository's CI
rebar3 audit --provenance

# Check that every locked version satisfies every declared requirement
rebar3 audit --lock

# Hex policies: hold back fresh releases, fail on advisories and retirements
rebar3 audit --cooldown 7d --advisory-severity high --retired all

# SARIF for GitHub code scanning
rebar3 audit --lock --format sarif --output audit.sarif
```

Options that should always apply go in `rebar.config`:

```erlang
{rebar3_audit, [
    {lock, true},
    {cooldown, "7d"},
    {advisory_severity, high},
    {retired, [security, invalid]},
    {ignore_advisories, ["GHSA-xxxx-yyyy-zzzz", "CVE-2026-12345"]},
    {ignore_retirements, ["old_pkg", "other_pkg@1.2.3"]},
    {provenance, [{cowboy, "ninenines/cowboy"}]}
]}.
```

A flag on the command line wins over the same option in `rebar.config`.

### OTP applications

OTP vulnerabilities are not in GitHub's global advisory database. They are
published as [repository advisories on erlang/otp](https://github.com/erlang/otp/security/advisories),
with affected ranges per OTP application. With `--otp`, the plugin works out
which OTP applications the project runs on (the `applications` and
`included_applications` of your apps and deps, followed through OTP's own
`.app` files, plus erts) and checks their installed versions. An unused
application such as `ssh` is not reported unless something depends on it.

The versions checked are those of the OTP that runs rebar3. To audit the OTP
you ship when it differs, for example the one in your Docker image, pass its
release with `--otp-version 29.1.3`. The plugin looks the release up in
erlang/otp's [`otp_versions.table`](https://github.com/erlang/otp/blob/master/otp_versions.table)
for its application versions, so it need not be installed. Which application
depends on which still comes from the installed OTP's `.app` files. The table
is cached under the user cache directory; an unknown release, or a table that
cannot be fetched, fails the audit. The release must be exact: `29` is
rejected with the newest 29 release named. To read it from an image:

```bash
docker run --rm erlang:29 sh -c 'cat "$(erl -noshell -eval "io:format(code:root_dir()), halt().")"/releases/*/OTP_VERSION'
```

Advisories list fixes both per application and per OTP release. On a stock
install the plugin requires both to say affected; when they disagree it trusts
the release and prints a note, since the application data has had typos. On an
install patched with `otp_patch_apply` (`OTP_VERSION` ends in `**`) only the
application data is used.

### Reachability and VEX

A version match says a vulnerable package is present, not that its vulnerable
code can run. With `--reachability` the plugin compiles the project and reads
the debug info of every module in your apps and dependencies, then checks each
finding against the ways its vulnerable code can be reached:

```
  🟠 HIGH     ssh (6.0.8)
  │ SFTP root confinement bypass via symlinked path components
  │ Reachable:  no, does not fail the audit. The SFTP server only runs inside
  │             an SSH daemon. ... No reference in 42 analysed modules or config.
```

- **OTP advisories** use a curated list of entry points per CVE, for example
  "the SSH RCE only runs in a daemon, so `ssh:daemon/*`".
- **Hex advisories** for a library are reachable only through that library's
  modules, so a dependency nothing references is ruled out. A dependency
  that is an application started at boot is never ruled out.

Unreachable findings stay in the report but do not fail the audit. Anything the
analysis cannot settle (modules without debug info, dynamic calls that could
reach an entry point, advisories with no entry-point data) still fails it.
`--format openvex` writes the result as an [OpenVEX](https://openvex.dev)
document, the format the EU Cyber Resilience Act's vulnerability handling
expects tools to exchange. See the [reachability guide](guides/reachability.md)
for the model and its limits.

### Provenance

A Hex package can carry a [build provenance attestation](https://slsa.dev/provenance)
that ties its tarball to the repository and CI run that built it. With
`--provenance` the plugin looks up, for every Hex dependency, the attestations
for the sha256 that `rebar.lock` records, and verifies them in Erlang against
the Sigstore trusted root: transparency log entry, certificate chain, signature,
subject digest and source repository.

```
===> Provenance: 1 of 2 Hex dependencies verified.
===>   ✓ rebar3_audit 0.5.2 built in Taure/rebar3_audit by https://github.com/Taure/erlang-ci/.github/workflows/hex-provenance.yml@refs/tags/v2.9.0
===>   No attestation: telemetry
```

A dependency without an attestation is listed and does not fail the audit; few
packages have one yet. An attestation that exists and does not verify fails it.
Pin the dependencies that matter to their repository in `rebar.config`, and
those must verify:

```erlang
{rebar3_audit, [{provenance, [{cowboy, "ninenines/cowboy"}]}]}.
```

See the [provenance guide](guides/provenance.md).

### Lock consistency

rebar3 does not solve version constraints. When two dependencies declare the
same dependency, the shallowest declaration wins and the deeper one is
ignored, with no warning. A dependency can then run against a version it
says it cannot use:

```
===> Lock check: 1 locked version does not satisfy what the dependency tree requires.
===>   ✗ cowlib 2.12.1 is locked, but cowboy 2.12.0 requires 2.13.0
```

With `--lock` the plugin reads what every dependency declares, from the
`hex_metadata.config` of a Hex package (the requirements Hex resolves with)
or else its `rebar.config`, and fails if any locked version does not satisfy
any of them. Requirements use Hex syntax (`~> 2.13`, `>= 2.13.0 and < 3.0.0`,
`2.13.0`); a git tag that reads as a version counts as an exact requirement,
branches and refs are not checked.

Fix it by declaring a version that satisfies every requirement at the top
level. If the mismatch is deliberate, say so with an `overrides` entry that
replaces, adds or deletes the dependency's `deps`; the check applies those
first:

```erlang
{overrides, [{override, cowboy, [{deps, [{cowlib, "~> 2.12"}]}]}]}.
```

The check reads the fetched dependencies and makes no network calls.

### Hex policies

Hex 2.5 to 2.8 gave Mix a set of supply-chain policies that rebar3 does not
have. This plugin checks the same things against `rebar.lock`, using what
the Hex registry reports for each locked release: when it was published,
whether it is retired, and which advisories affect it.

```
===> Hex policy: 1 finding fails.
===>   ✗ cowlib 2.13.0: EEF-CVE-2026-113431 (high) Unbounded decoded HTTP/2 header-list size ... https://osv.dev/vulnerability/EEF-CVE-2026-113431
===>   ! cowlib 2.24.0 was published 2026-12-18T11:02:46Z, inside the cooldown; eligible 2026-12-25
===>   Cooldown findings only warn without a base lock; in PR CI pass --base-lock with the lock of the base branch (git show origin/$GITHUB_BASE_REF:rebar.lock) to enforce it.
```

- **Advisories** (`advisory_severity`): fails on advisories at or above the
  severity, like the advisory restriction of a Hex dependency policy. Hex's
  advisory data includes the EEF CNA's advisories, which the GitHub database
  does not always carry. Advisories that describe one vulnerability under
  several ids are grouped by CVE, the EEF one shown first, and the group
  takes its highest severity. A severity Hex does not know always fails.
  `none` fails on every advisory, as `mix hex.audit` does.
- **Retirements** (`retired`): `all` fails on any retired release, as
  `mix hex.audit` does; a list of reasons (`security`, `invalid`,
  `deprecated`, `renamed`, `other`) mirrors a policy's retirement
  restriction.
- **Cooldown** (`cooldown`): `7d`, `2w`, `1mo` (30 days) or `0`. Mix applies
  it while resolving, so new versions stay out of `mix.lock` until they are
  old enough, and versions already locked are left alone. rebar3 has no hook
  there, so the lock is checked instead. With `--base-lock` (the lock from
  before the change, e.g. from `origin/<base branch>` in PR CI) a release
  younger than the cooldown fails unless it is already in the base lock,
  which matches Mix. Without a base lock there is no telling a new version
  from one locked months ago, so young releases are only warnings: failing
  them would be stricter than Mix and break builds that changed nothing.
  As in Hex 2.8, if a package's version in the base lock has an
  advisory, that package and the direct dependencies of that version are
  exempt, so a security fix can go in at once. A retirement does not lift
  the cooldown: retiring takes the same permission as publishing
  (CVE-2026-105668).
- **Ignores**: `ignore_advisories` matches an advisory's id or any of its
  aliases, case-insensitively, and also skips GitHub advisories by id like
  `--ignore`. `ignore_retirements` takes a package name or `name@version`.
  Ignored findings are listed and do not fail.

A locked package whose registry entry cannot be read fails the check
(`AUDIT0004`), as in `mix hex.audit`: a missing entry would otherwise look
clean. hex.pm allows 100 API requests a minute; one request is made per
locked package, plus one per changed package when `--base-lock` is used.

#### Private packages

Each package is looked up in the Hex repo rebar3 resolved it from.
`rebar.lock` does not record the repo, but rebar3 keeps it with each fetched
package, so the plugin uses the same repo list, order and credentials as
`rebar3 compile`: the `{hex, [{repos, [...]}]}` entries in `rebar.config`
or the global config, the keys in `~/.config/rebar3/hex.config`, and
`HEX_API_KEY`.

A package from a hex.pm organisation (`hexpm:acme`) is read from
`https://hex.pm/api/repos/acme/...` with that repo's credentials. Reading
the API takes a key with `api:read` for the organisation:

```bash
# A member's own login
rebar3 hex user auth
# Or a key for CI (store it as a secret, pass it as HEX_API_KEY)
rebar3 hex organization key acme generate --permission api:read
```

The repository key `rebar3 hex organization auth` stores only fetches
tarballs; it cannot read the API, so it is not enough on its own. A
self-hosted repo is read from its `api_url`, with its `api_key` if it has
one. Credentials are only sent to the API of the repo they belong to, never
with a public hex.pm lookup and never over plain HTTP. A private package
that cannot be read (no credentials, refused, not found, no `api_url`)
fails as not audited, with a message saying what to configure.

### SARIF

`--format sarif` writes the findings that fail the audit as
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
laid out like `mix hex.audit --format sarif`: advisory ids as rule ids with
a `security-severity` score (critical 9.5, high 8.0, medium 5.5, low 3.0),
retirements as `HEX0001` to `HEX0005`, and each result pointing at the
package's line in `rebar.lock`. Lock violations, cooldown, provenance and
lookup failures use `AUDIT0001` to `AUDIT0004`. A cooldown result is an
`error` with `--base-lock` and a `warning` without one. Findings that do
not fail (ignored, below `--level`, unreachable) are left out, so code
scanning closes their alerts. The exit code is the same as with the human format.

## Example output

```
===> Fetching advisories from GitHub Advisory Database...

╔══════════════════════════════════════════════════════════╗
║  2 vulnerabilities found in 12 dependencies             ║
╚══════════════════════════════════════════════════════════╝

  🟠 HIGH     hackney (1.18.0)
  │ Insufficient validation of SSL/TLS certificates
  │ Advisory:   GHSA-9fm9-hp7p-53mf (CVE-2025-1234)
  │ Vulnerable: < 1.24.0
  │ Fix:        Upgrade to 1.24.0
  │ URL:        https://github.com/advisories/GHSA-9fm9-hp7p-53mf
  │

  🟡 MEDIUM   jose (1.11.5)
  │ Algorithm confusion in JWT verification
  │ Advisory:   GHSA-9mg4-v392-8j68
  │ Vulnerable: < 1.11.7
  │ Fix:        Upgrade to 1.11.7
  │ URL:        https://github.com/advisories/GHSA-9mg4-v392-8j68
  │
```

## CI integration

### With erlang-ci (recommended)

```yaml
jobs:
  ci:
    uses: Taure/erlang-ci/.github/workflows/ci.yml@v2.6.3
    with:
      otp-version: '29'
      enable-audit: true
      audit-level: 'low'        # Fail on all severities (default)
```

This gives you a PR comment with audit results, updated on re-runs. The
erlang-ci audit job checks Hex dependencies only; add a custom step for
`--otp` and `--reachability`.

### GitHub code scanning

```yaml
- name: Base lock
  if: github.event_name == 'pull_request'
  run: git show "origin/${{ github.base_ref }}:rebar.lock" > /tmp/base.lock || true
- name: Audit
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  run: |
    args=(--lock --cooldown 7d --advisory-severity high --retired all --format sarif --output audit.sarif)
    [ -s /tmp/base.lock ] && args+=(--base-lock /tmp/base.lock)
    rebar3 audit "${args[@]}"
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: audit.sarif
    category: rebar3-audit
```

The job needs `security-events: write`. `if: always()` uploads the report
when the audit fails, which is when it matters. On a pull request the base
lock makes the cooldown fail on what the change brings in; on a push there
is no base lock, so young releases show as warnings. With private Hex
organisation packages, also pass `HEX_API_KEY` from a secret holding a key
with `api:read`.

### Standalone GitHub Action

For repos where you can't modify `rebar.config`:

```yaml
- uses: Taure/rebar3_audit@v0
  with:
    level: 'high'
    otp: true
```

### Custom workflow

```yaml
- name: Audit dependencies and OTP
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  run: rebar3 audit --otp --reachability --lock
```

The `GITHUB_TOKEN` increases the API rate limit from 60 to 5,000 requests/hour.

### Audit and dependency submission

GitHub's dependency submission feeds `rebar.lock` to Dependabot, which alerts
on new advisories long after a merge but never fails a build. It does not see
OTP advisories, which live on the erlang/otp repository rather than in the
global database, and it has no reachability or VEX output. Run both: dependency
submission to watch what you shipped, `rebar3 audit` to gate the build.

## How it works

1. Reads `rebar.lock` for Hex dependency names and versions, and with `--otp`
   the OTP applications the project depends on
2. Fetches advisories from the [GitHub Advisory Database REST API](https://docs.github.com/en/rest/security-advisories/global-advisories) (Erlang ecosystem), and with `--otp` the erlang/otp repository advisories
3. Matches each version against advisory vulnerable ranges
4. Filters by severity threshold (`--level`)
5. With `--reachability`, compiles the project and rules out findings whose
   vulnerable code nothing references
6. With `--lock`, checks every locked version against the requirements every
   dependency declares for it
7. With a Hex policy, looks up each locked Hex release in the Hex repo it
   came from and checks its age, retirement and advisories
8. Reports findings and exits with code 1 if any reachable or undecided
   finding, lock violation or policy finding remains

## Requirements

- **OTP 27+** (uses `json:decode/1`)
- **rebar.lock** must exist (run `rebar3 compile` first)
- **Network access** to `api.github.com`, and to `hex.pm` (or the API of a
  private Hex repo) with `--provenance` or a Hex policy

## Verifying a release

Each release on Hex carries a build provenance attestation, signed only after
CI rebuilt the tarball from the tag and got the same sha256 that Hex serves
and `rebar.lock` records:

```bash
curl -sO https://repo.hex.pm/tarballs/rebar3_audit-0.5.2.tar
gh attestation verify rebar3_audit-0.5.2.tar --repo Taure/rebar3_audit \
  --signer-workflow Taure/erlang-ci/.github/workflows/hex-provenance.yml
```

## Documentation

Full guides available via `rebar3 ex_doc`:

- [Getting Started](guides/getting-started.md): installation, options, output formats
- [Reachability and VEX](guides/reachability.md): how findings are ruled out, OpenVEX output, limits
- [Provenance](guides/provenance.md): verifying Hex tarballs against build attestations
- [CI Integration](guides/ci-integration.md): erlang-ci, custom workflows, pre-push hooks
- [GitHub Action](guides/github-action.md): standalone action for org-wide enforcement
- [Security Workflow](guides/security-workflow.md): layered pipeline, triage, JSON schema

## License

Apache-2.0
