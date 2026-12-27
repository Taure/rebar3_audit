# Getting Started

`rebar3_audit` scans your Erlang/OTP project dependencies against the
[GitHub Advisory Database](https://github.com/advisories) for known
security vulnerabilities in the Hex/Erlang ecosystem. It can also check the
OTP applications the project runs on, rule out findings whose vulnerable code
is unreachable, verify Hex build provenance, and write the result as OpenVEX
or SARIF.

## Installation

Add `rebar3_audit` to your `project_plugins` in `rebar.config`:

```erlang
{project_plugins, [
    {rebar3_audit, "~> 0.10"}
]}.
```

## Basic usage

```bash
rebar3 audit
```

This will:

1. Read your `rebar.lock` to discover Hex dependencies
2. Fetch all Erlang ecosystem advisories from GitHub
3. Match your dependency versions against known vulnerable ranges
4. Report any findings and exit with code 1 when a vulnerability or another
   enabled check fails

### Clean output

```
===> Fetching advisories from GitHub Advisory Database...
===> No vulnerabilities found in 8 dependencies. ✓
```

### Vulnerabilities found

```
===> Fetching advisories from GitHub Advisory Database...

╔══════════════════════════════════════════════════════════╗
║  1 vulnerability found in 8 dependencies                ║
╚══════════════════════════════════════════════════════════╝

  🟠 HIGH     jose (1.11.5)
  │ Algorithm confusion in JWT verification
  │ Advisory:   GHSA-9mg4-v392-8j68
  │ Vulnerable: >= 1.0.0, < 1.11.7
  │ Fix:        Upgrade to 1.11.7
  │ URL:        https://github.com/advisories/GHSA-9mg4-v392-8j68
  │
```

## Options

### `--level`: severity threshold

By default, all severities fail the build. Set a higher threshold to allow
lower-severity issues to pass:

```bash
# Only fail on critical vulnerabilities
rebar3 audit --level critical

# Fail on high and critical
rebar3 audit --level high
```

Severity levels (lowest to highest): `low`, `medium`, `high`, `critical`.

### `--format`: output format

```bash
# Human-readable output (default)
rebar3 audit --format human

# JSON output for CI tooling
rebar3 audit --format json

# OpenVEX document (implies --reachability)
rebar3 audit --format openvex

# SARIF 2.1.0 for GitHub code scanning, including policy warnings
rebar3 audit --format sarif --output audit.sarif
```

The JSON format outputs a single object with `vulnerabilities` (array) and
`dependencies_scanned` (integer), plus conditional provenance, lock and policy
data. This is used by [erlang-ci](https://github.com/Taure/erlang-ci) to render
PR summary comments. The schema is in the
[security workflow guide](security-workflow.md). SARIF contains failing
findings and non-failing Hex-policy warnings.

### `--output`: write to a file

```bash
rebar3 audit --format json --output audit.json
rebar3 audit --otp --format openvex -o audit.vex.json
```

Writes `json`, `openvex` or `sarif` output to the file instead of stdout. The
exit code is the same.

### `--ignore`: skip specific advisories

If a vulnerability doesn't apply to your usage or you've already mitigated it:

```bash
rebar3 audit --ignore GHSA-xxxx-yyyy-zzzz

# Multiple ignores
rebar3 audit -i GHSA-aaaa-bbbb-cccc -i GHSA-dddd-eeee-ffff
```

### `--token`: GitHub API token

Without a token, you're limited to 60 API requests per hour. With a token,
the limit increases to 5,000:

```bash
rebar3 audit --token ghp_xxxxx

# Or via environment variable (recommended)
export GITHUB_TOKEN=ghp_xxxxx
rebar3 audit
```

In GitHub Actions, map the workflow's token into the step's environment:
`env: GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}`. It is not set by default.

### `--otp`: audit OTP itself

```bash
rebar3 audit --otp
```

Also checks the OTP applications the project runs on (erts, kernel, ssl, ssh
and so on) against the [erlang/otp security advisories](https://github.com/erlang/otp/security/advisories).
Only applications your apps and deps depend on are checked, followed through
OTP's own `.app` files, so a project that never depends on `ssh` gets no ssh
findings. The versions are those of the OTP running rebar3; audit on the OTP
you ship, or name it with `--otp-version`.

### `--otp-version`: audit the OTP you ship

```bash
rebar3 audit --otp-version 29.1.3
```

Audits the given OTP release instead of the installed one, and implies
`--otp`. Use it when the OTP in production differs from the one running
rebar3, such as the OTP in a Docker image. The application versions of the
release come from erlang/otp's `otp_versions.table`, fetched once and cached;
which applications the project depends on is still worked out from the
installed OTP's `.app` files. The release must be exact (`29.1.3` or
`OTP-29.1.3`). An unknown release, or a table that cannot be fetched, fails
the audit rather than guessing.

OTP patches several release tracks at once. A version counts as fixed when it
is at or past the fix on its own track (`1.20.3.8` fixes `1.20.3.x`), or past
every listed fix.

### `--reachability`: rule out unreachable findings

```bash
rebar3 audit --otp --reachability
```

Compiles the project and checks, for each finding, whether anything in your
apps, dependencies or config refers to the vulnerable code. Findings nothing
can reach are reported with the reason and do not fail the audit. Anything the
analysis cannot settle still fails it. See [Reachability and VEX](reachability.md).

### `--provenance`: verify Hex build attestations

```bash
rebar3 audit --provenance
```

Verifies the build provenance attestations of Hex dependencies against the
Sigstore trusted root. An attestation that exists but does not verify fails the
audit; an unpinned dependency without one does not. A dependency pinned to a
repository in `rebar.config` must have a verified attestation. See
[Provenance](provenance.md) for pinning and verification limits.

### `--lock`: check the lock against every requirement

rebar3 takes the shallowest declaration of a dependency and ignores deeper
ones, so `rebar.lock` can hold a version that a dependency further down
declares it cannot use. `--lock` compares every locked version with the
requirement each dependency declares for it and fails on any mismatch:

```bash
rebar3 audit --lock
```

```
===> Lock check: 1 locked version does not satisfy what the dependency tree requires.
===>   ✗ cowlib 2.12.1 is locked, but cowboy 2.12.0 requires 2.13.0
```

Turn it on for every run with `{rebar3_audit, [{lock, true}]}` in
`rebar.config`. An `overrides` entry that replaces a dependency's `deps`
is applied before the check, so a deliberate mismatch can be recorded there.

### Hex policies: `--cooldown`, `--advisory-severity`, `--retired`

The supply-chain policies Hex 2.5+ gives Mix, checked against `rebar.lock`
with what the Hex registry reports for each locked release:

```bash
# Warn on releases published less than 7 days ago (also 2w, 1mo)
rebar3 audit --cooldown 7d

# In PR CI: fail on young releases the change brings in; releases already
# in the base lock pass, as in Mix
git show origin/main:rebar.lock > /tmp/base.lock
rebar3 audit --cooldown 7d --base-lock /tmp/base.lock

# Fail on Hex advisories at or above high, and on any retired release
rebar3 audit --advisory-severity high --retired all
```

Or in `rebar.config`, where flags override it:

```erlang
{rebar3_audit, [
    {cooldown, "7d"},
    {advisory_severity, high},
    {retired, [security, invalid]},
    {ignore_advisories, ["CVE-2026-12345"]},
    {ignore_retirements, ["old_pkg@1.0.0"]}
]}.
```

Packages from a private Hex organisation are looked up in that
organisation's repo with the credentials rebar3 uses for it; reading the
Hex API there takes a key with `api:read` (`rebar3 hex user auth`, or
`HEX_API_KEY`). See [private packages](reference.md#private-packages) for the
credentials and [Hex policies](reference.md#hex-policies) for how each policy
maps to Hex's semantics.

### `--product`: name the product in OpenVEX

```bash
rebar3 audit --format openvex --product pkg:hex/my_app@1.2.0
```

Defaults to `pkg:hex/<first app>@<vsn>`.

## Requirements

- **OTP 27+**: uses `json:decode/1` from the standard library
- **rebar.lock**: must exist (run `rebar3 lock` or `rebar3 compile` first)
- **Network access**: fetches advisories from `api.github.com`

## How it works

1. **Lock file parsing**: reads `rebar.lock` and extracts all Hex package
   names and versions (git dependencies are skipped). With `--otp`, also
   collects the OTP applications the project depends on
2. **Advisory fetch**: queries the GitHub Advisory Database REST API with
   `ecosystem=erlang`, paginating through all results, and with `--otp` the
   erlang/otp repository advisories
3. **Version matching**: for each dependency, checks if its version falls
   within any advisory's vulnerable version range using semantic version
   comparison
4. **Severity filtering**: compares matched vulnerability severity against
   the configured `--level` threshold
5. **Reachability**: with `--reachability`, compiles the project and rules
   out findings whose vulnerable code nothing references
6. **Additional checks**: verifies provenance with `--provenance`, lock
   consistency with `--lock`, and any configured Hex policies
7. **Reporting**: outputs results in human, JSON, OpenVEX or SARIF format and
   exits with code 1 for a failing vulnerability, provenance verification
   failure, lock violation or failing Hex-policy finding. Ignored,
   below-threshold and unreachable vulnerabilities, and non-failing policy
   warnings, do not fail the audit
