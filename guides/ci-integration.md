# CI Integration

`rebar3_audit` integrates with CI pipelines in two ways: as a rebar3 plugin
in your own workflow, or via the
[erlang-ci](https://github.com/Taure/erlang-ci) reusable workflow which
handles setup, caching, and PR reporting automatically.

## Using erlang-ci (recommended)

The easiest way to add vulnerability scanning to your Erlang project:

```yaml
# .github/workflows/ci.yml
name: CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  pull-requests: write  # Required for PR summary comments

jobs:
  ci:
    uses: Taure/erlang-ci/.github/workflows/ci.yml@v2.17.0
    with:
      otp-version: '29'
      enable-audit: true
```

This gives you:

- Automatic vulnerability scanning on every PR and push
- A PR comment summarizing audit results (updated on re-runs, never duplicated)
- Configurable severity threshold via `audit-level`

The erlang-ci audit job checks Hex dependencies by default. Its native audit
inputs enable the other checks:

- `audit-otp: true` also checks the OTP installed for the job.
- `audit-otp-version: '29.1.3'` audits that exact OTP release instead of the
  installed one and implies `audit-otp`.
- `audit-reachability: true` rules out findings whose vulnerable code is
  unreachable.
- `audit-provenance: true` verifies Hex build provenance attestations.

For OpenVEX output, add the step from
[Auditing OTP and writing VEX](#auditing-otp-and-writing-vex).

### Severity threshold

By default, any vulnerability fails the build. To only fail on high or
critical:

```yaml
jobs:
  ci:
    uses: Taure/erlang-ci/.github/workflows/ci.yml@v2.17.0
    with:
      otp-version: '29'
      enable-audit: true
      audit-level: 'high'
```

### Combined with SBOM scanning

For defense in depth, enable both audit and SBOM scanning. The audit matches
Erlang advisories directly; Trivy independently scans the generated CycloneDX
SBOM with its own detection and vulnerability feeds:

```yaml
jobs:
  ci:
    uses: Taure/erlang-ci/.github/workflows/ci.yml@v2.17.0
    with:
      otp-version: '29'
      enable-audit: true
      enable-sbom: true
      enable-sbom-scan: true
```

Both results appear in a single PR comment: audit findings in one section,
SBOM scan findings in another. Trivy fails on new `HIGH` or `CRITICAL` findings
by default.

### Full security pipeline

```yaml
jobs:
  ci:
    uses: Taure/erlang-ci/.github/workflows/ci.yml@v2.17.0
    with:
      otp-version: '29'
      enable-audit: true
      enable-sbom: true
      enable-sbom-scan: true
      enable-dependency-submission: true
```

This gives you three layers of vulnerability detection:

| Layer | Tool | Database | Output |
|-------|------|----------|--------|
| Audit | `rebar3_audit` | GitHub Advisory Database | PR comment + check |
| SBOM Scan | Trivy | Trivy vulnerability feeds | PR comment + check |
| Dependency Submission | GitHub Dependabot | GitHub Advisory Database | Security tab alerts |

Dependency submission and audit use the same database but do different jobs.
Dependabot keeps watching the submitted lock file and alerts on advisories
published after a merge, but never fails a build and does not cover OTP.
`rebar3 audit` gates the build, covers OTP with `--otp`, and can rule out
unreachable findings.

## Custom workflow setup

If you're not using erlang-ci, add the audit step to your own workflow:

```yaml
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: erlef/setup-beam@v1
        with:
          otp-version: '29'
          rebar3-version: '3'
      - run: rebar3 compile
      - name: Audit dependencies
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: rebar3 audit
```

The `GITHUB_TOKEN` is optional but recommended. Without it you're limited
to 60 GitHub API requests per hour, which can cause rate limiting in busy
CI environments.

### Auditing OTP and writing VEX

Run the audit on the OTP version you ship, since `--otp` checks the OTP that
runs rebar3. When the job runs a different OTP, for example because the
Docker image pins its own, name the shipped release with
`--otp-version 29.1.3` instead of `--otp`:

```yaml
- name: Audit dependencies and OTP
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  run: rebar3 audit --otp --format openvex --output audit.vex.json
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: vex
    path: audit.vex.json
```

`--format openvex` implies `--reachability`, so unreachable findings are
recorded as `not_affected` and do not fail the job. Attach the document to the
release it describes.

### JSON output for downstream processing

```yaml
- name: Audit dependencies
  id: audit
  run: rebar3 audit --format json --output audit.json
- name: Process audit results
  if: always()
  run: jq '.vulnerabilities' audit.json
```

`--output` keeps rebar3's log messages out of the JSON file. The processing
step still runs when the audit exits non-zero.

## Pre-push hook

For local development, add an audit check to your pre-push workflow:

```bash
# In your pre-push checklist
rebar3 fmt --check
rebar3 xref
rebar3 dialyzer
rebar3 eunit
rebar3 audit --level high --otp  # Allow low/medium locally, catch high+ in CI
```

This catches critical issues before they reach CI while keeping the local
feedback loop fast.
