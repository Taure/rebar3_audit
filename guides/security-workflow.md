# Security Workflow

This guide describes how `rebar3_audit` fits into a comprehensive security
workflow for Erlang/OTP projects, from development through production.

## The vulnerability detection stack

No single tool catches everything. A layered approach uses multiple databases
and detection methods:

```
┌─────────────────────────────────────────────────┐
│                  Development                     │
│  rebar3 audit --level high --otp (pre-push)     │
└───────────────────────┬─────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────┐
│                  Pull Request                    │
│  rebar3_audit → GitHub Advisory DB              │
│  rebar3_sbom + Trivy → vulnerability feeds      │
│  Results posted as unified PR comment           │
└───────────────────────┬─────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────┐
│                  Main Branch                     │
│  Dependency Submission → GitHub Dependency Graph │
│  Dependabot alerts for new advisories           │
└───────────────────────┬─────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────┐
│                  Scheduled                       │
│  Weekly cron audit for new advisories           │
│  on existing locked versions                    │
└─────────────────────────────────────────────────┘
```

## Setting up the full pipeline

### 1. Add plugins to your project

```erlang
%% rebar.config
{project_plugins, [
    erlfmt,
    {rebar3_audit, "~> 0.10"},
    rebar3_sbom
]}.
```

### 2. Configure CI

```yaml
# .github/workflows/ci.yml
name: CI

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 8 * * 1'  # Re-scan weekly for new advisories

permissions:
  contents: write
  pull-requests: write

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

### 3. What each layer catches

**rebar3_audit** queries the GitHub Advisory Database which is curated and
Erlang-ecosystem-aware. It knows about Hex packages specifically and tracks
advisories filed under the `erlang` ecosystem. With `--otp` it also checks the
OTP applications you run against the erlang/otp repository advisories, which
no other layer here sees.

**SBOM + Trivy** generates a CycloneDX bill of materials and scans it with
Trivy's vulnerability detection and feeds. erlang-ci fails the scan on new
high- and critical-severity findings by default.

**Dependency Submission** feeds your dependency graph to GitHub, enabling
Dependabot alerts. This provides continuous monitoring: when a new advisory
is published weeks after you merged, you'll still get notified. It never
fails a build, and it does not cover OTP.

## Handling findings

### Triage workflow

1. **Check reachability**: run `rebar3 audit --reachability`. Findings
   nothing can reach are reported with the reason and do not fail. See
   [Reachability and VEX](reachability.md).
2. **Check the advisory**: read the GHSA/CVE details for what remains. Is the
   vulnerable code path actually used in your application?
3. **Check for a fix**: if a patched version exists, upgrade. If not,
   evaluate the risk.
4. **Ignore if not applicable**: use `--ignore GHSA-xxxx` for advisories
   that don't affect your usage. Document why in a comment in your CI config.
5. **Track unpatched issues**: for vulnerabilities with no fix, create a
   tracking issue and set a reminder to check back.
6. **Keep the record**: `--format openvex` writes the triage as an OpenVEX
   document. Keep it with the release; the EU Cyber Resilience Act expects
   manufacturers to be able to show how they handled vulnerabilities in what
   they ship.

### Ignoring advisories safely

```yaml
# Document why each ignore is justified
- name: Audit
  run: |
    rebar3 audit \
      --ignore GHSA-xxxx-yyyy-zzzz  # jose: we don't use JWT, only signing
```

### Severity-based gating

For projects where some low-severity findings are acceptable:

```yaml
jobs:
  ci:
    uses: Taure/erlang-ci/.github/workflows/ci.yml@v2.17.0
    with:
      enable-audit: true
      audit-level: 'high'      # Block high + critical
      enable-sbom: true
      enable-sbom-scan: true    # Trivy blocks high + critical by default
```

## JSON output schema

When using `--format json`, `rebar3_audit` outputs:

```json
{
  "vulnerabilities": [
    {
      "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
      "cve_id": "CVE-2025-1234",
      "ecosystem": "hex",
      "package": "cowboy",
      "current_version": "2.10.0",
      "severity": "high",
      "vulnerable_range": "< 2.12.0",
      "patched_version": "2.12.0",
      "summary": "HTTP request smuggling vulnerability",
      "url": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
      "reachability": {
        "verdict": "not_reachable",
        "detail": "No reference in 42 analysed modules or config."
      }
    }
  ],
  "dependencies_scanned": 12
}
```

Fields:

| Field | Type | Description |
|-------|------|-------------|
| `ghsa_id` | string | GitHub Security Advisory identifier |
| `cve_id` | string \| null | CVE identifier (null if not assigned) |
| `ecosystem` | string | `hex` for a dependency, `otp` for an OTP application |
| `package` | string | Hex package or OTP application name |
| `current_version` | string | Version in your `rebar.lock`, or the installed OTP application version |
| `severity` | string | `critical`, `high`, `medium`, `low`, or `unknown` when the advisory has none |
| `vulnerable_range` | string | Affected version range (e.g. `>= 1.0, < 2.0`) |
| `patched_version` | string \| null | First safe version (null if no fix) |
| `summary` | string | Advisory description |
| `url` | string | Link to the full advisory |
| `reachability` | object | Only with `--reachability`. `verdict` is `reachable`, `not_reachable`, `unknown` or `no_data`; `detail` says why |

`vulnerabilities` and `dependencies_scanned` are always present. These
additional top-level fields appear only when their checks run:

| Field | Enabled by | Contents |
|-------|------------|----------|
| `provenance` | `--provenance` or provenance pins | Array of per-dependency `package`, `version`, `status`, `repository`, `repository_source` and `detail` results |
| `lock` | `--lock` or `{lock, true}` | Object with `violations` and `unchecked` arrays |
| `policy` | A Hex policy | Object with failing `findings`, non-failing `warnings`, and `ignored` arrays |

See [Provenance](provenance.md) for provenance statuses and repository sources,
and [Reference](reference.md#lock-consistency) for lock result semantics.

This schema is consumed by [erlang-ci](https://github.com/Taure/erlang-ci)
to render PR summary comments.

## Rate limiting

The GitHub Advisory API has rate limits:

| Auth | Limit |
|------|-------|
| No token | 60 requests/hour |
| `GITHUB_TOKEN` | 5,000 requests/hour |

In GitHub Actions, map the workflow's token into the step's environment
(`env: GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}`); it is not set by default.
For local development, set `GITHUB_TOKEN` in your shell environment or pass
`--token` explicitly.

Without a token the limit is per IP address, and CI runners share addresses,
so an unauthenticated audit on a shared runner can fail at random. When
GitHub asks for a short wait (up to 60 seconds), the audit waits and retries,
up to 180 seconds in a run. A longer limit fails the run with a message that
says when it resets.

A single audit run makes 1 request per 100 advisories in the Erlang
ecosystem. As of 2025, this is typically 1-2 requests per run.
