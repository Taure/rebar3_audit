# rebar3_audit

rebar3_audit is a rebar3 plugin that checks your dependencies and the OTP they run on for known vulnerabilities and supply-chain risks, and fails the build when it finds one.

[![Hex.pm](https://img.shields.io/hexpm/v/rebar3_audit.svg)](https://hex.pm/packages/rebar3_audit)
[![Docs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/rebar3_audit)
[![CI](https://github.com/Taure/rebar3_audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Taure/rebar3_audit/actions/workflows/ci.yml)
[![License](https://img.shields.io/hexpm/l/rebar3_audit.svg)](LICENSE)

## What is rebar3_audit?

It matches `rebar.lock` against the
[GitHub Advisory Database](https://github.com/advisories?query=ecosystem%3Aerlang),
the [erlang/otp security advisories](https://github.com/erlang/otp/security/advisories)
and the Hex registry, and exits non-zero when something fails. It can also
verify Hex build provenance, check the lock against every declared
requirement, and write the result as OpenVEX or SARIF.

```
$ rebar3 audit
Fetching advisories from GitHub Advisory Database...

╔══════════════════════════════════════════════════════════╗
║  1 vulnerability found in 2 dependencies                 ║
╚══════════════════════════════════════════════════════════╝

  🟡 MEDIUM   jose (1.11.5)
  │ erlang-jose vulnerable to denial of service via large p2c value
  │ Advisory:   GHSA-9mg4-v392-8j68 (CVE-2023-50966)
  │ Vulnerable: < 1.11.7
  │ Fix:        Upgrade to 1.11.7
  │ URL:        https://github.com/advisories/GHSA-9mg4-v392-8j68
  │
Found 1 known vulnerability
```

## Quick start

1. Add the plugin to `rebar.config`:

   ```erlang
   {project_plugins, [{rebar3_audit, "~> 0.10"}]}.
   ```

2. Make sure `rebar.lock` exists: `rebar3 lock`.

3. Run it, with a token for GitHub's higher rate limit:

   ```bash
   GITHUB_TOKEN=$(gh auth token) rebar3 audit --otp --lock
   ```

For CI, use erlang-ci's `enable-audit` input, the
[standalone GitHub Action](guides/github-action.md) or the
[code scanning recipe](guides/reference.md#github-code-scanning).

## Why rebar3_audit

- **OTP is audited too** - `--otp` checks erts, ssl, ssh and the rest
  against erlang/otp's own advisories, which Dependabot does not see, and
  `--otp-version` audits the OTP in your Docker image.
- **Reachability** - `--reachability` reads your compiled code and stops
  failing on findings nothing can call, and anything it cannot settle still
  fails.
- **OpenVEX and SARIF** - VEX documents for vulnerability exchange, and
  SARIF for GitHub code scanning.
- **Provenance** - `--provenance` verifies Hex build attestations against the
  Sigstore trusted root, in Erlang, for the sha256 in `rebar.lock`.
- **Lock consistency** - `--lock` catches a locked version that does not
  satisfy a requirement deeper in the tree, which rebar3 ignores silently.
- **Hex policies for rebar3** - release cooldown, retirements and Hex
  advisories, including the EEF CNA's, with the semantics of Mix's Hex 2.8
  policies.
- **Verifiable itself** - every Hex release carries a build provenance
  attestation, signed after CI rebuilt the tarball from the tag.

## Documentation

Guides on [HexDocs](https://hexdocs.pm/rebar3_audit):

- [Getting started](guides/getting-started.md): installation, options, output formats
- [Reference](guides/reference.md): every flag, `rebar.config` options, Hex policies, SARIF, CI recipes
- [Reachability and VEX](guides/reachability.md): how findings are ruled out, and the limits
- [Provenance](guides/provenance.md): verifying Hex tarballs against build attestations
- [CI integration](guides/ci-integration.md): erlang-ci, custom workflows, pre-push hooks
- [GitHub Action](guides/github-action.md): standalone action for org-wide enforcement
- [Security workflow](guides/security-workflow.md): layered pipeline, triage, JSON schema

Requires OTP 27 or later. Release notes are on
[GitHub Releases](https://github.com/Taure/rebar3_audit/releases).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
