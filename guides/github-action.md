# GitHub Action

`rebar3_audit` ships as a standalone GitHub Action that can audit any Erlang
project without requiring the plugin in `rebar.config`. This is useful for
organizations that want to enforce auditing across all repos without modifying
each project's build config.

## Usage

```yaml
- uses: Taure/rebar3_audit@v0
  with:
    token: ${{ secrets.GITHUB_TOKEN }}
```

The action:

1. Installs Erlang/OTP and rebar3
2. Temporarily injects `rebar3_audit` into the project's plugins
3. Runs the audit
4. Cleans up the injected plugin

## Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `token` | `${{ github.token }}` | GitHub token for API access |
| `ignore` | none | Comma-separated GHSA IDs to ignore |
| `format` | `human` | Output format: `human`, `json`, `openvex` or `sarif` |
| `level` | `low` | Minimum severity to fail: `critical`, `high`, `medium`, `low` |
| `otp` | `false` | Also audit the OTP applications the project runs on |
| `reachability` | `false` | Rule out findings whose vulnerable code is unreachable |
| `lock` | `false` | Fail when a locked version does not satisfy a requirement declared in the dependency tree |
| `cooldown` | | Flag locked Hex releases younger than this (`7d`, `2w`, `1mo`); warns, or fails with `base-lock` |
| `base-lock` | | The lock before the change; its releases pass the cooldown and the rest fail it |
| `advisory-severity` | | Fail on Hex advisories at or above this severity |
| `retired` | | Fail on retired Hex releases: `all`, or reasons such as `security,invalid` |
| `output` | none | Write `json`, `openvex` or `sarif` output to this file |
| `otp-version` | `29` | Erlang/OTP version to install. Use the version you ship when `otp` is on |
| `rebar3-version` | `3` | Rebar3 version to install |

## Examples

### Basic audit

```yaml
name: Security

on:
  pull_request:
  schedule:
    - cron: '0 8 * * 1'  # Weekly Monday 8am

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Taure/rebar3_audit@v0
```

### Ignore known advisories

```yaml
- uses: Taure/rebar3_audit@v0
  with:
    ignore: 'GHSA-xxxx-yyyy-zzzz,GHSA-aaaa-bbbb-cccc'
    level: 'high'
```

### OTP and OpenVEX

```yaml
- uses: Taure/rebar3_audit@v0
  with:
    otp: true
    otp-version: '29.2'
    format: openvex
    output: audit.vex.json
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: vex
    path: audit.vex.json
```

### JSON output for custom processing

```yaml
- uses: Taure/rebar3_audit@v0
  with:
    format: 'json'
```

## Plugin vs Action

| | Plugin (`rebar.config`) | Action (`uses:`) |
|---|---|---|
| Setup | Add to `project_plugins` | Zero config |
| Local use | `rebar3 audit` works locally | CI only |
| Version control | Locked in `rebar.config` | Pinned in workflow |
| Best for | Projects you own | Org-wide enforcement |

For most projects, using the plugin with
[erlang-ci](https://github.com/Taure/erlang-ci) is the recommended approach.
The standalone action is best for scanning repos where you can't modify
`rebar.config`.
