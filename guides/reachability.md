# Reachability and VEX

`rebar3 audit` matches versions. A match says a vulnerable package is in your
build, not that the vulnerable code can run. Most OTP advisories, for example,
are in parts of OTP a given system never starts: the SFTP server, the inets
httpd server, the FTP client. `--reachability` separates the two.

```bash
rebar3 audit --otp --reachability
rebar3 audit --otp --format openvex --output audit.vex.json
```

## What gets analysed

The plugin compiles the project, then reads the debug info of every module in
your apps and dependencies. From each module it collects:

- remote calls with literal module and function names, including calls through
  `-import`
- `fun M:F/A` references
- `{M, F, Args}` triples, in tuples (child specs) and as consecutive arguments
  (`apply/3`, `spawn/3`, `rpc:call/4`, `timer:apply_after/4`)
- every atom, including atoms in attributes such as `-behaviour`
- dynamic calls: a variable module or function in a call, or in an apply-style
  triple

It also tokenises config files (`config/**/*.config`, `config/**/*.src`,
`config/**/vm.args`, `sys.config` and friends at the root). Templates such as
`sys.config.src` do not need to be valid terms, and a file that does not
tokenise as Erlang, such as `vm.args`, is read as plain words.

OTP itself is not analysed. Inside OTP almost every module refers to almost every
other, so a reference graph says nothing. OTP-internal callers that matter are
written into the entry points instead.

## Verdicts

| Verdict | Meaning | Fails the audit |
|---------|---------|-----------------|
| `reachable` | Your code or a dependency references an entry point. The report names the file and line. | yes |
| `not_reachable` | Nothing references any entry point. | no |
| `unknown` | It cannot be ruled out: a module has no debug info, a dynamic call could resolve to an entry point, or a config file could not be read. | yes |
| `no_data` | There are no entry points for this advisory. | yes |

A dynamic call counts against an entry point `M:F` when the atoms it would need
(`M`, `F`, or both) appear as values anywhere in the analysed code or config.
The names in a static call such as `lists:zip(A, B)` are not values and do not
count; a `fun lists:zip/2` reference does. An atom
built at runtime with `list_to_atom/1` is not seen. That is the one way to
reach vulnerable code this analysis misses.

## Entry points

For an OTP advisory, an entry point list says how the vulnerable code can start
running. The lists live in `rebar3_audit_entries` and use three kinds:

- `{call, M, F, Arity | '_'}`: a call, fun reference or MFA triple naming `M:F`
- `{module, M}`: the atom `M` anywhere in code or config
- `{config, App, Key}`: a config file naming both `App` and `Key`

Two examples:

```erlang
%% CVE-2025-32433: unauthenticated RCE in the SSH server.
[{call, ssh, daemon, '_'}]

%% SFTP server CVEs. ssh before 6.0 (OTP 28 and older) starts the SFTP
%% subsystem on every daemon by default, so any daemon counts.
[{call, ssh, daemon, '_'}, {module, ssh_sftpd}]
```

An entry list is only correct if it covers every way in. When adding one, check
the OTP source for internal callers (`release_handler` calls `erl_tar:extract/2`,
`ssl_crl_cache` calls httpc) and for config that starts a service with no code
at all (`{inets, [{services, ...}]}`). Leave an advisory out rather than guess.
Verify the entry against the fix commits, not the CVE record's module and file
fields, which have been wrong.

A weekly workflow (`.github/workflows/entry-gaps.yml`) keeps one tracking issue
listing the erlang/otp advisories that have no entry, with their fix commits.
To produce the same list locally:

```bash
rebar3 compile
gh api --paginate --slurp "repos/erlang/otp/security-advisories?per_page=100" > advisories.json
escript scripts/entry_gaps.escript advisories.json gaps.md
```

For a Hex advisory on a library, the entry points are the library's own
modules: if nothing outside the library refers to any of them, its code cannot
run. A dependency with an application callback that is started at boot gets
`no_data`, since its code runs without being called.

## OpenVEX

`--format openvex` prints an [OpenVEX v0.2.0](https://github.com/openvex/spec)
document, one statement per finding:

| Verdict | VEX status |
|---------|------------|
| `not_reachable` | `not_affected`, justification `vulnerable_code_not_in_execute_path`, with the reason as `impact_statement` |
| `unknown` | `under_investigation` |
| `reachable`, `no_data` | `affected`, with the upgrade as `action_statement` |

The product defaults to `pkg:hex/<first app>@<vsn>`; set it with
`--product pkg:...`. Components use `pkg:hex/<name>@<vsn>` and
`pkg:otp/<app>@<vsn>`.

Under the EU Cyber Resilience Act, manufacturers have to handle and report
vulnerabilities in the components they ship. A VEX document is the
machine-readable record of that triage. Keep the generated document with the
release it describes.
