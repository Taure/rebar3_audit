-module(rebar3_audit_entries).

-moduledoc """
Curated entry points for OTP advisories.

An entry says: the vulnerable code only runs if the project or one of its
dependencies references one of these. Advisories without an entry are never
ruled out. An entry must cover every way in, including OTP-internal callers
(`release_handler` extracting tarballs, `ssl_crl_cache` fetching CRLs with
httpc) and configuration that starts a service without any code.

Entry kinds:

- `{call, M, F, Arity | '_'}`: a call, fun reference, MFA tuple or
  apply-style argument triple naming `M:F`
- `{module, M}`: the atom `M` anywhere in code or config
- `{config, App, Key}`: a config file naming both `App` and `Key`
""".

-export([lookup/1]).

-type entry() ::
    {call, module(), atom(), arity() | '_'}
    | {module, module()}
    | {config, atom(), atom()}.

-export_type([entry/0]).

-spec lookup(binary() | null) -> {ok, [entry()], binary()} | none.
lookup(null) ->
    none;
lookup(Cve) ->
    case [{E, R} || {Ids, E, R} <- entries(), lists:member(Cve, Ids)] of
        [{Entries, Reason}] -> {ok, Entries, Reason};
        [] -> none
    end.

entries() ->
    [
        {
            [~"CVE-2025-32433", ~"CVE-2026-48859", ~"CVE-2026-68956"],
            [{call, ssh, daemon, '_'}],
            ~"Only an SSH server runs the vulnerable code; clients do not."
        },
        {
            [
                ~"CVE-2025-48038",
                ~"CVE-2025-48039",
                ~"CVE-2025-48041",
                ~"CVE-2026-23942",
                ~"CVE-2026-32147",
                ~"CVE-2026-48855",
                ~"CVE-2026-53422",
                ~"CVE-2026-54886",
                ~"CVE-2026-116963"
            ],
            [{call, ssh, daemon, '_'}, {module, ssh_sftpd}],
            <<
                "The SFTP server only runs inside an SSH daemon. ssh before 6.0 "
                "enables it on every daemon by default, so any daemon counts."
            >>
        },
        {
            [
                ~"CVE-2016-1000107",
                ~"CVE-2020-25623",
                ~"CVE-2026-23941",
                ~"CVE-2026-28808",
                ~"CVE-2026-66357",
                ~"CVE-2026-66835",
                ~"CVE-2026-69664",
                ~"CVE-2026-70399",
                ~"CVE-2026-71380",
                ~"CVE-2026-73270",
                ~"CVE-2026-73276",
                ~"CVE-2026-73812",
                ~"CVE-2026-74835",
                ~"CVE-2026-74994",
                ~"CVE-2026-116382"
            ],
            [{module, httpd}, {config, inets, services}],
            <<
                "Only the inets httpd server runs the vulnerable code. It starts "
                "from inets:start(httpd, ...) or the inets services config."
            >>
        },
        {
            [
                ~"CVE-2026-55951",
                ~"CVE-2026-48856",
                ~"CVE-2026-71562",
                ~"CVE-2026-116295"
            ],
            [
                {module, httpc},
                {module, ssl_crl_cache},
                {config, inets, services}
            ],
            <<
                "Only the httpc client runs the vulnerable code. Within OTP, "
                "ssl_crl_cache also uses it to fetch CRLs over HTTP."
            >>
        },
        {
            [~"CVE-2026-48858"],
            [
                {module, ftp},
                {module, ftpc},
                {module, ct_ftp},
                {config, inets, services}
            ],
            <<
                "Only the FTP client runs the vulnerable code. Within OTP, "
                "common_test's ct_ftp uses it."
            >>
        },
        {
            [~"CVE-2026-21620"],
            [
                {module, tftp},
                {module, tftpd},
                {module, tftpc},
                {config, inets, services},
                {config, tftp, services}
            ],
            ~"Only a TFTP server runs the vulnerable code."
        },
        {
            [~"CVE-2026-70409"],
            [{module, eldap}],
            ~"Only the eldap client runs the vulnerable code."
        },
        {
            [~"CVE-2025-4748", ~"CVE-2026-47078"],
            [
                {call, zip, unzip, '_'},
                {call, zip, extract, '_'},
                {call, zip, zip_get, '_'},
                {call, zip, openzip_get, '_'}
            ],
            <<
                "Only extracting from an archive runs the vulnerable code: "
                "zip:unzip/1,2, zip:extract/1,2, zip:zip_get/1,2 and "
                "zip:openzip_get/1,2."
            >>
        },
        {
            [~"CVE-2026-96596"],
            [
                {call, erl_tar, extract, '_'},
                {call, release_handler, unpack_release, '_'},
                {module, ct_release_test}
            ],
            <<
                "Only erl_tar:extract/1,2 runs the vulnerable code. Within OTP, "
                "release_handler:unpack_release/1 and common_test's "
                "ct_release_test call it."
            >>
        },
        {
            [~"CVE-2026-119443"],
            [
                {module, xmerl_scan},
                {module, xmerl_xsd},
                {module, xmerl_eventp},
                {module, xmerl_simple},
                {module, xmerl_xlate},
                {module, edoc}
            ],
            <<
                "Only xmerl_scan runs the vulnerable code. Within OTP, edoc, "
                "xmerl_xsd, xmerl_eventp, xmerl_simple and xmerl_xlate call it."
            >>
        },
        {
            [~"CVE-2026-49759"],
            [{module, gen_sctp}, {module, diameter_sctp}],
            <<
                "Only SCTP sockets run the vulnerable driver code. Within OTP, "
                "diameter's SCTP transport opens them."
            >>
        }
    ].
