-module(rebar3_audit_otp_tests).

-include_lib("eunit/include/eunit.hrl").

patched() -> [~"1.21.10", ~"1.20.3.8", ~"1.17.1.8"].

below_every_fix_test() ->
    ?assert(rebar3_audit_otp:affected(~"1.20.3.2", ~">= 1.11", patched())).

fixed_on_own_track_test() ->
    ?assertNot(rebar3_audit_otp:affected(~"1.20.3.8", ~">= 1.11", patched())),
    ?assertNot(rebar3_audit_otp:affected(~"1.20.3.9", ~">= 1.11", patched())).

later_track_without_fix_test() ->
    ?assert(rebar3_audit_otp:affected(~"1.21.9", ~">= 1.11", patched())).

past_every_fix_test() ->
    ?assertNot(rebar3_audit_otp:affected(~"1.22", ~">= 1.11", patched())).

below_range_test() ->
    ?assertNot(rebar3_audit_otp:affected(~"1.10.4", ~">= 1.11", patched())).

trailing_zero_equal_test() ->
    ?assertNot(rebar3_audit_otp:affected(~"1.21.10.0", ~">= 1.11", patched())).

bounded_range_test() ->
    ?assert(rebar3_audit_otp:affected(~"11.7.5", ~">=11.7.4", [~"11.8"])),
    ?assertNot(rebar3_audit_otp:affected(~"11.7.3", ~">=11.7.4", [~"11.8"])),
    ?assert(rebar3_audit_otp:affected(~"2.5", ~">= 2.0, < 3.0", [])),
    ?assertNot(rebar3_audit_otp:affected(~"3.0", ~">= 2.0, < 3.0", [])).

no_fix_test() ->
    ?assert(rebar3_audit_otp:affected(~"5.0", ~">= 3.0", [])).

unreadable_range_matches_test() ->
    ?assert(rebar3_audit_otp:affected(~"5.0", ~"all versions", [])).

unreadable_version_test() ->
    ?assertNot(rebar3_audit_otp:affected(~"5.0-rc1", ~">= 3.0", [])).

closure_test() ->
    Graph = #{
        kernel => {"10.0", []},
        stdlib => {"7.0", [kernel]},
        ssl => {"11.0", [kernel, stdlib, crypto, public_key]},
        public_key => {"1.0", [crypto, asn1]},
        crypto => {"5.0", []},
        asn1 => {"5.0", []},
        ssh => {"5.0", [crypto]}
    },
    ?assertEqual(
        [asn1, crypto, kernel, public_key, ssl, stdlib],
        rebar3_audit_otp:closure([ssl, my_dep], Graph)
    ).

release_apps_test() ->
    Installed = #{
        kernel => {"11.0.4", []},
        stdlib => {"8.1.2", [kernel]},
        ssl => {"11.7.9", [kernel, stdlib, crypto, public_key]},
        public_key => {"1.21.9", [crypto, asn1]},
        crypto => {"5.10.1", []},
        asn1 => {"5.5.2", []},
        ssh => {"6.0.8", [crypto]}
    },
    Release = [
        {~"asn1", ~"5.5"},
        {~"crypto", ~"5.9"},
        {~"erts", ~"17.0.2"},
        {~"kernel", ~"11.0.2"},
        {~"public_key", ~"1.21.2"},
        {~"ssh", ~"6.0.1"},
        {~"ssl", ~"11.7.2"},
        {~"stdlib", ~"8.0.1"},
        {~"rebar3_audit_never_an_atom_app", ~"1.0"}
    ],
    ?assertEqual(
        [
            {~"erts", ~"17.0.2"},
            {~"asn1", ~"5.5"},
            {~"crypto", ~"5.9"},
            {~"kernel", ~"11.0.2"},
            {~"public_key", ~"1.21.2"},
            {~"ssl", ~"11.7.2"},
            {~"stdlib", ~"8.0.1"}
        ],
        rebar3_audit_otp:release_apps([ssl], Release, Installed)
    ).

release_apps_missing_from_release_test() ->
    Installed = #{kernel => {"11.0.4", []}, stdlib => {"8.1.2", [kernel]}},
    Release = [{~"erts", ~"6.0"}, {~"kernel", ~"3.0"}, {~"stdlib", ~"2.0"}],
    ?assertEqual(
        [{~"erts", ~"6.0"}, {~"kernel", ~"3.0"}, {~"stdlib", ~"2.0"}],
        rebar3_audit_otp:release_apps([ssl, my_dep], Release, Installed)
    ).

release_apps_installed_graph_test() ->
    Apps = rebar3_audit_otp:release_apps([ssh], [
        {~"erts", ~"17.0.2"},
        {~"kernel", ~"11.0.2"},
        {~"stdlib", ~"8.0.1"},
        {~"crypto", ~"5.9"},
        {~"public_key", ~"1.21.2"},
        {~"ssh", ~"6.0.1"}
    ]),
    ?assert(lists:member({~"ssh", ~"6.0.1"}, Apps)),
    ?assert(lists:member({~"crypto", ~"5.9"}, Apps)).

closure_cycle_test() ->
    Graph = #{a => {"1", [b]}, b => {"1", [a]}},
    ?assertEqual([a, b], rebar3_audit_otp:closure([a], Graph)).

advisory() ->
    rebar3_audit_advisory:parse_otp_advisory(#{
        ~"ghsa_id" => ~"GHSA-89j7-9chq-5cc9",
        ~"cve_id" => ~"CVE-2026-130425",
        ~"summary" => ~"public_key: unchecked label",
        ~"severity" => ~"high",
        ~"html_url" => ~"https://github.com/erlang/otp/security/advisories/x",
        ~"vulnerabilities" => [
            #{
                ~"package" => #{~"ecosystem" => ~"", ~"name" => ~"OTP"},
                ~"vulnerable_version_range" => ~">= 24.0",
                ~"patched_versions" => ~"29.2, 28.5.0.10"
            },
            #{
                ~"package" => #{
                    ~"ecosystem" => ~"otp", ~"name" => ~"public_key"
                },
                ~"vulnerable_version_range" => ~">= 1.11",
                ~"patched_versions" => ~"1.21.10, 1.20.3.8, , 1.17.1.8"
            }
        ]
    }).

parse_keeps_only_app_entries_test() ->
    #{vulnerabilities := Vulns} = advisory(),
    ?assertEqual(
        [
            #{
                package => ~"public_key",
                vulnerable_range => ~">= 1.11",
                patched_versions => patched()
            }
        ],
        Vulns
    ).

parse_missing_severity_test() ->
    #{severity := S} = rebar3_audit_advisory:parse_otp_advisory(#{
        ~"ghsa_id" => ~"G",
        ~"summary" => ~"s",
        ~"html_url" => ~"u",
        ~"vulnerabilities" => []
    }),
    ?assertEqual(~"unknown", S).

check_test() ->
    Apps = [{~"public_key", ~"1.20.3.2"}, {~"ssl", ~"11.0"}],
    [Vuln] = check(Apps, [advisory()], []),
    ?assertMatch(
        #{
            ecosystem := ~"otp",
            package := ~"public_key",
            current_version := ~"1.20.3.2",
            cve_id := ~"CVE-2026-130425",
            patched_version := ~"1.17.1.8, 1.20.3.8, 1.21.10"
        },
        Vuln
    ).

check_fixed_test() ->
    Apps = [{~"public_key", ~"1.21.10"}],
    ?assertEqual([], check(Apps, [advisory()], [])).

check_ignored_test() ->
    Apps = [{~"public_key", ~"1.20.3.2"}],
    ?assertEqual(
        [],
        check(Apps, [advisory()], ["GHSA-89j7-9chq-5cc9"])
    ).

installed_includes_erts_and_kernel_test() ->
    Apps = rebar3_audit_otp:installed([]),
    ?assertMatch({~"erts", _}, lists:keyfind(~"erts", 1, Apps)),
    ?assertMatch({~"kernel", _}, lists:keyfind(~"kernel", 1, Apps)),
    ?assertEqual(false, lists:keyfind(~"ssh", 1, Apps)).

installed_follows_dependencies_test() ->
    Apps = rebar3_audit_otp:installed([ssl]),
    ?assertMatch({~"public_key", _}, lists:keyfind(~"public_key", 1, Apps)),
    ?assertMatch({~"crypto", _}, lists:keyfind(~"crypto", 1, Apps)).

unfixed_old_track_test() ->
    Advisory = rebar3_audit_advisory:parse_otp_advisory(#{
        ~"ghsa_id" => ~"G",
        ~"summary" => ~"Strict KEX",
        ~"severity" => ~"low",
        ~"html_url" => ~"u",
        ~"vulnerabilities" => [
            vuln(~"ssh", ~">= 5.1.1", ~"5.1.4.9, 5.2.11"),
            vuln(~"ssh", ~">= 4.15.3.1", ~"4.15.3.13"),
            vuln(~"ssh", ~">= 4.13.2.4", ~"")
        ]
    }),
    ?assertEqual(
        [], check([{~"ssh", ~"6.0.8"}], [Advisory], [])
    ),
    ?assertMatch(
        [#{patched_version := ~"4.15.3.13, 5.1.4.9, 5.2.11"}],
        check([{~"ssh", ~"5.2.10"}], [Advisory], [])
    ),
    ?assertMatch(
        [_], check([{~"ssh", ~"4.13.2.9"}], [Advisory], [])
    ).

vuln(Name, Range, Patched) ->
    #{
        ~"package" => #{~"ecosystem" => ~"otp", ~"name" => Name},
        ~"vulnerable_version_range" => Range,
        ~"patched_versions" => Patched
    }.

check(Apps, Advisories, Ignore) ->
    {Vulns, []} = rebar3_audit_otp:check(Apps, Advisories, Ignore, patched),
    Vulns.

%% CVE-2026-128875 as published: the erts fix is listed as 17.2, but OTP 29.2
%% shipped it in erts 17.1.3 and OTP 29.2.1 has erts 17.1.4.
inet_drv() ->
    rebar3_audit_advisory:parse_otp_advisory(#{
        ~"ghsa_id" => ~"GHSA-2vvw-vjfq-f59r",
        ~"cve_id" => ~"CVE-2026-128875",
        ~"summary" => ~"Heap buffer overflow in inet_drv",
        ~"severity" => ~"high",
        ~"html_url" => ~"u",
        ~"vulnerabilities" => [
            release(~">= 26.2.5.3", ~""),
            release(~">= 27.1", ~"27.3.4.21, 28.5.0.10, 29.2"),
            vuln(~"erts", ~">= 14.2.5.3", ~""),
            vuln(~"erts", ~">= 15.1", ~"15.2.7.16, 16.4.0.9, 17.2")
        ]
    }).

release(Range, Patched) ->
    #{
        ~"package" => #{~"ecosystem" => ~"", ~"name" => ~"OTP"},
        ~"vulnerable_version_range" => Range,
        ~"patched_versions" => Patched
    }.

release_fix_overrides_app_typo_test() ->
    {Vulns, [Note]} = rebar3_audit_otp:check(
        [{~"erts", ~"17.1.4"}], [inet_drv()], [], {stock, ~"29.2.1"}
    ),
    ?assertEqual([], Vulns),
    ?assertNotEqual(nomatch, binary:match(Note, ~"CVE-2026-128875")),
    ?assertNotEqual(nomatch, binary:match(Note, ~"OTP 29.2.1")).

unfixed_release_still_reported_test() ->
    ?assertMatch(
        {[#{cve_id := ~"CVE-2026-128875"}], []},
        rebar3_audit_otp:check(
            [{~"erts", ~"17.1.2"}], [inet_drv()], [], {stock, ~"29.1.3"}
        )
    ).

unfixed_old_track_release_test() ->
    ?assertMatch(
        {[_], []},
        rebar3_audit_otp:check(
            [{~"erts", ~"14.2.5.15"}], [inet_drv()], [], {stock, ~"26.2.5.21"}
        )
    ).

patched_install_uses_app_data_test() ->
    ?assertMatch(
        {[_], []},
        rebar3_audit_otp:check(
            [{~"erts", ~"17.1.4"}], [inet_drv()], [], patched
        )
    ).

no_release_entries_test() ->
    ?assertMatch(
        {[_], []},
        rebar3_audit_otp:check(
            [{~"public_key", ~"1.20.3.2"}],
            [
                rebar3_audit_advisory:parse_otp_advisory(#{
                    ~"ghsa_id" => ~"G",
                    ~"summary" => ~"s",
                    ~"html_url" => ~"u",
                    ~"vulnerabilities" => [
                        vuln(~"public_key", ~">= 1.11", ~"1.21.10")
                    ]
                })
            ],
            [],
            {stock, ~"99.0"}
        )
    ).

release_is_read_test() ->
    ?assertMatch({stock, <<_, _/binary>>}, rebar3_audit_otp:release()).
