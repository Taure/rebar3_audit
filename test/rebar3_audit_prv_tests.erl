-module(rebar3_audit_prv_tests).

-include_lib("eunit/include/eunit.hrl").

state(Config) ->
    rebar_state:set(rebar_state:new(), rebar3_audit, Config).

lock_enabled_test() ->
    ?assertNot(rebar3_audit_prv:lock_enabled([], state([]))),
    ?assert(rebar3_audit_prv:lock_enabled([], state([{lock, true}]))),
    ?assert(rebar3_audit_prv:lock_enabled([{lock, true}], state([]))),
    ?assertNot(
        rebar3_audit_prv:lock_enabled([{lock, false}], state([{lock, true}]))
    ),
    ?assertNot(rebar3_audit_prv:lock_enabled([], state(bad))).

violation() ->
    #{
        dep => ~"cowlib",
        locked => ~"2.12.1",
        by => ~"cowboy",
        by_vsn => ~"2.12.0",
        requirement => ~"2.13.0"
    }.

violations_test() ->
    ?assertEqual([], rebar3_audit_prv:violations(none)),
    ?assertEqual(
        [violation()], rebar3_audit_prv:violations({[violation()], []})
    ).

json_extra_test() ->
    ?assertEqual(
        #{},
        rebar3_audit_prv:json_extra(#{provenance => none, lock => none})
    ),
    ?assertEqual(
        #{
            ~"provenance" => [],
            ~"lock" => #{~"violations" => [violation()], ~"unchecked" => []}
        },
        rebar3_audit_prv:json_extra(#{
            provenance => [], lock => {[violation()], []}
        })
    ).

format_error_test() ->
    ?assertMatch(
        "1 locked version does not" ++ _,
        lists:flatten(rebar3_audit_prv:format_error({lock_violations, 1}))
    ),
    ?assertMatch(
        "2 locked versions do not" ++ _,
        lists:flatten(rebar3_audit_prv:format_error({lock_violations, 2}))
    ).

ghsa(Pkg, Id, Cve) ->
    #{
        ghsa_id => Id,
        cve_id => Cve,
        ecosystem => ~"hex",
        package => Pkg,
        current_version => ~"2.12.1",
        severity => ~"high",
        vulnerable_range => ~"< 2.13.0",
        patched_version => ~"2.13.0",
        summary => ~"s",
        url => ~"u"
    }.

hex_advisory(Pkg, Id, Aliases) ->
    #{
        kind => advisory,
        package => Pkg,
        version => ~"2.12.1",
        detail => #{
            id => Id,
            aliases => Aliases,
            summary => ~"s",
            severity => ~"high",
            url => ~"u"
        }
    }.

sarif_test() ->
    Extra = #{
        failing => [
            ghsa(~"cowlib", ~"GHSA-1", ~"CVE-1"), ghsa(~"ssl", ~"GHSA-9", null)
        ],
        deps => [{"cowlib_local", "cowlib", "2.12.1"}],
        provenance => [
            #{
                status => invalid,
                package => ~"cowlib",
                version => ~"2.12.1",
                detail => ~"d"
            },
            #{
                status => verified,
                package => ~"x",
                version => ~"1",
                detail => ~"d"
            }
        ],
        lock => {[violation()], []},
        policy => {
            [
                hex_advisory(~"cowlib", ~"EEF-CVE-1", [~"CVE-1", ~"GHSA-1"]),
                hex_advisory(~"cowlib", ~"EEF-CVE-2", [~"CVE-2"]),
                hex_advisory(~"other", ~"EEF-CVE-1", [~"GHSA-1"]),
                #{
                    kind => cooldown,
                    package => ~"cowlib",
                    version => ~"2.12.1",
                    detail => #{}
                }
            ],
            [
                #{
                    kind => cooldown,
                    package => ~"other",
                    version => ~"1.0.0",
                    detail => #{enforced => false}
                }
            ],
            [hex_advisory(~"cowlib", ~"EEF-CVE-3", [])]
        }
    },
    ?assertEqual(
        [
            {advisory, ~"cowlib_local", ~"GHSA-1"},
            {advisory, ~"ssl", ~"GHSA-9"},
            {provenance, ~"cowlib", ~"2.12.1"},
            {lock, ~"cowlib", ~"2.12.1"},
            {advisory, ~"cowlib_local", ~"EEF-CVE-2"},
            {advisory, ~"other", ~"EEF-CVE-1"},
            {cooldown, ~"cowlib_local", ~"2.12.1"},
            {cooldown, ~"other", ~"1.0.0"}
        ],
        [
            case F of
                {advisory, P, _, #{id := Id}} -> {advisory, P, Id};
                {K, P, V, _} -> {K, P, V}
            end
         || F <- rebar3_audit_prv:sarif(Extra)
        ]
    ),
    [{advisory, _, _, #{aliases := A1}}, {advisory, _, _, #{aliases := A2}} | _] =
        rebar3_audit_prv:sarif(Extra),
    ?assertEqual({[~"CVE-1"], []}, {A1, A2}),
    ?assertEqual(
        [],
        rebar3_audit_prv:sarif(#{
            provenance => none, lock => none, policy => none
        })
    ).

policy_line_test() ->
    Line = fun(F) ->
        unicode:characters_to_binary(rebar3_audit_prv:policy_line(F))
    end,
    ?assertEqual(
        ~"cowlib 2.12.1: EEF-CVE-1 (high) s u",
        Line(hex_advisory(~"cowlib", ~"EEF-CVE-1", []))
    ),
    ?assertEqual(
        ~"cowlib 2.7.1 is retired (invalid): m",
        Line(#{
            kind => retired,
            package => ~"cowlib",
            version => ~"2.7.1",
            detail => #{reason => ~"invalid", message => ~"m"}
        })
    ),
    ?assertEqual(
        ~"a 1.0.0 was published p, inside the cooldown; eligible e",
        Line(#{
            kind => cooldown,
            package => ~"a",
            version => ~"1.0.0",
            detail => #{published => ~"p", eligible => ~"e"}
        })
    ),
    ?assertEqual(
        ~"a 1.0.0 could not be audited: why",
        Line(#{
            kind => unaudited,
            package => ~"a",
            version => ~"1.0.0",
            detail => ~"why"
        })
    ).

lock_entries_test() ->
    ?assertEqual(
        {ok, [
            {"cowboy", "cowboy", "2.12.0"},
            {"cowlib", "cowlib", "2.12.1"},
            {"jose_local", "jose", "1.11.10"}
        ]},
        rebar3_audit_prv:lock_entries("test/fixtures/sarif/sample.lock")
    ),
    ?assertEqual(
        {error, enoent},
        rebar3_audit_prv:lock_entries("test/fixtures/none.lock")
    ),
    ?assertEqual(
        {error, not_a_lock_file},
        rebar3_audit_prv:lock_entries(
            "test/fixtures/lock/cowboy_skew/ranch/rebar.config"
        )
    ).

base_lock_test() ->
    ?assertEqual({ok, none}, rebar3_audit_prv:base_lock(undefined)),
    ?assertMatch(
        {ok, [
            {~"cowboy", ~"2.12.0"},
            {~"cowlib", ~"2.12.1"},
            {~"jose", ~"1.11.10"}
        ]},
        rebar3_audit_prv:base_lock("test/fixtures/sarif/sample.lock")
    ),
    ?assertEqual(
        {error, {base_lock, "nope.lock", enoent}},
        rebar3_audit_prv:base_lock("nope.lock")
    ).

policy_failures_test() ->
    ?assertEqual([], rebar3_audit_prv:policy_failures(none)),
    ?assertEqual([a], rebar3_audit_prv:policy_failures({[a], [w], [b]})).

json_extra_policy_test() ->
    ?assertEqual(
        #{
            ~"policy" => #{
                ~"findings" => [a], ~"warnings" => [w], ~"ignored" => [b]
            }
        },
        rebar3_audit_prv:json_extra(#{
            provenance => none, lock => none, policy => {[a], [w], [b]}
        })
    ).

policy_errors_test() ->
    Text = fun(E) -> lists:flatten(rebar3_audit_prv:format_error(E)) end,
    ?assertMatch("2 findings fail the Hex policy.", Text({policy_failed, 2})),
    ?assertMatch("1 finding fails the Hex policy.", Text({policy_failed, 1})),
    ?assertMatch("Bad cooldown" ++ _, Text({bad_policy, cooldown, "7"})),
    ?assertMatch(
        "Cannot read the base lock x.lock: enoent",
        Text({base_lock, "x.lock", enoent})
    ).

config_ignores_test() ->
    ?assertEqual(
        ["GHSA-1", "CVE-2"],
        rebar3_audit_prv:config_ignores(
            state([{ignore_advisories, ["GHSA-1", ~"CVE-2"]}])
        )
    ),
    ?assertEqual([], rebar3_audit_prv:config_ignores(state([]))).

banner_width_test_() ->
    Width = string:length(
        "╔══════════════════════════════════════════════════════════╗"
    ),
    [
        ?_assertEqual(Width, string:length(rebar3_audit_prv:banner(1, 2))),
        ?_assertEqual(Width, string:length(rebar3_audit_prv:banner(12, 140))),
        ?_assertEqual(
            <<"║  1 vulnerability found in 2 dependencies"/utf8>>,
            string:trim(rebar3_audit_prv:banner(1, 2), trailing, " ║")
        )
    ].
