-module(rebar3_audit_sarif_tests).

-include_lib("eunit/include/eunit.hrl").

-define(LOCK, "test/fixtures/sarif/sample.lock").

lines() ->
    {ok, Text} = file:read_file(?LOCK),
    rebar3_audit_sarif:lock_lines(Text).

decode(Findings) ->
    #{~"runs" := [Run]} = json:decode(
        iolist_to_binary(
            rebar3_audit_sarif:encode(Findings, ~"rebar.lock", lines())
        )
    ),
    Run.

advisory(Pkg, Id, Severity) ->
    {advisory, Pkg, ~"1.0.0", #{
        id => Id,
        aliases => [~"CVE-2026-1"],
        summary => ~"Bad thing",
        severity => Severity,
        url => <<"https://osv.dev/vulnerability/", Id/binary>>
    }}.

lock_lines_test() ->
    Lines = lines(),
    ?assertMatch(
        {2, <<"[{<<\"cowboy\">>", _/binary>>}, maps:get(~"cowboy", Lines)
    ),
    ?assertMatch({3, _}, maps:get(~"cowlib", Lines)),
    ?assertMatch({4, _}, maps:get(~"jose_local", Lines)),
    ?assertMatch({4, _}, maps:get(~"jose", Lines)),
    ?assertMatch({5, _}, maps:get(~"mine", Lines)),
    ?assertEqual(5, map_size(Lines)).

document_test() ->
    Doc = json:decode(
        iolist_to_binary(rebar3_audit_sarif:encode([], ~"rebar.lock", #{}))
    ),
    ?assertMatch(
        #{
            ~"version" := ~"2.1.0",
            ~"$schema" := ~"https://json.schemastore.org/sarif-2.1.0.json",
            ~"runs" := [
                #{
                    ~"automationDetails" := #{~"id" := ~"rebar3-audit/"},
                    ~"tool" := #{
                        ~"driver" := #{
                            ~"name" := ~"rebar3 audit", ~"rules" := []
                        }
                    },
                    ~"results" := []
                }
            ]
        },
        Doc
    ).

advisory_test() ->
    #{~"tool" := #{~"driver" := #{~"rules" := Rules}}, ~"results" := Results} = decode(
        [
            advisory(~"cowlib", ~"GHSA-aaaa-bbbb-cccc", ~"critical"),
            advisory(~"cowboy", ~"GHSA-aaaa-bbbb-cccc", ~"critical"),
            advisory(~"cowboy", ~"EEF-CVE-2026-2", ~"medium"),
            advisory(~"cowboy", ~"GHSA-low", ~"low"),
            advisory(~"cowboy", ~"GHSA-unknown", ~"unknown")
        ]
    ),
    ?assertEqual(
        [
            ~"GHSA-aaaa-bbbb-cccc",
            ~"EEF-CVE-2026-2",
            ~"GHSA-low",
            ~"GHSA-unknown"
        ],
        [Id || #{~"id" := Id} <- Rules]
    ),
    [Crit, Med, Low, Unknown] = Rules,
    ?assertMatch(
        #{
            ~"name" := ~"GhsaAaaaBbbbCccc",
            ~"defaultConfiguration" := #{~"level" := ~"error"},
            ~"properties" := #{
                ~"security-severity" := ~"9.5", ~"tags" := [~"security"]
            },
            ~"helpUri" := ~"https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"
        },
        Crit
    ),
    ?assertMatch(
        #{
            ~"name" := ~"EefCve20262",
            ~"defaultConfiguration" := #{~"level" := ~"warning"},
            ~"properties" := #{~"security-severity" := ~"5.5"}
        },
        Med
    ),
    ?assertMatch(#{~"defaultConfiguration" := #{~"level" := ~"note"}}, Low),
    ?assertMatch(
        #{
            ~"defaultConfiguration" := #{~"level" := ~"warning"},
            ~"properties" := #{~"tags" := _}
        },
        Unknown
    ),
    ?assertNot(
        is_map_key(~"security-severity", maps:get(~"properties", Unknown))
    ),
    [R1, R2 | _] = Results,
    ?assertMatch(
        #{
            ~"ruleId" := ~"GHSA-aaaa-bbbb-cccc",
            ~"ruleIndex" := 0,
            ~"level" := ~"error",
            ~"message" := #{
                ~"text" :=
                    ~"Dependency 'cowlib' '1.0.0' is affected by security advisory 'GHSA-aaaa-bbbb-cccc (aka CVE-2026-1)': 'Bad thing'. See 'https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc'."
            },
            ~"locations" := [
                #{
                    ~"physicalLocation" := #{
                        ~"artifactLocation" := #{~"uri" := ~"rebar.lock"},
                        ~"region" := #{~"startLine" := 3, ~"endLine" := 3}
                    }
                }
            ],
            ~"partialFingerprints" := #{
                ~"rebar3Audit/v1" :=
                    ~"advisory:hexpm/cowlib:GHSA-aaaa-bbbb-cccc"
            }
        },
        R1
    ),
    ?assertMatch(
        #{
            ~"ruleIndex" := 0,
            ~"locations" := [
                #{~"physicalLocation" := #{~"region" := #{~"startLine" := 2}}}
            ]
        },
        R2
    ).

retired_test() ->
    Retired = fun(Reason) ->
        {retired, ~"cowlib", ~"2.7.1", #{reason => Reason, message => ~"m"}}
    end,
    #{~"tool" := #{~"driver" := #{~"rules" := Rules}}, ~"results" := Results} = decode(
        [
            Retired(R)
         || R <- [
                ~"other",
                ~"invalid",
                ~"security",
                ~"deprecated",
                ~"renamed",
                ~"odd"
            ]
        ]
    ),
    ?assertEqual(
        [
            {~"HEX0001", ~"warning"},
            {~"HEX0002", ~"warning"},
            {~"HEX0003", ~"error"},
            {~"HEX0004", ~"warning"},
            {~"HEX0005", ~"warning"}
        ],
        [
            {Id, L}
         || #{~"id" := Id, ~"defaultConfiguration" := #{~"level" := L}} <- Rules
        ]
    ),
    ?assertEqual(
        [
            ~"HEX0001",
            ~"HEX0002",
            ~"HEX0003",
            ~"HEX0004",
            ~"HEX0005",
            ~"HEX0001"
        ],
        [Id || #{~"ruleId" := Id} <- Results]
    ),
    ?assertMatch(
        #{
            ~"message" := #{
                ~"text" :=
                    ~"Dependency 'cowlib' '2.7.1' is retired: '(security) m'."
            }
        },
        lists:nth(3, Results)
    ).

own_rules_test() ->
    #{~"tool" := #{~"driver" := #{~"rules" := Rules}}, ~"results" := Results} = decode(
        [
            {lock, ~"cowlib", ~"2.12.1", #{
                by => ~"cowboy", by_vsn => ~"2.12.0", requirement => ~"2.13.0"
            }},
            {cooldown, ~"cowboy", ~"2.12.0", #{
                published => ~"2026-12-20T00:00:00Z",
                eligible => ~"2026-12-27",
                enforced => true
            }},
            {provenance, ~"jose", ~"1.11.10", ~"bad signature"},
            {unaudited, ~"private", ~"1.0.0", ~"not in the registry"},
            {cooldown, ~"ranch", ~"2.2.0", #{
                published => ~"2026-12-20T00:00:00Z",
                eligible => ~"2026-12-27",
                enforced => false
            }}
        ]
    ),
    ?assertEqual(
        [~"AUDIT0001", ~"AUDIT0002", ~"AUDIT0003", ~"AUDIT0004"],
        [Id || #{~"id" := Id} <- Rules]
    ),
    ?assertEqual(
        [~"error", ~"error", ~"error", ~"error"],
        [L || #{~"defaultConfiguration" := #{~"level" := L}} <- Rules]
    ),
    ?assertEqual(
        [~"error", ~"error", ~"error", ~"error", ~"warning"],
        [L || #{~"level" := L} <- Results]
    ),
    [Lock, Cool, Prov, Unaudited, _] = Results,
    ?assertMatch(
        #{
            ~"message" := #{
                ~"text" :=
                    ~"Dependency 'cowlib' is locked at '2.12.1', but 'cowboy 2.12.0' requires '2.13.0'."
            },
            ~"partialFingerprints" := #{
                ~"rebar3Audit/v1" := ~"lock:hexpm/cowlib:cowboy"
            }
        },
        Lock
    ),
    ?assertMatch(
        #{
            ~"message" := #{
                ~"text" :=
                    <<"Dependency 'cowboy' '2.12.0' was published", _/binary>>
            }
        },
        Cool
    ),
    ?assertMatch(
        #{
            ~"locations" := [
                #{~"physicalLocation" := #{~"region" := #{~"startLine" := 4}}}
            ]
        },
        Prov
    ),
    ?assertMatch(
        #{~"locations" := [#{~"physicalLocation" := Loc}]} when
            not is_map_key(~"region", Loc),
        Unaudited
    ).
