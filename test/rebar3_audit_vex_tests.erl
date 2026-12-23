-module(rebar3_audit_vex_tests).

-include_lib("eunit/include/eunit.hrl").

-define(PRODUCT, ~"pkg:hex/smoke@0.1.0").

vuln(Extra) ->
    maps:merge(
        #{
            ghsa_id => ~"GHSA-h9pw-h5w4-h976",
            cve_id => ~"CVE-2026-53422",
            ecosystem => ~"otp",
            package => ~"ssh",
            current_version => ~"6.0.8",
            patched_version => ~"6.1"
        },
        Extra
    ).

not_reachable_test() ->
    S = statement(#{
        reachability => #{verdict => not_reachable, detail => ~"No daemon."}
    }),
    ?assertMatch(
        #{
            ~"status" := ~"not_affected",
            ~"justification" := ~"vulnerable_code_not_in_execute_path",
            ~"impact_statement" := ~"No daemon."
        },
        S
    ).

reachable_test() ->
    S = statement(#{
        reachability => #{verdict => reachable, detail => ~"Called."}
    }),
    ?assertMatch(
        #{
            ~"status" := ~"affected",
            ~"action_statement" := ~"Upgrade to 6.1.",
            ~"status_notes" := ~"Called."
        },
        S
    ).

unknown_test() ->
    S = statement(#{reachability => #{verdict => unknown, detail => ~"Dyn."}}),
    ?assertMatch(
        #{~"status" := ~"under_investigation", ~"status_notes" := ~"Dyn."}, S
    ).

no_reachability_test() ->
    S = statement(#{patched_version => null}),
    ?assertMatch(
        #{
            ~"status" := ~"affected",
            ~"action_statement" := ~"No fix available."
        },
        S
    ),
    ?assertNot(maps:is_key(~"status_notes", S)).

identifiers_test() ->
    #{~"vulnerability" := Vuln, ~"products" := [Product]} = statement(#{}),
    ?assertEqual(
        #{~"name" => ~"CVE-2026-53422", ~"aliases" => [~"GHSA-h9pw-h5w4-h976"]},
        Vuln
    ),
    ?assertEqual(
        #{
            ~"@id" => ?PRODUCT,
            ~"subcomponents" => [#{~"@id" => ~"pkg:otp/ssh@6.0.8"}]
        },
        Product
    ).

ghsa_name_without_cve_test() ->
    #{~"vulnerability" := #{~"name" := Name}} = statement(#{cve_id => null}),
    ?assertEqual(~"GHSA-h9pw-h5w4-h976", Name).

document_test() ->
    Doc = rebar3_audit_vex:document([vuln(#{})], ?PRODUCT, 1798000000000),
    ?assertMatch(
        #{
            ~"@context" := ~"https://openvex.dev/ns/v0.2.0",
            ~"@id" := <<"urn:uuid:", _/binary>>,
            ~"timestamp" := ~"2026-12-23T04:26:40.000Z",
            ~"version" := 1,
            ~"statements" := [_]
        },
        Doc
    ),
    ?assert(is_binary(iolist_to_binary(json:encode(Doc)))).

uuid_v7_test() ->
    Uuid = rebar3_audit_vex:uuid_v7(1798000000000),
    ?assertMatch(
        {match, _},
        re:run(
            Uuid,
            "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        )
    ),
    ?assertEqual(
        ~"01a2a126",
        binary:part(Uuid, 0, 8)
    ),
    ?assertNotEqual(Uuid, rebar3_audit_vex:uuid_v7(1798000000000)).

statement(Extra) -> rebar3_audit_vex:statement(vuln(Extra), ?PRODUCT).
