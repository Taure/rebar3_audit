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
