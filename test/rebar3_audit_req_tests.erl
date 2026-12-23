-module(rebar3_audit_req_tests).

-include_lib("eunit/include/eunit.hrl").

version_test() ->
    ?assertEqual({ok, {2, 13, 0, []}}, rebar3_audit_req:version(~"2.13.0")),
    ?assertEqual(
        {ok, {2, 0, 0, [~"pre", 1]}}, rebar3_audit_req:version(~"2.0.0-pre.1")
    ),
    ?assertEqual(
        {ok, {1, 2, 3, []}}, rebar3_audit_req:version("1.2.3+build.7")
    ),
    ?assertEqual(error, rebar3_audit_req:version(~"2.13")),
    ?assertEqual(error, rebar3_audit_req:version(~"v2.13.0")),
    ?assertEqual(error, rebar3_audit_req:version(~"1.2.3-")),
    ?assertEqual(error, rebar3_audit_req:version(~"1.2.3-a..b")),
    ?assertEqual(error, rebar3_audit_req:version(~"git")).

compare_test() ->
    V = fun(S) ->
        {ok, X} = rebar3_audit_req:version(S),
        X
    end,
    ?assertEqual(lt, rebar3_audit_req:compare(V("1.0.0"), V("1.0.1"))),
    ?assertEqual(gt, rebar3_audit_req:compare(V("1.1.0"), V("1.0.9"))),
    ?assertEqual(eq, rebar3_audit_req:compare(V("1.0.0"), V("1.0.0+b"))),
    ?assertEqual(lt, rebar3_audit_req:compare(V("1.0.0-rc.1"), V("1.0.0"))),
    ?assertEqual(gt, rebar3_audit_req:compare(V("1.0.0"), V("1.0.0-rc.1"))),
    ?assertEqual(lt, rebar3_audit_req:compare(V("1.0.0-1"), V("1.0.0-rc"))),
    ?assertEqual(gt, rebar3_audit_req:compare(V("1.0.0-rc"), V("1.0.0-1"))),
    ?assertEqual(
        lt, rebar3_audit_req:compare(V("1.0.0-rc.1"), V("1.0.0-rc.2"))
    ),
    ?assertEqual(
        lt, rebar3_audit_req:compare(V("1.0.0-alpha"), V("1.0.0-beta"))
    ),
    ?assertEqual(
        lt, rebar3_audit_req:compare(V("1.0.0-rc"), V("1.0.0-rc.1"))
    ).

exact_test() ->
    ?assert(rebar3_audit_req:match(~"2.13.0", ~"2.13.0")),
    ?assertNot(rebar3_audit_req:match(~"2.12.1", ~"2.13.0")),
    ?assert(rebar3_audit_req:match(~"2.13.0", ~"== 2.13.0")),
    ?assert(rebar3_audit_req:match(~"2.12.1", ~"!= 2.13.0")),
    ?assertNot(rebar3_audit_req:match(~"2.13.0", ~"!= 2.13.0")).

comparison_test() ->
    ?assert(rebar3_audit_req:match(~"2.16.0", ~">= 2.16.0 and < 3.0.0")),
    ?assertNot(rebar3_audit_req:match(~"2.15.0", ~">= 2.16.0 and < 3.0.0")),
    ?assertNot(rebar3_audit_req:match(~"3.0.0", ~">= 2.16.0 and < 3.0.0")),
    ?assert(rebar3_audit_req:match(~"1.0.1", ~"> 1.0.0")),
    ?assertNot(rebar3_audit_req:match(~"1.0.0", ~"> 1.0.0")),
    ?assert(rebar3_audit_req:match(~"1.0.0", ~"<= 1.0.0")),
    ?assertNot(rebar3_audit_req:match(~"1.0.1", ~"<= 1.0.0")).

pessimistic_test() ->
    ?assert(rebar3_audit_req:match(~"2.13.0", ~"~> 2.12")),
    ?assert(rebar3_audit_req:match(~"2.99.0", ~"~> 2.12")),
    ?assertNot(rebar3_audit_req:match(~"3.0.0", ~"~> 2.12")),
    ?assertNot(rebar3_audit_req:match(~"3.0.0-rc.1", ~"~> 2.12")),
    ?assertNot(rebar3_audit_req:match(~"2.11.9", ~"~> 2.12")),
    ?assert(rebar3_audit_req:match(~"2.12.9", ~"~> 2.12.1")),
    ?assertNot(rebar3_audit_req:match(~"2.13.0", ~"~> 2.12.1")),
    ?assertNot(rebar3_audit_req:match(~"2.12.0", ~"~> 2.12.1")),
    ?assert(rebar3_audit_req:match(~"2.0.0-rc.2", ~"~> 2.0.0-rc.1")).

or_test() ->
    Req = ~"~> 1.0 or >= 2.1.0 and < 2.2.0",
    ?assert(rebar3_audit_req:match(~"1.5.0", Req)),
    ?assert(rebar3_audit_req:match(~"2.1.3", Req)),
    ?assertNot(rebar3_audit_req:match(~"2.0.0", Req)),
    ?assertNot(rebar3_audit_req:match(~"2.2.0", Req)).

prerelease_bound_test() ->
    Req = ~">= 2.0.0-pre.1 and < 2.19.0",
    ?assert(rebar3_audit_req:match(~"2.0.0-pre.1", Req)),
    ?assert(rebar3_audit_req:match(~"2.0.0", Req)),
    ?assertNot(rebar3_audit_req:match(~"1.9.0", Req)).

string_input_test() ->
    ?assert(rebar3_audit_req:match("2.13.0", "~> 2.13")).

bad_test() ->
    ?assertEqual(error, rebar3_audit_req:match(~"2.13.0", ~"~> 2")),
    ?assertEqual(error, rebar3_audit_req:match(~"2.13.0", ~">= x")),
    ?assertEqual(error, rebar3_audit_req:match(~"2.13.0", ~"== 2.13")),
    ?assertEqual(error, rebar3_audit_req:match(~"2.13.0", ~"")),
    ?assertEqual(error, rebar3_audit_req:match(~"main", ~"~> 2.13")),
    ?assertEqual(error, rebar3_audit_req:parse(~"1.0.0 and")).
