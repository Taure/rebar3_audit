-module(rebar3_audit_otp_versions_tests).

-include_lib("eunit/include/eunit.hrl").

table() ->
    ~"""
    OTP-29.1.3 : erts-17.1.2 ssl-11.7.9 # kernel-11.0.4 stdlib-8.1.2 cosEvent-2.1.15 :
    OTP-29.1 : erts-17.1 ssl-11.7.6 # kernel-11.0.4 stdlib-8.1 :
    OTP-29.0.10 : erts-17.0.9 # kernel-11.0.3 ssl-11.7.5 stdlib-8.0.4 :
    OTP-29.0.2 : erts-17.0.2 # kernel-11.0.2 ssl-11.7.2 stdlib-8.0.1 :
    OTP-17.0 : erts-6.0 # kernel-3.0 stdlib-2.0
    not a release line
    """.

parse_test() ->
    T = rebar3_audit_otp_versions:parse(table()),
    ?assertEqual(
        [~"17.0", ~"29.0.10", ~"29.0.2", ~"29.1", ~"29.1.3"],
        lists:sort(maps:keys(T))
    ),
    ?assertEqual(
        [
            {~"cosEvent", ~"2.1.15"},
            {~"erts", ~"17.1.2"},
            {~"kernel", ~"11.0.4"},
            {~"ssl", ~"11.7.9"},
            {~"stdlib", ~"8.1.2"}
        ],
        maps:get(~"29.1.3", T)
    ).

line_without_trailing_colon_test() ->
    T = rebar3_audit_otp_versions:parse(table()),
    ?assertEqual(
        [{~"erts", ~"6.0"}, {~"kernel", ~"3.0"}, {~"stdlib", ~"2.0"}],
        maps:get(~"17.0", T)
    ).

find_test() ->
    T = rebar3_audit_otp_versions:parse(table()),
    ?assertMatch({ok, [_ | _]}, rebar3_audit_otp_versions:find(~"29.0.2", T)).

unknown_names_newest_on_track_test() ->
    T = rebar3_audit_otp_versions:parse(table()),
    ?assertEqual(
        {error, {unknown_otp_version, ~"29", ~"29.1.3"}},
        rebar3_audit_otp_versions:find(~"29", T)
    ),
    ?assertEqual(
        {error, {unknown_otp_version, ~"29.0", ~"29.0.10"}},
        rebar3_audit_otp_versions:find(~"29.0", T)
    ).

unknown_without_track_test() ->
    T = rebar3_audit_otp_versions:parse(table()),
    ?assertEqual(
        {error, {unknown_otp_version, ~"30.0", none}},
        rebar3_audit_otp_versions:find(~"30.0", T)
    ),
    ?assertEqual(
        {error, {unknown_otp_version, ~"2", none}},
        rebar3_audit_otp_versions:find(~"2", T)
    ).

normalise_test() ->
    ?assertEqual(
        {ok, ~"29.1.3"}, rebar3_audit_otp_versions:normalise("29.1.3")
    ),
    ?assertEqual(
        {ok, ~"29.1.3"}, rebar3_audit_otp_versions:normalise("OTP-29.1.3\n")
    ),
    ?assertEqual({ok, ~"29"}, rebar3_audit_otp_versions:normalise(~"29")).

normalise_rejects_test() ->
    [
        ?assertEqual(
            {error, {bad_otp_version, V}},
            rebar3_audit_otp_versions:normalise(V)
        )
     || V <- [~"29.1.3**", ~"latest", ~"29.1-rc1", ~"", ~"../29"]
    ].

cache_hit_needs_no_fetch_test() ->
    Cache = cache(),
    ok = file:write_file(Cache, table()),
    ?assertMatch(
        {ok, [{~"erts", ~"17.0.2"} | _]},
        rebar3_audit_otp_versions:lookup(~"29.0.2", Cache)
    ),
    ok = file:delete(Cache).

cache() ->
    Dir = filename:join([
        "_build",
        "test",
        "otp_versions",
        integer_to_list(erlang:unique_integer([positive]))
    ]),
    Cache = filename:join(Dir, "otp_versions.table"),
    ok = filelib:ensure_dir(Cache),
    Cache.
