-module(rebar3_audit_lock_tests).

-include_lib("eunit/include/eunit.hrl").

-define(DIR, "test/fixtures/lock/cowboy_skew").

dep(Name, Vsn) ->
    #{name => Name, vsn => Vsn, dir => filename:join(?DIR, Name)}.

declared(Name, Vsn) ->
    {ok, Ds} = rebar3_audit_lock:declared(dep(Name, Vsn)),
    Ds.

%% gun is declared first at the top level, so rebar3 locks the cowlib gun
%% asks for and ignores cowboy's exact requirement.
cowboy_skew_test() ->
    Locked = #{
        ~"cowboy" => ~"2.12.0",
        ~"gun" => ~"2.0.1",
        ~"cowlib" => ~"2.12.1",
        ~"ranch" => ~"1.8.0"
    },
    Declared =
        rebar3_audit_lock:from_config(
            ~"rebar.config", ~"", [{gun, "2.0.1"}, {cowboy, "2.12.0"}]
        ) ++
            lists:append([
                declared(N, maps:get(N, Locked))
             || N <- maps:keys(Locked)
            ]),
    ?assertEqual(
        {
            [
                #{
                    dep => ~"cowlib",
                    locked => ~"2.12.1",
                    by => ~"cowboy",
                    by_vsn => ~"2.12.0",
                    requirement => ~"2.13.0"
                }
            ],
            []
        },
        rebar3_audit_lock:check(Locked, Declared)
    ).

consistent_test() ->
    Locked = #{
        ~"cowboy" => ~"2.12.0", ~"cowlib" => ~"2.13.0", ~"ranch" => ~"1.8.0"
    },
    ?assertEqual(
        {[], []},
        rebar3_audit_lock:check(Locked, declared(~"cowboy", ~"2.12.0"))
    ).

metadata_test() ->
    ?assertEqual(
        [
            #{
                by => ~"cowboy",
                by_vsn => ~"2.12.0",
                dep => ~"cowlib",
                requirement => ~"2.13.0"
            },
            #{
                by => ~"cowboy",
                by_vsn => ~"2.12.0",
                dep => ~"ranch",
                requirement => ~"1.8.0"
            }
        ],
        declared(~"cowboy", ~"2.12.0")
    ).

metadata_map_and_app_name_test() ->
    Terms = [
        {~"requirements", #{
            ~"jose_pkg" => #{~"app" => ~"jose", ~"requirement" => ~"~> 1.11"},
            ~"no_req" => #{~"app" => ~"no_req"}
        }}
    ],
    ?assertEqual(
        [
            #{
                by => ~"a",
                by_vsn => ~"1.0.0",
                dep => ~"jose",
                requirement => ~"~> 1.11"
            }
        ],
        rebar3_audit_lock:from_metadata(~"a", ~"1.0.0", Terms)
    ),
    ?assertEqual([], rebar3_audit_lock:from_metadata(~"a", ~"1.0.0", [])),
    ?assertEqual(
        [],
        rebar3_audit_lock:from_metadata(~"a", ~"1.0.0", [{~"requirements", bad}])
    ),
    ?assertEqual(
        [],
        rebar3_audit_lock:from_metadata(
            ~"a", ~"1.0.0", [{~"requirements", [{~"x", bad}, junk]}]
        )
    ).

config_fallback_test() ->
    ?assertEqual(
        [
            #{
                by => ~"legacy",
                by_vsn => ~"0.1.0",
                dep => ~"cowlib",
                requirement => ~"== 2.12.1"
            }
        ],
        declared(~"legacy", ~"0.1.0")
    ),
    ?assertEqual([], declared(~"ranch", ~"1.8.0")).

no_metadata_test() ->
    ?assertEqual(none, rebar3_audit_lock:declared(dep(~"missing", ~"1.0.0"))).

config_forms_test() ->
    Deps = [
        jsx,
        {a, "~> 1.0"},
        {b, ~"1.2.3"},
        {c, "1.0.0", {pkg, c_pkg}},
        {d, {pkg, d_pkg}},
        {e, {git, "u", {tag, "v2.0.0"}}},
        {f, ".*", {git, "u", {tag, "1.1.0"}}, [raw]},
        {g, {git_subdir, "u", {tag, "3.0.0"}, "sub"}},
        {h, {git, "u", {tag, "release-x"}}},
        {i, {git, "u", {ref, "abc"}}},
        {j, {git, "u", {branch, "main"}}},
        "junk"
    ],
    Reqs = [
        {D, R}
     || #{dep := D, requirement := R} <- rebar3_audit_lock:from_config(
            ~"me", ~"1.0.0", Deps
        )
    ],
    ?assertEqual(
        [
            {~"a", ~"~> 1.0"},
            {~"b", ~"1.2.3"},
            {~"c", ~"1.0.0"},
            {~"e", ~"== 2.0.0"},
            {~"f", ~"== 1.1.0"},
            {~"g", ~"== 3.0.0"}
        ],
        Reqs
    ),
    ?assertEqual([], rebar3_audit_lock:from_config(~"me", ~"1.0.0", bad)).

override_replaces_test() ->
    Ds = declared(~"cowboy", ~"2.12.0"),
    Overrides = [{override, cowboy, [{deps, [{cowlib, "~> 2.12"}]}]}],
    ?assertEqual(
        [
            #{
                by => ~"cowboy",
                by_vsn => ~"2.12.0",
                dep => ~"cowlib",
                requirement => ~"~> 2.12"
            }
        ],
        rebar3_audit_lock:override(Overrides, ~"cowboy", ~"2.12.0", Ds)
    ),
    ?assertEqual(
        {[], []},
        rebar3_audit_lock:check(
            #{~"cowlib" => ~"2.12.1"},
            rebar3_audit_lock:override(Overrides, ~"cowboy", ~"2.12.0", Ds)
        )
    ).

override_global_test() ->
    ?assertEqual(
        [],
        rebar3_audit_lock:override(
            [{override, [{deps, []}]}],
            ~"cowboy",
            ~"2.12.0",
            declared(~"cowboy", ~"2.12.0")
        )
    ).

override_other_app_test() ->
    Ds = declared(~"cowboy", ~"2.12.0"),
    ?assertEqual(
        Ds,
        rebar3_audit_lock:override(
            [
                {override, gun, [{deps, []}]},
                {override, cowboy, [{erl_opts, []}]}
            ],
            ~"cowboy",
            ~"2.12.0",
            Ds
        )
    ),
    ?assertEqual(Ds, rebar3_audit_lock:override(bad, ~"cowboy", ~"2.12.0", Ds)).

override_del_add_test() ->
    Ds = declared(~"cowboy", ~"2.12.0"),
    Overrides = [
        {del, cowboy, [{deps, [cowlib]}]},
        {add, cowboy, [{deps, [{telemetry, "~> 1.0"}]}]}
    ],
    ?assertEqual(
        [~"ranch", ~"telemetry"],
        [
            D
         || #{dep := D} <- rebar3_audit_lock:override(
                Overrides, ~"cowboy", ~"2.12.0", Ds
            )
        ]
    ),
    ?assertEqual(
        [~"cowlib"],
        [
            D
         || #{dep := D} <- rebar3_audit_lock:override(
                [{del, cowboy, [{deps, [{ranch, "1.8.0"}]}]}],
                ~"cowboy",
                ~"2.12.0",
                Ds
            )
        ]
    ).

not_locked_skipped_test() ->
    ?assertEqual(
        {[], []},
        rebar3_audit_lock:check(#{}, declared(~"cowboy", ~"2.12.0"))
    ).

unchecked_test() ->
    Declared = [
        #{by => ~"a", by_vsn => ~"1.0.0", dep => ~"b", requirement => ~"~> x"},
        #{by => ~"a", by_vsn => ~"1.0.0", dep => ~"c", requirement => ~"~> 1.0"}
    ],
    {[], Unchecked} = rebar3_audit_lock:check(
        #{~"b" => ~"1.0.0", ~"c" => ~"main"}, Declared
    ),
    ?assertEqual(
        [{~"b", bad_requirement}, {~"c", bad_version}],
        [{D, R} || #{dep := D, reason := R} <- Unchecked]
    ).
