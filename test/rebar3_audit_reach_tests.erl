-module(rebar3_audit_reach_tests).

-include_lib("eunit/include/eunit.hrl").

-define(DAEMON, [{call, ssh, daemon, '_'}]).

static_call_test() ->
    ?assertMatch(
        {called, [{m1, 4, {ssh, daemon, 2}}]},
        verdict(?DAEMON, [m1(~"s() ->\n    ssh:daemon(22, []).")])
    ).

client_only_test() ->
    ?assertEqual(
        {not_reachable, 1},
        verdict(?DAEMON, [m1(~"s() -> ssh:connect(\"h\", 22, []).")])
    ).

fun_ref_test() ->
    ?assertMatch(
        {called, [{m1, _, {ssh, daemon, 2}}]},
        verdict(?DAEMON, [m1(~"s() -> fun ssh:daemon/2.")])
    ).

child_spec_test() ->
    ?assertMatch(
        {called, [{m1, _, {ssh, daemon, 2}}]},
        verdict(?DAEMON, [m1(~"s() -> #{start => {ssh, daemon, [22, []]}}.")])
    ).

literal_apply_test() ->
    ?assertMatch(
        {called, [{m1, _, {ssh, daemon, 2}}]},
        verdict(?DAEMON, [m1(~"s() -> apply(ssh, daemon, [22, []]).")])
    ).

spawn_test() ->
    ?assertMatch(
        {called, [{m1, _, {ssh, daemon, '_'}}]},
        verdict(?DAEMON, [m1(~"s(A) -> spawn(ssh, daemon, A).")])
    ).

import_test() ->
    Src = ~"-import(ssh, [daemon/2]).\ns() -> daemon(22, []).",
    ?assertMatch(
        {called, [{m1, _, {ssh, daemon, 2}}]}, verdict(?DAEMON, [m1(Src)])
    ).

arity_test() ->
    ?assertEqual(
        {not_reachable, 1},
        verdict(
            [{call, zip, unzip, 1}],
            [m1(~"s() -> zip:unzip(\"a\", [memory]).")]
        )
    ).

dynamic_module_with_atom_test() ->
    Mods = [
        m(m1, ~"s(M) -> M:daemon(22, [])."),
        m(m2, ~"which() -> ssh.")
    ],
    ?assertMatch({unknown, _}, verdict(?DAEMON, Mods)).

dynamic_module_without_atom_test() ->
    ?assertEqual(
        {not_reachable, 1},
        verdict(?DAEMON, [m1(~"s(M) -> M:daemon(22, []).")])
    ).

fully_dynamic_apply_test() ->
    Mods = [
        m(m1, ~"s(M, F, A) -> apply(M, F, A)."),
        m(m2, ~"which() -> {ssh, daemon}.")
    ],
    ?assertMatch({unknown, _}, verdict(?DAEMON, Mods)),
    ?assertEqual(
        {not_reachable, 1},
        verdict(?DAEMON, [m1(~"s(M, F, A) -> apply(M, F, A).")])
    ).

dynamic_child_spec_test() ->
    Mods = [
        m(m1, ~"s(M) -> #{start => {M, daemon, [22, []]}}."),
        m(m2, ~"which() -> ssh.")
    ],
    ?assertMatch({unknown, _}, verdict(?DAEMON, Mods)).

static_call_names_test() ->
    Mods = [
        m(m1, ~"s(M, F, A) -> apply(M, F, A)."),
        m(
            m2,
            ~"z(A, B) -> lists:zip(A, B).\nx() -> extract(1).\nextract(X) -> X."
        )
    ],
    ?assertEqual(
        {not_reachable, 2}, verdict([{call, zip, extract, '_'}], Mods)
    ).

fun_ref_names_test() ->
    Mods = [
        m(m1, ~"s(M, F, A) -> apply(M, F, A)."),
        m(
            m2,
            ~"z() -> {fun lists:zip/2, fun tar:extract/1}."
        )
    ],
    ?assertMatch({unknown, _}, verdict([{call, zip, extract, '_'}], Mods)).

module_call_test() ->
    ?assertMatch(
        {called, [{m1, _, ssh_sftpd}]},
        verdict([{module, ssh_sftpd}], [
            m1(~"s() -> ssh_sftpd:subsystem_spec([]).")
        ])
    ).

module_atom_in_literal_test() ->
    Src =
        ~"s(H) -> ssl:connect(H, 443, [{crl_cache, {ssl_crl_cache, {internal, []}}}]).",
    ?assertMatch(
        {called, [{m1, _, ssl_crl_cache}]},
        verdict([{module, ssl_crl_cache}], [m1(Src)])
    ).

behaviour_attribute_test() ->
    Src = ~"-behaviour(ssh_sftpd).",
    ?assertMatch(
        {called, [{m1, _, ssh_sftpd}]},
        verdict([{module, ssh_sftpd}], [m1(Src)])
    ).

config_test() ->
    Dir = tmp(),
    Sys = path(Dir, "sys.config.src"),
    ok = file:write_file(
        Sys, ~"[{inets, [{services, [{httpd, [{port, ${PORT}}]}]}]}]."
    ),
    Index = rebar3_audit_reach:index([m1(~"s() -> ok.")], [Sys]),
    ?assertMatch(
        {called, [{Sys, config, {inets, services}}]},
        rebar3_audit_reach:verdict([{config, inets, services}], [], Index)
    ),
    ?assertMatch(
        {called, [{Sys, config, httpd}]},
        rebar3_audit_reach:verdict([{module, httpd}], [], Index)
    ).

vm_args_test() ->
    Dir = tmp(),
    Args = path(Dir, "vm.args.src"),
    ok = file:write_file(
        Args,
        ~"## see `clustering.md`, it's long\n-name ${NODE}@host\n-s httpd start\n+K true\n"
    ),
    Index = rebar3_audit_reach:index([m1(~"s() -> ok.")], [Args]),
    ?assertMatch(
        {called, [{Args, config, httpd}]},
        rebar3_audit_reach:verdict([{module, httpd}], [], Index)
    ),
    ?assertEqual(
        {not_reachable, 1},
        rebar3_audit_reach:verdict([{module, ssh_sftpd}], [], Index)
    ).

unreadable_config_test() ->
    Dir = tmp(),
    Sys = path(Dir, "sys.config"),
    ok = file:write_file(Sys, <<255, 254, 0>>),
    Index = rebar3_audit_reach:index([m1(~"s() -> ok.")], [Sys]),
    ?assertMatch(
        {unknown, _}, rebar3_audit_reach:verdict(?DAEMON, [], Index)
    ).

unicode_path_test() ->
    Dir = path(tmp(), "ユーザー"),
    ok = filelib:ensure_path(Dir),
    Sys = path(Dir, "sys.config"),
    ok = file:write_file(Sys, <<255, 254, 0>>),
    Index = rebar3_audit_reach:index([m1(~"s() -> ok.")], [Sys]),
    {unknown, Why} = rebar3_audit_reach:verdict(?DAEMON, [], Index),
    ?assertNotEqual(nomatch, string:find(Why, ~"ユーザー")).

no_debug_info_test() ->
    Beam = m(m1, ~"s() -> ok.", []),
    ?assertMatch({unknown, _}, verdict(?DAEMON, [Beam])).

exclude_test() ->
    Mods = [m(m1, ~"s() -> ok."), m(m2, ~"s() -> ssh:daemon(22, []).")],
    Index = rebar3_audit_reach:index(Mods, []),
    ?assertEqual(
        {not_reachable, 1},
        rebar3_audit_reach:verdict(?DAEMON, [m2], Index)
    ).

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

verdict(Entries, Beams) ->
    rebar3_audit_reach:verdict(
        Entries, [], rebar3_audit_reach:index(Beams, [])
    ).

m1(Body) -> m(m1, Body).

m(Name, Body) -> m(Name, Body, [debug_info]).

m(Name, Body, Opts) ->
    Dir = tmp(),
    Src = path(Dir, atom_to_list(Name) ++ ".erl"),
    ok = file:write_file(Src, [
        "-module(",
        atom_to_list(Name),
        ").\n-compile([export_all, nowarn_export_all]).\n",
        Body,
        "\n"
    ]),
    Beam = path(Dir, atom_to_list(Name) ++ ".beam"),
    case compile:file(Src, [binary, return_errors | Opts]) of
        {ok, Name, Bin} when is_binary(Bin) -> ok = file:write_file(Beam, Bin)
    end,
    Beam.

tmp() ->
    Dir = path(
        "/tmp/rebar3_audit_reach_tests",
        integer_to_list(erlang:unique_integer([positive]))
    ),
    ok = filelib:ensure_path(Dir),
    Dir.

path(Dir, Name) ->
    case filename:join(Dir, Name) of
        Path when is_list(Path) -> Path
    end.

source_file_test() ->
    Beam = m1(~"s() -> ok."),
    #{file := File} = rebar3_audit_reach:scan(Beam),
    ?assertEqual("m1.erl", filename:basename(File)).
