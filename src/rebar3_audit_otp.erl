-module(rebar3_audit_otp).

-export([installed/1, check/3, affected/3, closure/2]).

-type app() :: {Name :: binary(), Vsn :: binary()}.
-type graph() :: #{atom() => {Vsn :: string(), Deps :: [atom()]}}.

-export_type([app/0]).

%% The OTP applications a project runs on: everything reachable from the
%% given roots through `applications` and `included_applications` in the
%% installed OTP's .app files, plus erts.
-spec installed([atom()]) -> [app()].
installed(Roots) ->
    Graph = otp_graph(),
    Apps = closure([kernel, stdlib | Roots], Graph),
    Erts = {~"erts", list_to_binary(erlang:system_info(version))},
    [
        Erts
        | [
            {atom_to_binary(App), list_to_binary(Vsn)}
         || App <- Apps, {Vsn, _} <- [maps:get(App, Graph)]
        ]
    ].

-spec closure([atom()], graph()) -> [atom()].
closure(Roots, Graph) ->
    lists:sort(sets:to_list(visit(Roots, Graph, sets:new([{version, 2}])))).

-spec check([app()], [rebar3_audit_advisory:otp_advisory()], [string()]) ->
    [map()].
check(Apps, Advisories, IgnoreIds) ->
    Ignore = [list_to_binary(Id) || Id <- IgnoreIds],
    [
        vuln(App, Vsn, Advisory, V)
     || #{ghsa_id := Id, vulnerabilities := Vulns} = Advisory <- Advisories,
        not lists:member(Id, Ignore),
        {App, Vsn} <- Apps,
        V <- first_affected(App, Vsn, Vulns)
    ].

%% OTP patches several release tracks at once, so `Patched` lists one fixed
%% version per track. A version is fixed when it is at or past the fix on its
%% own track, or past every listed fix. Anything else in range is affected.
-spec affected(binary(), binary(), [binary()]) -> boolean().
affected(Vsn, Range, Patched) ->
    case parse(Vsn) of
        error ->
            false;
        {ok, V} ->
            in_range(V, Range) andalso not fixed(V, parse_all(Patched))
    end.

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

visit([], _Graph, Seen) ->
    Seen;
visit([App | Rest], Graph, Seen) ->
    case {sets:is_element(App, Seen), maps:find(App, Graph)} of
        {false, {ok, {_Vsn, Deps}}} ->
            visit(Deps ++ Rest, Graph, sets:add_element(App, Seen));
        _ ->
            visit(Rest, Graph, Seen)
    end.

otp_graph() ->
    Lib = filename:join(code:root_dir(), "lib"),
    maps:from_list(
        [
            Entry
         || Dir <- filelib:wildcard(filename:join(Lib, "*")),
            Entry <- app_entry(Dir)
        ]
    ).

app_entry(Dir) ->
    Name = hd(string:split(filename:basename(Dir), "-")),
    AppFile = filename:join([Dir, "ebin", Name ++ ".app"]),
    case file:consult(AppFile) of
        {ok, [{application, App, Props}]} ->
            Deps =
                proplists:get_value(applications, Props, []) ++
                    proplists:get_value(included_applications, Props, []),
            [{App, {proplists:get_value(vsn, Props, "0"), Deps}}];
        _ ->
            []
    end.

%% An advisory lists one entry per release track, and old tracks that never
%% got a fix carry an open range with no patched version. Judge the version
%% against all entries for the app together, so a fix on a newer track still
%% counts.
first_affected(App, Vsn, Vulns) ->
    Entries = [V || #{package := P} = V <- Vulns, P =:= App],
    Ranges = [R || #{vulnerable_range := R} <- Entries],
    Patched = lists:usort(
        [P || #{patched_versions := Ps} <- Entries, P <- Ps]
    ),
    case lists:any(fun(R) -> affected(Vsn, R, Patched) end, Ranges) of
        true -> [#{ranges => Ranges, patched => Patched}];
        false -> []
    end.

vuln(App, Vsn, Advisory, #{ranges := Ranges, patched := Patched}) ->
    #{
        ghsa_id := GhsaId,
        cve_id := CveId,
        summary := Summary,
        severity := Severity,
        url := Url
    } = Advisory,
    #{
        ghsa_id => GhsaId,
        cve_id => CveId,
        ecosystem => ~"otp",
        package => App,
        current_version => Vsn,
        severity => Severity,
        vulnerable_range => join(lists:usort(Ranges), ~" || "),
        patched_version =>
            case Patched of
                [] -> null;
                _ -> join(Patched, ~", ")
            end,
        summary => Summary,
        url => Url
    }.

join(Parts, Sep) -> iolist_to_binary(lists:join(Sep, Parts)).

in_range(V, Range) ->
    Constraints = [
        string:trim(C)
     || C <- binary:split(Range, ~",", [global])
    ],
    lists:all(fun(C) -> satisfies(V, C) end, Constraints).

satisfies(V, <<">=", T/binary>>) -> with(T, fun(X) -> cmp(V, X) =/= lt end);
satisfies(V, <<"<=", T/binary>>) -> with(T, fun(X) -> cmp(V, X) =/= gt end);
satisfies(V, <<">", T/binary>>) -> with(T, fun(X) -> cmp(V, X) =:= gt end);
satisfies(V, <<"<", T/binary>>) -> with(T, fun(X) -> cmp(V, X) =:= lt end);
satisfies(V, <<"=", T/binary>>) -> with(T, fun(X) -> cmp(V, X) =:= eq end);
satisfies(V, T) -> with(T, fun(X) -> cmp(V, X) =:= eq end).

%% A constraint we cannot read is treated as matching: reporting a range we do
%% not understand beats silently dropping it.
with(T, Test) ->
    case parse(T) of
        {ok, X} -> Test(X);
        error -> true
    end.

fixed(_V, []) ->
    false;
fixed(V, Patched) ->
    lists:any(fun(P) -> same_track(V, P) andalso cmp(V, P) =/= lt end, Patched) orelse
        cmp(V, lists:max(Patched)) =/= lt.

same_track(V, P) ->
    Track = length(P) - 1,
    lists:sublist(pad(V, Track), Track) =:= lists:sublist(P, Track).

pad(V, N) when length(V) >= N -> V;
pad(V, N) -> V ++ lists:duplicate(N - length(V), 0).

cmp(A, B) ->
    case {strip(A), strip(B)} of
        {X, X} -> eq;
        {X, Y} when X < Y -> lt;
        _ -> gt
    end.

strip(V) ->
    lists:reverse(lists:dropwhile(fun(N) -> N =:= 0 end, lists:reverse(V))).

parse_all(Versions) ->
    [V || P <- Versions, {ok, V} <- [parse(P)]].

parse(Vsn) ->
    try
        {ok, [
            binary_to_integer(P)
         || P <- binary:split(string:trim(Vsn), ~".", [global])
        ]}
    catch
        error:badarg -> error
    end.
