-module(rebar3_audit_otp).

-export([installed/1, release/0, check/4, affected/3, closure/2]).

-type app() :: {Name :: binary(), Vsn :: binary()}.
-type release() :: {stock, binary()} | patched.
-type graph() :: #{atom() => {Vsn :: string(), Deps :: [atom()]}}.

-export_type([app/0, release/0]).

%% The full OTP version, unless otp_patch_apply has patched single
%% applications, which it marks by appending `**` to OTP_VERSION. Then
%% application versions no longer follow from the release.
-spec release() -> release().
release() ->
    File = filename:join([
        code:root_dir(),
        "releases",
        erlang:system_info(otp_release),
        "OTP_VERSION"
    ]),
    case file:read_file(File) of
        {ok, Bin} ->
            Vsn = string:trim(Bin),
            case binary:match(Vsn, ~"**") of
                nomatch -> {stock, Vsn};
                _ -> patched
            end;
        {error, _} ->
            patched
    end.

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

%% Advisories list fixes per application and per OTP release. On a stock
%% install the two must agree; where they do not, the release is trusted and
%% the disagreement comes back as a note. erlang/otp advisory data has had
%% app-level typos (CVE-2026-128875 lists erts 17.2 for a fix shipped in
%% erts 17.1.3).
-spec check(
    [app()], [rebar3_audit_advisory:otp_advisory()], [string()], release()
) ->
    {[map()], [binary()]}.
check(Apps, Advisories, IgnoreIds, Release) ->
    Ignore = [list_to_binary(Id) || Id <- IgnoreIds],
    Matches = [
        {vuln(App, Vsn, Advisory, V), release_fix(Release, Advisory)}
     || #{ghsa_id := Id, vulnerabilities := Vulns} = Advisory <- Advisories,
        not lists:member(Id, Ignore),
        {App, Vsn} <- Apps,
        V <- first_affected(App, Vsn, Vulns)
    ],
    {
        [V || {V, none} <- Matches],
        [note(V, Release, Fix) || {V, {fixed, _} = Fix} <- Matches]
    }.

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

release_fix({stock, Vsn}, #{release := [_ | _] = Entries}) ->
    Ranges = [R || #{vulnerable_range := R} <- Entries],
    Patched = lists:usort([P || #{patched_versions := Ps} <- Entries, P <- Ps]),
    case lists:any(fun(R) -> affected(Vsn, R, Patched) end, Ranges) of
        true -> none;
        false -> {fixed, Patched}
    end;
release_fix(_Release, _Advisory) ->
    none.

note(
    #{cve_id := Cve, ghsa_id := Ghsa, package := App, current_version := Vsn},
    {stock, Otp},
    {fixed, Patched}
) ->
    Id =
        case Cve of
            null -> Ghsa;
            _ -> Cve
        end,
    iolist_to_binary(
        io_lib:format(
            "~ts: ~ts ~ts is in the advisory's application range, but OTP ~ts "
            "is past its release fix (~ts). The advisory data disagrees with "
            "itself; trusting the release.",
            [Id, App, Vsn, Otp, join(Patched, ~", ")]
        )
    ).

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
