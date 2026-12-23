-module(rebar3_audit_otp).

-export([
    installed/1,
    release_apps/2,
    release_apps/3,
    release/0,
    check/4,
    affected/3,
    closure/2
]).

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
            Vsn = trim(Bin),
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
    select(Roots, otp_graph(), [
        {~"erts", list_to_binary(erlang:system_info(version))}
    ]).

%% The same for an OTP release that is not installed, given its application
%% versions. Which application depends on which is read from the installed
%% OTP's .app files; an application it does not have counts as depending on
%% nothing.
-spec release_apps([atom()], [app()]) -> [app()].
release_apps(Roots, Release) ->
    release_apps(Roots, Release, otp_graph()).

-spec release_apps([atom()], [app()], graph()) -> [app()].
release_apps(Roots, Release, Installed) ->
    Graph = maps:from_list([
        {App, {binary_to_list(Vsn), deps(App, Installed)}}
     || {Name, Vsn} <- Release, App <- existing_atom(Name)
    ]),
    select(Roots, maps:remove(erts, Graph), [
        E
     || {~"erts", _} = E <- Release
    ]).

-spec closure([atom()], graph()) -> [atom()].
closure(Roots, Graph) ->
    lists:sort(maps:keys(visit(Roots, Graph, #{}))).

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

-spec select([atom()], graph(), [app()]) -> [app()].
select(Roots, Graph, Erts) ->
    Erts ++
        [
            {atom_to_binary(App), list_to_binary(Vsn)}
         || App <- closure([kernel, stdlib | Roots], Graph),
            {Vsn, _} <- [maps:get(App, Graph)]
        ].

-spec deps(atom(), graph()) -> [atom()].
deps(App, Graph) ->
    case Graph of
        #{App := {_, Deps}} -> Deps;
        #{} -> []
    end.

%% Nothing can depend on an application whose name is not already an atom,
%% so it can be left out without minting atoms from fetched data.
-spec existing_atom(binary()) -> [atom()].
existing_atom(Name) ->
    try
        [binary_to_existing_atom(Name)]
    catch
        error:badarg -> []
    end.

-spec visit([atom()], graph(), #{atom() => true}) -> #{atom() => true}.
visit([], _Graph, Seen) ->
    Seen;
visit([App | Rest], Graph, Seen) ->
    case {is_map_key(App, Seen), maps:find(App, Graph)} of
        {false, {ok, {_Vsn, Deps}}} ->
            visit(Deps ++ Rest, Graph, Seen#{App => true});
        _ ->
            visit(Rest, Graph, Seen)
    end.

-spec otp_graph() -> graph().
otp_graph() ->
    Lib = code:lib_dir(),
    maps:from_list(
        [
            Entry
         || Dir <- filelib:wildcard("*", Lib), Entry <- app_entry(Lib, Dir)
        ]
    ).

%% OTP installs each application as lib/<name>-<vsn>.
-spec app_entry(file:filename(), string()) -> [{atom(), {string(), [atom()]}}].
app_entry(Lib, Dir) ->
    {Name, Rest} = lists:splitwith(fun(C) -> C =/= $- end, Dir),
    AppFile = filename:join([Lib, Dir, "ebin", Name ++ ".app"]),
    case {Rest, file:consult(AppFile)} of
        {[$- | Vsn], {ok, [{application, App, Props}]}} when
            is_atom(App), is_list(Props)
        ->
            Deps =
                atoms(applications, Props) ++
                    atoms(included_applications, Props),
            [{App, {Vsn, Deps}}];
        _ ->
            []
    end.

atoms(Key, Props) ->
    case proplists:get_value(Key, Props, []) of
        L when is_list(L) -> [A || A <- L, is_atom(A)];
        _ -> []
    end.

%% An advisory lists one entry per release track, and old tracks that never
%% got a fix carry an open range with no patched version. Judge the version
%% against all entries for the app together, so a fix on a newer track still
%% counts.
-spec first_affected(binary(), binary(), [
    rebar3_audit_advisory:otp_vulnerability()
]) ->
    [#{ranges := [binary()], patched := [binary()]}].
first_affected(App, Vsn, Vulns) ->
    Entries = [V || V <- Vulns, maps:get(package, V) =:= App],
    Ranges = [maps:get(vulnerable_range, E) || E <- Entries],
    Patched = lists:usort(
        lists:append([maps:get(patched_versions, E) || E <- Entries])
    ),
    case lists:any(fun(R) -> affected(Vsn, R, Patched) end, Ranges) of
        true -> [#{ranges => Ranges, patched => Patched}];
        false -> []
    end.

-spec release_fix(release(), rebar3_audit_advisory:otp_advisory()) ->
    none | {fixed, [binary()]}.
release_fix({stock, Vsn}, #{release := [_ | _] = Entries}) ->
    Ranges = [maps:get(vulnerable_range, E) || E <- Entries],
    Patched = lists:usort(
        lists:append([maps:get(patched_versions, E) || E <- Entries])
    ),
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
    text(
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

-spec join([binary()], binary()) -> binary().
join(Parts, Sep) -> iolist_to_binary(lists:join(Sep, Parts)).

-spec trim(binary()) -> binary().
trim(Bin) ->
    case unicode:characters_to_binary(string:trim(Bin)) of
        Trimmed when is_binary(Trimmed) -> Trimmed
    end.

in_range(V, Range) ->
    Constraints = [
        trim(C)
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
         || P <- binary:split(trim(Vsn), ~".", [global])
        ]}
    catch
        error:badarg -> error
    end.

-spec text(unicode:chardata()) -> binary().
text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Bin when is_binary(Bin) -> Bin
    end.
