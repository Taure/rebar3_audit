-module(rebar3_audit_otp_versions).

-moduledoc """
Application versions of an OTP release, from erlang/otp's
`otp_versions.table`.

Each line of the table names a release and the version of every
application in it: `OTP-29.1.3 : changed-apps # unchanged-apps :`. A
release's line never changes once published, so a cached copy that has the
release is as good as a fresh one. Anything else is fetched again, and an
unknown release or an unreachable table is an error, never a guess.
""".

-export([lookup/1, lookup/2, normalise/1, parse/1, find/2]).

-define(URL,
    "https://raw.githubusercontent.com/erlang/otp/master/otp_versions.table"
).

-type table() :: #{binary() => [rebar3_audit_otp:app()]}.

-export_type([table/0]).

-spec lookup(binary()) -> {ok, [rebar3_audit_otp:app()]} | {error, term()}.
lookup(Vsn) ->
    lookup(Vsn, cache_file()).

-spec lookup(binary(), file:filename()) ->
    {ok, [rebar3_audit_otp:app()]} | {error, term()}.
lookup(Vsn, Cache) ->
    case cached(Vsn, Cache) of
        {ok, Apps} ->
            {ok, Apps};
        error ->
            case fetch() of
                {ok, Body} ->
                    save(Cache, Body),
                    find(Vsn, parse(Body));
                {error, Reason} ->
                    {error, {otp_versions_unavailable, Reason}}
            end
    end.

%% Accepts `29.1.3` and `OTP-29.1.3`, the forms OTP_VERSION files and
%% release tags use.
-spec normalise(string() | binary()) -> {ok, binary()} | {error, term()}.
normalise(Vsn) when is_list(Vsn) ->
    case unicode:characters_to_binary(Vsn) of
        Bin when is_binary(Bin) -> normalise(Bin);
        _ -> {error, {bad_otp_version, Vsn}}
    end;
normalise(Vsn) ->
    Trimmed = trim(Vsn),
    Bare =
        case Trimmed of
            <<"OTP-", Rest/binary>> -> Rest;
            _ -> Trimmed
        end,
    case re:run(Bare, "^[0-9]+(\\.[0-9]+)*$", [{capture, none}]) of
        match -> {ok, Bare};
        nomatch -> {error, {bad_otp_version, Vsn}}
    end.

-spec parse(binary()) -> table().
parse(Table) ->
    maps:from_list(
        [
            {Vsn, apps(Tokens)}
         || Line <- binary:split(Table, ~"\n", [global]),
            [<<"OTP-", Vsn/binary>> | Tokens] <- [
                binary:split(Line, ~" ", [global, trim_all])
            ]
        ]
    ).

-spec find(binary(), table()) ->
    {ok, [rebar3_audit_otp:app()]} | {error, term()}.
find(Vsn, Table) ->
    case Table of
        #{Vsn := Apps} -> {ok, Apps};
        #{} -> {error, {unknown_otp_version, Vsn, newest(Vsn, Table)}}
    end.

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

-spec apps([binary()]) -> [rebar3_audit_otp:app()].
apps(Tokens) ->
    lists:sort([
        {Name, Vsn}
     || Token <- Tokens,
        {match, [Name, Vsn]} <- [
            re:run(
                Token,
                "^([A-Za-z_][A-Za-z0-9_]*)-([0-9]+(?:\\.[0-9]+)*)$",
                [{capture, all_but_first, binary}]
            )
        ],
        is_binary(Name),
        is_binary(Vsn)
    ]).

%% The newest release on the track the caller named, so `29` points at the
%% 29 release to pass instead.
-spec newest(binary(), table()) -> binary() | none.
newest(Vsn, Table) ->
    Prefix = <<Vsn/binary, ".">>,
    case
        [
            {ints(K), K}
         || K <- maps:keys(Table),
            binary:longest_common_prefix([K, Prefix]) =:= byte_size(Prefix)
        ]
    of
        [] ->
            none;
        Known ->
            last(lists:sort(Known))
    end.

-spec last([{[integer()], binary()}]) -> binary().
last([{_, Vsn}]) -> Vsn;
last([_ | Rest]) -> last(Rest).

-spec ints(binary()) -> [integer()].
ints(Vsn) ->
    [binary_to_integer(P) || P <- binary:split(Vsn, ~".", [global])].

-spec cached(binary(), file:filename()) ->
    {ok, [rebar3_audit_otp:app()]} | error.
cached(Vsn, Cache) ->
    case file:read_file(Cache) of
        {ok, Body} ->
            case find(Vsn, parse(Body)) of
                {ok, Apps} -> {ok, Apps};
                {error, _} -> error
            end;
        {error, _} ->
            error
    end.

%% A cache that cannot be written only costs a fetch next time.
-spec save(file:filename(), binary()) -> ok.
save(Cache, Body) ->
    Tmp = Cache ++ ".tmp",
    _ =
        filelib:ensure_dir(Cache) =:= ok andalso
            file:write_file(Tmp, Body) =:= ok andalso
            file:rename(Tmp, Cache),
    ok.

-spec cache_file() -> file:filename().
cache_file() ->
    Dir = filename:basedir(user_cache, "rebar3_audit"),
    case filename:join(Dir, "otp_versions.table") of
        File when is_list(File) -> File
    end.

-spec fetch() -> {ok, binary()} | {error, term()}.
fetch() ->
    {ok, _} = application:ensure_all_started([inets, ssl]),
    Request = {?URL, [{"User-Agent", "rebar3_audit"}]},
    HttpOpts = [{ssl, rebar3_audit_advisory:ssl_opts()}, {timeout, 30000}],
    case httpc:request(get, Request, HttpOpts, [{body_format, binary}]) of
        {ok, {{_, 200, _}, _, Body}} when is_binary(Body) -> {ok, Body};
        {ok, {{_, Status, _}, _, _}} -> {error, {http_error, Status}};
        {error, Reason} -> {error, Reason}
    end.

-spec trim(binary()) -> binary().
trim(Bin) ->
    case unicode:characters_to_binary(string:trim(Bin)) of
        Trimmed when is_binary(Trimmed) -> Trimmed
    end.
