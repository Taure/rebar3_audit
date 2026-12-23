-module(rebar3_audit_hex).

-moduledoc """
Hex dependency policies for rebar3, after the ones Hex 2.5 to 2.8 ship for
Mix: a release-age cooldown, failing on advisories at or above a severity,
and failing on retired releases.

Each locked Hex package is looked up in the Hex repo rebar3 resolved it
from: hex.pm for public packages, the organisation's repo (with its API
credentials) for private ones. The registry reports per release when it was
published, whether it is retired and which advisories affect it. A package
that cannot be looked up fails the check, as it does in `mix hex.audit`: a
missing entry would otherwise look clean.

Mix applies the cooldown while resolving, to versions that are not locked
yet. rebar3 has no hook there, so the cooldown is checked on the lock
instead. With a base lock (the lock before the change, `--base-lock`) a
locked release younger than the cooldown fails unless the same version is
in the base lock. Without one every young release would fail, including the
ones locked long ago, so they are only warnings. As in Hex 2.8, a package
whose base-locked version has an advisory, and the direct dependencies of
that version, are exempt so a fix can be taken at once. A retirement does
not lift the cooldown (CVE-2026-105668).
""".

-export([
    bin/1,
    ignores/1,
    duration/1,
    severity/1,
    reasons/1,
    policy/2,
    repo/3,
    request/3,
    run/5,
    base/4,
    evaluate/4,
    groups/1,
    eligible_on/2
]).

-type seconds() :: non_neg_integer().
-type policy() :: #{
    cooldown := seconds(),
    advisory_severity := non_neg_integer() | off,
    retired := all | [binary()] | off,
    ignore_advisories := [binary()],
    ignore_retirements := [binary()]
}.
-type release() :: map().
-type repo() ::
    hexpm
    | #{
        name := binary(),
        url := binary() | none,
        org := binary() | none,
        key := binary() | none
    }.
-type lookup() :: {ok, release()} | {error, term()}.
-type locked() :: {Package :: binary(), Version :: binary(), lookup()}.
-type finding() :: #{
    kind := advisory | retired | cooldown | unaudited,
    package := binary(),
    version := binary(),
    detail := map() | binary()
}.

-export_type([policy/0, finding/0, repo/0]).

-define(DAY, 86400).
-define(SEVERITIES, [~"none", ~"low", ~"medium", ~"high", ~"critical"]).
-define(REASONS, [~"other", ~"invalid", ~"security", ~"deprecated", ~"renamed"]).

-doc """
A cooldown duration in seconds, as Hex parses it: `0`, or a number followed
by `d`, `w` or `mo` (30 days).
""".
-spec duration(term()) -> {ok, seconds()} | error.
duration(Text) when is_list(Text) ->
    duration(bin(Text));
duration(~"0") ->
    {ok, 0};
duration(Text) when is_binary(Text) ->
    case
        re:run(Text, ~"^([0-9]+)(d|w|mo)$", [{capture, all_but_first, binary}])
    of
        {match, [N, Unit]} when is_binary(N), is_binary(Unit) ->
            {ok, binary_to_integer(N) * unit(Unit)};
        _ ->
            error
    end;
duration(_) ->
    error.

unit(~"d") -> ?DAY;
unit(~"w") -> 7 * ?DAY;
unit(_) -> 30 * ?DAY.

-doc """
The rank of a severity: `none` 0 to `critical` 4. A severity Hex does not
know ranks above all of them, so it is never below a threshold.
""".
-spec severity(term()) -> non_neg_integer().
severity(S) when is_atom(S) -> severity(atom_to_binary(S));
severity(S) when is_list(S) -> severity(bin(S));
severity(S) when is_binary(S) -> index(lower(S), ?SEVERITIES);
severity(_) -> length(?SEVERITIES).

index(X, L) ->
    case lists:search(fun({_, Y}) -> Y =:= X end, lists:enumerate(0, L)) of
        {value, {I, _}} -> I;
        false -> length(L)
    end.

-doc "Retirement reasons: `all`, or a list of `security`, `invalid`, ...".
-spec reasons(term()) -> {ok, all | [binary()]} | error.
reasons(all) ->
    {ok, all};
reasons("all") ->
    {ok, all};
reasons(~"all") ->
    {ok, all};
reasons(Text) when is_binary(Text) ->
    reasons(binary:split(Text, ~",", [global, trim_all]));
reasons([C | _] = Text) when is_integer(C) ->
    reasons(bin(Text));
reasons(List) when is_list(List) ->
    Rs = [trim(bin(R)) || R <- List],
    case
        Rs =/= [] andalso lists:all(fun(R) -> lists:member(R, ?REASONS) end, Rs)
    of
        true -> {ok, Rs};
        false -> error
    end;
reasons(_) ->
    error.

-doc """
The policy from the command line and the `rebar3_audit` config. A flag wins
over config. Returns `none` when nothing is switched on, and an error for a
value that does not parse: a policy that is meant to apply must not be
skipped quietly.
""".
-spec policy([term()], [term()]) -> {ok, policy()} | none | {error, term()}.
policy(Args, Config) ->
    Get = fun(Flag, Key) ->
        case proplists:get_value(Flag, Args) of
            undefined -> proplists:get_value(Key, Config);
            V -> V
        end
    end,
    maybe
        {ok, Cooldown} ?=
            opt(cooldown, Get(cooldown, cooldown), fun duration/1, 0),
        {ok, Severity} ?=
            opt(
                advisory_severity,
                Get(advisory_severity, advisory_severity),
                fun known_severity/1,
                off
            ),
        {ok, Retired} ?=
            opt(retired, Get(retired, retired), fun reasons/1, off),
        {ok, IgnoreAdv} ?=
            strings(
                ignore_advisories,
                proplists:get_value(ignore_advisories, Config, [])
            ),
        {ok, IgnoreRet} ?=
            strings(
                ignore_retirements,
                proplists:get_value(ignore_retirements, Config, [])
            ),
        case {Cooldown, Severity, Retired} of
            {0, off, off} ->
                none;
            _ ->
                {ok, #{
                    cooldown => Cooldown,
                    advisory_severity => Severity,
                    retired => Retired,
                    ignore_advisories => [lower(I) || I <- IgnoreAdv],
                    ignore_retirements => IgnoreRet
                }}
        end
    end.

-doc """
The `ignore_advisories` entries in the config, as given. Malformed entries
are left out here; `policy/2` reports them.
""".
-spec ignores([term()]) -> [binary()].
ignores(Config) ->
    case proplists:get_value(ignore_advisories, Config, []) of
        L when is_list(L) -> [B || I <- L, B <- [bin(I)], B =/= ~""];
        _ -> []
    end.

opt(_Key, undefined, _Parse, Default) ->
    {ok, Default};
opt(Key, Value, Parse, _Default) ->
    case Parse(Value) of
        {ok, V} -> {ok, V};
        error -> {error, {bad_policy, Key, Value}}
    end.

known_severity(S) ->
    case severity(S) of
        R when R < length(?SEVERITIES) -> {ok, R};
        _ -> error
    end.

strings(Key, List) when is_list(List) ->
    Bins = [bin(S) || S <- List],
    case lists:member(~"", Bins) of
        false -> {ok, Bins};
        true -> {error, {bad_policy, Key, List}}
    end;
strings(Key, Other) ->
    {error, {bad_policy, Key, Other}}.

-doc """
Looks up each locked `{Package, Version}` and evaluates the policy. `Base`
is the base lock as `{Package, Version}` pairs, or `none`. `Repos` maps a
package to the Hex repo rebar3 resolved it from; a package not in it is
looked up on hex.pm.
""".
-spec run(
    [{binary(), binary()}],
    [{binary(), binary()}] | none,
    policy(),
    integer(),
    #{binary() => repo()}
) ->
    {[finding()], [finding()], [finding()]}.
run(Locked, Base, Policy, Now, Repos) ->
    Releases = [{P, V, release(P, V, Repos)} || {P, V} <- Locked],
    evaluate(
        Releases, fetch(base(Releases, Base, Policy, Now), Repos), Policy, Now
    ).

fetch(none, _Repos) ->
    none;
fetch(Entries, Repos) ->
    [{P, V, fetch(P, V, R, Repos)} || {P, V, R} <- Entries].

fetch(P, V, fetch, Repos) -> release(P, V, Repos);
fetch(_, _, R, _Repos) -> R.

-doc """
Which base-locked releases need looking up. Only a release inside the
cooldown needs the base lock, so without one nothing is fetched. A base
version that is also locked now reuses that lookup; the rest are `fetch`.
""".
-spec base([locked()], [{binary(), binary()}] | none, policy(), integer()) ->
    none | [{binary(), binary(), lookup() | fetch}].
base(_Releases, none, _Policy, _Now) ->
    none;
base(Releases, Base, #{cooldown := Window}, Now) ->
    case [P || {P, _, {ok, R}} <- Releases, not old_enough(R, Window, Now)] of
        [] ->
            [];
        _ ->
            Current = #{{P, V} => R || {P, V, R} <- Releases},
            [{P, V, maps:get({P, V}, Current, fetch)} || {P, V} <- Base]
    end.

-doc """
Evaluates looked-up releases. Returns the findings that fail, the ones
that only warn (a cooldown without a base lock) and the ones an ignore
entry acknowledged.
""".
-spec evaluate([locked()], [locked()] | none, policy(), integer()) ->
    {[finding()], [finding()], [finding()]}.
evaluate(Releases, Base, Policy, Now) ->
    Exempt = exempt(Base, Releases),
    Findings = lists:append([
        evaluate(P, V, Lookup, Policy, Now, {Base =/= none, Exempt})
     || {P, V, Lookup} <- Releases
    ]),
    Active = [F || F <- Findings, not ignored(F, Policy)],
    {
        [F || F <- Active, not warning(F)],
        [F || F <- Active, warning(F)],
        [F || F <- Findings, ignored(F, Policy)]
    }.

warning(#{kind := cooldown, detail := #{enforced := false}}) -> true;
warning(_) -> false.

evaluate(P, V, {error, Reason}, _Policy, _Now, _Exempt) ->
    [finding(unaudited, P, V, unaudited(Reason))];
evaluate(P, V, {ok, R}, Policy, Now, Exempt) ->
    advisories(P, V, R, Policy) ++ retired(P, V, R, Policy) ++
        cooldown(P, V, R, Policy, Now, Exempt).

-define(PRIVATE_HINT,
    "; for a package from a private organisation or another Hex repo, "
    "configure that repo under {hex, [{repos, [...]}]} so rebar3 resolves "
    "it there"
).
-define(KEY_HINT,
    "set HEX_API_KEY to a key with api:read for the organisation, or run "
    "`rebar3 hex user auth` as a member. A repository key from `rebar3 hex "
    "organization auth` only fetches tarballs; the audit reads the Hex API"
).

unaudited({http, 404}) ->
    text(["the locked version is not in the hex.pm registry", ?PRIVATE_HINT]);
unaudited({repo, Name, no_credentials}) ->
    text([
        "no Hex API credentials for the private repo ", Name, "; ", ?KEY_HINT
    ]);
unaudited({repo, Name, no_api_url}) ->
    text([
        "the Hex repo ",
        Name,
        " has no api_url; add one to its entry in {hex, [{repos, [...]}]}"
    ]);
unaudited({repo, Name, insecure}) ->
    text([
        "refusing to send the credentials for ",
        Name,
        " over plain HTTP; give the repo an https api_url"
    ]);
unaudited({repo, Name, {http, S}}) when S =:= 401; S =:= 403 ->
    text(
        io_lib:format("~ts refused the credentials (HTTP ~b); ~ts", [
            Name, S, ?KEY_HINT
        ])
    );
unaudited({repo, Name, {http, 404}}) ->
    text(["the locked version is not in the ", Name, " registry"]);
unaudited({repo, Name, Reason}) ->
    text(io_lib:format("~ts lookup failed: ~tp", [Name, Reason]));
unaudited(Reason) ->
    text(io_lib:format("hex.pm lookup failed: ~tp", [Reason])).

advisories(_P, _V, _R, #{advisory_severity := off}) ->
    [];
advisories(P, V, R, #{advisory_severity := Threshold}) ->
    [
        finding(advisory, P, V, G)
     || #{severity := S} = G <- groups(maps:get(~"security_advisories", R, [])),
        severity(S) >= Threshold
    ].

retired(_P, _V, _R, #{retired := off}) ->
    [];
retired(P, V, #{~"retirement" := #{~"reason" := Reason} = Ret}, #{
    retired := Reasons
}) when
    is_binary(Reason)
->
    case Reasons =:= all orelse lists:member(lower(Reason), Reasons) of
        true ->
            [
                finding(retired, P, V, #{
                    reason => lower(Reason),
                    message => bin(maps:get(~"message", Ret, ~""))
                })
            ];
        false ->
            []
    end;
retired(_, _, _, _) ->
    [].

cooldown(_P, _V, _R, #{cooldown := 0}, _Now, _Exempt) ->
    [];
cooldown(P, V, R, #{cooldown := Window}, Now, {Enforced, Exempt}) ->
    case
        old_enough(R, Window, Now) orelse lists:member({P, V}, Exempt) orelse
            lists:member(P, Exempt)
    of
        true ->
            [];
        false ->
            {ok, Published} = published(R),
            [
                finding(cooldown, P, V, #{
                    published => bin(maps:get(~"inserted_at", R)),
                    eligible => eligible_on(Published, Window),
                    enforced => Enforced
                })
            ]
    end.

%% A release whose publish time is unknown is eligible, as in Hex.
old_enough(R, Window, Now) ->
    case published(R) of
        {ok, T} -> T =< Now - Window;
        error -> true
    end.

published(#{~"inserted_at" := At}) when is_binary(At) ->
    try
        {ok,
            calendar:rfc3339_to_system_time(binary_to_list(At), [{unit, second}])}
    catch
        error:_ -> error
    end;
published(_) ->
    error.

-doc "The UTC date a release published at `Published` leaves the cooldown.".
-spec eligible_on(integer(), seconds()) -> binary().
eligible_on(Published, Window) ->
    {{Y, M, D}, _} = calendar:system_time_to_universal_time(
        Published + Window, second
    ),
    text(io_lib:format("~4..0b-~2..0b-~2..0b", [Y, M, D])).

%% What the base lock exempts: each {Package, Version} it already holds, and
%% every package whose base version has an advisory, with that version's
%% direct dependencies.
exempt(none, _Releases) ->
    [];
exempt(Base, _Releases) ->
    [{P, V} || {P, V, _} <- Base] ++
        lists:append([
            [P | maps:keys(requirements(R))]
         || {P, _, {ok, R}} <- Base,
            groups(maps:get(~"security_advisories", R, [])) =/= []
        ]).

requirements(#{~"requirements" := Reqs}) when is_map(Reqs) -> Reqs;
requirements(_) -> #{}.

-doc """
Groups advisories that describe one vulnerability, as Hex displays them:
keyed by the first CVE among the id and aliases, else the id. The primary
is the EEF advisory, else GHSA, else NVD. The group's severity is the
highest of its members, which is what a Hex policy compares. Withdrawn
advisories are left out.
""".
-spec groups(term()) -> [map()].
groups(Advisories) when is_list(Advisories) ->
    Live = [
        A
     || #{~"id" := Id} = A <- Advisories,
        is_binary(Id),
        maps:get(~"withdrawn_at", A, null) =:= null
    ],
    Keys = lists:uniq([group_key(A) || A <- Live]),
    [group([A || A <- Live, group_key(A) =:= K]) || K <- Keys];
groups(_) ->
    [].

group_key(#{~"id" := Id} = A) ->
    case
        [I || I <- ids(A), is_binary(I), string:prefix(I, ~"CVE-") =/= nomatch]
    of
        [Cve | _] -> Cve;
        [] -> Id
    end.

ids(#{~"id" := Id} = A) ->
    case maps:get(~"aliases", A, []) of
        Aliases when is_list(Aliases) ->
            [Id | [X || X <- Aliases, is_binary(X)]];
        _ ->
            [Id]
    end.

group(Members) ->
    [#{~"id" := Id} = Primary | Rest] = lists:sort(
        fun(A, B) -> source(A) =< source(B) end, Members
    ),
    Severity = lists:last(
        lists:sort(
            fun(A, B) -> severity(A) =< severity(B) end,
            [maps:get(~"cvss_rating", M, null) || M <- Members]
        )
    ),
    #{
        id => Id,
        aliases => [
            I
         || I <- lists:uniq(lists:append([ids(M) || M <- [Primary | Rest]])),
            I =/= Id
        ],
        summary => bin(maps:get(~"summary", Primary, ~"")),
        severity =>
            case severity(Severity) < length(?SEVERITIES) of
                true -> lower(bin(Severity));
                false -> ~"unknown"
            end,
        url => bin(
            maps:get(
                ~"html_url",
                Primary,
                <<"https://osv.dev/vulnerability/", (bin(Id))/binary>>
            )
        )
    }.

source(#{~"id" := Id}) ->
    Rank =
        case Id of
            <<"EEF-", _/binary>> -> 0;
            <<"GHSA-", _/binary>> -> 1;
            <<"NVD-", _/binary>> -> 2;
            _ -> 3
        end,
    {Rank, Id}.

ignored(#{kind := advisory, detail := #{id := Id, aliases := Aliases}}, #{
    ignore_advisories := Ignore
}) ->
    lists:any(fun(I) -> lists:member(lower(I), Ignore) end, [
        Id | Aliases
    ]);
ignored(#{kind := retired, package := P, version := V}, #{
    ignore_retirements := Ignore
}) ->
    lists:member(P, Ignore) orelse
        lists:member(<<P/binary, "@", V/binary>>, Ignore);
ignored(_, _) ->
    false.

finding(Kind, P, V, Detail) ->
    #{kind => Kind, package => P, version => V, detail => Detail}.

-doc """
The Hex repo a package resolved from, out of the repo config rebar3 keeps
in the package's source. `OAuth` is the global token `rebar3 hex user auth`
stores; it is only used for hex.pm organisations, as rebar3 does.
""".
-spec repo(term(), term(), integer()) -> repo().
repo(#{name := Name} = Config, OAuth, Now) when
    is_binary(Name), Name =/= ~"hexpm"
->
    Url =
        case maps:get(api_url, Config, undefined) of
            U when is_binary(U), U =/= ~"" -> U;
            _ -> none
        end,
    #{
        name => Name,
        url => Url,
        org =>
            case maps:get(api_repository, Config, undefined) of
                O when is_binary(O), O =/= ~"" -> O;
                _ -> none
            end,
        key => key(Config, Name, Url, OAuth, Now)
    };
repo(_Config, _OAuth, _Now) ->
    hexpm.

key(#{api_key := Key}, _Name, _Url, _OAuth, _Now) when
    is_binary(Key), Key =/= ~""
->
    Key;
key(
    _Config, <<"hexpm:", _/binary>>, <<"https://hex.pm/", _/binary>>, OAuth, Now
) ->
    case OAuth of
        #{access_token := T, expires_at := E} when
            is_binary(T), T =/= ~"", is_integer(E), E > Now
        ->
            <<"Bearer ", T/binary>>;
        _ ->
            none
    end;
key(_Config, _Name, _Url, _OAuth, _Now) ->
    none.

-doc """
The URL and headers of the registry lookup for a release. A public package
goes to hex.pm with no credentials; an organisation package goes to
`/repos/<org>` on its repo's API with the repo's key, never over plain
HTTP.
""".
-spec request(binary(), binary(), repo()) ->
    {ok, binary(), [{string(), string()}]} | {error, term()}.
request(P, V, hexpm) ->
    {ok, path(~"https://hex.pm/api", none, P, V), []};
request(_P, _V, #{name := Name, url := none}) ->
    {error, {repo, Name, no_api_url}};
request(_P, _V, #{name := Name, org := Org, key := none}) when Org =/= none ->
    {error, {repo, Name, no_credentials}};
request(P, V, #{name := Name, url := Url, org := Org, key := Key}) ->
    case {Key, string:prefix(Url, ~"https://")} of
        {none, _} ->
            {ok, path(Url, Org, P, V), []};
        {_, nomatch} ->
            {error, {repo, Name, insecure}};
        _ ->
            {ok, path(Url, Org, P, V), [{"authorization", binary_to_list(Key)}]}
    end.

path(Url, Org, P, V) ->
    Repo =
        case Org of
            none -> [];
            _ -> ["/repos/", uri_string:quote(Org)]
        end,
    text([
        string:trim(Url, trailing, "/"),
        Repo,
        "/packages/",
        uri_string:quote(P),
        "/releases/",
        uri_string:quote(V)
    ]).

-spec release(binary(), binary(), #{binary() => repo()}) -> lookup().
release(Package, Version, Repos) ->
    Repo = maps:get(Package, Repos, hexpm),
    case request(Package, Version, Repo) of
        {ok, Url, Headers} -> tag(Repo, get_json(Url, Headers, 1));
        {error, _} = Error -> Error
    end.

tag(hexpm, Result) -> Result;
tag(_, {ok, _} = Ok) -> Ok;
tag(#{name := Name}, {error, Reason}) -> {error, {repo, Name, Reason}}.

%% hex.pm allows 100 API requests a minute per address; wait out a 429 once.
get_json(Url, Headers, Retries) ->
    Request = {binary_to_list(Url), [{"User-Agent", "rebar3_audit"} | Headers]},
    HttpOpts = [{ssl, rebar3_audit_advisory:ssl_opts()}, {timeout, 30000}],
    case httpc:request(get, Request, HttpOpts, [{body_format, binary}]) of
        {ok, {{_, 200, _}, _, Body}} when is_binary(Body) ->
            try json:decode(Body) of
                Map when is_map(Map) -> {ok, Map};
                _ -> {error, not_json}
            catch
                error:_ -> {error, not_json}
            end;
        {ok, {{_, 429, _}, Reply, _}} when Retries > 0 ->
            timer:sleep(1000 * wait(Reply)),
            get_json(Url, Headers, Retries - 1);
        {ok, {{_, Status, _}, _, _}} ->
            {error, {http, Status}};
        {error, Reason} ->
            {error, Reason}
    end.

-spec wait(term()) -> 1..65.
wait(Headers) when is_list(Headers) ->
    Now = erlang:system_time(second),
    case [V || {"x-ratelimit-reset", V} <- Headers] of
        [Reset | _] when is_list(Reset) ->
            try
                list_to_integer(lists:flatten(io_lib:format("~ts", [Reset]))) -
                    Now
            of
                S when S >= 1, S =< 65 -> S;
                S when S > 65 -> 65;
                _ -> 1
            catch
                error:_ -> 60
            end;
        _ ->
            60
    end;
wait(_) ->
    60.

-doc "A string from untyped input such as config, or `<<>>`.".
-spec bin(term()) -> binary().
bin(B) when is_binary(B) ->
    B;
bin(A) when is_atom(A) ->
    atom_to_binary(A);
bin(L) when is_list(L) ->
    try
        text(io_lib:format("~ts", [L]))
    catch
        error:_ -> ~""
    end;
bin(_) ->
    ~"".

-spec lower(binary()) -> binary().
lower(B) ->
    case string:lowercase(B) of
        L when is_binary(L) -> L
    end.

-spec trim(binary()) -> binary().
trim(B) ->
    case string:trim(B) of
        T when is_binary(T) -> T
    end.

-spec text(unicode:chardata()) -> binary().
text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Bin when is_binary(Bin) -> Bin;
        _ -> ~""
    end.
