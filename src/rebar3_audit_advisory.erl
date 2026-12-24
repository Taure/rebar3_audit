-module(rebar3_audit_advisory).

-export([fetch/1, fetch_otp/1, headers/1, ssl_opts/0]).

-ifdef(TEST).
-export([
    next_url/1, rate_limit/4, decide/6, parse_advisory/1, parse_otp_advisory/1
]).
-endif.

-define(API_HOST, "https://api.github.com/").
-define(API_URL, ?API_HOST "advisories").
-define(OTP_URL, ?API_HOST "repos/erlang/otp/security-advisories").
-define(PER_PAGE, 100).
-define(MAX_PAGES, 100).
-define(MAX_WAIT, 60).
-define(WAIT_BUDGET, 180).

-type advisory() :: #{
    ghsa_id := binary(),
    cve_id := binary() | null,
    summary := binary(),
    severity := binary(),
    url := binary(),
    vulnerabilities := [vulnerability()]
}.

-type vulnerability() :: #{
    package := binary(),
    vulnerable_range := binary(),
    patched_version := binary() | null
}.

-type otp_advisory() :: #{
    ghsa_id := binary(),
    cve_id := binary() | null,
    summary := binary(),
    severity := binary(),
    url := binary(),
    vulnerabilities := [otp_vulnerability()],
    release := [otp_release_entry()]
}.

-type otp_release_entry() :: #{
    vulnerable_range := binary(),
    patched_versions := [binary()]
}.

-type otp_vulnerability() :: #{
    package := binary(),
    vulnerable_range := binary(),
    patched_versions := [binary()]
}.

-export_type([advisory/0, vulnerability/0, otp_advisory/0, otp_vulnerability/0]).

-spec fetch(Token :: string() | undefined) ->
    {ok, [advisory()]} | {error, term()}.
fetch(Token) ->
    ok = ensure_started(),
    InitialURL = lists:flatten(
        io_lib:format("~s?ecosystem=erlang&per_page=~b", [?API_URL, ?PER_PAGE])
    ),
    fetch_pages(hex, Token, InitialURL, 1, ?WAIT_BUDGET, []).

%% OTP advisories are not in GitHub's global database. They are published as
%% repository advisories on erlang/otp, with one entry per affected OTP
%% application (ecosystem `otp`) next to the OTP release ranges.
-spec fetch_otp(Token :: string() | undefined) ->
    {ok, [otp_advisory()]} | {error, term()}.
fetch_otp(Token) ->
    ok = ensure_started(),
    InitialURL = lists:flatten(
        io_lib:format("~s?state=published&per_page=~b", [?OTP_URL, ?PER_PAGE])
    ),
    fetch_pages(otp, Token, InitialURL, 1, ?WAIT_BUDGET, []).

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

ensure_started() ->
    {ok, _} = application:ensure_all_started(inets),
    {ok, _} = application:ensure_all_started(ssl),
    ok.

%% The GitHub advisories endpoint is cursor-paginated: each response's Link
%% header carries the full next-page URL (with an `after` cursor). Follow that
%% rather than incrementing a `page` number, which the endpoint ignores - doing
%% so re-fetches page one forever once an ecosystem exceeds one page.
fetch_pages(_Kind, _Token, _URL, Page, _Budget, _Acc) when Page > ?MAX_PAGES ->
    {error, too_many_pages};
fetch_pages(Kind, Token, URL, Page, Budget, Acc) ->
    Headers = headers(Token),
    SSLOpts = ssl_opts(),
    Request = {URL, Headers},
    HttpOpts = [{ssl, SSLOpts}, {timeout, 30000}],
    Opts = [{body_format, binary}, {full_result, true}],
    case httpc:request(get, Request, HttpOpts, Opts) of
        {ok, {{_, 200, _}, RespHeaders, Body}} when is_binary(Body) ->
            case json:decode(Body) of
                Advisories when is_list(Advisories) ->
                    Parsed = [parse(Kind, A) || A <- Advisories],
                    case next_url(RespHeaders) of
                        {ok, NextURL} ->
                            fetch_pages(
                                Kind,
                                Token,
                                NextURL,
                                Page + 1,
                                Budget,
                                Acc ++ Parsed
                            );
                        none ->
                            {ok, Acc ++ Parsed}
                    end;
                _ ->
                    {error, {unexpected_response, Body}}
            end;
        {ok, {{_, Status, _}, RespHeaders, Body}} when
            is_integer(Status), is_list(RespHeaders), is_binary(Body)
        ->
            Now = erlang:system_time(second),
            case
                decide(
                    Status, RespHeaders, Body, Now, Budget, Token =/= undefined
                )
            of
                {retry, Seconds} ->
                    rebar_api:warn(
                        "GitHub rate limit reached, retrying in ~b seconds", [
                            Seconds
                        ]
                    ),
                    timer:sleep(Seconds * 1000),
                    fetch_pages(
                        Kind, Token, URL, Page, Budget - Seconds, Acc
                    );
                {error, _} = Error ->
                    Error
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%% A short rate limit is waited out, from one wait budget for the whole run;
%% anything else is an error.
%% Headers come straight from httpc, untyped: a list of `{Name, Value}` strings.
-spec decide(integer(), dynamic(), binary(), integer(), integer(), boolean()) ->
    {retry, integer()} | {error, term()}.
decide(Status, Headers, Body, Now, Budget, HasToken) ->
    case rate_limit(Status, Headers, Body, Now) of
        {wait, 0} when Budget >= 1 ->
            {retry, 1};
        {wait, Seconds} when Seconds =< ?MAX_WAIT, Seconds =< Budget ->
            {retry, Seconds};
        {wait, Seconds} ->
            {error, {rate_limited, HasToken, Seconds}};
        none ->
            {error, {http_error, Status, Body}}
    end.

%% GitHub answers a rate limit with 429, or with 403 and one of:
%% `x-ratelimit-remaining: 0`, a `retry-after` header, or (for a secondary
%% limit) only a message saying so, after which it asks for a minute's wait.
%% Any other 403 is a real refusal. The wait comes from `retry-after`, else from
%% the `x-ratelimit-reset` epoch.
-spec rate_limit(integer(), dynamic(), binary(), integer()) ->
    {wait, non_neg_integer()} | none.
rate_limit(Status, Headers, Body, Now) when Status =:= 403; Status =:= 429 ->
    RetryAfter = int_header("retry-after", Headers),
    Remaining = int_header("x-ratelimit-remaining", Headers),
    Reset = int_header("x-ratelimit-reset", Headers),
    Limited =
        Status =:= 429 orelse RetryAfter =/= undefined orelse Remaining =:= 0 orelse
            mentions_rate_limit(Body),
    case {Limited, RetryAfter, Reset} of
        {false, _, _} -> none;
        {true, undefined, undefined} -> {wait, ?MAX_WAIT};
        {true, undefined, _} -> {wait, non_negative(Reset - Now)};
        {true, _, _} -> {wait, non_negative(RetryAfter)}
    end;
rate_limit(_Status, _Headers, _Body, _Now) ->
    none.

-spec non_negative(integer()) -> non_neg_integer().
non_negative(N) when N < 0 -> 0;
non_negative(N) -> N.

mentions_rate_limit(Body) ->
    re:run(Body, "rate limit", [caseless]) =/= nomatch.

-spec int_header(string(), dynamic()) -> integer() | undefined.
int_header(Name, Headers) ->
    case header(Name, Headers) of
        undefined ->
            undefined;
        Value ->
            case string:to_integer(Value) of
                {N, ""} when is_integer(N) -> N;
                _ -> undefined
            end
    end.

-spec header(string(), dynamic()) -> dynamic().
header(Name, Headers) ->
    case lists:keyfind(Name, 1, Headers) of
        {Name, Value} -> Value;
        false -> undefined
    end.

headers(undefined) ->
    [
        {"Accept", "application/vnd.github+json"},
        {"User-Agent", "rebar3_audit"},
        {"X-GitHub-Api-Version", "2022-11-28"}
    ];
headers(Token) ->
    [{"Authorization", "Bearer " ++ Token} | headers(undefined)].

ssl_opts() ->
    CACerts = public_key:cacerts_get(),
    [
        {verify, verify_peer},
        {cacerts, CACerts},
        {customize_hostname_check, [
            {match_fun, public_key:pkix_verify_hostname_match_fun(https)}
        ]}
    ].

%% Extract the `rel="next"` URL from an RFC 5988 Link header, e.g.
%% `<https://api.github.com/advisories?...&after=CURSOR>; rel="next", <...>; rel="last"`.
%% Response headers from httpc, untyped.
-spec next_url(dynamic()) -> {ok, string()} | none.
next_url(Headers) ->
    case [Link || {"link", Link} <- Headers] of
        [Link | _] -> next_url_segment(string:split(Link, ",", all));
        [] -> none
    end.

next_url_segment([]) ->
    none;
next_url_segment([Segment | Rest]) ->
    case string:find(Segment, "rel=\"next\"") of
        nomatch ->
            next_url_segment(Rest);
        _ ->
            case re:run(Segment, "<([^>]+)>", [{capture, [1], list}]) of
                {match, [URL = ?API_HOST ++ _]} -> {ok, URL};
                {match, _} -> none;
                nomatch -> next_url_segment(Rest)
            end
    end.

parse(hex, Advisory) -> parse_advisory(Advisory);
parse(otp, Advisory) -> parse_otp_advisory(Advisory).

parse_advisory(
    #{
        <<"ghsa_id">> := GhsaId,
        <<"summary">> := Summary,
        <<"severity">> := Severity,
        <<"html_url">> := Url,
        <<"vulnerabilities">> := Vulns
    } = Advisory
) ->
    CveId = maps:get(<<"cve_id">>, Advisory, null),
    #{
        ghsa_id => GhsaId,
        cve_id => CveId,
        summary => Summary,
        severity => Severity,
        url => Url,
        vulnerabilities => [
            parse_vulnerability(V)
         || V <- Vulns,
            is_erlang_vuln(V)
        ]
    }.

parse_vulnerability(
    #{
        <<"package">> := #{<<"name">> := Name},
        <<"vulnerable_version_range">> := Range
    } = Vuln
) ->
    Patched =
        case maps:get(<<"first_patched_version">>, Vuln, null) of
            V when is_binary(V), V =/= <<>> -> V;
            #{<<"identifier">> := V} when is_binary(V) -> V;
            _ -> null
        end,
    #{
        package => Name,
        vulnerable_range => Range,
        patched_version => Patched
    }.

is_erlang_vuln(#{<<"package">> := #{<<"ecosystem">> := <<"erlang">>}}) -> true;
is_erlang_vuln(_) -> false.

parse_otp_advisory(
    #{
        ~"ghsa_id" := GhsaId,
        ~"summary" := Summary,
        ~"html_url" := Url,
        ~"vulnerabilities" := Vulns
    } = Advisory
) ->
    #{
        ghsa_id => GhsaId,
        cve_id => maps:get(~"cve_id", Advisory, null),
        summary => Summary,
        severity => severity(maps:get(~"severity", Advisory, null)),
        url => Url,
        vulnerabilities => [
            #{
                package => Name,
                vulnerable_range => Range,
                patched_versions => split_versions(
                    maps:get(~"patched_versions", V, null)
                )
            }
         || #{
                ~"package" := #{
                    ~"ecosystem" := ~"otp", ~"name" := Name
                },
                ~"vulnerable_version_range" := Range
            } = V <- Vulns,
            is_binary(Name),
            is_binary(Range)
        ],
        release => [
            #{
                vulnerable_range => Range,
                patched_versions => split_versions(
                    maps:get(~"patched_versions", V, null)
                )
            }
         || #{
                ~"package" := #{~"name" := ~"OTP"},
                ~"vulnerable_version_range" := Range
            } = V <- Vulns,
            is_binary(Range)
        ]
    }.

severity(Severity) when is_binary(Severity) -> Severity;
severity(_) -> ~"unknown".

split_versions(Versions) when is_binary(Versions) ->
    [
        Trimmed
     || V <- binary:split(Versions, ~",", [global]),
        Trimmed <- [string:trim(V)],
        Trimmed =/= <<>>
    ];
split_versions(_) ->
    [].
