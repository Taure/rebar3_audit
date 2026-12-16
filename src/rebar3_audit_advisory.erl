-module(rebar3_audit_advisory).

-export([fetch/1]).

-ifdef(TEST).
-export([next_url/1, rate_limit/3]).
-endif.

-define(API_URL, "https://api.github.com/advisories").
-define(PER_PAGE, 100).
-define(MAX_PAGES, 100).
-define(MAX_WAIT, 60).
-define(RETRIES, 3).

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

-export_type([advisory/0, vulnerability/0]).

-spec fetch(Token :: string() | undefined) ->
    {ok, [advisory()]} | {error, term()}.
fetch(Token) ->
    ok = ensure_started(),
    InitialURL = lists:flatten(
        io_lib:format("~s?ecosystem=erlang&per_page=~b", [?API_URL, ?PER_PAGE])
    ),
    fetch_pages(Token, InitialURL, 1, ?RETRIES, []).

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
fetch_pages(_Token, _URL, Page, _Retries, _Acc) when Page > ?MAX_PAGES ->
    {error, too_many_pages};
fetch_pages(Token, URL, Page, Retries, Acc) ->
    Headers = headers(Token),
    SSLOpts = ssl_opts(),
    Request = {URL, Headers},
    HttpOpts = [{ssl, SSLOpts}, {timeout, 30000}],
    Opts = [{body_format, binary}, {full_result, true}],
    case httpc:request(get, Request, HttpOpts, Opts) of
        {ok, {{_, 200, _}, RespHeaders, Body}} ->
            case json:decode(Body) of
                Advisories when is_list(Advisories) ->
                    Parsed = [parse_advisory(A) || A <- Advisories],
                    case next_url(RespHeaders) of
                        {ok, NextURL} ->
                            fetch_pages(
                                Token,
                                NextURL,
                                Page + 1,
                                ?RETRIES,
                                Acc ++ Parsed
                            );
                        none ->
                            {ok, Acc ++ Parsed}
                    end;
                _ ->
                    {error, {unexpected_response, Body}}
            end;
        {ok, {{_, Status, _}, RespHeaders, Body}} ->
            Now = erlang:system_time(second),
            case rate_limit(Status, RespHeaders, Now) of
                {wait, Seconds} when Seconds =< ?MAX_WAIT, Retries > 0 ->
                    timer:sleep(max(Seconds, 1) * 1000),
                    fetch_pages(Token, URL, Page, Retries - 1, Acc);
                {wait, Seconds} ->
                    {error, {rate_limited, Token =/= undefined, Seconds}};
                none ->
                    {error, {http_error, Status, Body}}
            end;
        {error, Reason} ->
            {error, Reason}
    end.

%% GitHub answers a rate limit with 429, or 403 with `x-ratelimit-remaining: 0`
%% or a `retry-after` header. Any other 403 is a real refusal. The wait comes
%% from `retry-after`, else from the `x-ratelimit-reset` epoch.
rate_limit(Status, Headers, Now) when Status =:= 403; Status =:= 429 ->
    RetryAfter = int_header("retry-after", Headers),
    Remaining = int_header("x-ratelimit-remaining", Headers),
    Reset = int_header("x-ratelimit-reset", Headers),
    Limited =
        Status =:= 429 orelse RetryAfter =/= undefined orelse Remaining =:= 0,
    case {Limited, RetryAfter, Reset} of
        {false, _, _} -> none;
        {true, undefined, undefined} -> {wait, ?MAX_WAIT};
        {true, undefined, _} -> {wait, max(Reset - Now, 0)};
        {true, _, _} -> {wait, RetryAfter}
    end;
rate_limit(_Status, _Headers, _Now) ->
    none.

int_header(Name, Headers) ->
    case proplists:get_value(Name, Headers) of
        undefined ->
            undefined;
        Value ->
            case string:to_integer(Value) of
                {N, ""} -> N;
                _ -> undefined
            end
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
next_url(Headers) ->
    case proplists:get_value("link", Headers) of
        undefined -> none;
        Link -> next_url_segment(string:split(Link, ",", all))
    end.

next_url_segment([]) ->
    none;
next_url_segment([Segment | Rest]) ->
    case string:find(Segment, "rel=\"next\"") of
        nomatch ->
            next_url_segment(Rest);
        _ ->
            case re:run(Segment, "<([^>]+)>", [{capture, [1], list}]) of
                {match, [URL]} -> {ok, URL};
                nomatch -> next_url_segment(Rest)
            end
    end.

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
            null -> null;
            #{<<"identifier">> := V} -> V;
            _ -> null
        end,
    #{
        package => Name,
        vulnerable_range => Range,
        patched_version => Patched
    }.

is_erlang_vuln(#{<<"package">> := #{<<"ecosystem">> := <<"erlang">>}}) -> true;
is_erlang_vuln(_) -> false.
