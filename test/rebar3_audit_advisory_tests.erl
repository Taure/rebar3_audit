-module(rebar3_audit_advisory_tests).

-include_lib("eunit/include/eunit.hrl").

%% Regression: the advisories endpoint is cursor-paginated, so pagination must
%% follow the Link header's rel="next" URL. A `page=N` scheme loops on page one
%% forever once an ecosystem exceeds a single page.

next_url_follows_rel_next_test() ->
    Link =
        "<https://api.github.com/advisories?ecosystem=erlang&per_page=100&"
        "after=CURSOR123>; rel=\"next\", "
        "<https://api.github.com/advisories?ecosystem=erlang&per_page=100&"
        "after=LAST>; rel=\"last\"",
    ?assertEqual(
        {ok,
            "https://api.github.com/advisories?ecosystem=erlang&per_page=100&"
            "after=CURSOR123"},
        rebar3_audit_advisory:next_url([{"link", Link}])
    ).

next_url_none_on_last_page_test() ->
    Link =
        "<https://api.github.com/advisories?ecosystem=erlang&per_page=100&"
        "after=FIRST>; rel=\"prev\"",
    ?assertEqual(none, rebar3_audit_advisory:next_url([{"link", Link}])).

next_url_none_without_link_header_test() ->
    ?assertEqual(none, rebar3_audit_advisory:next_url([])).

rate_limit_retry_after_test() ->
    ?assertEqual(
        {wait, 30},
        rebar3_audit_advisory:rate_limit(403, [{"retry-after", "30"}], 1000)
    ).

rate_limit_reset_test() ->
    Headers = [{"x-ratelimit-remaining", "0"}, {"x-ratelimit-reset", "1045"}],
    ?assertEqual(
        {wait, 45}, rebar3_audit_advisory:rate_limit(403, Headers, 1000)
    ).

rate_limit_reset_in_past_test() ->
    Headers = [{"x-ratelimit-remaining", "0"}, {"x-ratelimit-reset", "900"}],
    ?assertEqual(
        {wait, 0}, rebar3_audit_advisory:rate_limit(403, Headers, 1000)
    ).

rate_limit_429_without_headers_test() ->
    ?assertEqual({wait, 60}, rebar3_audit_advisory:rate_limit(429, [], 1000)).

forbidden_is_not_rate_limit_test() ->
    Headers = [{"x-ratelimit-remaining", "42"}],
    ?assertEqual(none, rebar3_audit_advisory:rate_limit(403, Headers, 1000)).

server_error_is_not_rate_limit_test() ->
    ?assertEqual(
        none,
        rebar3_audit_advisory:rate_limit(500, [{"retry-after", "5"}], 1000)
    ).

unauthenticated_rate_limit_message_test() ->
    Message = lists:flatten(
        rebar3_audit_prv:format_error(
            {fetch_failed, {rate_limited, false, 600}}
        )
    ),
    ?assertNotEqual(nomatch, string:find(Message, "GITHUB_TOKEN")).
