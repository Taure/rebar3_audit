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
        rebar3_audit_advisory:rate_limit(
            403, [{"retry-after", "30"}], <<>>, 1000
        )
    ).

rate_limit_reset_test() ->
    Headers = [{"x-ratelimit-remaining", "0"}, {"x-ratelimit-reset", "1045"}],
    ?assertEqual(
        {wait, 45}, rebar3_audit_advisory:rate_limit(403, Headers, <<>>, 1000)
    ).

rate_limit_reset_in_past_test() ->
    Headers = [{"x-ratelimit-remaining", "0"}, {"x-ratelimit-reset", "900"}],
    ?assertEqual(
        {wait, 0}, rebar3_audit_advisory:rate_limit(403, Headers, <<>>, 1000)
    ).

rate_limit_negative_retry_after_test() ->
    ?assertEqual(
        {wait, 0},
        rebar3_audit_advisory:rate_limit(
            429, [{"retry-after", "-5"}], <<>>, 1000
        )
    ).

rate_limit_http_date_retry_after_test() ->
    Headers = [{"retry-after", "Wed, 21 Oct 2026 07:28:00 GMT"}],
    ?assertEqual(
        none, rebar3_audit_advisory:rate_limit(403, Headers, <<>>, 1000)
    ).

rate_limit_429_without_headers_test() ->
    ?assertEqual(
        {wait, 60}, rebar3_audit_advisory:rate_limit(429, [], <<>>, 1000)
    ).

secondary_rate_limit_by_message_test() ->
    Body = <<"{\"message\":\"You have exceeded a secondary rate limit.\"}">>,
    Headers = [{"x-ratelimit-remaining", "4000"}],
    ?assertEqual(
        {wait, 60}, rebar3_audit_advisory:rate_limit(403, Headers, Body, 1000)
    ).

forbidden_is_not_rate_limit_test() ->
    Headers = [{"x-ratelimit-remaining", "42"}],
    ?assertEqual(
        none,
        rebar3_audit_advisory:rate_limit(403, Headers, <<"Forbidden">>, 1000)
    ).

server_error_is_not_rate_limit_test() ->
    ?assertEqual(
        none,
        rebar3_audit_advisory:rate_limit(
            500, [{"retry-after", "5"}], <<>>, 1000
        )
    ).

decide_short_wait_retries_test() ->
    ?assertEqual(
        {retry, 30},
        rebar3_audit_advisory:decide(
            429, [{"retry-after", "30"}], <<>>, 0, 180, true
        )
    ).

decide_zero_wait_sleeps_a_second_test() ->
    ?assertEqual(
        {retry, 1},
        rebar3_audit_advisory:decide(
            429, [{"retry-after", "0"}], <<>>, 0, 180, true
        )
    ).

decide_budget_spent_gives_up_test() ->
    ?assertEqual(
        {error, {rate_limited, true, 30}},
        rebar3_audit_advisory:decide(
            429, [{"retry-after", "30"}], <<>>, 0, 20, true
        )
    ).

decide_long_wait_gives_up_test() ->
    Headers = [{"x-ratelimit-remaining", "0"}, {"x-ratelimit-reset", "3600"}],
    ?assertEqual(
        {error, {rate_limited, false, 3600}},
        rebar3_audit_advisory:decide(403, Headers, <<>>, 0, 180, false)
    ).

decide_other_status_is_http_error_test() ->
    ?assertEqual(
        {error, {http_error, 500, <<"oops">>}},
        rebar3_audit_advisory:decide(500, [], <<"oops">>, 0, 180, true)
    ).

next_url_ignores_other_hosts_test() ->
    Link = "<https://evil.example/advisories?after=x>; rel=\"next\"",
    ?assertEqual(none, rebar3_audit_advisory:next_url([{"link", Link}])).

unauthenticated_rate_limit_message_test() ->
    Message = lists:flatten(
        rebar3_audit_prv:format_error(
            {fetch_failed, {rate_limited, false, 600}}
        )
    ),
    ?assertNotEqual(nomatch, string:find(Message, "GITHUB_TOKEN")).

authenticated_rate_limit_message_test() ->
    Message = lists:flatten(
        rebar3_audit_prv:format_error({fetch_failed, {rate_limited, true, 600}})
    ),
    ?assertNotEqual(nomatch, string:find(Message, "600 seconds")).

api_advisory(Patched) ->
    #{
        ~"ghsa_id" => ~"GHSA-9mg4-v392-8j68",
        ~"summary" => ~"s",
        ~"severity" => ~"medium",
        ~"html_url" => ~"https://github.com/advisories/GHSA-9mg4-v392-8j68",
        ~"vulnerabilities" => [
            #{
                ~"package" => #{~"ecosystem" => ~"erlang", ~"name" => ~"jose"},
                ~"vulnerable_version_range" => ~"< 1.11.7",
                ~"first_patched_version" => Patched
            }
        ]
    }.

patched(Patched) ->
    #{vulnerabilities := [#{patched_version := V}]} =
        rebar3_audit_advisory:parse_advisory(api_advisory(Patched)),
    V.

patched_version_test_() ->
    [
        {"global advisories API gives a string",
            ?_assertEqual(~"1.11.7", patched(~"1.11.7"))},
        {"repository advisories give an identifier map",
            ?_assertEqual(~"1.11.7", patched(#{~"identifier" => ~"1.11.7"}))},
        {"no fix yet", ?_assertEqual(null, patched(null))},
        {"empty string is no fix", ?_assertEqual(null, patched(~""))}
    ].
