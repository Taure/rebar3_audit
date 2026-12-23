-module(rebar3_audit_hex_tests).

-include_lib("eunit/include/eunit.hrl").

-define(DAY, 86400).
-define(KEY, ~"fixture-api-key-0001").

fixture(Name) ->
    {ok, Bin} = file:read_file(filename:join("test/fixtures/hex", Name)),
    json:decode(Bin).

%% 2026-12-23T00:00:00Z
t0() -> 1797984000.

iso(T) ->
    rebar3_audit_hex:bin(calendar:system_time_to_rfc3339(T, [{offset, "Z"}])).

release(Published) ->
    #{
        ~"inserted_at" => iso(Published),
        ~"retirement" => null,
        ~"security_advisories" => [],
        ~"requirements" => #{}
    }.

policy(Overrides) ->
    maps:merge(
        #{
            cooldown => 0,
            advisory_severity => off,
            retired => off,
            ignore_advisories => [],
            ignore_retirements => []
        },
        Overrides
    ).

duration_test() ->
    ?assertEqual({ok, 0}, rebar3_audit_hex:duration(~"0")),
    ?assertEqual({ok, 0}, rebar3_audit_hex:duration(~"0d")),
    ?assertEqual({ok, 7 * ?DAY}, rebar3_audit_hex:duration(~"7d")),
    ?assertEqual({ok, 14 * ?DAY}, rebar3_audit_hex:duration("2w")),
    ?assertEqual({ok, 30 * ?DAY}, rebar3_audit_hex:duration(~"1mo")),
    ?assertEqual({ok, 7 * ?DAY}, rebar3_audit_hex:duration(~"07d")),
    [
        ?assertEqual(error, rebar3_audit_hex:duration(Bad))
     || Bad <- [
            ~"7", ~"+5d", ~"-5d", ~"7D", ~"7 d", ~"1m", ~"d", ~"", ~"1.5d", 7
        ]
    ].

severity_test() ->
    ?assertEqual(0, rebar3_audit_hex:severity(~"none")),
    ?assertEqual(1, rebar3_audit_hex:severity(low)),
    ?assertEqual(2, rebar3_audit_hex:severity("medium")),
    ?assertEqual(3, rebar3_audit_hex:severity(~"HIGH")),
    ?assertEqual(4, rebar3_audit_hex:severity(~"critical")),
    ?assertEqual(5, rebar3_audit_hex:severity(null)),
    ?assertEqual(5, rebar3_audit_hex:severity(~"severe")),
    ?assertEqual(5, rebar3_audit_hex:severity(7)).

reasons_test() ->
    ?assertEqual({ok, all}, rebar3_audit_hex:reasons(all)),
    ?assertEqual({ok, all}, rebar3_audit_hex:reasons("all")),
    ?assertEqual({ok, all}, rebar3_audit_hex:reasons(~"all")),
    ?assertEqual(
        {ok, [~"security", ~"invalid"]},
        rebar3_audit_hex:reasons("security, invalid")
    ),
    ?assertEqual(
        {ok, [~"deprecated", ~"renamed", ~"other"]},
        rebar3_audit_hex:reasons([deprecated, "renamed", ~"other"])
    ),
    ?assertEqual(error, rebar3_audit_hex:reasons([])),
    ?assertEqual(error, rebar3_audit_hex:reasons("security,typo")),
    ?assertEqual(error, rebar3_audit_hex:reasons(7)).

policy_off_test() ->
    ?assertEqual(none, rebar3_audit_hex:policy([], [])),
    ?assertEqual(none, rebar3_audit_hex:policy([{cooldown, "0d"}], [])).

policy_config_test() ->
    Config = [
        {cooldown, "2w"},
        {advisory_severity, high},
        {retired, [security]},
        {ignore_advisories, ["GHSA-AAAA", ~"cve-1"]},
        {ignore_retirements, ["foo", "bar@1.0.0"]}
    ],
    ?assertEqual(
        {ok, #{
            cooldown => 14 * ?DAY,
            advisory_severity => 3,
            retired => [~"security"],
            ignore_advisories => [~"ghsa-aaaa", ~"cve-1"],
            ignore_retirements => [~"foo", ~"bar@1.0.0"]
        }},
        rebar3_audit_hex:policy([], Config)
    ).

policy_flag_wins_test() ->
    {ok, P} = rebar3_audit_hex:policy(
        [{cooldown, "1mo"}, {advisory_severity, "low"}, {retired, "all"}],
        [{cooldown, "7d"}, {advisory_severity, critical}]
    ),
    ?assertMatch(
        #{cooldown := 2592000, advisory_severity := 1, retired := all}, P
    ).

policy_bad_test() ->
    ?assertEqual(
        {error, {bad_policy, cooldown, "7"}},
        rebar3_audit_hex:policy([], [{cooldown, "7"}])
    ),
    ?assertEqual(
        {error, {bad_policy, advisory_severity, "severe"}},
        rebar3_audit_hex:policy([{advisory_severity, "severe"}], [])
    ),
    ?assertEqual(
        {error, {bad_policy, retired, [typo]}},
        rebar3_audit_hex:policy([], [{retired, [typo]}])
    ),
    ?assertEqual(
        {error, {bad_policy, ignore_advisories, "GHSA"}},
        rebar3_audit_hex:policy([], [
            {cooldown, "7d"}, {ignore_advisories, "GHSA"}
        ])
    ),
    ?assertEqual(
        {error, {bad_policy, ignore_retirements, [""]}},
        rebar3_audit_hex:policy([], [
            {cooldown, "7d"}, {ignore_retirements, [""]}
        ])
    ).

ignores_test() ->
    ?assertEqual(
        [~"GHSA-x", ~"CVE-1"],
        rebar3_audit_hex:ignores([{ignore_advisories, ["GHSA-x", ~"CVE-1", ""]}])
    ),
    ?assertEqual([], rebar3_audit_hex:ignores([{ignore_advisories, bad}])),
    ?assertEqual([], rebar3_audit_hex:ignores([])).

%% gun lists each vulnerability under its GHSA and EEF ids; they group by
%% CVE and the EEF one is primary.
groups_test() ->
    Groups = rebar3_audit_hex:groups(
        maps:get(~"security_advisories", fixture("gun-2.0.1.json"))
    ),
    ?assertEqual(
        [
            ~"GHSA-w4f7-4cxr-rv3c",
            ~"EEF-CVE-2026-43974",
            ~"EEF-CVE-2026-43973",
            ~"EEF-CVE-2026-43972"
        ],
        [Id || #{id := Id} <- Groups]
    ),
    [_, #{aliases := Aliases, severity := Sev, url := Url} | _] = Groups,
    ?assertEqual([~"CVE-2026-43974", ~"GHSA-2j82-37xg-f9wp"], Aliases),
    ?assertEqual(~"high", Sev),
    ?assertEqual(~"https://osv.dev/vulnerability/EEF-CVE-2026-43974", Url).

groups_highest_severity_test() ->
    Advs = [
        #{
            ~"id" => ~"GHSA-1",
            ~"aliases" => [~"CVE-1"],
            ~"cvss_rating" => ~"critical"
        },
        #{
            ~"id" => ~"EEF-CVE-1",
            ~"aliases" => [~"CVE-1"],
            ~"cvss_rating" => ~"low"
        },
        #{
            ~"id" => ~"GHSA-2",
            ~"aliases" => [],
            ~"cvss_rating" => null,
            ~"summary" => ~"s"
        },
        #{
            ~"id" => ~"GHSA-3",
            ~"aliases" => [],
            ~"cvss_rating" => ~"high",
            ~"withdrawn_at" => ~"2026-01-01T00:00:00Z"
        },
        not_an_advisory
    ],
    ?assertMatch(
        [
            #{
                id := ~"EEF-CVE-1",
                severity := ~"critical",
                aliases := [~"CVE-1", ~"GHSA-1"]
            },
            #{
                id := ~"GHSA-2",
                severity := ~"unknown",
                url := ~"https://osv.dev/vulnerability/GHSA-2"
            }
        ],
        rebar3_audit_hex:groups(Advs)
    ),
    ?assertEqual([], rebar3_audit_hex:groups(null)).

advisory_threshold_test() ->
    R = {ok, fixture("cowlib-2.13.0.json")},
    Locked = [{~"cowlib", ~"2.13.0", R}],
    Eval = fun(T) ->
        {Active, [], []} = rebar3_audit_hex:evaluate(
            Locked, none, policy(#{advisory_severity => T}), t0()
        ),
        length(Active)
    end,
    ?assertEqual(
        0,
        length(
            element(
                1, rebar3_audit_hex:evaluate(Locked, none, policy(#{}), t0())
            )
        )
    ),
    ?assertEqual(4, Eval(4 - 1)),
    ?assertEqual(0, Eval(4)),
    ?assert(Eval(1) > Eval(3)),
    ?assertEqual(Eval(0), Eval(1)).

unknown_severity_fails_test() ->
    R = (release(t0() - 100 * ?DAY))#{
        ~"security_advisories" => [#{~"id" => ~"X-1", ~"cvss_rating" => null}]
    },
    {Active, [], []} = rebar3_audit_hex:evaluate(
        [{~"p", ~"1.0.0", {ok, R}}],
        none,
        policy(#{advisory_severity => 4}),
        t0()
    ),
    ?assertMatch(
        [#{kind := advisory, detail := #{severity := ~"unknown"}}], Active
    ).

ignore_advisory_by_alias_test() ->
    R = {ok, fixture("gun-2.0.1.json")},
    P = policy(#{
        advisory_severity => 3,
        ignore_advisories => [~"ghsa-2j82-37xg-f9wp", ~"cve-2026-43973"]
    }),
    {Active, [], Ignored} = rebar3_audit_hex:evaluate(
        [{~"gun", ~"2.0.1", R}], none, P, t0()
    ),
    ?assertEqual([], Active),
    ?assertEqual(
        [~"EEF-CVE-2026-43974", ~"EEF-CVE-2026-43973"],
        [Id || #{detail := #{id := Id}} <- Ignored]
    ).

retired_test() ->
    R = {ok, fixture("cowlib-2.7.1.json")},
    Locked = [{~"cowlib", ~"2.7.1", R}],
    Run = fun(Over) ->
        rebar3_audit_hex:evaluate(Locked, none, policy(Over), t0())
    end,
    ?assertMatch(
        {
            [
                #{
                    kind := retired,
                    detail := #{
                        reason := ~"invalid",
                        message := <<"Published", _/binary>>
                    }
                }
            ],
            [],
            []
        },
        Run(#{retired => all})
    ),
    ?assertMatch({[_], [], []}, Run(#{retired => [~"invalid"]})),
    ?assertEqual({[], [], []}, Run(#{retired => [~"security"]})),
    ?assertMatch(
        {[], [], [_]},
        Run(#{retired => all, ignore_retirements => [~"cowlib"]})
    ),
    ?assertMatch(
        {[], [], [_]},
        Run(#{retired => all, ignore_retirements => [~"cowlib@2.7.1"]})
    ),
    ?assertMatch(
        {[_], [], []},
        Run(#{retired => all, ignore_retirements => [~"cowlib@2.7.2"]})
    ),
    ?assertEqual({[], [], []}, Run(#{})).

cooldown_test() ->
    Fresh = {ok, release(t0() - 2 * ?DAY)},
    Old = {ok, release(t0() - 8 * ?DAY)},
    Unknown = {ok, maps:remove(~"inserted_at", release(0))},
    P = policy(#{cooldown => 7 * ?DAY}),
    {[], Warnings, []} = rebar3_audit_hex:evaluate(
        [
            {~"a", ~"1.0.0", Fresh},
            {~"b", ~"1.0.0", Old},
            {~"c", ~"1.0.0", Unknown}
        ],
        none,
        P,
        t0()
    ),
    ?assertMatch(
        [
            #{
                kind := cooldown,
                package := ~"a",
                detail := #{
                    published := ~"2026-12-21T00:00:00Z",
                    eligible := ~"2026-12-28",
                    enforced := false
                }
            }
        ],
        Warnings
    ),
    ?assertEqual(
        {[], [], []},
        rebar3_audit_hex:evaluate(
            [{~"a", ~"1.0.0", Fresh}], none, policy(#{}), t0()
        )
    ).

cooldown_boundary_test() ->
    P = policy(#{cooldown => 7 * ?DAY}),
    Exact = {ok, release(t0() - 7 * ?DAY)},
    ?assertEqual(
        {[], [], []},
        rebar3_audit_hex:evaluate([{~"a", ~"1.0.0", Exact}], none, P, t0())
    ).

base_lock_same_version_test() ->
    Fresh = {ok, release(t0() - ?DAY)},
    P = policy(#{cooldown => 7 * ?DAY}),
    Base = [{~"a", ~"1.0.0", Fresh}],
    ?assertEqual(
        {[], [], []},
        rebar3_audit_hex:evaluate([{~"a", ~"1.0.0", Fresh}], Base, P, t0())
    ),
    ?assertMatch(
        {[#{kind := cooldown, detail := #{enforced := true}}], [], []},
        rebar3_audit_hex:evaluate(
            [{~"a", ~"1.1.0", Fresh}],
            [{~"a", ~"1.0.0", {ok, release(t0() - 90 * ?DAY)}}],
            P,
            t0()
        )
    ).

%% An advisory on the base-locked version lifts the cooldown for that
%% package and the direct dependencies of that version.
base_lock_advisory_bypass_test() ->
    Vulnerable = (release(t0() - 90 * ?DAY))#{
        ~"security_advisories" => [
            #{~"id" => ~"GHSA-1", ~"cvss_rating" => ~"low"}
        ],
        ~"requirements" => #{~"child" => #{~"requirement" => ~"~> 1.0"}}
    },
    Fresh = {ok, release(t0() - ?DAY)},
    Locked = [
        {~"parent", ~"2.0.0", Fresh},
        {~"child", ~"1.5.0", Fresh},
        {~"other", ~"3.0.0", Fresh}
    ],
    Base = [
        {~"parent", ~"1.0.0", {ok, Vulnerable}},
        {~"child", ~"1.4.0", {ok, release(t0() - 90 * ?DAY)}}
    ],
    {Active, [], []} = rebar3_audit_hex:evaluate(
        Locked, Base, policy(#{cooldown => 7 * ?DAY}), t0()
    ),
    ?assertEqual([~"other"], [P || #{package := P} <- Active]).

%% Retiring takes the same permission as publishing, so since Hex 2.5.2 a
%% retired lock does not lift the cooldown (CVE-2026-105668).
base_lock_retired_no_bypass_test() ->
    Retired = (release(t0() - 90 * ?DAY))#{
        ~"retirement" => #{~"reason" => ~"security", ~"message" => ~"x"}
    },
    {Active, [], []} = rebar3_audit_hex:evaluate(
        [{~"a", ~"2.0.0", {ok, release(t0() - ?DAY)}}],
        [{~"a", ~"1.0.0", {ok, Retired}}],
        policy(#{cooldown => 7 * ?DAY}),
        t0()
    ),
    ?assertMatch([#{kind := cooldown}], Active).

unaudited_test() ->
    {Active, [], []} = rebar3_audit_hex:evaluate(
        [
            {~"a", ~"1.0.0", {error, {http, 404}}},
            {~"b", ~"1.0.0", {error, timeout}}
        ],
        none,
        policy(#{retired => all}),
        t0()
    ),
    ?assertMatch(
        [
            #{
                kind := unaudited,
                package := ~"a",
                version := ~"1.0.0",
                detail :=
                    <<"the locked version is not in the hex.pm registry; ",
                        _/binary>>
            },
            #{
                kind := unaudited,
                package := ~"b",
                version := ~"1.0.0",
                detail := ~"hex.pm lookup failed: timeout"
            }
        ],
        Active
    ).

unaudited_private_test() ->
    Detail = fun(Reason) ->
        {[#{detail := D}], [], []} = rebar3_audit_hex:evaluate(
            [{~"a", ~"1.0.0", {error, Reason}}],
            none,
            policy(#{retired => all}),
            t0()
        ),
        D
    end,
    ?assertMatch(
        <<"no Hex API credentials for the private repo hexpm:acme; set ",
            "HEX_API_KEY", _/binary>>,
        Detail({repo, ~"hexpm:acme", no_credentials})
    ),
    ?assertMatch(
        <<"hexpm:acme refused the credentials (HTTP 403); ", _/binary>>,
        Detail({repo, ~"hexpm:acme", {http, 403}})
    ),
    ?assertEqual(
        ~"the locked version is not in the hexpm:acme registry",
        Detail({repo, ~"hexpm:acme", {http, 404}})
    ),
    ?assertMatch(
        <<"the Hex repo local has no api_url", _/binary>>,
        Detail({repo, ~"local", no_api_url})
    ),
    ?assertMatch(
        <<"refusing to send the credentials for local over plain HTTP",
            _/binary>>,
        Detail({repo, ~"local", insecure})
    ),
    ?assertEqual(
        ~"hexpm:acme lookup failed: timeout",
        Detail({repo, ~"hexpm:acme", timeout})
    ).

repo_test() ->
    #{
        public := Public,
        org := Org,
        org_repo_key := OrgRepoKey,
        self_hosted := Self,
        plain_http := Plain
    } = repos(),
    ?assertEqual(hexpm, rebar3_audit_hex:repo(Public, none, t0())),
    ?assertEqual(hexpm, rebar3_audit_hex:repo(not_a_map, none, t0())),
    ?assertEqual(
        #{
            name => ~"hexpm:acme",
            url => ~"https://hex.pm/api",
            org => ~"acme",
            key => ?KEY
        },
        rebar3_audit_hex:repo(Org, none, t0())
    ),
    ?assertMatch(
        #{name := ~"hexpm:acme", key := none},
        rebar3_audit_hex:repo(OrgRepoKey, none, t0())
    ),
    ?assertEqual(
        #{
            name => ~"local",
            url => ~"https://hex.example.com/api",
            org => none,
            key => none
        },
        rebar3_audit_hex:repo(Self, none, t0())
    ),
    ?assertMatch(
        #{name := ~"plain", url := ~"http://hex.example.com/api", key := ?KEY},
        rebar3_audit_hex:repo(Plain, none, t0())
    ).

repo_oauth_test() ->
    #{org_repo_key := OrgRepoKey, self_hosted := Self} = repos(),
    Valid = #{access_token => ~"tok", expires_at => t0() + 60},
    Expired = #{access_token => ~"tok", expires_at => t0() - 60},
    ?assertMatch(
        #{key := ~"Bearer tok"},
        rebar3_audit_hex:repo(OrgRepoKey, Valid, t0())
    ),
    ?assertMatch(
        #{key := none}, rebar3_audit_hex:repo(OrgRepoKey, Expired, t0())
    ),
    ?assertMatch(#{key := none}, rebar3_audit_hex:repo(Self, Valid, t0())),
    ?assertMatch(
        #{key := none},
        rebar3_audit_hex:repo(
            OrgRepoKey#{api_url => ~"https://hex.example.com/api"}, Valid, t0()
        )
    ).

request_test() ->
    #{org := Org, self_hosted := Self, plain_http := Plain} = repos(),
    Repo = fun(C) -> rebar3_audit_hex:repo(C, none, t0()) end,
    ?assertEqual(
        {ok, ~"https://hex.pm/api/packages/cowlib/releases/2.13.0", []},
        rebar3_audit_hex:request(~"cowlib", ~"2.13.0", hexpm)
    ),
    ?assertEqual(
        {ok, ~"https://hex.pm/api/repos/acme/packages/billing/releases/1.0.0", [
                {"authorization", binary_to_list(?KEY)}
            ]},
        rebar3_audit_hex:request(~"billing", ~"1.0.0", Repo(Org))
    ),
    ?assertEqual(
        {ok, ~"https://hex.example.com/api/packages/billing/releases/1.0.0",
            []},
        rebar3_audit_hex:request(~"billing", ~"1.0.0", Repo(Self))
    ),
    ?assertEqual(
        {error, {repo, ~"plain", insecure}},
        rebar3_audit_hex:request(~"billing", ~"1.0.0", Repo(Plain))
    ),
    ?assertEqual(
        {error, {repo, ~"local", no_api_url}},
        rebar3_audit_hex:request(
            ~"billing", ~"1.0.0", Repo(maps:remove(api_url, Self))
        )
    ).

%% A private package without credentials fails closed before any request,
%% and the key never reaches a finding.
run_private_test() ->
    #{org_repo_key := OrgRepoKey, plain_http := Plain} = repos(),
    Repos = #{
        ~"billing" => rebar3_audit_hex:repo(OrgRepoKey, none, t0()),
        ~"ledger" => rebar3_audit_hex:repo(Plain, none, t0())
    },
    {Active, [], []} = rebar3_audit_hex:run(
        [{~"billing", ~"1.0.0"}, {~"ledger", ~"2.0.0"}],
        none,
        policy(#{retired => all}),
        t0(),
        Repos
    ),
    ?assertMatch(
        [
            #{kind := unaudited, package := ~"billing"},
            #{kind := unaudited, package := ~"ledger"}
        ],
        Active
    ),
    Text = iolist_to_binary(io_lib:format("~tp", [Active])),
    ?assertEqual(nomatch, binary:match(Text, ?KEY)).

repos() ->
    {ok, [Repos]} = file:consult("test/fixtures/hex/repos.config"),
    Repos.

eligible_on_test() ->
    ?assertEqual(~"2026-12-30", rebar3_audit_hex:eligible_on(t0(), 7 * ?DAY)).

bin_test() ->
    ?assertEqual(~"a", rebar3_audit_hex:bin(~"a")),
    ?assertEqual(~"a", rebar3_audit_hex:bin(a)),
    ?assertEqual(~"å", rebar3_audit_hex:bin("å")),
    ?assertEqual(~"", rebar3_audit_hex:bin([foo])),
    ?assertEqual(~"", rebar3_audit_hex:bin({x})).

base_test() ->
    P = policy(#{cooldown => 7 * ?DAY}),
    Old = {ok, release(t0() - 30 * ?DAY)},
    Fresh = {ok, release(t0() - ?DAY)},
    ?assertEqual(
        none, rebar3_audit_hex:base([{~"a", ~"1.0.0", Fresh}], none, P, t0())
    ),
    ?assertEqual(
        [],
        rebar3_audit_hex:base(
            [{~"a", ~"1.0.0", Old}], [{~"a", ~"0.9.0"}], P, t0()
        )
    ),
    ?assertEqual(
        [],
        rebar3_audit_hex:base(
            [{~"a", ~"1.0.0", Fresh}], [{~"a", ~"0.9.0"}], policy(#{}), t0()
        )
    ),
    ?assertEqual(
        [{~"a", ~"0.9.0", fetch}, {~"b", ~"1.0.0", Old}],
        rebar3_audit_hex:base(
            [{~"a", ~"1.0.0", Fresh}, {~"b", ~"1.0.0", Old}],
            [{~"a", ~"0.9.0"}, {~"b", ~"1.0.0"}],
            P,
            t0()
        )
    ).
