-module(rebar3_audit_entry_gaps_tests).

-include_lib("eunit/include/eunit.hrl").

advisory(Cve) ->
    #{
        ~"state" => ~"published",
        ~"cve_id" => Cve,
        ~"ghsa_id" => <<"GHSA-", Cve/binary>>,
        ~"html_url" =>
            <<"https://github.com/erlang/otp/security/advisories/GHSA-",
                Cve/binary>>,
        ~"summary" => ~"Summary",
        ~"withdrawn_at" => null,
        ~"description" => ~"",
        ~"vulnerabilities" => [
            #{~"package" => #{~"ecosystem" => ~"", ~"name" => ~"OTP"}},
            #{~"package" => #{~"ecosystem" => ~"otp", ~"name" => ~"ssl"}},
            #{~"package" => #{~"ecosystem" => ~"otp", ~"name" => ~"ssl"}},
            #{~"package" => #{~"ecosystem" => ~"otp", ~"name" => ~"crypto"}}
        ]
    }.

covered_cve_is_not_a_gap_test() ->
    ?assertEqual(
        [], rebar3_audit_entry_gaps:gaps([advisory(~"CVE-2025-32433")])
    ).

uncovered_cve_is_a_gap_test() ->
    [Gap] = rebar3_audit_entry_gaps:gaps([advisory(~"CVE-2025-48040")]),
    ?assertMatch(
        #{
            cve := ~"CVE-2025-48040",
            ghsa := ~"GHSA-CVE-2025-48040",
            apps := [~"crypto", ~"ssl"]
        },
        Gap
    ).

skips_withdrawn_unpublished_and_cveless_test() ->
    A = advisory(~"CVE-2099-1"),
    ?assertEqual(
        [],
        rebar3_audit_entry_gaps:gaps([
            A#{~"withdrawn_at" => ~"2026-01-01T00:00:00Z"},
            A#{~"state" => ~"draft"},
            A#{~"cve_id" => null}
        ])
    ).

newest_cve_first_test() ->
    Gaps = rebar3_audit_entry_gaps:gaps([
        advisory(~"CVE-2026-9999"),
        advisory(~"CVE-2026-100000"),
        advisory(~"CVE-2025-200000")
    ]),
    ?assertEqual(
        [~"CVE-2026-100000", ~"CVE-2026-9999", ~"CVE-2025-200000"],
        [C || #{cve := C} <- Gaps]
    ).

fixes_test() ->
    Description =
        ~"Fixed in https://github.com/erlang/otp/pull/10162 and https://github.com/erlang/otp/commit/abc1234def.",
    Osv = #{
        ~"references" => [
            #{
                ~"type" => ~"FIX",
                ~"url" => ~"https://github.com/erlang/otp/commit/548f129"
            },
            #{
                ~"type" => ~"WEB",
                ~"url" => ~"https://github.com/erlang/otp/commit/07b8f44"
            },
            #{
                ~"type" => ~"FIX",
                ~"url" => ~"https://github.com/erlang/otp/pull/10162"
            }
        ]
    },
    ?assertEqual(
        [
            ~"https://github.com/erlang/otp/commit/548f129",
            ~"https://github.com/erlang/otp/commit/abc1234def",
            ~"https://github.com/erlang/otp/pull/10162"
        ],
        rebar3_audit_entry_gaps:fixes(Description, Osv)
    ).

fixes_without_osv_test() ->
    ?assertEqual([], rebar3_audit_entry_gaps:fixes(~"No links.", #{})).

modules_test() ->
    Osv = #{
        ~"affected" => [
            #{~"database_specific" => #{~"modules" => [~"ssh_sftp", ~"ssh"]}},
            #{~"database_specific" => #{~"modules" => [~"ssh"]}},
            #{}
        ]
    },
    ?assertEqual([~"ssh", ~"ssh_sftp"], rebar3_audit_entry_gaps:modules(Osv)),
    ?assertEqual([], rebar3_audit_entry_gaps:modules(#{})).

row() ->
    #{
        cve => ~"CVE-2025-48040",
        ghsa => ~"GHSA-h7rg-6rjg-4cph",
        url =>
            ~"https://github.com/erlang/otp/security/advisories/GHSA-h7rg-6rjg-4cph",
        summary => ~"SSH kex\r\nflood @someone fixes #12",
        apps => [~"ssh"],
        fixes => [
            ~"https://github.com/erlang/otp/commit/548f1295d86d0803da884db8685cc16d461d0d5a",
            ~"https://github.com/erlang/otp/pull/10162"
        ],
        modules => [~"ssh_sftp"]
    }.

body_test() ->
    Body = rebar3_audit_entry_gaps:body([row()]),
    [
        ?assertNotEqual(nomatch, binary:match(Body, Part))
     || Part <- [
            ~"1 advisories",
            ~"Verify it against the fix commits",
            ~"every way in: client and server roles",
            ~"OTP-internal callers",
            ~"config that starts a service",
            ~"**CVE-2025-48040** [GHSA-h7rg-6rjg-4cph](",
            ~"`ssh`: SSH kex flood",
            ~"[548f129](https://github.com/erlang/otp/commit/548f1295",
            ~"[otp#10162](https://github.com/erlang/otp/pull/10162)",
            ~"`ssh_sftp` (unverified)"
        ]
    ].

body_cannot_mention_or_link_test() ->
    Body = rebar3_audit_entry_gaps:body([row()]),
    ?assertEqual(nomatch, binary:match(Body, ~"@someone")),
    ?assertEqual(nomatch, binary:match(Body, ~"#12")),
    ?assertNotEqual(nomatch, binary:match(Body, ~"@\x{200B}someone")).

body_without_fixes_points_at_cve_record_test() ->
    Body = rebar3_audit_entry_gaps:body([(row())#{fixes := [], modules := []}]),
    ?assertNotEqual(
        nomatch,
        binary:match(Body, ~"https://www.cve.org/CVERecord?id=CVE-2025-48040")
    ),
    ?assertEqual(nomatch, binary:match(Body, ~"unverified")).

body_fits_an_issue_test() ->
    Rows = [
        (row())#{summary := binary:copy(~"x", 2000)}
     || _ <- lists:seq(1, 100)
    ],
    Body = rebar3_audit_entry_gaps:body(Rows),
    ?assert(byte_size(Body) =< 65536),
    ?assertNotEqual(nomatch, binary:match(Body, ~"more not shown")).

empty_body_test() ->
    ?assertMatch(<<"Every", _/binary>>, rebar3_audit_entry_gaps:body([])).

run_test() ->
    Dir = filename:join(["_build", "test", "entry_gaps"]),
    In = filename:join(Dir, "advisories.json"),
    Out = filename:join(Dir, "body.md"),
    ok = filelib:ensure_dir(In),
    ok = file:write_file(In, json:encode([[advisory(~"CVE-2025-32433")], []])),
    ?assertEqual(0, rebar3_audit_entry_gaps:run(In, Out)),
    ?assertMatch({ok, <<"Every", _/binary>>}, file:read_file(Out)).
