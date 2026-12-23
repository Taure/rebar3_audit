-module(rebar3_audit_entries_tests).

-include_lib("eunit/include/eunit.hrl").

ssh_rce_is_daemon_only_test() ->
    ?assertMatch(
        {ok, [{call, ssh, daemon, '_'}], _},
        rebar3_audit_entries:lookup(~"CVE-2025-32433")
    ).

kex_flood_is_never_ruled_out_test() ->
    ?assertEqual(none, rebar3_audit_entries:lookup(~"CVE-2025-48040")).

zip_server_extraction_counts_test() ->
    {ok, Entries, _} = rebar3_audit_entries:lookup(~"CVE-2025-4748"),
    ?assert(lists:member({call, zip, zip_get, '_'}, Entries)),
    ?assert(lists:member({call, zip, openzip_get, '_'}, Entries)).

xmerl_internal_callers_count_test() ->
    {ok, Entries, _} = rebar3_audit_entries:lookup(~"CVE-2026-119443"),
    [
        ?assert(lists:member({module, M}, Entries))
     || M <- [xmerl_xsd, xmerl_eventp, xmerl_simple, xmerl_xlate]
    ].

diameter_sctp_counts_test() ->
    {ok, Entries, _} = rebar3_audit_entries:lookup(~"CVE-2026-49759"),
    ?assert(lists:member({module, diameter_sctp}, Entries)).

sftpd_includes_daemon_test() ->
    {ok, Entries, _} = rebar3_audit_entries:lookup(~"CVE-2026-53422"),
    ?assert(lists:member({call, ssh, daemon, '_'}, Entries)),
    ?assert(lists:member({module, ssh_sftpd}, Entries)).

unknown_cve_test() ->
    ?assertEqual(none, rebar3_audit_entries:lookup(~"CVE-1999-0001")).

null_cve_test() ->
    ?assertEqual(none, rebar3_audit_entries:lookup(null)).

every_curated_cve_is_well_formed_test() ->
    Cves = [
        ~"CVE-2025-32433",
        ~"CVE-2025-4748",
        ~"CVE-2026-96596",
        ~"CVE-2026-116382",
        ~"CVE-2026-55951",
        ~"CVE-2026-48858",
        ~"CVE-2026-21620",
        ~"CVE-2026-70409",
        ~"CVE-2026-119443",
        ~"CVE-2026-49759"
    ],
    [
        begin
            {ok, Entries, Reason} = rebar3_audit_entries:lookup(Cve),
            ?assert(is_binary(Reason)),
            ?assertNotEqual([], Entries),
            [?assert(valid(E)) || E <- Entries]
        end
     || Cve <- Cves
    ].

valid({call, M, F, A}) ->
    is_atom(M) andalso is_atom(F) andalso (A =:= '_' orelse is_integer(A));
valid({module, M}) ->
    is_atom(M);
valid({config, App, Key}) ->
    is_atom(App) andalso is_atom(Key);
valid(_) ->
    false.
