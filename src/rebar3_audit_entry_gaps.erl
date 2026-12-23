-module(rebar3_audit_entry_gaps).

-moduledoc """
OTP advisories whose CVE has no entry in `rebar3_audit_entries`, rendered
as the body of a tracking issue.

`--reachability` never rules such an advisory out. Run by the scheduled
entry-gaps workflow through `scripts/entry_gaps.escript`; not used by the
plugin itself.
""".

-export([run/2]).
-ignore_xref([run/2]).

-ifdef(TEST).
-export([gaps/1, fixes/2, modules/1, body/1]).
-endif.

-define(OSV_URL, "https://api.osv.dev/v1/vulns/EEF-").
-define(MAX_BODY, 60000).

-type gap() :: #{
    cve := binary(),
    ghsa := binary(),
    url := binary(),
    summary := binary(),
    apps := [binary()],
    description := binary()
}.

-type row() :: #{
    cve := binary(),
    ghsa := binary(),
    url := binary(),
    summary := binary(),
    apps := [binary()],
    fixes := [binary()],
    modules := [binary()]
}.

-export_type([gap/0, row/0]).

%% Reads the advisories `gh api --paginate --slurp` wrote to `In`, writes the
%% issue body to `Out` and returns how many advisories lack an entry. Fix
%% commits come from the EEF CNA's OSV record of each CVE.
-spec run(file:filename_all(), file:filename_all()) -> non_neg_integer().
run(In, Out) ->
    {ok, Json} = file:read_file(In),
    {ok, _} = application:ensure_all_started([inets, ssl]),
    Rows = [
        row(Gap, osv(Cve))
     || #{cve := Cve} = Gap <- gaps(pages(json:decode(Json)))
    ],
    ok = file:write_file(Out, body(Rows)),
    length(Rows).

%% Published, not withdrawn, has a CVE, and the CVE has no entry. Newest
%% CVE first.
-spec gaps(dynamic()) -> [gap()].
gaps(Advisories) when is_list(Advisories) ->
    Gaps = [
        {cve_order(Cve), gap(A)}
     || #{
            ~"state" := ~"published",
            ~"cve_id" := Cve,
            ~"ghsa_id" := Ghsa,
            ~"html_url" := Url,
            ~"summary" := Summary
        } = A <- Advisories,
        is_binary(Cve),
        is_binary(Ghsa),
        is_binary(Url),
        is_binary(Summary),
        maps:get(~"withdrawn_at", A, null) =:= null,
        rebar3_audit_entries:lookup(Cve) =:= none
    ],
    [G || {_, G} <- lists:reverse(lists:sort(Gaps))].

%% Fix links: commits and pull requests the advisory text names, and the
%% OSV record's FIX references.
-spec fixes(binary(), dynamic()) -> [binary()].
fixes(Description, Osv) ->
    Named =
        case
            re:run(
                Description,
                "https://github\\.com/erlang/otp/(?:commit|pull)/[0-9a-f]+",
                [global, {capture, all, binary}]
            )
        of
            {match, Found} -> [U || [U] <- Found, is_binary(U)];
            nomatch -> []
        end,
    Refs =
        case Osv of
            #{~"references" := R} when is_list(R) -> R;
            _ -> []
        end,
    lists:usort(
        Named ++
            [
                U
             || #{~"type" := ~"FIX", ~"url" := U} <- Refs, is_binary(U)
            ]
    ).

%% The modules the CVE record names. They have been wrong, so the issue
%% shows them only as a lead.
-spec modules(dynamic()) -> [binary()].
modules(#{~"affected" := Affected}) when is_list(Affected) ->
    lists:usort([
        M
     || #{~"database_specific" := #{~"modules" := Ms}} <- Affected,
        is_list(Ms),
        M <- Ms,
        is_binary(M)
    ]);
modules(_) ->
    [].

-spec body([row()]) -> binary().
body([]) ->
    ~"Every published erlang/otp advisory has an entry.\n";
body(Rows) ->
    Head = [
        "erlang/otp advisories whose CVE has no entry in "
        "`src/rebar3_audit_entries.erl`. `--reachability` never rules these "
        "out; they are reported as not analysed, which is safe but noisy.\n\n"
        "Updated by the entry-gaps workflow. ",
        integer_to_binary(length(Rows)),
        " advisories.\n\n"
        "## Before adding an entry\n\n"
        "- Verify it against the fix commits. The module and file fields of "
        "the CVE record have been wrong: CVE-2025-48040 was filed under "
        "`ssh_sftp`, but its fix is in key exchange code that SSH clients run "
        "too (see f09ff56). The modules listed below are a lead, not a "
        "source.\n"
        "- Add an entry only when it covers every way in: client and server "
        "roles, OTP-internal callers (such as `release_handler` extracting "
        "with `erl_tar`, or `ssl_crl_cache` fetching with `httpc`), and "
        "config that starts a service without any code. If that cannot be "
        "established, leave the CVE without an entry.\n\n"
        "## Advisories\n\n"
    ],
    text(fit(Head, [row_text(R) || R <- Rows], ?MAX_BODY - iolist_size(Head))).

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

%% GitHub caps an issue body at 65536 characters.
-spec fit(iodata(), [iodata()], integer()) -> iodata().
fit(Acc, [], _Left) ->
    Acc;
fit(Acc, [Row | Rest], Left) ->
    case iolist_size(Row) of
        Size when Size =< Left -> fit([Acc, Row], Rest, Left - Size);
        _ -> [Acc, io_lib:format("\n~b more not shown.\n", [length(Rest) + 1])]
    end.

-spec pages(dynamic()) -> [dynamic()].
pages([Page | _] = Pages) when is_list(Page) -> lists:append(Pages);
pages(Advisories) when is_list(Advisories) -> Advisories.

-spec gap(dynamic()) -> gap().
gap(
    #{
        ~"cve_id" := Cve,
        ~"ghsa_id" := Ghsa,
        ~"html_url" := Url,
        ~"summary" := Summary
    } = A
) ->
    Vulns =
        case A of
            #{~"vulnerabilities" := V} when is_list(V) -> V;
            _ -> []
        end,
    Description =
        case A of
            #{~"description" := D} when is_binary(D) -> D;
            _ -> ~""
        end,
    #{
        cve => Cve,
        ghsa => Ghsa,
        url => Url,
        summary => Summary,
        apps => lists:usort([
            N
         || #{~"package" := #{~"ecosystem" := ~"otp", ~"name" := N}} <- Vulns,
            is_binary(N)
        ]),
        description => Description
    }.

-spec row(gap(), dynamic()) -> row().
row(#{description := Description} = Gap, Osv) ->
    (maps:remove(description, Gap))#{
        fixes => fixes(Description, Osv),
        modules => modules(Osv)
    }.

-spec row_text(row()) -> iodata().
row_text(#{
    cve := Cve,
    ghsa := Ghsa,
    url := Url,
    summary := Summary,
    apps := Apps,
    fixes := Fixes,
    modules := Modules
}) ->
    [
        "- **",
        Cve,
        "** [",
        Ghsa,
        "](",
        Url,
        ") ",
        case Apps of
            [] -> "";
            _ -> ["`", lists:join(", ", Apps), "`: "]
        end,
        plain(Summary),
        "\n  - Fix: ",
        case Fixes of
            [] ->
                [
                    "none listed; see the [CVE record]"
                    "(https://www.cve.org/CVERecord?id=",
                    Cve,
                    ")"
                ];
            _ ->
                lists:join(", ", [fix_link(F) || F <- Fixes])
        end,
        "\n",
        case Modules of
            [] ->
                "";
            _ ->
                [
                    "  - CVE record names: ",
                    lists:join(", ", [["`", M, "`"] || M <- Modules]),
                    " (unverified)\n"
                ]
        end
    ].

-spec fix_link(binary()) -> iodata().
fix_link(
    <<"https://github.com/erlang/otp/commit/", Sha:7/binary, _/binary>> = U
) ->
    ["[", Sha, "](", U, ")"];
fix_link(<<"https://github.com/erlang/otp/pull/", N/binary>> = U) ->
    ["[otp#", N, "](", U, ")"];
fix_link(U) ->
    U.

%% Advisory text is someone else's: keep it on one line, and break `@name`
%% and `#123` with a zero-width space so GitHub neither mentions a user nor
%% links an issue here.
-spec plain(binary()) -> iodata().
plain(Text) ->
    re:replace(
        re:replace(Text, "[\\r\\n]+", " ", [global, unicode]),
        "([@#])",
        ~"\\1\x{200B}",
        [global, unicode]
    ).

-spec cve_order(binary()) -> {integer(), integer()} | binary().
cve_order(Cve) ->
    case binary:split(Cve, ~"-", [global]) of
        [~"CVE", Year, Num] ->
            try
                {binary_to_integer(Year), binary_to_integer(Num)}
            catch
                error:badarg -> Cve
            end;
        _ ->
            Cve
    end.

-spec osv(binary()) -> dynamic().
osv(Cve) ->
    Url = binary_to_list(<<?OSV_URL, Cve/binary>>),
    HttpOpts = [{ssl, rebar3_audit_advisory:ssl_opts()}, {timeout, 30000}],
    case httpc:request(get, {Url, []}, HttpOpts, [{body_format, binary}]) of
        {ok, {{_, 200, _}, _, Body}} when is_binary(Body) -> json:decode(Body);
        _ -> #{}
    end.

-spec text(iodata()) -> binary().
text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Bin when is_binary(Bin) -> Bin
    end.
