-module(rebar3_audit_prv).

-export([init/1, do/1, format_error/1]).

-ifdef(TEST).
-export([
    banner/2,
    lock_enabled/2,
    json_extra/1,
    violations/1,
    sarif/1,
    policy_line/1,
    lock_entries/1,
    base_lock/1,
    policy_failures/1,
    config_ignores/1
]).
-endif.

-define(PROVIDER, audit).
-define(DEPS, [lock]).
-define(BASE_HINT,
    "Cooldown findings only warn without a base lock; in PR CI pass "
    "--base-lock with the lock of the base branch (git show "
    "origin/$GITHUB_BASE_REF:rebar.lock) to enforce it."
).

init(State) ->
    Provider = providers:create([
        {name, ?PROVIDER},
        {module, ?MODULE},
        {bare, true},
        {deps, ?DEPS},
        {example, "rebar3 audit"},
        {opts, [
            {ignore, $i, "ignore", string,
                "GHSA ID to ignore (repeat for multiple)"},
            {token, $t, "token", string,
                "GitHub token for API access (or set GITHUB_TOKEN)"},
            {format, $f, "format", {string, "human"},
                "Output format: human, json, openvex, sarif"},
            {level, $l, "level", {string, "low"},
                "Minimum severity to fail on: critical, high, medium, low"},
            {otp, undefined, "otp", {boolean, false},
                "Also audit the OTP applications the project runs on"},
            {otp_version, undefined, "otp-version", string,
                "Audit this OTP release (e.g. 29.1.3) instead of the "
                "installed one; implies --otp"},
            {reachability, $r, "reachability", {boolean, false},
                "Check whether vulnerable code is reachable from the "
                "compiled project; unreachable findings do not fail"},
            {provenance, undefined, "provenance", {boolean, false},
                "Verify the build provenance attestations of Hex "
                "dependencies; an attestation that does not verify fails"},
            {lock, undefined, "lock", boolean,
                "Fail when a locked version does not satisfy a requirement "
                "declared for it anywhere in the dependency tree"},
            {cooldown, undefined, "cooldown", string,
                "Flag locked Hex releases younger than this, e.g. 7d, 2w, "
                "1mo; warns, or fails with --base-lock"},
            {base_lock, undefined, "base-lock", string,
                "The lock before the change; its releases pass the cooldown "
                "and the rest fail it"},
            {advisory_severity, undefined, "advisory-severity", string,
                "Fail on Hex advisories at or above this severity: none, "
                "low, medium, high, critical"},
            {retired, undefined, "retired", string,
                "Fail on retired Hex releases: all, or reasons such as "
                "security,invalid"},
            {product, undefined, "product", string,
                "Package URL of the product in OpenVEX output"},
            {output, $o, "output", string,
                "Write json, openvex or sarif output to this file instead of "
                "stdout"}
        ]},
        {short_desc, "Audit dependencies for known vulnerabilities"},
        {desc,
            "Scans project dependencies against the GitHub Advisory Database\n"
            "for known security vulnerabilities in the Erlang/Hex ecosystem."}
    ]),
    {ok, rebar_state:add_provider(State, Provider)}.

do(State) ->
    {Args, _} = rebar_state:command_parsed_args(State),
    Token = resolve_token(Args),
    IgnoreIds = collect_ignores(Args) ++ config_ignores(State),
    Format = arg(format, Args, "human"),
    Level = parse_level(arg(level, Args, "low")),
    Deps = parse_lock(State),
    Reach =
        arg(reachability, Args, false) orelse
            Format =:= "openvex",
    maybe
        {ok, PolicyConf} ?= policy_config(Args, State),
        {ok, Otp} ?= otp(Args, State),
        OtpApps =
            case Otp of
                none -> [];
                {Apps, _Release} -> Apps
            end,
        {ok, Found} ?= fetch_failed(audit(Token, IgnoreIds, Deps, Otp)),
        {ok, Vulns} ?=
            case Reach of
                true -> compile_and_assess(Found, Deps, State);
                false -> {ok, Found}
            end,
        {ok, Pins} ?= pins(State),
        Prov =
            case arg(provenance, Args, false) orelse map_size(Pins) > 0 of
                true -> provenance(Deps, Pins, Token, State);
                false -> none
            end,
        Lock =
            case lock_enabled(Args, State) of
                true -> lock(Deps, State);
                false -> none
            end,
        Policy = hex_policy(PolicyConf, Deps, State),
        Failing = [
            V
         || #{severity := S} = V <- Vulns,
            severity_rank(S) >= Level,
            not is_unreachable(V)
        ],
        report(
            Vulns,
            length(Deps) + length(OtpApps),
            Format,
            Args,
            State,
            #{
                provenance => Prov,
                lock => Lock,
                policy => Policy,
                failing => Failing,
                deps => Deps
            }
        ),
        [] ?= invalid(Prov),
        [] ?= violations(Lock),
        [] ?= policy_failures(Policy),
        [] ?= Failing,
        {ok, State}
    else
        {error, Reason} ->
            {error, {?MODULE, Reason}};
        [#{status := invalid} | _] = Invalid ->
            {error, {?MODULE, {provenance_invalid, length(Invalid)}}};
        [#{requirement := _} | _] = Violations ->
            {error, {?MODULE, {lock_violations, length(Violations)}}};
        [#{kind := _} | _] = PolicyFailures ->
            {error, {?MODULE, {policy_failed, length(PolicyFailures)}}};
        Vulnerable when is_list(Vulnerable) ->
            {error, {?MODULE, {vulnerabilities_found, length(Vulnerable)}}}
    end.

policy_failures(none) -> [];
policy_failures({Active, _Warnings, _Ignored}) -> Active.

violations(none) -> [];
violations({Violations, _Unchecked}) -> Violations.

invalid(none) -> [];
invalid(Findings) -> [F || #{status := invalid} = F <- Findings].

fetch_failed({error, Reason}) -> {error, {fetch_failed, Reason}};
fetch_failed(Ok) -> Ok.

format_error({vulnerabilities_found, Count}) ->
    io_lib:format("Found ~b known ~s", [
        Count,
        case Count of
            1 -> "vulnerability";
            _ -> "vulnerabilities"
        end
    ]);
format_error({policy_failed, Count}) ->
    io_lib:format("~b ~s the Hex policy.", [
        Count,
        case Count of
            1 -> "finding fails";
            _ -> "findings fail"
        end
    ]);
format_error({bad_policy, Key, Value}) ->
    io_lib:format(
        "Bad ~ts in the rebar3_audit config or flags: ~tp. A cooldown is "
        "0 or a number followed by d, w or mo (7d, 2w, 1mo); a severity "
        "is none, low, medium, high or critical; retired is all or a list "
        "of security, invalid, deprecated, renamed, other; ignore lists "
        "are lists of strings.",
        [Key, Value]
    );
format_error({base_lock, File, Reason}) ->
    io_lib:format("Cannot read the base lock ~ts: ~tp", [File, Reason]);
format_error({lock_violations, Count}) ->
    io_lib:format(
        "~b locked ~s not satisfy what the dependency tree requires. rebar3 "
        "takes the shallowest declaration of a dependency and ignores deeper "
        "ones; declare a version that satisfies every requirement at the top "
        "level, or add an override if the mismatch is deliberate.",
        [
            Count,
            case Count of
                1 -> "version does";
                _ -> "versions do"
            end
        ]
    );
format_error({bad_pin, Entry}) ->
    io_lib:format(
        "Bad provenance pin in rebar.config: ~tp. Use {Package, \"Owner/Repo\"} or "
        "{Package, #{repository => \"Owner/Repo\", signer => "
        "\"Owner/Repo/.github/workflows/File.yml\"}}.",
        [Entry]
    );
format_error({provenance_invalid, Count}) ->
    io_lib:format(
        "~b ~s the provenance check: an attestation that does not verify, or "
        "a pinned package without a verified one. The tarball in rebar.lock "
        "may not be the one its repository built.",
        [
            Count,
            case Count of
                1 -> "dependency fails";
                _ -> "dependencies fail"
            end
        ]
    );
format_error({compile_failed, {Module, Reason}}) when is_atom(Module) ->
    io_lib:format(
        "--reachability needs a compiled project, and compiling failed: ~ts",
        [Module:format_error(Reason)]
    );
format_error({compile_failed, Reason}) ->
    io_lib:format(
        "--reachability needs a compiled project, and compiling failed: ~tp",
        [Reason]
    );
format_error({not_compiled, App}) ->
    io_lib:format(
        "--reachability reads compiled beams, but ~ts has none.",
        [App]
    );
format_error({fetch_failed, {rate_limited, false, _Seconds}}) ->
    "GitHub's rate limit was reached. Without a token GitHub allows 60 requests "
    "an hour per IP address, and CI runners share addresses. Set GITHUB_TOKEN "
    "or pass --token.";
format_error({fetch_failed, {rate_limited, true, Seconds}}) ->
    io_lib:format(
        "GitHub's rate limit was reached; it resets in ~b seconds.", [Seconds]
    );
format_error({bad_otp_version, Vsn}) ->
    io_lib:format(
        "--otp-version takes an OTP release such as 29.1.3, not ~ts.", [Vsn]
    );
format_error({unknown_otp_version, Vsn, none}) ->
    io_lib:format(
        "OTP ~ts is not in erlang/otp's otp_versions.table.", [Vsn]
    );
format_error({unknown_otp_version, Vsn, Newest}) ->
    io_lib:format(
        "OTP ~ts is not in erlang/otp's otp_versions.table. --otp-version "
        "needs the exact release you ship; the newest ~ts release is ~ts.",
        [Vsn, Vsn, Newest]
    );
format_error({otp_versions_unavailable, Reason}) ->
    io_lib:format(
        "--otp-version needs erlang/otp's otp_versions.table, and fetching "
        "it failed: ~tp",
        [Reason]
    );
format_error({fetch_failed, Reason}) ->
    io_lib:format("Failed to fetch advisories: ~p", [Reason]);
format_error(Reason) ->
    io_lib:format("~p", [Reason]).

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

%% `--otp-version` names a release that need not be installed, such as the
%% one a Docker image ships, and implies `--otp`.
otp(Args, State) ->
    case {arg(otp_version, Args), arg(otp, Args, false)} of
        {undefined, false} ->
            {ok, none};
        {undefined, true} ->
            {ok, {
                rebar3_audit_otp:installed(app_roots(State)),
                rebar3_audit_otp:release()
            }};
        {Requested, _} ->
            maybe
                {ok, Vsn} ?= rebar3_audit_otp_versions:normalise(Requested),
                rebar_api:info(
                    "Resolving OTP ~ts from erlang/otp's otp_versions.table...",
                    [Vsn]
                ),
                {ok, Release} ?= rebar3_audit_otp_versions:lookup(Vsn),
                {ok, {
                    rebar3_audit_otp:release_apps(app_roots(State), Release),
                    {stock, Vsn}
                }}
            end
    end.

audit(_Token, _IgnoreIds, [], none) ->
    rebar_api:info("No dependencies found in lock file.", []),
    {ok, []};
audit(Token, IgnoreIds, Deps, Otp) ->
    maybe
        {ok, HexVulns} ?= audit_hex(Token, IgnoreIds, Deps),
        {ok, OtpVulns} ?= audit_otp(Token, IgnoreIds, Otp),
        {ok, HexVulns ++ OtpVulns}
    end.

audit_hex(_Token, _IgnoreIds, []) ->
    {ok, []};
audit_hex(Token, IgnoreIds, Deps) ->
    rebar_api:info("Fetching advisories from GitHub Advisory Database...", []),
    maybe
        {ok, Advisories} ?= rebar3_audit_advisory:fetch(Token),
        {ok, rebar3_audit_match:check(Deps, Advisories, IgnoreIds)}
    end.

audit_otp(_Token, _IgnoreIds, none) ->
    {ok, []};
audit_otp(Token, IgnoreIds, {OtpApps, Release}) ->
    rebar_api:info("Fetching OTP advisories from erlang/otp...", []),
    maybe
        {ok, Advisories} ?= rebar3_audit_advisory:fetch_otp(Token),
        {Vulns, Notes} = rebar3_audit_otp:check(
            OtpApps, Advisories, IgnoreIds, Release
        ),
        [rebar_api:info("~ts", [N]) || N <- Notes],
        {ok, Vulns}
    end.

lock_enabled(Args, State) ->
    case arg(lock, Args) of
        undefined -> proplists:get_value(lock, config(State), false) =:= true;
        Flag -> Flag =:= true
    end.

config(State) ->
    case rebar_state:get(State, rebar3_audit, []) of
        Config when is_list(Config) -> Config;
        _ -> []
    end.

lock(Locked, State) ->
    Deps = [
        #{
            name => rebar_app_info:name(A),
            vsn => text(rebar_app_info:vsn(A)),
            dir => rebar_app_info:dir(A)
        }
     || A <- rebar_state:all_deps(State)
    ],
    Vsns = maps:merge(
        #{N => V || #{name := N, vsn := V} <- Deps},
        #{list_to_binary(L) => list_to_binary(V) || {L, _, V} <- Locked}
    ),
    Overrides = rebar_state:get(State, overrides, []),
    Declared = lists:append(
        [top_level(State)] ++
            [
                rebar3_audit_lock:override(
                    Overrides, Name, maps:get(Name, Vsns), Ds
                )
             || #{name := Name} = D <- Deps,
                {ok, Ds} <- [rebar3_audit_lock:declared(D)]
            ]
    ),
    rebar3_audit_lock:check(Vsns, Declared).

%% The project's own declarations: the root rebar.config and, in an
%% umbrella, each app's.
top_level(State) ->
    Root = rebar_dir:root_dir(State),
    Apps = [
        rebar3_audit_lock:from_config(
            rebar_app_info:name(A), text(rebar_app_info:vsn(A)), AppDeps
        )
     || A <- rebar_state:project_apps(State),
        Dir <- [rebar_app_info:dir(A)],
        filename:absname(Dir) =/= filename:absname(Root),
        {ok, Terms} <- [file:consult(filename:join(Dir, "rebar.config"))],
        AppDeps <- [proplists:get_value(deps, Terms, [])]
    ],
    lists:append([
        rebar3_audit_lock:from_config(
            ~"rebar.config", ~"", rebar_state:get(State, {deps, default}, [])
        )
        | Apps
    ]).

%% Pins in rebar.config turn the provenance check on by themselves, so a
%% forgotten --provenance cannot switch them off.
pins(State) ->
    rebar3_audit_provenance:parse_pins(
        proplists:get_value(provenance, config(State), [])
    ).

provenance(Deps, Pins, Token, State) ->
    Sums = outer_checksums(State),
    Locked = [list_to_binary(Pkg) || {_, Pkg, _} <- Deps],
    [
        rebar_api:warn(
            "Provenance is pinned for ~ts, which is not a Hex dependency.", [P]
        )
     || P <- lists:sort(maps:keys(Pins)), not lists:member(P, Locked)
    ],
    Unchecksummed = [
        #{
            package => list_to_binary(Pkg),
            version => list_to_binary(Vsn),
            status => invalid,
            repository => maps:get(
                repository, maps:get(list_to_binary(Pkg), Pins)
            ),
            repository_source => pinned,
            detail =>
                ~"required by the pin: rebar.lock has no outer checksum to verify"
        }
     || {Local, Pkg, Vsn} <- Deps,
        not is_map_key(Local, Sums),
        is_map_key(list_to_binary(Pkg), Pins)
    ],
    Checkable = [
        {Pkg, Vsn, maps:get(Local, Sums)}
     || {Local, Pkg, Vsn} <- Deps, is_map_key(Local, Sums)
    ],
    case length(Checkable) < length(Deps) of
        true ->
            rebar_api:warn(
                "rebar.lock has no outer checksum for some packages; "
                "run rebar3 upgrade to record them.",
                []
            );
        false ->
            ok
    end,
    rebar_api:info("Verifying provenance of ~b Hex dependencies...", [
        length(Checkable)
    ]),
    case rebar3_audit_provenance:trusted_root() of
        {ok, Root} ->
            rebar3_audit_provenance:check(Checkable, Pins, Token, Root) ++
                Unchecksummed;
        {error, Reason} ->
            rebar_api:abort("Cannot read the Sigstore trusted root: ~tp", [
                Reason
            ])
    end.

%% The outer checksum is the sha256 of the tarball, the digest an
%% attestation names.
outer_checksums(State) ->
    LockFile = filename:join(rebar_dir:root_dir(State), "rebar.lock"),
    case file:consult(LockFile) of
        {ok, [_, Hashes]} when is_list(Hashes) ->
            maps:from_list([
                {binary_to_list(Name), Sum}
             || {pkg_hash_ext, Sums} <- Hashes,
                is_list(Sums),
                {Name, Sum} <- Sums,
                is_binary(Name),
                is_binary(Sum)
            ]);
        _ ->
            #{}
    end.

%% Reachability reads beams, so compile first: stale beams would describe
%% code that no longer exists.
compile_and_assess(Vulns, Deps, State0) ->
    case rebar_core:do([{default, compile}], State0) of
        {ok, State} -> assess(Vulns, Deps, State);
        {error, Reason} -> {error, {compile_failed, Reason}}
    end.

assess(Vulns, Deps, State) ->
    Apps = rebar_state:project_apps(State) ++ rebar_state:all_deps(State),
    maybe
        {ok, Modules} ?= all_beams(Apps, #{}),
        assess(Vulns, Deps, State, Apps, Modules)
    end.

-spec all_beams([term()], #{binary() => [file:filename()]}) ->
    {ok, #{binary() => [file:filename()]}} | {error, {not_compiled, binary()}}.
all_beams([], Acc) ->
    {ok, Acc};
all_beams([App | Rest], Acc) ->
    Name = rebar_app_info:name(App),
    Ebin = rebar_app_info:ebin_dir(App),
    case [path(Ebin, F) || F <- filelib:wildcard("*.beam", Ebin)] of
        [] -> {error, {not_compiled, Name}};
        Beams -> all_beams(Rest, Acc#{Name => Beams})
    end.

-spec assess(
    [map()], term(), term(), term(), #{binary() => [file:filename()]}
) -> {ok, [map()]}.
assess(Vulns, Deps, State, Apps, Modules) ->
    Root = rebar_dir:root_dir(State),
    Config = [
        path(Root, F)
     || F <-
            filelib:wildcard("config/**/*.{config,src}", Root) ++
                filelib:wildcard("config/**/vm.args", Root) ++
                filelib:wildcard("*.config{,.src}", Root),
        not lists:prefix("rebar.config", F)
    ],
    Index = rebar3_audit_reach:index(
        lists:append(maps:values(Modules)), Config
    ),
    Started = sets:from_list(app_roots(State), [{version, 2}]),
    {ok, [
        V#{reachability => reachability(V, Deps, Apps, Modules, Started, Index)}
     || V <- Vulns
    ]}.

reachability(
    #{ecosystem := ~"otp", cve_id := Cve},
    _Deps,
    _Apps,
    _Modules,
    _Started,
    Index
) ->
    case rebar3_audit_entries:lookup(Cve) of
        {ok, Entries, Reason} -> judge(Entries, [], Reason, Index);
        none -> no_data()
    end;
reachability(#{package := Package}, Deps, Apps, Modules, Started, Index) ->
    Local = [
        list_to_binary(L)
     || {L, P, _} <- Deps, list_to_binary(P) =:= Package
    ],
    case [A || A <- Apps, lists:member(rebar_app_info:name(A), Local)] of
        [App] ->
            Name = rebar_app_info:name(App),
            Details = rebar_app_info:app_details(App),
            Mods = [
                rebar3_audit_reach:module_name(B)
             || B <- maps:get(Name, Modules)
            ],
            case
                proplists:is_defined(mod, Details) andalso
                    sets:is_element(binary_to_atom(Name), Started)
            of
                true ->
                    #{
                        verdict => no_data,
                        detail =>
                            <<Name/binary,
                                " is an application started at boot, so its "
                                "code runs without being called.">>
                    };
                false ->
                    judge(
                        [{module, M} || M <- Mods],
                        Mods,
                        <<"Only reachable through the modules of ", Name/binary,
                            ".">>,
                        Index
                    )
            end;
        _ ->
            no_data()
    end.

judge(Entries, Exclude, Reason, Index) ->
    case rebar3_audit_reach:verdict(Entries, Exclude, Index) of
        {called, Sites} ->
            #{verdict => reachable, detail => sites(Sites, Index)};
        {not_reachable, Count} ->
            #{
                verdict => not_reachable,
                detail => text(
                    io_lib:format(
                        "~ts No reference in ~b analysed modules or config.",
                        [Reason, Count]
                    )
                )
            };
        {unknown, Why} ->
            #{verdict => unknown, detail => Why}
    end.

no_data() ->
    #{
        verdict => no_data,
        detail =>
            ~"No entry-point data for this advisory, so it is not ruled out."
    }.

-spec sites([rebar3_audit_reach:called()], rebar3_audit_reach:index()) ->
    binary().
sites(Sites, Index) ->
    {Shown, Rest} = lists:split(min(3, length(Sites)), Sites),
    Parts = [site(S, Index) || S <- Shown],
    More =
        case Rest of
            [] -> [];
            _ -> [io_lib:format("~b more", [length(Rest)])]
        end,
    text(["Referenced from ", lists:join(", ", Parts ++ More), "."]).

-spec site(rebar3_audit_reach:called(), rebar3_audit_reach:index()) ->
    io_lib:chars().
site({File, config, What}, _Index) ->
    io_lib:format("~ts (~tp)", [relative(File), What]);
site({Mod, Line, What}, #{modules := Modules}) ->
    Where =
        case Modules of
            #{Mod := #{file := File}} -> relative(File);
            _ -> atom_to_list(Mod)
        end,
    io_lib:format("~ts:~b (~ts)", [Where, Line, what(What)]).

relative(File) ->
    {ok, Cwd} = file:get_cwd(),
    case string:prefix(File, Cwd ++ "/") of
        nomatch -> File;
        Rel -> Rel
    end.

what({M, F, '_'}) -> io_lib:format("~ts:~ts", [M, F]);
what({M, F, A}) -> io_lib:format("~ts:~ts/~b", [M, F, A]);
what(M) -> io_lib:format("~tp", [M]).

is_unreachable(#{reachability := #{verdict := not_reachable}}) -> true;
is_unreachable(_) -> false.

app_roots(State) ->
    Apps = rebar_state:project_apps(State) ++ rebar_state:all_deps(State),
    lists:usort(
        [
            Dep
         || App <- Apps,
            Details <- [rebar_app_info:app_details(App)],
            Key <- [applications, included_applications],
            Deps <- [proplists:get_value(Key, Details, [])],
            is_list(Deps),
            Dep <- Deps,
            is_atom(Dep)
        ]
    ).

resolve_token(Args) ->
    case arg(token, Args) of
        undefined ->
            case os:getenv("GITHUB_TOKEN") of
                false -> undefined;
                Token -> Token
            end;
        Token ->
            Token
    end.

collect_ignores(Args) ->
    [Id || {ignore, Id} <- Args].

config_ignores(State) ->
    [binary_to_list(I) || I <- rebar3_audit_hex:ignores(config(State))].

policy_config(Args, State) ->
    case rebar3_audit_hex:policy(Args, config(State)) of
        none ->
            {ok, none};
        {error, _} = Error ->
            Error;
        {ok, Policy} ->
            maybe
                {ok, Base} ?= base_lock(arg(base_lock, Args)),
                {ok, {Policy, Base}}
            end
    end.

hex_policy(none, _Deps, _State) ->
    none;
hex_policy({Policy, Base}, Deps, State) ->
    Locked = [{list_to_binary(P), list_to_binary(V)} || {_, P, V} <- Deps],
    rebar_api:info(
        "Checking ~b Hex dependencies against their registries...", [
            length(Locked)
        ]
    ),
    Now = erlang:system_time(second),
    rebar3_audit_hex:run(Locked, Base, Policy, Now, hex_repos(State, Now)).

%% rebar3 drops the repo when it writes rebar.lock, but keeps the config of
%% the repo each package resolved from in the package's source.
hex_repos(State, Now) ->
    Sources = [rebar_app_info:source(A) || A <- rebar_state:all_deps(State)],
    case [{N, C} || {pkg, N, _, _, _, C} <- Sources, is_binary(N)] of
        [] ->
            #{};
        Pkgs ->
            OAuth = oauth(State),
            #{N => rebar3_audit_hex:repo(C, OAuth, Now) || {N, C} <- Pkgs}
    end.

oauth(State) ->
    try rebar_hex_repos:auth_config(State) of
        #{~"$oauth" := Tokens} -> Tokens;
        _ -> none
    catch
        _:_ -> none
    end.

base_lock(undefined) ->
    {ok, none};
base_lock(File) ->
    case lock_entries(File) of
        {ok, Deps} ->
            {ok, [{list_to_binary(P), list_to_binary(V)} || {_, P, V} <- Deps]};
        {error, Reason} ->
            {error, {base_lock, File, Reason}}
    end.

parse_lock(State) ->
    LockFile = filename:join(rebar_dir:root_dir(State), "rebar.lock"),
    case lock_entries(LockFile) of
        {ok, Deps} ->
            Deps;
        {error, enoent} ->
            rebar_api:warn(
                "No rebar.lock file found. Run rebar3 lock first.", []
            ),
            [];
        {error, Reason} ->
            rebar_api:abort("Failed to read rebar.lock: ~p", [Reason]),
            []
    end.

-spec lock_entries(file:filename_all()) ->
    {ok, [{string(), string(), string()}]} | {error, term()}.
lock_entries(File) ->
    case file:consult(File) of
        {ok, [[]]} ->
            {ok, []};
        {ok, [{Vsn, Packages} | _]} when is_list(Vsn), is_list(Packages) ->
            {ok, [
                {binary_to_list(LocalName), pkg_name(Spec), pkg_version(Spec)}
             || {LocalName, Spec, _Level} <- Packages,
                is_binary(LocalName),
                is_hex(Spec)
            ]};
        {ok, _} ->
            {error, not_a_lock_file};
        {error, _} = Error ->
            Error
    end.

is_hex({pkg, _, _}) -> true;
is_hex({pkg, _, _, _}) -> true;
is_hex(_) -> false.

pkg_name({pkg, Name, _}) -> binary_to_list(Name);
pkg_name({pkg, Name, _, _}) -> binary_to_list(Name).

pkg_version({pkg, _, Vsn}) -> binary_to_list(Vsn);
pkg_version({pkg, _, Vsn, _}) -> binary_to_list(Vsn).

vuln_to_map(#{reachability := #{verdict := Verdict, detail := Detail}} = V) ->
    (vuln_to_map(maps:remove(reachability, V)))#{
        <<"reachability">> => #{
            <<"verdict">> => atom_to_binary(Verdict), <<"detail">> => Detail
        }
    };
vuln_to_map(#{
    ecosystem := Ecosystem,
    ghsa_id := GhsaId,
    cve_id := CveId,
    package := Package,
    current_version := CurrentVsn,
    severity := Severity,
    vulnerable_range := Range,
    patched_version := Patched,
    summary := Summary,
    url := Url
}) ->
    #{
        <<"ghsa_id">> => GhsaId,
        <<"cve_id">> => CveId,
        <<"ecosystem">> => Ecosystem,
        <<"package">> => Package,
        <<"current_version">> => CurrentVsn,
        <<"severity">> => Severity,
        <<"vulnerable_range">> => Range,
        <<"patched_version">> => Patched,
        <<"summary">> => Summary,
        <<"url">> => Url
    }.

report(Vulns, Scanned, "json", Args, _State, Extra) ->
    emit(
        json:encode(
            maps:merge(
                #{
                    <<"vulnerabilities">> => [vuln_to_map(V) || V <- Vulns],
                    <<"dependencies_scanned">> => Scanned
                },
                json_extra(Extra)
            )
        ),
        Args
    );
report(_Vulns, _Scanned, "sarif", Args, State, Extra) ->
    Root = rebar_dir:root_dir(State),
    LockFile = filename:join(Root, "rebar.lock"),
    Lines =
        case file:read_file(LockFile) of
            {ok, Text} -> rebar3_audit_sarif:lock_lines(Text);
            {error, _} -> #{}
        end,
    emit(
        rebar3_audit_sarif:encode(sarif(Extra), repo_path(LockFile), Lines),
        Args
    );
report(Vulns, Scanned, Format, Args, State, Extra) ->
    report(Vulns, Scanned, Format, Args, State),
    case Format =/= "openvex" of
        true ->
            [report_provenance(P) || #{provenance := P} <- [Extra], P =/= none],
            [report_lock(L) || #{lock := L} <- [Extra], L =/= none],
            [report_policy(P) || #{policy := P} <- [Extra], P =/= none],
            ok;
        false ->
            ok
    end.

%% Only what fails or warns goes into SARIF, so code scanning closes the
%% alerts of anything fixed, ignored or ruled out.
sarif(Extra) ->
    Failing = maps:get(failing, Extra, []),
    Deps = maps:get(deps, Extra, []),
    Pkgs = #{list_to_binary(P) => list_to_binary(L) || {L, P, _} <- Deps},
    Vulns = [
        {advisory, maps:get(P, Pkgs, P), V, #{
            id => Id,
            aliases => [C || C <- [Cve], is_binary(C)],
            summary => S,
            severity => Sev,
            url => Url
        }}
     || #{
            ghsa_id := Id,
            cve_id := Cve,
            package := P,
            current_version := V,
            summary := S,
            severity := Sev,
            url := Url
        } <- Failing
    ],
    Seen = [{P, Id} || {advisory, P, _, #{id := Id}} <- Vulns],
    Vulns ++
        [
            {provenance, P, V, D}
         || #{provenance := Prov} <- [Extra],
            is_list(Prov),
            #{status := invalid, package := P, version := V, detail := D} <-
                Prov
        ] ++
        [
            {lock, Dep, Locked, maps:with([by, by_vsn, requirement], Viol)}
         || #{lock := {Violations, _}} <- [Extra],
            #{dep := Dep, locked := Locked} = Viol <- Violations
        ] ++
        [
            {K, maps:get(P, Pkgs, P), V, D}
         || #{policy := {Active, Warnings, _}} <- [Extra],
            #{kind := K, package := P, version := V, detail := D} <-
                Active ++ Warnings,
            not seen(K, maps:get(P, Pkgs, P), D, Seen)
        ].

%% Hex lists a GitHub advisory under its own id or as an alias of the EEF
%% one; one alert per vulnerability is enough.
seen(advisory, P, #{id := Id, aliases := Aliases}, Seen) ->
    lists:any(fun(I) -> lists:member({P, I}, Seen) end, [Id | Aliases]);
seen(_, _, _, _) ->
    false.

%% The path of File relative to the root of the git work tree holding it,
%% which is what code scanning resolves result locations against.
repo_path(File) ->
    Abs = filename:absname(File),
    Rel =
        case git_root(filename:dirname(Abs)) of
            {ok, Top} ->
                case string:prefix(Abs, Top ++ "/") of
                    nomatch -> filename:basename(Abs);
                    R -> R
                end;
            error ->
                filename:basename(Abs)
        end,
    text(Rel).

git_root(Dir) ->
    case os:find_executable("git") of
        false ->
            error;
        Git ->
            Port = open_port({spawn_executable, Git}, [
                {args, ["rev-parse", "--show-toplevel"]},
                {cd, Dir},
                exit_status,
                stderr_to_stdout,
                binary
            ]),
            collect(Port, [])
    end.

collect(Port, Acc) ->
    receive
        {Port, {data, Data}} ->
            collect(Port, [Acc, Data]);
        {Port, {exit_status, 0}} ->
            case unicode:characters_to_list(Acc) of
                Out when is_list(Out) -> {ok, string:trim(Out)};
                _ -> error
            end;
        {Port, {exit_status, _}} ->
            error
    after 10000 ->
        port_close(Port),
        error
    end.

report_policy({[], Warnings, Ignored}) ->
    rebar_api:info("Hex policy: no failing findings. ✓", []),
    report_warnings(Warnings),
    report_ignored(Ignored);
report_policy({Active, Warnings, Ignored}) ->
    rebar_api:warn("Hex policy: ~b ~s.", [
        length(Active),
        case length(Active) of
            1 -> "finding fails";
            _ -> "findings fail"
        end
    ]),
    [rebar_api:warn("  ✗ ~ts", [policy_line(F)]) || F <- Active],
    report_warnings(Warnings),
    report_ignored(Ignored).

report_warnings([]) ->
    ok;
report_warnings(Warnings) ->
    [rebar_api:warn("  ! ~ts", [policy_line(F)]) || F <- Warnings],
    rebar_api:warn("  ~ts", [?BASE_HINT]),
    ok.

report_ignored(Ignored) ->
    [rebar_api:info("  Ignored: ~ts", [policy_line(F)]) || F <- Ignored],
    ok.

policy_line(#{kind := advisory, package := P, version := V, detail := D}) ->
    #{id := Id, severity := S, summary := Sum, url := Url} = D,
    io_lib:format("~ts ~ts: ~ts (~ts) ~ts ~ts", [P, V, Id, S, Sum, Url]);
policy_line(#{kind := retired, package := P, version := V, detail := D}) ->
    #{reason := R, message := M} = D,
    io_lib:format("~ts ~ts is retired (~ts): ~ts", [P, V, R, M]);
policy_line(#{kind := cooldown, package := P, version := V, detail := D}) ->
    #{published := Pub, eligible := E} = D,
    io_lib:format(
        "~ts ~ts was published ~ts, inside the cooldown; eligible ~ts",
        [P, V, Pub, E]
    );
policy_line(#{kind := unaudited, package := P, version := V, detail := D}) ->
    io_lib:format("~ts ~ts could not be audited: ~ts", [P, V, D]).

json_extra(Extra) ->
    maps:from_list(
        [{~"provenance", P} || #{provenance := P} <- [Extra], P =/= none] ++
            [
                {~"lock", #{
                    ~"violations" => V, ~"unchecked" => U
                }}
             || #{lock := {V, U}} <- [Extra]
            ] ++
            [
                {~"policy", #{
                    ~"findings" => A, ~"warnings" => W, ~"ignored" => I
                }}
             || #{policy := {A, W, I}} <- [Extra]
            ]
    ).

report_lock({[], Unchecked}) ->
    rebar_api:info(
        "Lock check: every locked version satisfies what the dependency tree "
        "requires. ✓",
        []
    ),
    report_unchecked(Unchecked);
report_lock({Violations, Unchecked}) ->
    rebar_api:warn(
        "Lock check: ~b locked ~s not satisfy what the dependency tree "
        "requires.",
        [
            length(Violations),
            case length(Violations) of
                1 -> "version does";
                _ -> "versions do"
            end
        ]
    ),
    [
        rebar_api:warn("  ✗ ~ts ~ts is locked, but ~ts~ts requires ~ts", [
            Dep, Locked, By, by_vsn(Vsn), Req
        ])
     || #{
            dep := Dep,
            locked := Locked,
            by := By,
            by_vsn := Vsn,
            requirement := Req
        } <- lists:sort(Violations)
    ],
    report_unchecked(Unchecked).

report_unchecked(Unchecked) ->
    [
        rebar_api:warn(
            "  ? cannot check ~ts~ts's requirement ~ts on ~ts ~ts: ~ts", [
                By, by_vsn(Vsn), Req, Dep, Locked, unchecked_reason(R)
            ]
        )
     || #{
            dep := Dep,
            locked := Locked,
            by := By,
            by_vsn := Vsn,
            requirement := Req,
            reason := R
        } <- Unchecked
    ],
    ok.

by_vsn(~"") -> "";
by_vsn(Vsn) -> [$\s | Vsn].

unchecked_reason(bad_requirement) -> "the requirement does not parse";
unchecked_reason(bad_version) -> "the locked version is not a semantic version".

report_provenance(Findings) ->
    Verified = [F || #{status := verified} = F <- Findings],
    rebar_api:info("Provenance: ~b of ~b Hex dependencies verified.", [
        length(Verified), length(Findings)
    ]),
    [
        rebar_api:info("  ✓ ~ts ~ts built in ~ts~ts by ~ts", [
            P, V, R, source_note(Source), D
        ])
     || #{
            package := P,
            version := V,
            repository := R,
            repository_source := Source,
            detail := D
        } <- Verified
    ],
    [
        rebar_api:warn("  ✗ ~ts ~ts does not verify: ~ts", [P, V, D])
     || #{status := invalid, package := P, version := V, detail := D} <-
            Findings
    ],
    [
        rebar_api:warn("  ? ~ts ~ts could not be checked: ~ts", [P, V, D])
     || #{status := unchecked, package := P, version := V, detail := D} <-
            Findings
    ],
    case [P || #{status := unattested, package := P} <- Findings] of
        [] ->
            ok;
        Unattested ->
            rebar_api:info("  No attestation: ~ts", [
                lists:join(", ", Unattested)
            ])
    end.

%% Hex records the repository of a Workload Identity publish; a package
%% link is whatever the maintainer typed.
source_note(package_link) -> " (named by the package's links)";
source_note(pinned) -> " (pinned)";
source_note(_) -> "".

report(Vulns, _Scanned, "openvex", Args, State) ->
    Product =
        case arg(product, Args) of
            undefined -> default_product(State);
            P -> list_to_binary(P)
        end,
    Doc = rebar3_audit_vex:document(
        Vulns, Product, erlang:system_time(millisecond)
    ),
    emit(json:encode(Doc), Args);
report(Vulns, Scanned, Format, _Args, _State) ->
    report(Vulns, Scanned, Format).

emit(Json, Args) ->
    case arg(output, Args) of
        undefined ->
            io:put_chars(Json),
            io:nl();
        File ->
            ok = file:write_file(File, [Json, $\n]),
            rebar_api:info("Wrote ~ts", [File])
    end.

default_product(State) ->
    case rebar_state:project_apps(State) of
        [App | _] ->
            iolist_to_binary([
                "pkg:hex/",
                rebar_app_info:name(App),
                "@",
                rebar_app_info:vsn(App)
            ]);
        [] ->
            ~"pkg:hex/unknown"
    end.

report([], Scanned, _Format) ->
    rebar_api:info("No vulnerabilities found in ~b dependencies. ✓", [Scanned]);
report(Vulns, Scanned, _Human) ->
    rebar_api:warn(
        "~n╔══════════════════════════════════════════════════════════╗", []
    ),
    rebar_api:warn("~ts", [banner(length(Vulns), Scanned)]),
    rebar_api:warn(
        "╚══════════════════════════════════════════════════════════╝~n", []
    ),
    lists:foreach(fun report_vuln/1, Vulns).

banner(Count, Scanned) ->
    Noun =
        case Count of
            1 -> "vulnerability";
            _ -> "vulnerabilities"
        end,
    Text = io_lib:format("  ~b ~s found in ~b dependencies", [
        Count, Noun, Scanned
    ]),
    unicode:characters_to_binary(["║", string:pad(Text, 58), "║"]).

report_reachability(#{reachability := #{verdict := Verdict, detail := Detail}}) ->
    rebar_api:warn("  │ Reachable:  ~ts. ~ts", [
        reachable_label(Verdict), Detail
    ]);
report_reachability(_) ->
    ok.

reachable_label(reachable) -> "yes";
reachable_label(not_reachable) -> "no, does not fail the audit";
reachable_label(unknown) -> "cannot rule out";
reachable_label(no_data) -> "not analysed".

report_vuln(
    #{
        ghsa_id := GhsaId,
        cve_id := CveId,
        package := Package,
        severity := Severity,
        vulnerable_range := Range,
        patched_version := Patched,
        summary := Summary,
        url := Url,
        current_version := CurrentVsn
    } = Vuln
) ->
    SevStr = severity_label(Severity),
    rebar_api:warn("  ~ts ~ts (~ts)", [SevStr, Package, CurrentVsn]),
    rebar_api:warn("  │ ~ts", [Summary]),
    rebar_api:warn("  │ Advisory:   ~ts~ts", [
        GhsaId,
        case CveId of
            null -> "";
            _ -> io_lib:format(" (~ts)", [CveId])
        end
    ]),
    rebar_api:warn("  │ Vulnerable: ~ts", [Range]),
    case Patched of
        null -> rebar_api:warn("  │ Fix:        No fix available", []);
        _ -> rebar_api:warn("  │ Fix:        Upgrade to ~ts", [Patched])
    end,
    rebar_api:warn("  │ URL:        ~ts", [Url]),
    report_reachability(Vuln),
    rebar_api:warn("  │", []).

parse_level("critical") ->
    4;
parse_level("high") ->
    3;
parse_level("medium") ->
    2;
parse_level("low") ->
    1;
parse_level(Other) ->
    rebar_api:warn("Unknown severity level ~p, defaulting to low", [Other]),
    1.

severity_rank(<<"critical">>) -> 4;
severity_rank(<<"high">>) -> 3;
severity_rank(<<"medium">>) -> 2;
severity_rank(<<"low">>) -> 1;
severity_rank(_) -> 0.

severity_label(<<"critical">>) -> "🔴 CRITICAL";
severity_label(<<"high">>) -> "🟠 HIGH    ";
severity_label(<<"medium">>) -> "🟡 MEDIUM  ";
severity_label(<<"low">>) -> "🟢 LOW     ";
severity_label(_) -> "⚪ UNKNOWN ".

-spec text(unicode:chardata()) -> binary().
text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Bin when is_binary(Bin) -> Bin
    end.

-spec path(file:filename(), file:filename()) -> file:filename().
path(Dir, Name) ->
    case filename:join(Dir, Name) of
        Path when is_list(Path) -> Path
    end.

%% rebar3 hands over parsed command-line options untyped.
-spec arg(atom(), [term()], term()) -> dynamic().
arg(Key, Args, Default) -> proplists:get_value(Key, Args, Default).

-spec arg(atom(), [term()]) -> dynamic().
arg(Key, Args) -> proplists:get_value(Key, Args).
