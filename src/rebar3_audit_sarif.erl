-module(rebar3_audit_sarif).

-moduledoc """
Renders the findings that fail an audit as SARIF 2.1.0, for GitHub code
scanning and other SARIF consumers.

The layout follows `mix hex.audit --format sarif` (Hex 2.6+): advisories
use their own id as the rule id, with a `security-severity` score per
severity level; retirements use the rules HEX0001 to HEX0005, one per
reason; each result points at the package's line in `rebar.lock`. Findings
that do not fail the audit (ignored, below `--level`, unreachable) are left
out, so code scanning closes their alerts. Lock, cooldown, provenance and
lookup failures, which Hex does not report in SARIF, use AUDIT0001 to
AUDIT0004. A cooldown finding is an `error` when a base lock enforces it
and a `warning` otherwise.
""".

-export([encode/3, lock_lines/1]).

-type finding() ::
    {advisory, binary(), binary(), #{
        id := binary(),
        aliases := [binary()],
        summary := binary(),
        severity := binary(),
        url := binary()
    }}
    | {retired, binary(), binary(), #{reason := binary(), message := binary()}}
    | {cooldown, binary(), binary(), #{
        published := binary(), eligible := binary(), enforced => boolean()
    }}
    | {lock, binary(), binary(), #{
        by := binary(), by_vsn := binary(), requirement := binary()
    }}
    | {provenance, binary(), binary(), binary()}
    | {unaudited, binary(), binary(), binary()}.

-export_type([finding/0]).

-define(SCHEMA, ~"https://json.schemastore.org/sarif-2.1.0.json").
-define(HELP, ~"https://github.com/Taure/rebar3_audit").

-doc """
Encodes `Findings`. `Lock` is the path of `rebar.lock` relative to the
repository root, `Lines` maps each locked package to its line there.
""".
-spec encode([finding()], binary(), #{binary() => {pos_integer(), binary()}}) ->
    iodata().
encode(Findings, Lock, Lines) ->
    Rules = lists:uniq(fun(#{~"id" := Id}) -> Id end, [rule(F) || F <- Findings]),
    Index = #{Id => I || {I, #{~"id" := Id}} <- lists:enumerate(0, Rules)},
    json:encode(#{
        ~"$schema" => ?SCHEMA,
        ~"version" => ~"2.1.0",
        ~"runs" => [
            #{
                ~"automationDetails" => #{
                    ~"id" => ~"rebar3-audit/",
                    ~"description" => #{~"text" => ~"rebar3 dependency audit"}
                },
                ~"tool" => #{
                    ~"driver" => #{
                        ~"name" => ~"rebar3 audit",
                        ~"informationUri" => ?HELP,
                        ~"version" => version(),
                        ~"rules" => Rules
                    }
                },
                ~"results" => [result(F, Index, Lock, Lines) || F <- Findings]
            }
        ]
    }).

-doc """
The line of each package entry in the text of a `rebar.lock`, keyed by
both its local name and its Hex package name.
""".
-spec lock_lines(binary()) -> #{binary() => {pos_integer(), binary()}}.
lock_lines(Text) ->
    Lines = lists:enumerate(1, binary:split(Text, ~"\n", [global])),
    Found = [
        {Name, {N, string:trim(Line)}}
     || {N, Line} <- Lines,
        {match, Names} <- [
            re:run(
                Line,
                ~"\\{<<\"([^\"]+)\">>,\\{(?:pkg,<<\"([^\"]+)\">>)?",
                [{capture, all_but_first, binary}]
            )
        ],
        Name <- Names,
        Name =/= ~""
    ],
    maps:from_list(lists:reverse(Found)).

rule(
    {advisory, _, _, #{
        id := Id, summary := Summary, severity := Severity, url := Url
    }}
) ->
    Props =
        case score(Severity) of
            none -> #{~"tags" => [~"security"]};
            Score -> #{~"tags" => [~"security"], ~"security-severity" => Score}
        end,
    #{
        ~"id" => Id,
        ~"name" => name(Id),
        ~"shortDescription" => #{~"text" => Summary},
        ~"fullDescription" => #{
            ~"text" => <<Summary/binary, " See ", Url/binary>>
        },
        ~"helpUri" => Url,
        ~"help" => #{
            ~"text" =>
                <<"Update the dependency to a version that is not affected by ",
                    Id/binary, ".">>
        },
        ~"defaultConfiguration" => #{~"level" => level(Severity)},
        ~"properties" => Props
    };
rule({retired, _, _, #{reason := Reason}}) ->
    {Id, Name, Short} = retired_rule(Reason),
    #{
        ~"id" => Id,
        ~"name" => Name,
        ~"shortDescription" => #{~"text" => Short},
        ~"fullDescription" => #{
            ~"text" =>
                ~"The locked version of this dependency has been retired by its maintainers and is no longer recommended for use."
        },
        ~"helpUri" => ?HELP,
        ~"help" => #{
            ~"text" =>
                ~"Update the dependency to a version that is not retired or switch to an alternative package."
        },
        ~"defaultConfiguration" => #{~"level" => retired_level(Reason)}
    };
rule({Kind, _, _, _}) ->
    {Id, Name, Short, Level, Help} = own_rule(Kind),
    #{
        ~"id" => Id,
        ~"name" => Name,
        ~"shortDescription" => #{~"text" => Short},
        ~"fullDescription" => #{~"text" => Short},
        ~"helpUri" => ?HELP,
        ~"help" => #{~"text" => Help},
        ~"defaultConfiguration" => #{~"level" => Level}
    }.

own_rule(lock) ->
    {
        ~"AUDIT0001",
        ~"LockRequirementViolation",
        ~"Locked version does not satisfy a requirement declared in the dependency tree",
        ~"error",
        ~"Declare a version that satisfies every requirement at the top level of rebar.config, or record a deliberate mismatch with an override."
    };
own_rule(cooldown) ->
    {
        ~"AUDIT0002",
        ~"ReleaseCooldown",
        ~"Locked Hex release is younger than the cooldown",
        ~"error",
        ~"Lock an older release, or wait until the release leaves the cooldown."
    };
own_rule(provenance) ->
    {
        ~"AUDIT0003",
        ~"ProvenanceInvalid",
        ~"Hex dependency fails its provenance check",
        ~"error",
        ~"The tarball in rebar.lock may not be the one its repository built. Check the attestation and the pin."
    };
own_rule(unaudited) ->
    {
        ~"AUDIT0004",
        ~"PackageNotAudited",
        ~"Locked Hex package could not be audited",
        ~"error",
        ~"The registry entry of the locked release could not be read, so it cannot be shown to be free of advisories and retirements."
    }.

retired_rule(~"invalid") ->
    {~"HEX0002", ~"RetiredPackageInvalid", ~"Hex package retired: invalid"};
retired_rule(~"security") ->
    {~"HEX0003", ~"RetiredPackageSecurity", ~"Hex package retired: security"};
retired_rule(~"deprecated") ->
    {
        ~"HEX0004",
        ~"RetiredPackageDeprecated",
        ~"Hex package retired: deprecated"
    };
retired_rule(~"renamed") ->
    {~"HEX0005", ~"RetiredPackageRenamed", ~"Hex package retired: renamed"};
retired_rule(_) ->
    {~"HEX0001", ~"RetiredPackage", ~"Retired Hex package"}.

%% A retirement for security reasons points at a real vulnerability; every
%% other reason is a maintenance warning.
retired_level(~"security") -> ~"error";
retired_level(_) -> ~"warning".

level(S) when S =:= ~"critical"; S =:= ~"high" -> ~"error";
level(~"medium") -> ~"warning";
level(S) when S =:= ~"low"; S =:= ~"none" -> ~"note";
level(_) -> ~"warning".

%% GitHub buckets security-severity as critical >= 9.0, high >= 7.0,
%% medium >= 4.0, low below. Hex maps each level to these scores.
score(~"critical") -> ~"9.5";
score(~"high") -> ~"8.0";
score(~"medium") -> ~"5.5";
score(~"low") -> ~"3.0";
score(~"none") -> ~"0.0";
score(_) -> none.

name(Id) ->
    iolist_to_binary([
        string:titlecase(string:lowercase(P))
     || P <- re:split(Id, ~"[-_.:/]", [{return, binary}, trim]),
        P =/= ~""
    ]).

result({Kind, Pkg, Vsn, Detail} = F, Index, Lock, Lines) ->
    #{~"id" := Rule} = rule(F),
    #{
        ~"ruleId" => Rule,
        ~"ruleIndex" => maps:get(Rule, Index),
        ~"level" => result_level(F),
        ~"message" => #{~"text" => message(Kind, Pkg, Vsn, Detail)},
        ~"locations" => [location(Pkg, Lock, Lines)],
        ~"partialFingerprints" => #{
            ~"rebar3Audit/v1" => iolist_to_binary([
                atom_to_binary(Kind), ":hexpm/", Pkg, fingerprint(F)
            ])
        }
    }.

result_level({advisory, _, _, #{severity := S}}) -> level(S);
result_level({retired, _, _, #{reason := R}}) -> retired_level(R);
result_level({cooldown, _, _, #{enforced := false}}) -> ~"warning";
result_level({Kind, _, _, _}) -> element(4, own_rule(Kind)).

fingerprint({advisory, _, _, #{id := Id}}) -> [":", Id];
fingerprint({lock, _, _, #{by := By}}) -> [":", By];
fingerprint(_) -> [].

message(advisory, Pkg, Vsn, #{
    id := Id, aliases := Aliases, summary := Summary, url := Url
}) ->
    Aka =
        case Aliases of
            [] -> [];
            _ -> [" (aka ", lists:join(", ", Aliases), ")"]
        end,
    text([
        "Dependency '",
        Pkg,
        "' '",
        Vsn,
        "' is affected by security advisory '",
        Id,
        Aka,
        "': '",
        Summary,
        "'. See '",
        Url,
        "'."
    ]);
message(retired, Pkg, Vsn, #{reason := Reason, message := Msg}) ->
    text([
        "Dependency '",
        Pkg,
        "' '",
        Vsn,
        "' is retired: '(",
        Reason,
        ") ",
        Msg,
        "'."
    ]);
message(cooldown, Pkg, Vsn, #{published := Published, eligible := Eligible}) ->
    text([
        "Dependency '",
        Pkg,
        "' '",
        Vsn,
        "' was published ",
        Published,
        ", inside the cooldown. It is eligible on ",
        Eligible,
        "."
    ]);
message(lock, Dep, Locked, #{by := By, by_vsn := ByVsn, requirement := Req}) ->
    text([
        "Dependency '",
        Dep,
        "' is locked at '",
        Locked,
        "', but '",
        By,
        " ",
        ByVsn,
        "' requires '",
        Req,
        "'."
    ]);
message(provenance, Pkg, Vsn, Detail) ->
    text([
        "Dependency '",
        Pkg,
        "' '",
        Vsn,
        "' fails its provenance check: ",
        Detail,
        "."
    ]);
message(unaudited, Pkg, Vsn, Detail) ->
    text([
        "Dependency '", Pkg, "' '", Vsn, "' could not be audited: ", Detail, "."
    ]).

location(Pkg, Lock, Lines) ->
    Artifact = #{~"uri" => Lock},
    Physical =
        case Lines of
            #{Pkg := {Line, Snippet}} ->
                #{
                    ~"artifactLocation" => Artifact,
                    ~"region" => #{
                        ~"startLine" => Line,
                        ~"endLine" => Line,
                        ~"snippet" => #{~"text" => Snippet}
                    }
                };
            _ ->
                #{~"artifactLocation" => Artifact}
        end,
    #{~"physicalLocation" => Physical}.

version() ->
    case application:get_key(rebar3_audit, vsn) of
        {ok, Vsn} -> rebar3_audit_hex:bin(Vsn);
        undefined -> ~"unknown"
    end.

-spec text(unicode:chardata()) -> binary().
text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Bin when is_binary(Bin) -> Bin;
        _ -> ~""
    end.
