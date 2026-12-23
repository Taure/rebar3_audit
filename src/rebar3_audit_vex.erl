-module(rebar3_audit_vex).

-moduledoc """
OpenVEX v0.2.0 documents from audit findings.

A finding whose vulnerable code is not reachable becomes `not_affected` with
the justification `vulnerable_code_not_in_execute_path`. A finding that may
be reachable becomes `under_investigation`; everything else is `affected`.
""".

-export([document/3, statement/2, uuid_v7/1]).

-spec document([map()], binary(), integer()) -> map().
document(Vulns, Product, NowMs) ->
    #{
        ~"@context" => ~"https://openvex.dev/ns/v0.2.0",
        ~"@id" => <<"urn:uuid:", (uuid_v7(NowMs))/binary>>,
        ~"author" => ~"rebar3_audit",
        ~"tooling" => ~"rebar3_audit",
        ~"timestamp" => timestamp(NowMs),
        ~"version" => 1,
        ~"statements" => [statement(V, Product) || V <- Vulns]
    }.

-spec statement(map(), binary()) -> map().
statement(#{ghsa_id := Ghsa, cve_id := Cve} = Vuln, Product) ->
    Name =
        case Cve of
            null -> Ghsa;
            _ -> Cve
        end,
    maps:merge(
        #{
            ~"vulnerability" => #{~"name" => Name, ~"aliases" => [Ghsa]},
            ~"products" => [
                #{
                    ~"@id" => Product,
                    ~"subcomponents" => [#{~"@id" => purl(Vuln)}]
                }
            ]
        },
        status(Vuln)
    ).

-spec uuid_v7(integer()) -> binary().
uuid_v7(NowMs) ->
    <<A:12, B:62, _:6>> = crypto:strong_rand_bytes(10),
    <<P1:32, P2:16, P3:16, P4:16, P5:48>> =
        <<NowMs:48, 7:4, A:12, 2:2, B:62>>,
    iolist_to_binary(
        io_lib:format(
            "~8.16.0b-~4.16.0b-~4.16.0b-~4.16.0b-~12.16.0b",
            [P1, P2, P3, P4, P5]
        )
    ).

%%--------------------------------------------------------------------
%% Internal
%%--------------------------------------------------------------------

status(#{reachability := #{verdict := not_reachable, detail := Detail}}) ->
    #{
        ~"status" => ~"not_affected",
        ~"justification" => ~"vulnerable_code_not_in_execute_path",
        ~"impact_statement" => Detail
    };
status(#{reachability := #{verdict := unknown, detail := Detail}}) ->
    #{~"status" => ~"under_investigation", ~"status_notes" => Detail};
status(#{reachability := #{detail := Detail}} = Vuln) ->
    (affected(Vuln))#{~"status_notes" => Detail};
status(Vuln) ->
    affected(Vuln).

affected(#{patched_version := null}) ->
    #{~"status" => ~"affected", ~"action_statement" => ~"No fix available."};
affected(#{patched_version := Patched}) ->
    #{
        ~"status" => ~"affected",
        ~"action_statement" => <<"Upgrade to ", Patched/binary, ".">>
    }.

purl(#{ecosystem := Ecosystem, package := Package, current_version := Vsn}) ->
    <<"pkg:", Ecosystem/binary, "/", Package/binary, "@", Vsn/binary>>.

timestamp(NowMs) ->
    Opts = [{unit, millisecond}, {offset, "Z"}, {return, binary}],
    case calendar:system_time_to_rfc3339(NowMs, Opts) of
        Stamp when is_binary(Stamp) -> Stamp
    end.
