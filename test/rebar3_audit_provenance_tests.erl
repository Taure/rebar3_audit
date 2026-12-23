-module(rebar3_audit_provenance_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("public_key/include/public_key.hrl").

-define(DIGEST,
    ~"8ca8f08a95f24d1640d8550008a0ed16e5ec87454663c3172338a74b36759140"
).

expected() ->
    #{digest => ?DIGEST, repository => ~"Taure/rebar3_audit"}.

bundle() ->
    {ok, Bin} = file:read_file(
        "test/fixtures/provenance/rebar3_audit-0.5.2.bundle.json"
    ),
    json:decode(Bin).

root() ->
    {ok, Root} = rebar3_audit_provenance:load_trusted_root(
        "priv/sigstore_trusted_root.json"
    ),
    Root.

verify(Bundle) ->
    rebar3_audit_provenance:verify(Bundle, expected(), root()).

valid_test() ->
    {ok, Result} = verify(bundle()),
    ?assertEqual(
        #{
            signer =>
                ~"https://github.com/Taure/erlang-ci/.github/workflows/hex-provenance.yml@refs/tags/v2.9.0",
            commit => ~"b5f4e7cedfb6c16cc9c44405609b3011bae491df",
            ref => ~"refs/heads/main",
            run =>
                ~"https://github.com/Taure/rebar3_audit/actions/runs/51273502713/attempts/1",
            integrated_time => 1798009970
        },
        Result
    ).

repository_case_test() ->
    Expected = (expected())#{repository := ~"taure/REBAR3_AUDIT"},
    ?assertMatch(
        {ok, _}, rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

digest_case_test() ->
    Expected = (expected())#{
        digest :=
            ~"8CA8F08A95F24D1640D8550008A0ED16E5EC87454663C3172338A74B36759140"
    },
    ?assertMatch(
        {ok, _}, rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

other_digest_test() ->
    Expected = (expected())#{digest := binary:copy(~"0", 64)},
    ?assertEqual(
        {error, subject_mismatch},
        rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

other_repository_test() ->
    Expected = (expected())#{repository := ~"Taure/rebar3_aud"},
    ?assertEqual(
        {error,
            {repository_mismatch, ~"https://github.com/Taure/rebar3_audit"}},
        rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

payload_tampered_test() ->
    Bundle = update_envelope(
        fun(#{~"payload" := P} = E) ->
            #{} = Statement = json:decode(base64:decode(P)),
            E#{
                ~"payload" := base64:encode(
                    iolist_to_binary(json:encode(Statement#{~"x" => 1}))
                )
            }
        end,
        bundle()
    ),
    ?assertEqual({error, entry_payload_mismatch}, verify(Bundle)).

signature_tampered_test() ->
    Bundle = update_envelope(
        fun(#{~"signatures" := [#{~"sig" := S}]} = E) ->
            E#{
                ~"signatures" := [
                    #{~"sig" => base64:encode(flip(base64:decode(S)))}
                ]
            }
        end,
        bundle()
    ),
    ?assertEqual({error, entry_signature_mismatch}, verify(Bundle)).

certificate_swapped_test() ->
    #{~"verificationMaterial" := VM} = Bundle = bundle(),
    #{
        ~"certificateAuthorities" := [
            _, #{~"certChain" := #{~"certificates" := [Intermediate | _]}}
        ]
    } = root(),
    Swapped = Bundle#{
        ~"verificationMaterial" := VM#{~"certificate" := Intermediate}
    },
    ?assertEqual({error, entry_signature_mismatch}, verify(Swapped)).

entry_timestamp_tampered_test() ->
    Bundle = update_entry(
        fun(#{~"integratedTime" := T} = E) ->
            E#{~"integratedTime" := integer_to_binary(binary_to_integer(T) + 1)}
        end,
        bundle()
    ),
    ?assertEqual({error, bad_entry_timestamp}, verify(Bundle)).

inclusion_proof_tampered_test() ->
    Bundle = update_proof(
        fun(#{~"hashes" := [H | Rest]} = P) ->
            P#{~"hashes" := [base64:encode(flip(base64:decode(H))) | Rest]}
        end,
        bundle()
    ),
    ?assertEqual({error, bad_inclusion_proof}, verify(Bundle)).

inclusion_index_tampered_test() ->
    Bundle = update_proof(
        fun(#{~"logIndex" := I} = P) ->
            P#{~"logIndex" := integer_to_binary(binary_to_integer(I) + 1)}
        end,
        bundle()
    ),
    ?assertEqual({error, bad_inclusion_proof}, verify(Bundle)).

checkpoint_signature_tampered_test() ->
    Bundle = update_proof(
        fun(#{~"checkpoint" := #{~"envelope" := Note}} = P) ->
            [Text, Sig] = binary:split(Note, ~"\n\n"),
            [Dash, Name, B64] = binary:split(Sig, [~" ", ~"\n"], [
                global, trim_all
            ]),
            Bad = base64:encode(flip(base64:decode(B64))),
            P#{
                ~"checkpoint" := #{
                    ~"envelope" =>
                        <<Text/binary, "\n\n", Dash/binary, " ", Name/binary,
                            " ", Bad/binary, "\n">>
                }
            }
        end,
        bundle()
    ),
    ?assertEqual({error, bad_checkpoint_signature}, verify(Bundle)).

checkpoint_root_mismatch_test() ->
    Bundle = update_proof(
        fun(#{~"checkpoint" := #{~"envelope" := Note}} = P) ->
            [Origin, Size, _Root | Rest] = binary:split(Note, ~"\n", [global]),
            Other = base64:encode(binary:copy(<<0>>, 32)),
            P#{
                ~"checkpoint" := #{
                    ~"envelope" => iolist_to_binary(
                        lists:join(~"\n", [Origin, Size, Other | Rest])
                    )
                }
            }
        end,
        bundle()
    ),
    ?assertEqual({error, checkpoint_mismatch}, verify(Bundle)).

unknown_log_test() ->
    #{~"tlogs" := Logs} = Root = root(),
    Stripped = Root#{
        ~"tlogs" := [
            L
         || #{~"baseUrl" := U} = L <- Logs, U =/= ~"https://rekor.sigstore.dev"
        ]
    },
    ?assertEqual(
        {error, unknown_transparency_log},
        rebar3_audit_provenance:verify(bundle(), expected(), Stripped)
    ).

other_log_key_test() ->
    #{~"tlogs" := Logs} = Root = root(),
    #'ECPrivateKey'{publicKey = Point, parameters = Params} = public_key:generate_key(
        {namedCurve, secp256r1}
    ),
    {_, Other, _} = public_key:pem_entry_encode('SubjectPublicKeyInfo', {
        #'ECPoint'{point = Point}, Params
    }),
    Swapped = Root#{
        ~"tlogs" := [
            case L of
                #{
                    ~"baseUrl" := ~"https://rekor.sigstore.dev",
                    ~"publicKey" := K
                } ->
                    L#{~"publicKey" := K#{~"rawBytes" := base64:encode(Other)}};
                _ ->
                    L
            end
         || L <- Logs
        ]
    },
    ?assertEqual(
        {error, bad_entry_timestamp},
        rebar3_audit_provenance:verify(bundle(), expected(), Swapped)
    ).

untrusted_ca_test() ->
    Root = (root())#{~"certificateAuthorities" := []},
    ?assertEqual(
        {error, untrusted_certificate},
        rebar3_audit_provenance:verify(bundle(), expected(), Root)
    ).

not_a_bundle_test() ->
    ?assertEqual({error, unsupported_bundle}, verify(#{~"mediaType" => ~"x"})).

judge_none_test() ->
    ?assertEqual(
        unattested, rebar3_audit_provenance:judge([], expected(), root())
    ).

judge_valid_test() ->
    ?assertMatch(
        {verified, #{commit := _}},
        rebar3_audit_provenance:judge([bundle()], expected(), root())
    ).

judge_any_valid_test() ->
    Bad = #{~"mediaType" => ~"x"},
    ?assertMatch(
        {verified, _},
        rebar3_audit_provenance:judge([Bad, bundle()], expected(), root())
    ).

judge_invalid_test() ->
    Other = (expected())#{repository := ~"evil/rebar3_audit"},
    ?assertMatch(
        {invalid, {repository_mismatch, _}},
        rebar3_audit_provenance:judge([bundle()], Other, root())
    ).

published_from_test() ->
    Release = #{~"oidc_claims" => #{~"repository" => ~"Taure/rebar3_audit"}},
    ?assertEqual(
        {ok, ~"Taure/rebar3_audit"},
        rebar3_audit_provenance:published_from(Release)
    ),
    ?assertEqual(
        none, rebar3_audit_provenance:published_from(#{~"oidc_claims" => null})
    ).

github_repo_test() ->
    Repo = fun(Links) ->
        rebar3_audit_provenance:github_repo(#{~"meta" => #{~"links" => Links}})
    end,
    ?assertEqual(
        {ok, ~"beam-telemetry/telemetry"},
        Repo(#{~"GitHub" => ~"https://github.com/beam-telemetry/telemetry"})
    ),
    ?assertEqual(
        {ok, ~"a/b"}, Repo(#{~"Source" => ~"https://github.com/a/b.git"})
    ),
    ?assertEqual(
        {ok, ~"a/b.c"}, Repo(#{~"Source" => ~"https://www.github.com/a/b.c/"})
    ),
    ?assertEqual(
        {ok, ~"a/b"}, Repo(#{~"Source" => ~"https://github.com/a/b/tree/main"})
    ),
    ?assertEqual(none, Repo(#{~"Docs" => ~"https://hexdocs.pm/b"})),
    ?assertEqual(none, Repo(#{~"Evil" => ~"https://github.com.evil.io/a/b"})),
    ?assertEqual(none, rebar3_audit_provenance:github_repo(#{~"meta" => #{}})).

judge_malformed_test() ->
    Malformed = update_envelope(fun(E) -> E#{~"payload" := null} end, bundle()),
    BadCert = update_cert(~"!!!", bundle()),
    ?assertMatch(
        {invalid, {malformed_bundle, _}},
        rebar3_audit_provenance:judge([Malformed], expected(), root())
    ),
    ?assertMatch(
        {invalid, {malformed_bundle, _}},
        rebar3_audit_provenance:judge([BadCert], expected(), root())
    ),
    ?assertMatch(
        {verified, _},
        rebar3_audit_provenance:judge([BadCert, bundle()], expected(), root())
    ).

judge_unsupported_test() ->
    #{~"verificationMaterial" := VM} = Bundle = bundle(),
    #{~"tlogEntries" := [Entry]} = VM,
    TwoEntries = Bundle#{
        ~"verificationMaterial" := VM#{~"tlogEntries" := [Entry, Entry]}
    },
    ?assertEqual(
        {unsupported, unsupported_bundle},
        rebar3_audit_provenance:judge([TwoEntries, 42], expected(), root())
    ).

judge_invalid_beats_unsupported_test() ->
    Other = (expected())#{digest := binary:copy(~"0", 64)},
    ?assertEqual(
        {invalid, subject_mismatch},
        rebar3_audit_provenance:judge(
            [#{~"mediaType" => ~"x"}, bundle()], Other, root()
        )
    ).

payload_type_test() ->
    Bundle = update_envelope(
        fun(E) -> E#{~"payloadType" := ~"text/plain"} end, bundle()
    ),
    ?assertEqual({error, unsupported_bundle}, verify(Bundle)).

negative_index_test() ->
    Bundle = update_proof(fun(P) -> P#{~"logIndex" := ~"-1"} end, bundle()),
    ?assertEqual({error, bad_inclusion_proof}, verify(Bundle)).

dot_repo_test() ->
    Repo = fun(Url) ->
        rebar3_audit_provenance:github_repo(#{
            ~"meta" => #{~"links" => #{~"S" => Url}}
        })
    end,
    ?assertEqual(none, Repo(~"https://github.com/../..")),
    ?assertEqual(none, Repo(~"https://github.com/a/.hidden")),
    ?assertEqual({ok, ~"a/b.c"}, Repo(~"https://github.com/a/b.c")).

update_cert(B64, #{~"verificationMaterial" := VM} = B) ->
    B#{~"verificationMaterial" := VM#{~"certificate" := #{~"rawBytes" => B64}}}.

-define(SIGNER, ~"Taure/erlang-ci/.github/workflows/hex-provenance.yml").

signer_pinned_test() ->
    Expected = (expected())#{signer => ?SIGNER},
    ?assertMatch(
        {ok, _}, rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

signer_case_test() ->
    Expected = (expected())#{
        signer => ~"taure/ERLANG-CI/.github/workflows/hex-provenance.yml"
    },
    ?assertMatch(
        {ok, _}, rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

signer_other_test() ->
    Expected = (expected())#{
        signer => ~"Taure/erlang-ci/.github/workflows/release.yml"
    },
    ?assertMatch(
        {error, {signer_mismatch, _}},
        rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

signer_prefix_test() ->
    Expected = (expected())#{
        signer => ~"Taure/erlang-ci/.github/workflows/hex-provenance.y"
    },
    ?assertMatch(
        {error, {signer_mismatch, _}},
        rebar3_audit_provenance:verify(bundle(), Expected, root())
    ).

parse_pins_test() ->
    ?assertEqual(
        {ok, #{
            ~"cowboy" => #{repository => ~"ninenines/cowboy"},
            ~"kura" => #{repository => ~"Taure/kura", signer => ?SIGNER}
        }},
        rebar3_audit_provenance:parse_pins([
            {cowboy, "ninenines/cowboy"},
            {~"kura", #{
                repository => ~"Taure/kura",
                signer => "Taure/erlang-ci/.github/workflows/hex-provenance.yml"
            }}
        ])
    ),
    ?assertEqual({ok, #{}}, rebar3_audit_provenance:parse_pins([])).

bad_pins_test() ->
    Bad = fun(Pins) -> rebar3_audit_provenance:parse_pins(Pins) end,
    ?assertEqual(
        {error, {bad_pin, {cowboy, "cowboy"}}}, Bad([{cowboy, "cowboy"}])
    ),
    ?assertEqual({error, {bad_pin, {cowboy, "../x"}}}, Bad([{cowboy, "../x"}])),
    ?assertMatch(
        {error, {bad_pin, _}},
        Bad([{cowboy, #{repository => "a/b", signer => "a/b/release.yml"}}])
    ),
    ?assertMatch({error, {bad_pin, _}}, Bad([{cowboy, #{signer => ?SIGNER}}])),
    ?assertEqual({error, {bad_pin, cowboy}}, Bad([cowboy])),
    ?assertEqual({error, {bad_pin, #{}}}, Bad(#{})).

pinned_test() ->
    F = #{status => verified, detail => ~"x"},
    ?assertEqual(F, rebar3_audit_provenance:pinned(F)),
    [
        ?assertEqual(
            #{status => invalid, detail => ~"required by the pin: why"},
            rebar3_audit_provenance:pinned(#{status => S, detail => ~"why"})
        )
     || S <- [unattested, unchecked, invalid]
    ].

update_envelope(Fun, #{~"dsseEnvelope" := E} = B) ->
    B#{~"dsseEnvelope" := Fun(E)}.

update_entry(
    Fun, #{~"verificationMaterial" := #{~"tlogEntries" := [E]} = VM} = B
) ->
    B#{~"verificationMaterial" := VM#{~"tlogEntries" := [Fun(E)]}}.

update_proof(Fun, Bundle) ->
    update_entry(
        fun(#{~"inclusionProof" := P} = E) ->
            E#{~"inclusionProof" := Fun(P)}
        end,
        Bundle
    ).

flip(<<B, Rest/binary>>) ->
    <<(B bxor 1), Rest/binary>>.
