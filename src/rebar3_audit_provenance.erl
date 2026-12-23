-module(rebar3_audit_provenance).

-moduledoc """
Verifies a Sigstore bundle that attests a Hex package tarball.

The bundle is the one GitHub stores for an artifact attestation: a DSSE
envelope holding an in-toto statement, signed with a short-lived Fulcio
certificate and logged in Rekor. `verify/3` checks, against a Sigstore
trusted root:

- the Rekor signed entry timestamp, the inclusion proof and its checkpoint
- that the log entry is for this envelope, signature and certificate
- the certificate chain to a Fulcio root, at the time Rekor logged the entry
- the DSSE signature with the certificate's key
- that the statement is SLSA provenance for the expected sha256
- that GitHub Actions issued the certificate for the expected repository

Certificate transparency (SCT) proofs in the certificate are not checked.
""".

-include_lib("public_key/include/public_key.hrl").

-export([verify/3, load_trusted_root/1]).

-define(BUNDLE_V03, ~"application/vnd.dev.sigstore.bundle.v0.3+json").
-define(STATEMENT, ~"https://in-toto.io/Statement/v1").
-define(SLSA, ~"https://slsa.dev/provenance/v1").
-define(GITHUB_ISSUER, ~"https://token.actions.githubusercontent.com").
-define(OID_ISSUER, {1, 3, 6, 1, 4, 1, 57264, 1, 8}).
-define(OID_SIGNER, {1, 3, 6, 1, 4, 1, 57264, 1, 9}).
-define(OID_SOURCE_REPO, {1, 3, 6, 1, 4, 1, 57264, 1, 12}).
-define(OID_SOURCE_DIGEST, {1, 3, 6, 1, 4, 1, 57264, 1, 13}).
-define(OID_SOURCE_REF, {1, 3, 6, 1, 4, 1, 57264, 1, 14}).
-define(OID_RUN, {1, 3, 6, 1, 4, 1, 57264, 1, 21}).

-type expected() :: #{digest := binary(), repository := binary()}.
-type result() :: #{
    signer := binary(),
    commit := binary(),
    ref := binary(),
    run := binary(),
    integrated_time := integer()
}.
-export_type([expected/0, result/0]).

-doc "Reads a Sigstore trusted root JSON file.".
-spec load_trusted_root(file:filename_all()) -> {ok, map()} | {error, term()}.
load_trusted_root(File) ->
    case file:read_file(File) of
        {ok, Bin} ->
            case json:decode(Bin) of
                #{~"tlogs" := _, ~"certificateAuthorities" := _} = Root ->
                    {ok, Root};
                _ ->
                    {error, not_a_trusted_root}
            end;
        {error, _} = Error ->
            Error
    end.

-doc """
Verifies `Bundle`, a decoded Sigstore bundle, for the tarball sha256 and the
`Owner/Repo` in `Expected`.
""".
-spec verify(map(), expected(), map()) -> {ok, result()} | {error, term()}.
verify(
    #{
        ~"mediaType" := ?BUNDLE_V03,
        ~"verificationMaterial" := #{
            ~"certificate" := #{~"rawBytes" := CertB64},
            ~"tlogEntries" := [Entry]
        },
        ~"dsseEnvelope" := #{
            ~"payload" := PayloadB64,
            ~"payloadType" := PayloadType,
            ~"signatures" := [#{~"sig" := SigB64}]
        }
    },
    Expected,
    Root
) ->
    CertDer = base64:decode(CertB64),
    Payload = base64:decode(PayloadB64),
    Sig = base64:decode(SigB64),
    maybe
        {ok, Time} ?= tlog(Entry, Root),
        ok ?= body(Entry, Payload, Sig, CertDer),
        {ok, Cert} ?= chain(CertDer, Time, Root),
        ok ?= dsse(PayloadType, Payload, Sig, Cert),
        ok ?= statement(Payload, Expected),
        identity(Cert, Expected, Time)
    end;
verify(_, _, _) ->
    {error, unsupported_bundle}.

%% Rekor

tlog(
    #{
        ~"logIndex" := LogIndex,
        ~"logId" := #{~"keyId" := KeyIdB64},
        ~"kindVersion" := #{~"kind" := ~"dsse"},
        ~"integratedTime" := TimeBin,
        ~"inclusionPromise" := #{~"signedEntryTimestamp" := SetB64},
        ~"inclusionProof" := Proof,
        ~"canonicalizedBody" := BodyB64
    },
    Root
) ->
    KeyId = base64:decode(KeyIdB64),
    Time = binary_to_integer(TimeBin),
    maybe
        {ok, Key} ?= log_key(KeyId, Time, Root),
        ok ?= entry_timestamp(BodyB64, Time, KeyId, LogIndex, SetB64, Key),
        ok ?= inclusion(base64:decode(BodyB64), Proof, KeyId, Key),
        {ok, Time}
    end;
tlog(_, _) ->
    {error, unsupported_tlog_entry}.

log_key(KeyId, Time, #{~"tlogs" := Logs}) ->
    case
        [
            Key
         || #{~"logId" := #{~"keyId" := Id}, ~"publicKey" := Key} <- Logs,
            base64:decode(Id) =:= KeyId,
            valid_for(Key, Time)
        ]
    of
        [#{~"rawBytes" := Raw} | _] -> {ok, spki(base64:decode(Raw))};
        [] -> {error, unknown_transparency_log}
    end.

entry_timestamp(BodyB64, Time, KeyId, LogIndex, SetB64, Key) ->
    Signed = iolist_to_binary([
        ~"{\"body\":\"",
        BodyB64,
        ~"\",\"integratedTime\":",
        integer_to_binary(Time),
        ~",\"logID\":\"",
        binary:encode_hex(KeyId, lowercase),
        ~"\",\"logIndex\":",
        LogIndex,
        ~"}"
    ]),
    check(
        public_key:verify(Signed, sha256, base64:decode(SetB64), Key),
        bad_entry_timestamp
    ).

inclusion(
    Body,
    #{
        ~"logIndex" := IndexBin,
        ~"treeSize" := SizeBin,
        ~"rootHash" := RootB64,
        ~"hashes" := Hashes,
        ~"checkpoint" := #{~"envelope" := Checkpoint}
    },
    KeyId,
    Key
) ->
    Index = binary_to_integer(IndexBin),
    Size = binary_to_integer(SizeBin),
    RootHash = base64:decode(RootB64),
    Leaf = crypto:hash(sha256, <<0, Body/binary>>),
    Path = [base64:decode(H) || H <- Hashes],
    maybe
        ok ?= check(Index < Size, bad_inclusion_proof),
        ok ?=
            check(
                merkle_root(Index, Size - 1, Leaf, Path) =:= {ok, RootHash},
                bad_inclusion_proof
            ),
        checkpoint(Checkpoint, SizeBin, RootB64, KeyId, Key)
    end;
inclusion(_, _, _, _) ->
    {error, missing_inclusion_proof}.

%% RFC 9162 section 2.1.3.2.
merkle_root(_Fn, Sn, Hash, []) when Sn =:= 0 ->
    {ok, Hash};
merkle_root(_Fn, _Sn, _Hash, []) ->
    error;
merkle_root(_Fn, 0, _Hash, [_ | _]) ->
    error;
merkle_root(Fn, Sn, Hash, [P | Rest]) when Fn band 1 =:= 1; Fn =:= Sn ->
    {Fn1, Sn1} = right_edge(Fn, Sn),
    merkle_root(Fn1 bsr 1, Sn1 bsr 1, node(P, Hash), Rest);
merkle_root(Fn, Sn, Hash, [P | Rest]) ->
    merkle_root(Fn bsr 1, Sn bsr 1, node(Hash, P), Rest).

right_edge(Fn, Sn) when Fn band 1 =:= 1; Fn =:= 0 -> {Fn, Sn};
right_edge(Fn, Sn) -> right_edge(Fn bsr 1, Sn bsr 1).

node(Left, Right) ->
    crypto:hash(sha256, <<1, Left/binary, Right/binary>>).

%% A signed note: the body, a blank line, then one "— name sig" line per
%% signer, where sig is a 4-byte key hint followed by the signature.
checkpoint(Note, Size, RootB64, KeyId, Key) ->
    case binary:split(Note, ~"\n\n") of
        [Text, Sigs] ->
            Body = <<Text/binary, "\n">>,
            maybe
                [_Origin, Size, RootB64 | _] ?=
                    binary:split(Text, ~"\n", [global]),
                ok ?=
                    note_signed(
                        Body,
                        binary:split(Sigs, ~"\n", [global, trim_all]),
                        KeyId,
                        Key
                    )
            else
                [_ | _] -> {error, checkpoint_mismatch};
                Error -> Error
            end;
        _ ->
            {error, bad_checkpoint}
    end.

note_signed(Body, Lines, <<Hint:4/binary, _/binary>>, Key) ->
    Valid = [
        ok
     || Line <- Lines,
        [_, B64] <- [binary:split(Line, ~" ", [global, trim_all]) -- [~"—"]],
        <<H:4/binary, Sig/binary>> <- [base64:decode(B64)],
        H =:= Hint,
        public_key:verify(Body, sha256, Sig, Key)
    ],
    check(Valid =/= [], bad_checkpoint_signature).

%% The log entry must be for this payload, signature and certificate.
body(#{~"canonicalizedBody" := BodyB64}, Payload, Sig, CertDer) ->
    case json:decode(base64:decode(BodyB64)) of
        #{
            ~"kind" := ~"dsse",
            ~"spec" := #{
                ~"payloadHash" := #{
                    ~"algorithm" := ~"sha256", ~"value" := PayloadHash
                },
                ~"signatures" := Signatures
            }
        } when is_list(Signatures) ->
            maybe
                ok ?=
                    check(
                        PayloadHash =:= hex(crypto:hash(sha256, Payload)),
                        entry_payload_mismatch
                    ),
                check(
                    lists:any(
                        fun(S) -> entry_signature(S, Sig, CertDer) end,
                        Signatures
                    ),
                    entry_signature_mismatch
                )
            end;
        _ ->
            {error, unsupported_tlog_body}
    end.

entry_signature(
    #{~"signature" := SigB64, ~"verifier" := VerifierB64}, Sig, CertDer
) ->
    base64:decode(SigB64) =:= Sig andalso
        [
            Der
         || {'Certificate', Der, _} <- public_key:pem_decode(
                base64:decode(VerifierB64)
            )
        ] =:=
            [CertDer];
entry_signature(_, _, _) ->
    false.

%% Fulcio

chain(CertDer, Time, #{~"certificateAuthorities" := Cas}) ->
    Cert = public_key:pkix_decode_cert(CertDer, otp),
    maybe
        ok ?= check(within(Cert, Time), certificate_not_valid_at_log_time),
        ok ?=
            check(
                lists:any(fun(Ca) -> issued_by(CertDer, Time, Ca) end, Cas),
                untrusted_certificate
            ),
        {ok, Cert}
    end.

issued_by(CertDer, Time, #{~"certChain" := #{~"certificates" := Certs}} = Ca) ->
    case valid_for(Ca, Time) of
        true ->
            [Anchor | Intermediates] = lists:reverse([
                base64:decode(R)
             || #{~"rawBytes" := R} <- Certs
            ]),
            Trusted = [
                public_key:pkix_decode_cert(D, otp)
             || D <- Intermediates
            ],
            Path = Intermediates ++ [CertDer],
            Options = [
                {verify_fun, {fun verify_at_log_time/3, {Time, Trusted}}}
            ],
            case public_key:pkix_path_validation(Anchor, Path, Options) of
                {ok, _} -> true;
                {error, _} -> false
            end;
        false ->
            false
    end.

%% A Fulcio certificate lives ten minutes, so validity is checked at the time
%% Rekor logged the entry, not now. Fulcio's intermediate pairs keyCertSign
%% with a codeSigning extended key usage, which OTP rejects; that is accepted
%% for the trusted root's own intermediates only, never for the leaf.
verify_at_log_time(Cert, {bad_cert, cert_expired}, {Time, _} = State) ->
    case within(Cert, Time) of
        true -> {valid, State};
        false -> {fail, cert_expired}
    end;
verify_at_log_time(
    Cert, {bad_cert, {key_usage_mismatch, _}} = Reason, {_, Trusted} = State
) ->
    case lists:member(Cert, Trusted) of
        true -> {valid, State};
        false -> {fail, Reason}
    end;
verify_at_log_time(_, {bad_cert, _} = Reason, _) ->
    {fail, Reason};
verify_at_log_time(_, {extension, _}, State) ->
    {unknown, State};
verify_at_log_time(_, _, State) ->
    {valid, State}.

within(
    #'OTPCertificate'{
        tbsCertificate = #'OTPTBSCertificate'{validity = Validity}
    },
    Time
) ->
    #'Validity'{notBefore = NotBefore, notAfter = NotAfter} = Validity,
    unix(NotBefore) =< Time andalso Time =< unix(NotAfter).

unix({utcTime, [Y1, Y2 | Rest]}) ->
    Year = list_to_integer([Y1, Y2]),
    unix(
        {generalTime,
            integer_to_list(
                if
                    Year >= 50 -> 1900 + Year;
                    true -> 2000 + Year
                end
            ) ++ Rest}
    );
unix(
    {generalTime, [
        Y1, Y2, Y3, Y4, Mo1, Mo2, D1, D2, H1, H2, Mi1, Mi2, S1, S2 | _
    ]}
) ->
    Date = {
        list_to_integer([Y1, Y2, Y3, Y4]),
        list_to_integer([Mo1, Mo2]),
        list_to_integer([D1, D2])
    },
    Clock = {
        list_to_integer([H1, H2]),
        list_to_integer([Mi1, Mi2]),
        list_to_integer([S1, S2])
    },
    calendar:datetime_to_gregorian_seconds({Date, Clock}) - 62167219200.

%% DSSE

dsse(Type, Payload, Sig, Cert) ->
    Pae = iolist_to_binary([
        ~"DSSEv1 ",
        integer_to_binary(byte_size(Type)),
        ~" ",
        Type,
        ~" ",
        integer_to_binary(byte_size(Payload)),
        ~" ",
        Payload
    ]),
    check(public_key:verify(Pae, sha256, Sig, cert_key(Cert)), bad_signature).

cert_key(#'OTPCertificate'{tbsCertificate = Tbs}) ->
    #'OTPTBSCertificate'{subjectPublicKeyInfo = Info} = Tbs,
    #'OTPSubjectPublicKeyInfo'{
        algorithm = #'PublicKeyAlgorithm'{parameters = Params},
        subjectPublicKey = Point
    } = Info,
    {Point, Params}.

statement(Payload, #{digest := Digest}) ->
    case json:decode(Payload) of
        #{
            ~"_type" := ?STATEMENT,
            ~"predicateType" := ?SLSA,
            ~"subject" := Subjects
        } when
            is_list(Subjects)
        ->
            check(
                lists:any(
                    fun
                        (#{~"digest" := #{~"sha256" := D}}) when is_binary(D) ->
                            string:lowercase(D) =:= string:lowercase(Digest);
                        (_) ->
                            false
                    end,
                    Subjects
                ),
                subject_mismatch
            );
        _ ->
            {error, not_slsa_provenance}
    end.

%% GitHub Actions identity

identity(Cert, #{repository := Repo}, Time) ->
    Ext = extensions(Cert),
    Source = maps:get(?OID_SOURCE_REPO, Ext, undefined),
    Want = <<"https://github.com/", Repo/binary>>,
    maybe
        ok ?=
            check(
                maps:get(?OID_ISSUER, Ext, undefined) =:= ?GITHUB_ISSUER,
                not_github_actions
            ),
        ok ?=
            check(
                is_binary(Source) andalso
                    string:lowercase(Source) =:= string:lowercase(Want),
                {repository_mismatch, Source}
            ),
        {ok, #{
            signer => maps:get(?OID_SIGNER, Ext, ~""),
            commit => maps:get(?OID_SOURCE_DIGEST, Ext, ~""),
            ref => maps:get(?OID_SOURCE_REF, Ext, ~""),
            run => maps:get(?OID_RUN, Ext, ~""),
            integrated_time => Time
        }}
    end.

extensions(#'OTPCertificate'{
    tbsCertificate = #'OTPTBSCertificate'{extensions = Exts}
}) ->
    maps:from_list([
        {Oid, Value}
     || #'Extension'{extnID = Oid, extnValue = Der} <- Exts,
        is_binary(Der),
        {ok, Value} <- [utf8_string(Der)]
    ]).

%% Fulcio's v2 extensions are DER UTF8Strings.
utf8_string(<<12, Len, Value:Len/binary>>) when Len < 128 -> {ok, Value};
utf8_string(<<12, 16#81, Len, Value:Len/binary>>) -> {ok, Value};
utf8_string(<<12, 16#82, Len:16, Value:Len/binary>>) -> {ok, Value};
utf8_string(_) -> error.

%% Helpers

valid_for(#{~"validFor" := #{~"start" := Start} = For}, Time) ->
    rfc3339(Start) =< Time andalso
        case For of
            #{~"end" := End} -> Time =< rfc3339(End);
            _ -> true
        end;
valid_for(_, _) ->
    false.

rfc3339(Bin) ->
    calendar:rfc3339_to_system_time(binary_to_list(Bin)).

spki(Der) ->
    public_key:pem_entry_decode({'SubjectPublicKeyInfo', Der, not_encrypted}).

hex(Bin) ->
    binary:encode_hex(Bin, lowercase).

check(true, _) -> ok;
check(false, Reason) -> {error, Reason}.
