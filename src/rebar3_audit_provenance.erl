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

-export([check/4, verify/3, load_trusted_root/1, trusted_root/0, parse_pins/1]).

-ifdef(TEST).
-export([published_from/1, github_repo/1, judge/3, pinned/1]).
-endif.

-define(BUNDLE_V03, ~"application/vnd.dev.sigstore.bundle.v0.3+json").
-define(IN_TOTO, ~"application/vnd.in-toto+json").
-define(STATEMENT, ~"https://in-toto.io/Statement/v1").
-define(SLSA, ~"https://slsa.dev/provenance/v1").
-define(GITHUB_ISSUER, ~"https://token.actions.githubusercontent.com").
-define(OID_ISSUER, {1, 3, 6, 1, 4, 1, 57264, 1, 8}).
-define(OID_SIGNER, {1, 3, 6, 1, 4, 1, 57264, 1, 9}).
-define(OID_SOURCE_REPO, {1, 3, 6, 1, 4, 1, 57264, 1, 12}).
-define(OID_SOURCE_DIGEST, {1, 3, 6, 1, 4, 1, 57264, 1, 13}).
-define(OID_SOURCE_REF, {1, 3, 6, 1, 4, 1, 57264, 1, 14}).
-define(OID_RUN, {1, 3, 6, 1, 4, 1, 57264, 1, 21}).

-type expected() :: #{
    digest := binary(),
    repository := binary(),
    signer => binary()
}.
-type pin() :: #{repository := binary(), signer => binary()}.
-type pins() :: #{binary() => pin()}.
-type result() :: #{
    signer := binary(),
    commit := binary(),
    ref := binary(),
    run := binary(),
    integrated_time := integer()
}.
-type status() :: verified | unattested | invalid | unchecked.
-type finding() :: #{
    package := binary(),
    version := binary(),
    status := status(),
    repository := binary() | null,
    repository_source := pinned | hex_publish | package_link | null,
    detail := binary()
}.
-export_type([expected/0, result/0, finding/0, pins/0]).

-doc """
Looks up and verifies the provenance of each `{Package, Version, Sha256}`,
where Sha256 is the outer checksum from rebar.lock.

The repository a package is expected to be built in is the one Hex recorded
when the release was published with Workload Identity, else the GitHub link
in the package metadata. Attestations are read from that repository.

A package in `Pins` is looked up in its pinned repository instead, and must
verify there, signed by the pinned workflow if one is given. Anything less,
including no attestation or a lookup that failed, makes it invalid.
""".
-spec check(
    [{string(), string(), binary()}], pins(), string() | undefined, map()
) ->
    [finding()].
check(Deps, Pins, Token, Root) ->
    [
        check_dep(
            Pkg,
            Vsn,
            lower(Sum),
            maps:get(list_to_binary(Pkg), Pins, none),
            Token,
            Root
        )
     || {Pkg, Vsn, Sum} <- Deps
    ].

check_dep(Pkg, Vsn, Digest, none, Token, Root) ->
    lookup(Pkg, Vsn, Digest, Token, Root);
check_dep(Pkg, Vsn, Digest, #{repository := Repo} = Pin, Token, Root) ->
    Base = base(Pkg, Vsn),
    F =
        case attestations(Repo, Digest, Token) of
            {ok, Bundles} ->
                Expected = maps:merge(#{digest => Digest}, Pin),
                finding(Base, judge(Bundles, Expected, Root));
            {error, Reason} ->
                Base#{
                    status => unchecked,
                    detail => text(io_lib:format("~tp", [Reason]))
                }
        end,
    pinned(F#{repository := Repo, repository_source := pinned}).

%% A pin is a requirement: only a verified attestation satisfies it.
pinned(#{status := verified} = F) ->
    F;
pinned(#{detail := Detail} = F) ->
    F#{status := invalid, detail := <<"required by the pin: ", Detail/binary>>}.

base(Pkg, Vsn) ->
    #{
        package => list_to_binary(Pkg),
        version => list_to_binary(Vsn),
        repository => null,
        repository_source => null
    }.

lookup(Pkg, Vsn, Digest, Token, Root) ->
    Base = base(Pkg, Vsn),
    maybe
        {ok, Release} ?=
            get_json(hex_api(["packages/", Pkg, "/releases/", Vsn]), []),
        {ok, Repo, Source} ?= repository(Pkg, Release),
        {ok, Bundles} ?= attestations(Repo, Digest, Token),
        finding(
            Base#{repository := Repo, repository_source := Source},
            judge(Bundles, #{digest => Digest, repository => Repo}, Root)
        )
    else
        none ->
            Base#{
                status => unattested,
                detail => ~"no GitHub repository in the Hex metadata"
            };
        {error, Reason} ->
            Base#{
                status => unchecked,
                detail => text(io_lib:format("~tp", [Reason]))
            }
    end.

finding(F, {verified, #{signer := Signer}}) ->
    F#{status => verified, detail => Signer};
finding(F, unattested) ->
    F#{status => unattested, detail => ~"no attestation for this checksum"};
finding(F, {invalid, Reason}) ->
    F#{status => invalid, detail => text(io_lib:format("~tp", [Reason]))};
finding(F, {unsupported, Reason}) ->
    F#{
        status => unchecked,
        detail => text(
            io_lib:format("unsupported attestation format: ~tp", [Reason])
        )
    }.

-doc """
The first bundle that verifies wins. A digest with no bundle is unattested.
Otherwise a bundle that failed verification makes it invalid, and bundles
in a format this verifier does not handle leave it unsupported.
""".
-spec judge([term()], expected(), map()) ->
    {verified, result()}
    | unattested
    | {invalid, term()}
    | {unsupported, term()}.
judge([], _, _) ->
    unattested;
judge(Bundles, Expected, Root) ->
    Results = [safe_verify(B, Expected, Root) || B <- Bundles],
    Verified = [R || {ok, R} <- Results],
    Invalid = [E || {error, E} <- Results, not is_unsupported(E)],
    Unsupported = [E || {error, E} <- Results, is_unsupported(E)],
    case {Verified, Invalid, Unsupported} of
        {[R | _], _, _} -> {verified, R};
        {[], [E | _], _} -> {invalid, E};
        {[], [], [E | _]} -> {unsupported, E}
    end.

%% A bundle is attacker-controlled JSON. Whatever it does to the verifier,
%% it fails as that one bundle and never aborts the audit.
safe_verify(Bundle, Expected, Root) when is_map(Bundle) ->
    try
        verify(Bundle, Expected, Root)
    catch
        error:Reason -> {error, {malformed_bundle, Reason}}
    end;
safe_verify(_, _, _) ->
    {error, unsupported_bundle}.

is_unsupported(unsupported_bundle) -> true;
is_unsupported(unsupported_tlog_entry) -> true;
is_unsupported(_) -> false.

repository(Pkg, Release) ->
    case published_from(Release) of
        {ok, Repo} ->
            {ok, Repo, hex_publish};
        none ->
            maybe
                {ok, Package} ?= get_json(hex_api(["packages/", Pkg]), []),
                {ok, Repo} ?= github_repo(Package),
                {ok, Repo, package_link}
            end
    end.

-doc "The repository Hex recorded a Workload Identity publish from.".
-spec published_from(term()) -> {ok, binary()} | none.
published_from(#{~"oidc_claims" := #{~"repository" := Repo}}) when
    is_binary(Repo)
->
    {ok, Repo};
published_from(_) ->
    none.

-doc "`Owner/Repo` from the first GitHub link in Hex package metadata.".
-spec github_repo(term()) -> {ok, binary()} | none.
github_repo(#{~"meta" := #{~"links" := Links}}) when is_map(Links) ->
    Repos = [
        <<Owner/binary, "/", Name/binary>>
     || {_, Url} <- lists:sort(maps:to_list(Links)),
        is_binary(Url),
        {match, [Owner, Name]} <- [
            re:run(
                Url,
                ~"^https?://(?:www\\.)?github\\.com/([A-Za-z0-9_-][A-Za-z0-9_.-]*)/([A-Za-z0-9_-][A-Za-z0-9_.-]*?)(?:\\.git)?(?:[/#?].*)?$",
                [{capture, all_but_first, binary}]
            )
        ],
        is_binary(Owner),
        is_binary(Name)
    ],
    case Repos of
        [Repo | _] -> {ok, Repo};
        [] -> none
    end;
github_repo(_) ->
    none.

attestations(Repo, Digest, Token) ->
    Url = [
        "https://api.github.com/repos/",
        Repo,
        "/attestations/sha256:",
        Digest,
        "?predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1"
    ],
    case get_json(Url, rebar3_audit_advisory:headers(Token)) of
        {ok, #{~"attestations" := Atts}} when is_list(Atts) ->
            {ok, [B || #{~"bundle" := B} <- Atts, is_map(B)]};
        {ok, _} ->
            {error, unexpected_attestation_response};
        {error, {http, 404}} ->
            {ok, []};
        {error, _} = Error ->
            Error
    end.

hex_api(Path) ->
    ["https://hex.pm/api/", Path].

get_json(Url, Headers) ->
    Request = {binary_to_list(iolist_to_binary(Url)), [
        {"User-Agent", "rebar3_audit"} | Headers
    ]},
    HttpOpts = [{ssl, rebar3_audit_advisory:ssl_opts()}, {timeout, 30000}],
    case httpc:request(get, Request, HttpOpts, [{body_format, binary}]) of
        {ok, {{_, 200, _}, _, Body}} when is_binary(Body) ->
            try
                {ok, json:decode(Body)}
            catch
                error:_ -> {error, {not_json, Url}}
            end;
        {ok, {{_, Status, _}, _, _}} ->
            {error, {http, Status}};
        {error, _} = Error ->
            Error
    end.

-doc "The Sigstore public-good trusted root shipped in priv/.".
-spec trusted_root() -> {ok, map()} | {error, term()}.
trusted_root() ->
    case code:priv_dir(rebar3_audit) of
        Dir when is_list(Dir) ->
            load_trusted_root(filename:join(Dir, "sigstore_trusted_root.json"));
        {error, _} = Error ->
            Error
    end.

text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Bin when is_binary(Bin) -> Bin
    end.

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
            ~"payloadType" := ?IN_TOTO = PayloadType,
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
        {ok, Result} ?= identity(Cert, Expected, Time),
        ok ?= statement(Payload, Expected),
        {ok, Result}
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
        ok ?= check(Index >= 0 andalso Index < Size, bad_inclusion_proof),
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
                            lower(D) =:= lower(Digest);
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

identity(Cert, #{repository := Repo} = Expected, Time) ->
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
                    lower(Source) =:= lower(Want),
                {repository_mismatch, Source}
            ),
        Signer = maps:get(?OID_SIGNER, Ext, ~""),
        ok ?= signer(Signer, Expected),
        {ok, #{
            signer => Signer,
            commit => maps:get(?OID_SOURCE_DIGEST, Ext, ~""),
            ref => maps:get(?OID_SOURCE_REF, Ext, ~""),
            run => maps:get(?OID_RUN, Ext, ~""),
            integrated_time => Time
        }}
    end.

%% The signer URI is https://github.com/OWNER/REPO/PATH@REF; a pin names the
%% workflow without the ref.
signer(Signer, #{signer := Want}) ->
    Prefix = lower(<<"https://github.com/", Want/binary, "@">>),
    check(
        byte_size(Signer) > byte_size(Prefix) andalso
            lower(binary:part(Signer, 0, byte_size(Prefix))) =:= Prefix,
        {signer_mismatch, Signer}
    );
signer(_, _) ->
    ok.

-doc """
Parses the `provenance` pins from the rebar3_audit config: a list of
`{Package, "Owner/Repo"}` or
`{Package, #{repository => "Owner/Repo", signer => "Owner/Repo/.github/workflows/File.yml"}}`.
""".
-spec parse_pins(term()) -> {ok, pins()} | {error, {bad_pin, term()}}.
parse_pins(Entries) when is_list(Entries) ->
    Parsed = [{E, parse_pin(E)} || E <- Entries],
    case [E || {E, error} <- Parsed] of
        [] -> {ok, maps:from_list([P || {_, {ok, P}} <- Parsed])};
        [Bad | _] -> {error, {bad_pin, Bad}}
    end;
parse_pins(Other) ->
    {error, {bad_pin, Other}}.

parse_pin({Pkg, #{repository := Repo} = Opts}) ->
    maybe
        {ok, Name} ?= name(Pkg),
        {ok, R} ?= repo_name(Repo),
        {ok, Pin} ?=
            case Opts of
                #{signer := Signer} ->
                    maybe
                        {ok, S} ?= workflow(Signer),
                        {ok, #{repository => R, signer => S}}
                    end;
                _ ->
                    {ok, #{repository => R}}
            end,
        {ok, {Name, Pin}}
    end;
parse_pin({Pkg, Repo}) ->
    parse_pin({Pkg, #{repository => Repo}});
parse_pin(_) ->
    error.

name(Pkg) when is_atom(Pkg) -> {ok, atom_to_binary(Pkg)};
name(Pkg) -> to_binary(Pkg).

repo_name(Repo) ->
    maybe
        {ok, Bin} ?= to_binary(Repo),
        match ?=
            re:run(
                Bin,
                ~"^[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*$",
                [{capture, none}]
            ),
        {ok, Bin}
    else
        _ -> error
    end.

workflow(Signer) ->
    maybe
        {ok, Bin} ?= to_binary(Signer),
        match ?=
            re:run(
                Bin,
                ~"^[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*/\\.github/workflows/[A-Za-z0-9_.-]+\\.ya?ml$",
                [{capture, none}]
            ),
        {ok, Bin}
    else
        _ -> error
    end.

to_binary(B) when is_binary(B) -> {ok, B};
to_binary(L) when is_list(L) ->
    case unicode:characters_to_binary(L) of
        B when is_binary(B) -> {ok, B};
        _ -> error
    end;
to_binary(_) ->
    error.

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

%% ASCII only: Unicode case folding would map the Kelvin sign to k.
lower(Bin) ->
    <<
        <<
            (case C of
                _ when C >= $A, C =< $Z -> C + 32;
                _ -> C
            end)
        >>
     || <<C>> <= Bin
    >>.

check(true, _) -> ok;
check(false, Reason) -> {error, Reason}.
