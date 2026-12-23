-module(rebar3_audit_req).

-moduledoc """
Semantic versions and Hex version requirements.

Requirements use the syntax Hex and rebar3 share, Elixir's `Version`:
`~> 2.13`, `>= 2.13.0 and < 3.0.0`, `1.0.0 or ~> 2.0`, `== 2.13.0`. A bare
version means `==`. `~> 2.1` allows `>= 2.1.0 and < 3.0.0-0`, `~> 2.1.2`
allows `>= 2.1.2 and < 2.2.0-0`. Pre-releases match like any other version.
""".

-export([version/1, parse/1, match/2, compare/2]).

-type pre() :: [non_neg_integer() | binary()].
-type version() :: {
    non_neg_integer(), non_neg_integer(), non_neg_integer(), pre()
}.
-type op() :: '==' | '!=' | '>' | '>=' | '<' | '<='.
-type clause() :: {op(), version()}.
-type req() :: [[clause()]].

-export_type([version/0, req/0]).

-spec version(binary() | string()) -> {ok, version()} | error.
version(Vsn) when is_list(Vsn) ->
    case unicode:characters_to_binary(Vsn) of
        Bin when is_binary(Bin) -> version(Bin);
        _ -> error
    end;
version(Vsn) ->
    case parts(trim(Vsn)) of
        {ok, [Ma, Mi, Pa], Pre} -> {ok, {Ma, Mi, Pa, Pre}};
        _ -> error
    end.

-doc "Parses a requirement into a disjunction of conjunctions.".
-spec parse(binary() | string()) -> {ok, req()} | error.
parse(Req) when is_list(Req) ->
    case unicode:characters_to_binary(Req) of
        Bin when is_binary(Bin) -> parse(Bin);
        _ -> error
    end;
parse(Req) ->
    Alts = [split_words(A, ~"and") || A <- split_words(Req, ~"or")],
    try
        case Alts =:= [] orelse lists:member([], Alts) of
            true ->
                error;
            false ->
                {ok, [lists:append([clause(C) || C <- All]) || All <- Alts]}
        end
    catch
        throw:bad_requirement -> error
    end.

-spec match(binary() | string(), binary() | string()) -> boolean() | error.
match(Vsn, Req) ->
    case {version(Vsn), parse(Req)} of
        {{ok, V}, {ok, Alts}} ->
            lists:any(
                fun(All) -> lists:all(fun(C) -> holds(V, C) end, All) end,
                Alts
            );
        _ ->
            error
    end.

-spec compare(version(), version()) -> lt | eq | gt.
compare({Ma, Mi, Pa, P1}, {Ma, Mi, Pa, P2}) ->
    compare_pre(P1, P2);
compare({Ma1, Mi1, Pa1, _}, {Ma2, Mi2, Pa2, _}) when
    {Ma1, Mi1, Pa1} < {Ma2, Mi2, Pa2}
->
    lt;
compare(_, _) ->
    gt.

%% A release sorts after its pre-releases. Pre-release identifiers compare
%% left to right, numeric before alphanumeric, and a shorter list first.
compare_pre(P, P) -> eq;
compare_pre([], _) -> gt;
compare_pre(_, []) -> lt;
compare_pre(P1, P2) -> compare_ids(P1, P2).

compare_ids([], _) -> lt;
compare_ids(_, []) -> gt;
compare_ids([A | R1], [A | R2]) -> compare_ids(R1, R2);
compare_ids([A | _], [B | _]) when is_integer(A), is_binary(B) -> lt;
compare_ids([A | _], [B | _]) when is_binary(A), is_integer(B) -> gt;
compare_ids([A | _], [B | _]) when A < B -> lt;
compare_ids(_, _) -> gt.

holds(V, {Op, T}) ->
    case {Op, compare(V, T)} of
        {'==', eq} -> true;
        {'!=', C} -> C =/= eq;
        {'>', gt} -> true;
        {'>=', C} -> C =/= lt;
        {'<', lt} -> true;
        {'<=', C} -> C =/= gt;
        _ -> false
    end.

-spec clause(binary()) -> [clause()].
clause(Text) ->
    case op(trim(Text)) of
        {'~>', Rest} -> pessimistic(Rest);
        {Op, Rest} -> [{Op, exact(Rest)}]
    end.

op(<<"~>", R/binary>>) -> {'~>', R};
op(<<"==", R/binary>>) -> {'==', R};
op(<<"!=", R/binary>>) -> {'!=', R};
op(<<">=", R/binary>>) -> {'>=', R};
op(<<"<=", R/binary>>) -> {'<=', R};
op(<<">", R/binary>>) -> {'>', R};
op(<<"<", R/binary>>) -> {'<', R};
op(R) -> {'==', R}.

exact(Text) ->
    case version(Text) of
        {ok, V} -> V;
        error -> throw(bad_requirement)
    end.

pessimistic(Text) ->
    case parts(trim(Text)) of
        {ok, [Ma, Mi], Pre} ->
            [{'>=', {Ma, Mi, 0, Pre}}, {'<', {Ma + 1, 0, 0, [0]}}];
        {ok, [Ma, Mi, Pa], Pre} ->
            [{'>=', {Ma, Mi, Pa, Pre}}, {'<', {Ma, Mi + 1, 0, [0]}}];
        _ ->
            throw(bad_requirement)
    end.

-spec parts(binary()) -> {ok, [non_neg_integer()], pre()} | error.
parts(Text) ->
    [Main | _] = binary:split(Text, ~"+"),
    {Core, Pre} =
        case binary:split(Main, ~"-") of
            [C, P] -> {C, P};
            [C] -> {C, none}
        end,
    maybe
        {ok, Nums} ?= numbers(binary:split(Core, ~".", [global])),
        true ?= length(Nums) =:= 2 orelse length(Nums) =:= 3,
        {ok, Ids} ?= pre(Pre),
        {ok, Nums, Ids}
    else
        _ -> error
    end.

numbers(Parts) ->
    Nums = [N || P <- Parts, {ok, N} <- [number(P)]],
    case length(Nums) =:= length(Parts) of
        true -> {ok, Nums};
        false -> error
    end.

number(<<>>) ->
    error;
number(P) ->
    case re:run(P, ~"^[0-9]+$", [{capture, none}]) of
        match -> {ok, binary_to_integer(P)};
        nomatch -> error
    end.

pre(none) ->
    {ok, []};
pre(<<>>) ->
    error;
pre(Text) ->
    Ids = binary:split(Text, ~".", [global]),
    case lists:member(<<>>, Ids) of
        true ->
            error;
        false ->
            {ok, [
                case number(I) of
                    {ok, N} -> N;
                    error -> I
                end
             || I <- Ids
            ]}
    end.

split_words(Text, Word) ->
    Parts = re:split(
        Text, <<"\\s+", Word/binary, "\\s+">>, [{return, binary}]
    ),
    [P || P <- Parts, is_binary(P)].

-spec trim(binary()) -> binary().
trim(Text) ->
    case string:trim(Text) of
        Bin when is_binary(Bin) -> Bin
    end.
