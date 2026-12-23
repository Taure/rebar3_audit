-module(rebar3_audit_reach).

-moduledoc """
Static reachability of vulnerable code from a project's own code.

The index covers the project's apps and its dependencies, read from their
compiled beams' debug info, plus the atoms in config files. OTP is not
indexed: OTP-internal callers are part of each curated entry list.

Verdicts err towards affected. A module without debug info, or a dynamic
call that could resolve to an entry point, makes the verdict `unknown`,
never `not_reachable`. A dynamic call can only use an atom that appears as a
value somewhere; the names in a static call such as `lists:zip/2` are not
values and do not count.
""".

-export([index/2, scan/1, verdict/3, module_name/1]).

-type site() :: {module(), atom(), arity() | '_', pos_integer()}.
-type dyn() :: {module() | '_', atom() | '_', pos_integer()}.
-type module_index() ::
    #{
        file => file:filename(),
        sites := [site()],
        dynamic := [dyn()],
        atoms := #{atom() => pos_integer()}
    }
    | opaque.
-type config_index() :: #{file:filename() => [atom()] | unreadable}.
-type index() :: #{
    modules := #{module() => module_index()},
    config := config_index()
}.
-type called() ::
    {module(), pos_integer(), term()} | {file:filename(), config, term()}.
-type verdict() ::
    {called, [called()]}
    | {not_reachable, non_neg_integer()}
    | {unknown, binary()}.

-export_type([index/0, verdict/0, called/0]).

-spec index([file:filename()], [file:filename()]) -> index().
index(Beams, ConfigFiles) ->
    #{
        modules => maps:from_list([
            {module_name(B), scan(B)}
         || B <- Beams
        ]),
        config => maps:from_list([{F, config_atoms(F)} || F <- ConfigFiles])
    }.

-spec module_name(file:filename()) -> module().
module_name(Beam) ->
    case filename:basename(Beam, ".beam") of
        Name when is_list(Name) -> list_to_atom(Name)
    end.

-spec scan(file:filename() | binary()) -> module_index().
scan(Beam) ->
    case beam_lib:chunks(Beam, [abstract_code]) of
        {ok, {_, [{abstract_code, {raw_abstract_v1, Forms}}]}} ->
            maps:remove(
                imports,
                walk(Forms, #{
                    sites => [], dynamic => [], atoms => #{}, imports => #{}
                })
            );
        _ ->
            opaque
    end.

-spec verdict([rebar3_audit_entries:entry()], [module()], index()) ->
    verdict().
verdict(Entries, Exclude, #{modules := Modules0, config := Config}) ->
    Modules = maps:without(Exclude, Modules0),
    Opaque = lists:sort([M || M := opaque <- Modules]),
    Indexed = maps:filter(fun(_, I) -> I =/= opaque end, Modules),
    Called = lists:append([called(E, Indexed, Config) || E <- Entries]),
    Unreadable = lists:sort([F || F := unreadable <- Config]),
    Atoms = all_atoms(Indexed, Config),
    Dynamic = lists:append([dynamic(E, Indexed, Atoms) || E <- Entries]),
    if
        Called =/= [] ->
            {called, lists:usort(Called)};
        Opaque =/= [] ->
            {unknown,
                text(
                    io_lib:format(
                        "no debug info, so not analysed: ~ts",
                        [join(Opaque)]
                    )
                )};
        Dynamic =/= [] ->
            {unknown,
                text(
                    io_lib:format(
                        "dynamic calls could reach an entry point: ~ts",
                        [join(lists:usort(Dynamic))]
                    )
                )};
        Unreadable =/= [] ->
            {unknown,
                text(
                    io_lib:format(
                        "config could not be read: ~ts", [
                            lists:join(", ", Unreadable)
                        ]
                    )
                )};
        true ->
            {not_reachable, map_size(Indexed)}
    end.

%%--------------------------------------------------------------------
%% Walking abstract code
%%--------------------------------------------------------------------

walk({atom, L, A}, Acc) ->
    add_atom(A, line(L), Acc);
walk({attribute, _, file, {File, _}}, Acc) when not is_map_key(file, Acc) ->
    Acc#{file => File};
walk({attribute, _, import, {M, Fs}}, #{imports := Imports} = Acc) ->
    Acc#{imports := maps:merge(Imports, maps:from_keys(Fs, M))};
walk({attribute, L, _Name, Value}, Acc) ->
    add_atoms(raw_atoms(Value), line(L), Acc);
walk({call, L, {remote, _, {atom, _, M}, {atom, _, F}}, Args}, Acc0) ->
    Acc = add_site({M, F, length(Args), line(L)}, Acc0),
    walk_list(Args, triples(Args, L, apply_like(F), Acc));
walk({call, L, {remote, _, MExpr, FExpr} = Remote, Args}, Acc0) ->
    Acc = add_dynamic({literal(MExpr), literal(FExpr), line(L)}, Acc0),
    walk_list([Remote | Args], triples(Args, L, true, Acc));
walk({call, L, {atom, _, F}, Args}, #{imports := Imports} = Acc0) ->
    Acc =
        case Imports of
            #{{F, length(Args)} := M} ->
                add_site({M, F, length(Args), line(L)}, Acc0);
            _ ->
                Acc0
        end,
    walk_list(Args, triples(Args, L, apply_like(F), Acc));
walk({call, L, Fun, Args}, Acc) ->
    walk_list([Fun | Args], triples(Args, L, false, Acc));
walk({'fun', L, {function, {atom, _, M}, {atom, _, F}, {integer, _, A}}}, Acc) ->
    add_site(
        {M, F, A, line(L)}, add_atom(M, line(L), add_atom(F, line(L), Acc))
    );
walk({'fun', L, {function, MExpr, FExpr, _} = Ref}, Acc) ->
    walk(Ref, add_dynamic({literal(MExpr), literal(FExpr), line(L)}, Acc));
walk({tuple, L, Elements}, Acc) ->
    walk_list(Elements, triples(Elements, L, false, Acc));
walk(Node, Acc) when is_tuple(Node) ->
    walk_list(tl(tuple_to_list(Node)), Acc);
walk(Nodes, Acc) when is_list(Nodes) ->
    walk_list(Nodes, Acc);
walk(_, Acc) ->
    Acc.

walk_list([], Acc) -> Acc;
walk_list([H | T], Acc) -> walk_list(T, walk(H, Acc));
walk_list(_, Acc) -> Acc.

%% A module, a function and an argument list in a row is how apply/3,
%% spawn/3, rpc:call/4, timer:apply_after/4 and supervisor child specs name
%% code to run later. Literal atoms give a call site. Variables in their place
%% give a dynamic call, when the third element is a literal list or the
%% callee is apply-like.
triples([M | [F, Args | _] = Rest], L, ApplyLike, Acc0) ->
    Acc =
        case {M, F} of
            {{atom, _, MA}, {atom, _, FA}} ->
                add_site({MA, FA, arity(Args), line(L)}, Acc0);
            _ ->
                case
                    name_like(M) andalso name_like(F) andalso
                        (ApplyLike orelse arity(Args) =/= '_')
                of
                    true ->
                        add_dynamic({literal(M), literal(F), line(L)}, Acc0);
                    false ->
                        Acc0
                end
        end,
    triples(Rest, L, ApplyLike, Acc);
triples(_, _L, _ApplyLike, Acc) ->
    Acc.

name_like({atom, _, _}) -> true;
name_like({var, _, _}) -> true;
name_like(_) -> false.

apply_like(F) ->
    lists:member(F, [
        apply,
        spawn,
        spawn_link,
        spawn_monitor,
        spawn_opt,
        spawn_request,
        call,
        cast,
        multicall,
        block_call,
        async_call,
        send_request,
        apply_after,
        apply_interval,
        apply_repeatedly
    ]).

raw_atoms(A) when is_atom(A) -> [A];
raw_atoms(L) when is_list(L) -> lists:append([raw_atoms(X) || X <- L]);
raw_atoms(T) when is_tuple(T) -> raw_atoms(tuple_to_list(T));
raw_atoms(M) when is_map(M) -> raw_atoms(maps:to_list(M));
raw_atoms(_) -> [].

arity(Args) ->
    case list_length(Args, 0) of
        {ok, N} -> N;
        error -> '_'
    end.

list_length({nil, _}, N) -> {ok, N};
list_length({cons, _, _, Tail}, N) -> list_length(Tail, N + 1);
list_length(_, _) -> error.

literal({atom, _, A}) -> A;
literal(_) -> '_'.

line(Anno) ->
    case erl_anno:line(Anno) of
        L when is_integer(L), L > 0 -> L;
        _ -> 1
    end.

add_atom(A, L, #{atoms := Atoms} = Acc) ->
    case Atoms of
        #{A := _} -> Acc;
        _ -> Acc#{atoms := Atoms#{A => L}}
    end.

add_atoms([], _L, Acc) -> Acc;
add_atoms([A | Rest], L, Acc) -> add_atoms(Rest, L, add_atom(A, L, Acc)).

add_site(Site, #{sites := Sites} = Acc) -> Acc#{sites := [Site | Sites]}.

add_dynamic(Dyn, #{dynamic := Dyns} = Acc) -> Acc#{dynamic := [Dyn | Dyns]}.

%%--------------------------------------------------------------------
%% Matching entries
%%--------------------------------------------------------------------

-spec called(
    rebar3_audit_entries:entry(), #{module() => module_index()}, config_index()
) -> [called()].
called({call, M, F, A}, Modules, _Config) ->
    [
        {Mod, L, {M, F, SA}}
     || Mod := #{sites := Sites} <- Modules,
        {SM, SF, SA, L} <- Sites,
        SM =:= M,
        SF =:= F,
        A =:= '_' orelse SA =:= '_' orelse SA =:= A
    ];
called({module, M}, Modules, Config) ->
    [{Mod, L, M} || Mod := #{atoms := #{M := L}} <- Modules] ++
        [
            {Mod, L, M}
         || Mod := #{sites := Sites} <- Modules,
            {SM, _, _, L} <- Sites,
            SM =:= M
        ] ++
        [
            {File, config, M}
         || File := Atoms <- Config, is_list(Atoms), lists:member(M, Atoms)
        ];
called({config, App, Key}, _Modules, Config) ->
    [
        {File, config, {App, Key}}
     || File := Atoms <- Config,
        is_list(Atoms),
        lists:member(App, Atoms),
        lists:member(Key, Atoms)
    ].

%% A dynamic call can only hit `M:F` if the atoms it is built from exist
%% somewhere in the analysed code or config.
dynamic({call, M, F, _}, Modules, Atoms) ->
    [
        Mod
     || Mod := #{dynamic := Dyns} <- Modules,
        {DM, DF, _L} <- Dyns,
        DM =:= M orelse (DM =:= '_' andalso sets:is_element(M, Atoms)),
        DF =:= F orelse (DF =:= '_' andalso sets:is_element(F, Atoms))
    ];
dynamic(_, _Modules, _Atoms) ->
    [].

all_atoms(Modules, Config) ->
    sets:from_list(
        lists:append(
            [maps:keys(A) || _ := #{atoms := A} <- Modules] ++
                [A || _ := A <- Config, is_list(A)]
        ),
        [{version, 2}]
    ).

%%--------------------------------------------------------------------
%% Config
%%--------------------------------------------------------------------

%% Config files are tokenised rather than parsed so that templates such as
%% sys.config.src, which are not valid terms until rendered, still count.
%% Files erl_scan rejects, such as vm.args, are split into words instead:
%% extra words can only make a verdict more cautious.
config_atoms(File) ->
    case file:read_file(File) of
        {ok, Bin} ->
            case unicode:characters_to_list(Bin) of
                Text when is_list(Text) -> tokens(Text);
                _ -> unreadable
            end;
        {error, _} ->
            unreadable
    end.

tokens(Text) ->
    case erl_scan:string(Text) of
        {ok, Tokens, _} -> lists:usort([A || {atom, _, A} <- Tokens]);
        _ -> words(Text)
    end.

%% Only existing atoms can equal an entry, so no new atoms are created.
words(Text) ->
    Separators = [C || C <- lists:seq(0, 127), not word_char(C)],
    lists:usort([A || W <- string:lexemes(Text, Separators), A <- existing(W)]).

existing(Word) ->
    try
        [list_to_existing_atom(Word)]
    catch
        error:badarg -> []
    end.

word_char(C) ->
    (C >= $a andalso C =< $z) orelse (C >= $A andalso C =< $Z) orelse
        (C >= $0 andalso C =< $9) orelse C =:= $_ orelse C =:= $@.

join(Items) ->
    lists:join(", ", [io_lib:format("~tp", [I]) || I <- Items]).

-spec text(unicode:chardata()) -> binary().
text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Bin when is_binary(Bin) -> Bin
    end.
