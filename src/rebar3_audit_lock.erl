-module(rebar3_audit_lock).

-moduledoc """
Checks that every locked version satisfies every requirement declared for
it anywhere in the dependency tree.

rebar3 does not solve version constraints: the shallowest declaration of a
dependency wins and deeper ones are ignored. A dependency can then run
against a version of one of its own dependencies that it says it cannot
use. This reads what each dependency declares, from the `hex_metadata.config`
of a Hex package (the requirements Hex resolves with) or else its
`rebar.config`, and compares it with what was locked.

`overrides` in the project's `rebar.config` that replace, add or delete a
dependency's `deps` are applied first, so a deliberate override is not
reported.
""".

-export([declared/1, from_metadata/3, from_config/3, override/4, check/2]).

-type declared() :: #{
    by := binary(),
    by_vsn := binary(),
    dep := binary(),
    requirement := binary()
}.
-type dep() :: #{name := binary(), vsn := binary(), dir := file:filename()}.
-type violation() :: #{
    dep := binary(),
    locked := binary(),
    by := binary(),
    by_vsn := binary(),
    requirement := binary()
}.
-type unchecked() :: #{
    dep := binary(),
    locked := binary(),
    by := binary(),
    by_vsn := binary(),
    requirement := binary(),
    reason := bad_requirement | bad_version
}.

-export_type([declared/0, dep/0, violation/0, unchecked/0]).

-doc """
What the dependency in `Dir` declares about its own dependencies, read from
its `hex_metadata.config` if it has one, else its `rebar.config`.
""".
-spec declared(dep()) -> {ok, [declared()]} | none.
declared(#{name := Name, vsn := Vsn, dir := Dir}) ->
    case file:consult(filename:join(Dir, "hex_metadata.config")) of
        {ok, Terms} ->
            {ok, from_metadata(Name, Vsn, Terms)};
        {error, _} ->
            case file:consult(filename:join(Dir, "rebar.config")) of
                {ok, Terms} ->
                    {ok,
                        from_config(
                            Name, Vsn, proplists:get_value(deps, Terms, [])
                        )};
                {error, _} ->
                    none
            end
    end.

-doc "Requirements in the terms of a `hex_metadata.config`.".
-spec from_metadata(binary(), binary(), [term()]) -> [declared()].
from_metadata(By, Vsn, Terms) ->
    Reqs =
        case proplists:get_value(~"requirements", Terms, []) of
            R when is_list(R) -> R;
            R when is_map(R) -> maps:to_list(R);
            _ -> []
        end,
    [
        #{by => By, by_vsn => Vsn, dep => App, requirement => Req}
     || {Pkg, Props} <- Reqs,
        is_binary(Pkg),
        {App, Req} <- [requirement(Pkg, Props)],
        is_binary(Req)
    ].

requirement(Pkg, Props) when is_list(Props) ->
    {
        bin(proplists:get_value(~"app", Props, Pkg)),
        proplists:get_value(~"requirement", Props)
    };
requirement(Pkg, #{~"requirement" := Req} = Props) ->
    {bin(maps:get(~"app", Props, Pkg)), Req};
requirement(Pkg, _) ->
    {Pkg, undefined}.

-doc """
Requirements in a `deps` list from `rebar.config`. A version string is a Hex
requirement; a git tag that reads as a version is an exact requirement.
Branches and refs say nothing about a version and are left out.
""".
-spec from_config(binary(), binary(), term()) -> [declared()].
from_config(By, Vsn, Deps) when is_list(Deps) ->
    [
        #{by => By, by_vsn => Vsn, dep => bin(Name), requirement => Req}
     || Dep <- Deps,
        {Name, Req} <- [config_dep(Dep)],
        is_atom(Name) orelse is_binary(Name),
        is_binary(Req)
    ];
from_config(_, _, _) ->
    [].

config_dep({Name, Vsn}) when is_list(Vsn); is_binary(Vsn) ->
    {Name, bin(Vsn)};
config_dep({Name, Vsn, {pkg, _}}) when is_list(Vsn); is_binary(Vsn) ->
    {Name, bin(Vsn)};
config_dep({Name, Source}) when is_tuple(Source) ->
    {Name, tag(Source)};
config_dep({Name, _Vsn, Source}) when is_tuple(Source) ->
    {Name, tag(Source)};
config_dep({Name, _Vsn, Source, _Opts}) when is_tuple(Source) ->
    {Name, tag(Source)};
config_dep(_) ->
    {none, undefined}.

tag({git, _, {tag, Tag}}) -> version_tag(Tag);
tag({git_subdir, _, {tag, Tag}, _}) -> version_tag(Tag);
tag(_) -> undefined.

version_tag(Tag) when is_list(Tag); is_binary(Tag) ->
    Bin = bin(Tag),
    Vsn =
        case Bin of
            <<"v", Rest/binary>> -> Rest;
            _ -> Bin
        end,
    case rebar3_audit_req:version(Vsn) of
        {ok, _} -> <<"== ", Vsn/binary>>;
        error -> undefined
    end;
version_tag(_) ->
    undefined.

-doc """
Applies the project's `overrides` to what a dependency declares:
`{override, App, [{deps, Deps}]}` and `{override, [{deps, Deps}]}` replace
its deps, `{add, App, [{deps, Deps}]}` adds to them and
`{del, App, [{deps, Deps}]}` removes them.
""".
-spec override(term(), binary(), binary(), [declared()]) -> [declared()].
override(Overrides, By, Vsn, Declared) when is_list(Overrides) ->
    Replaced = [
        D
     || O <- Overrides,
        D <-
            case O of
                {override, A, Opts} -> [deps(Opts) || bin(A) =:= By];
                {override, Opts} -> [deps(Opts)];
                _ -> []
            end,
        D =/= none
    ],
    Base =
        case lists:last([none | Replaced]) of
            none -> Declared;
            Deps -> from_config(By, Vsn, Deps)
        end,
    Added = lists:append([
        from_config(By, Vsn, D)
     || {add, A, Opts} <- Overrides,
        bin(A) =:= By,
        D <- [deps(Opts)],
        D =/= none
    ]),
    Deleted = [
        bin(dep_name(D))
     || {del, A, Opts} <- Overrides,
        bin(A) =:= By,
        Ds <- [deps(Opts)],
        is_list(Ds),
        D <- Ds
    ],
    [D || #{dep := N} = D <- Base ++ Added, not lists:member(N, Deleted)];
override(_, _, _, Declared) ->
    Declared.

deps(Opts) when is_list(Opts) ->
    case lists:keyfind(deps, 1, Opts) of
        {deps, Deps} when is_list(Deps) -> Deps;
        _ -> none
    end;
deps(_) ->
    none.

dep_name(Name) when is_atom(Name) -> Name;
dep_name(Dep) when is_tuple(Dep), tuple_size(Dep) > 0 -> element(1, Dep);
dep_name(_) -> undefined.

-doc """
Compares each requirement with the locked version of the dependency it
names. Requirements on dependencies that are not locked are skipped, as are
those of optional dependencies left out.
""".
-spec check(#{binary() => binary()}, [declared()]) ->
    {[violation()], [unchecked()]}.
check(Locked, Declared) ->
    Results = [
        {judge(Vsn, Req), D#{locked => Vsn}}
     || #{dep := Dep, requirement := Req} = D <- Declared,
        Vsn <- [maps:get(Dep, Locked, none)],
        is_binary(Vsn)
    ],
    {
        [D || {false, D} <- Results],
        [D#{reason => R} || {{error, R}, D} <- Results]
    }.

judge(Vsn, Req) ->
    case {rebar3_audit_req:version(Vsn), rebar3_audit_req:parse(Req)} of
        {error, _} -> {error, bad_version};
        {_, error} -> {error, bad_requirement};
        {{ok, _}, {ok, _}} -> rebar3_audit_req:match(Vsn, Req)
    end.

bin(B) when is_binary(B) -> B;
bin(A) when is_atom(A) -> atom_to_binary(A);
bin(L) when is_list(L) ->
    case unicode:characters_to_binary(L) of
        B when is_binary(B) -> B;
        _ -> ~""
    end;
bin(_) ->
    ~"".
