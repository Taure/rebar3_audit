-module(eqwalizer_specs).
-moduledoc """
Generic specs for OTP functions whose own specs constrain their type
variable to `term()`. eqWAlizer unfolds `when` constraints, so those specs
return `[term()]` whatever list goes in.
""".
-compile([export_all, nowarn_export_all]).

-spec 'lists:sort'([T]) -> [T].
'lists:sort'(_) -> error(eqwalizer_specs).

-spec 'lists:usort'([T]) -> [T].
'lists:usort'(_) -> error(eqwalizer_specs).

-spec 'lists:append'([[T]]) -> [T].
'lists:append'(_) -> error(eqwalizer_specs).

-spec 'lists:reverse'([T]) -> [T].
'lists:reverse'(_) -> error(eqwalizer_specs).

-spec 'lists:dropwhile'(fun((T) -> boolean()), [T]) -> [T].
'lists:dropwhile'(_, _) -> error(eqwalizer_specs).

-spec 'lists:splitwith'(fun((T) -> boolean()), [T]) -> {[T], [T]}.
'lists:splitwith'(_, _) -> error(eqwalizer_specs).

-spec 'lists:split'(non_neg_integer(), [T]) -> {[T], [T]}.
'lists:split'(_, _) -> error(eqwalizer_specs).

-spec 'lists:any'(fun((T) -> boolean()), [T]) -> boolean().
'lists:any'(_, _) -> error(eqwalizer_specs).

-spec 'lists:join'(T, [T]) -> [T].
'lists:join'(_, _) -> error(eqwalizer_specs).

-spec 'lists:enumerate'(integer(), [T]) -> [{integer(), T}].
'lists:enumerate'(_, _) -> error(eqwalizer_specs).

-spec 'lists:uniq'([T]) -> [T].
'lists:uniq'(_) -> error(eqwalizer_specs).

-spec 'lists:uniq'(fun((T) -> term()), [T]) -> [T].
'lists:uniq'(_, _) -> error(eqwalizer_specs).
