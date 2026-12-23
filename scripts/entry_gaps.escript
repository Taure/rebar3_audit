#!/usr/bin/env escript
%% Usage: entry_gaps.escript ADVISORIES_JSON BODY_MD
%% Prints how many erlang/otp advisories lack an entry. Run `rebar3 compile`
%% first.
main([In, Out]) ->
    Root = filename:dirname(filename:dirname(filename:absname(escript:script_name()))),
    true = code:add_patha(filename:join([Root, "_build", "default", "lib", "rebar3_audit", "ebin"])),
    io:format("~b~n", [rebar3_audit_entry_gaps:run(In, Out)]);
main(_) ->
    io:format(standard_error, "usage: entry_gaps.escript ADVISORIES_JSON BODY_MD~n", []),
    halt(2).
