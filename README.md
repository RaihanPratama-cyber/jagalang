# JagaLang

A tiny, explainable domain-specific language for security-event triage,
built for Syntax Summit: Invent. Compile. Inspire.

Security analysts write detection rules in spreadsheets, SIEM query
languages, or prose. JagaLang makes the rule itself readable by the
analyst on duty, and every alert explains itself: each comparison that
fired is printed as a `because` line with the actual event values.

## Quick start

```bash
python3 main.py examples/soc.jaga examples/attack.json
python3 main.py examples/soc.jaga examples/clean.json
python3 -m unittest discover tests
```

No dependencies. Python 3.10+ standard library only.

## The language

```jaga
let brute_threshold = 5

rule "brute force login" severity high
  when failed_logins >= brute_threshold and success_after_failures == true
  then alert "Lock the account and force a password reset" score 80
end
```

- `let` binds a named threshold so policy numbers live in one place.
- `rule ... severity ... when ... then alert ... score ... end` is the
  only control structure. There are no loops to audit.
- Expressions support `and`, `or`, `not`, comparisons, arithmetic,
  strings, booleans, and event fields by name.
- Built-ins: `count(field)`, `contains(text, needle)` (case
  insensitive), `lower(text)`, `len(x)`.
- `#` starts a comment.

## Implementation

Hand-written lexer, recursive-descent parser, and tree-walking
interpreter in `jagalang.py` (about 250 lines). The parser builds a
tuple AST; the interpreter records a trace of every comparison so
alerts carry their own evidence. Unknown fields, syntax errors, and
division by zero raise `JagaError` with positions instead of failing
silently, because a detection rule that errors quietly is worse than
one that crashes loudly.

## Demo results

The bundled campus SOC program fires all four rules on the attack
event (total risk score 240) and none on the clean event. Tests: 13
passing, covering precedence, traces, built-ins, and error paths.

## AI disclosure

AI assisted with brainstorming, drafting, and code support. The
entrant reviewed, understood, and tested all code. JagaLang itself
contains no AI model; it is a deterministic interpreter.
