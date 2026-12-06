"""JagaLang: a tiny explainable DSL for security-event triage rules.

Grammar (informal):
  program   := statement*
  statement := "let" IDENT "=" expr
             | "rule" STRING "severity" IDENT "when" expr
               "then" "alert" STRING "score" NUMBER "end"
             | "print" expr
  expr      := or_expr
  or_expr   := and_expr ("or" and_expr)*
  and_expr  := not_expr ("and" not_expr)*
  not_expr  := "not" not_expr | comparison
  comparison:= additive (("=="|"!="|">="|"<="|">"|"<") additive)?
  additive  := term (("+"|"-") term)*
  term      := factor (("*"|"/") factor)*
  factor    := NUMBER | STRING | "true" | "false" | IDENT
             | IDENT "(" [expr ("," expr)*] ")" | "(" expr ")" | "-" factor

Identifiers resolve first against `let` variables, then event fields.
Built-ins: count(field), contains(text, needle), lower(text), len(x).
Every rule evaluation returns a human-readable trace of each comparison,
so an analyst can see exactly why an alert fired.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field as dc_field

TOKEN_RE = re.compile(r'''
    (?P<ws>\s+)
  | (?P<comment>\#[^\n]*)
  | (?P<string>"[^"]*")
  | (?P<number>\d+(?:\.\d+)?)
  | (?P<op>==|!=|>=|<=|>|<|=|\+|-|\*|/|\(|\)|,)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
''', re.VERBOSE)

KEYWORDS = {"let", "rule", "severity", "when", "then", "alert", "score",
            "end", "print", "and", "or", "not", "true", "false"}


class JagaError(Exception):
    pass


@dataclass
class Token:
    kind: str
    value: str
    pos: int


def tokenize(src: str) -> list[Token]:
    toks, i = [], 0
    while i < len(src):
        m = TOKEN_RE.match(src, i)
        if not m:
            raise JagaError(f"unexpected character {src[i]!r} at {i}")
        i = m.end()
        kind = m.lastgroup
        if kind in ("ws", "comment"):
            continue
        val = m.group()
        if kind == "ident" and val in KEYWORDS:
            kind = val
        toks.append(Token(kind, val, m.start()))
    toks.append(Token("eof", "", len(src)))
    return toks


# AST nodes are tuples: (tag, ...)
class Parser:
    def __init__(self, toks):
        self.toks, self.i = toks, 0

    def peek(self):
        return self.toks[self.i]

    def take(self, kind=None):
        t = self.toks[self.i]
        if kind and t.kind != kind:
            raise JagaError(f"expected {kind}, got {t.kind} {t.value!r} at {t.pos}")
        self.i += 1
        return t

    def accept(self, kind):
        if self.peek().kind == kind:
            self.i += 1
            return True
        return False

    def parse_program(self):
        stmts = []
        while self.peek().kind != "eof":
            stmts.append(self.parse_statement())
        return stmts

    def parse_statement(self):
        k = self.peek().kind
        if k == "let":
            self.take("let"); name = self.take("ident").value
            self.take("op")  # =
            return ("let", name, self.parse_expr())
        if k == "print":
            self.take("print")
            return ("print", self.parse_expr())
        if k == "rule":
            self.take("rule")
            name = self.take("string").value[1:-1]
            self.take("severity"); sev = self.take("ident").value
            self.take("when"); cond = self.parse_expr()
            self.take("then"); self.take("alert")
            msg = self.take("string").value[1:-1]
            self.take("score"); score = float(self.take("number").value)
            self.take("end")
            return ("rule", name, sev, cond, msg, score)
        t = self.peek()
        raise JagaError(f"unexpected {t.kind} {t.value!r} at {t.pos}")

    def parse_expr(self):
        node = self.parse_and()
        while self.accept("or"):
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.accept("and"):
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.accept("not"):
            return ("not", self.parse_not())
        return self.parse_comparison()

    def parse_comparison(self):
        node = self.parse_additive()
        if self.peek().kind == "op" and self.peek().value in ("==", "!=", ">=", "<=", ">", "<"):
            op = self.take("op").value
            node = ("cmp", op, node, self.parse_additive())
        return node

    def parse_additive(self):
        node = self.parse_term()
        while self.peek().kind == "op" and self.peek().value in ("+", "-"):
            op = self.take("op").value
            node = ("bin", op, node, self.parse_term())
        return node

    def parse_term(self):
        node = self.parse_factor()
        while self.peek().kind == "op" and self.peek().value in ("*", "/"):
            op = self.take("op").value
            node = ("bin", op, node, self.parse_factor())
        return node

    def parse_factor(self):
        t = self.peek()
        if t.kind == "number":
            self.take(); return ("num", float(t.value))
        if t.kind == "string":
            self.take(); return ("str", t.value[1:-1])
        if t.kind == "true":
            self.take(); return ("bool", True)
        if t.kind == "false":
            self.take(); return ("bool", False)
        if t.kind == "ident":
            self.take()
            if self.peek().kind == "op" and self.peek().value == "(":
                self.take("op"); args = []
                if not (self.peek().kind == "op" and self.peek().value == ")"):
                    args.append(self.parse_expr())
                    while self.peek().kind == "op" and self.peek().value == ",":
                        self.take("op"); args.append(self.parse_expr())
                close = self.take("op")
                if close.value != ")":
                    raise JagaError("expected ) in call")
                return ("call", t.value, args)
            return ("var", t.value)
        if t.kind == "op" and t.value == "(":
            self.take("op"); node = self.parse_expr()
            close = self.take("op")
            if close.value != ")":
                raise JagaError("expected )")
            return node
        if t.kind == "op" and t.value == "-":
            self.take("op"); return ("neg", self.parse_factor())
        raise JagaError(f"unexpected {t.kind} {t.value!r} at {t.pos}")


@dataclass
class Alert:
    rule: str
    severity: str
    message: str
    score: float
    trace: list = dc_field(default_factory=list)


class Interpreter:
    def __init__(self, event: dict):
        self.event = event
        self.vars = {}
        self.alerts: list[Alert] = []
        self.output: list[str] = []
        self._trace: list[str] = []

    def run(self, stmts):
        for s in stmts:
            if s[0] == "let":
                self.vars[s[1]] = self.eval(s[2])
            elif s[0] == "print":
                self.output.append(str(self.eval(s[1])))
            elif s[0] == "rule":
                _, name, sev, cond, msg, score = s
                self._trace = []
                if self.eval(cond):
                    self.alerts.append(Alert(name, sev, msg, score, list(self._trace)))
        return self

    def eval(self, node):
        tag = node[0]
        if tag in ("num", "str", "bool"):
            return node[1]
        if tag == "var":
            if node[1] in self.vars:
                return self.vars[node[1]]
            if node[1] in self.event:
                return self.event[node[1]]
            raise JagaError(f"unknown field or variable: {node[1]}")
        if tag == "neg":
            return -self.eval(node[1])
        if tag == "not":
            return not self.eval(node[1])
        if tag == "and":
            return bool(self.eval(node[1])) and bool(self.eval(node[2]))
        if tag == "or":
            return bool(self.eval(node[1])) or bool(self.eval(node[2]))
        if tag == "bin":
            _, op, a, b = node
            x, y = self.eval(a), self.eval(b)
            if op == "+": return x + y
            if op == "-": return x - y
            if op == "*": return x * y
            if y == 0: raise JagaError("division by zero")
            return x / y
        if tag == "cmp":
            _, op, a, b = node
            x, y = self.eval(a), self.eval(b)
            r = {"==": x == y, "!=": x != y, ">=": x >= y,
                 "<=": x <= y, ">": x > y, "<": x < y}[op]
            self._trace.append(f"{x!r} {op} {y!r} -> {r}")
            return r
        if tag == "call":
            _, name, args = node
            vals = [self.eval(a) for a in args]
            if name == "count":
                v = vals[0]
                return len(v) if isinstance(v, (list, tuple)) else v
            if name == "contains":
                return str(vals[1]).lower() in str(vals[0]).lower()
            if name == "lower":
                return str(vals[0]).lower()
            if name == "len":
                return len(vals[0])
            raise JagaError(f"unknown function: {name}")
        raise JagaError(f"bad node {tag}")


def run_program(src: str, event: dict) -> Interpreter:
    return Interpreter(event).run(Parser(tokenize(src)).parse_program())
