#!/usr/bin/env python3
"""Run a JagaLang program against a JSON security event."""
import json, sys
from jagalang import run_program, JagaError

def main(argv):
    if len(argv) != 3:
        print("usage: python3 main.py program.jaga event.json"); return 2
    src = open(argv[1], encoding="utf-8").read()
    event = json.load(open(argv[2], encoding="utf-8"))
    try:
        r = run_program(src, event)
    except JagaError as e:
        print(f"JagaLang error: {e}"); return 1
    for line in r.output:
        print(line)
    if not r.alerts:
        print("No alerts. Event looks clean.")
        return 0
    total = sum(a.score for a in r.alerts)
    for a in sorted(r.alerts, key=lambda x: -x.score):
        print(f"[{a.severity.upper()}] {a.rule} (score {a.score:g}): {a.message}")
        for t in a.trace:
            print(f"    because {t}")
    print(f"Total risk score: {total:g}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
