#!/usr/bin/env python3
"""Fail if runtime Rust code uses unwrap/expect/panic/todo/unimplemented.

Test modules (everything after #[cfg(test)]) are excluded.
"""
import pathlib
import re
import sys

PATTERN = re.compile(r"\.unwrap\(\)|\.expect\(|panic!\(|todo!\(|unimplemented!\(")
hits = []
for path in sorted(pathlib.Path("src").rglob("*.rs")):
    text = path.read_text(encoding="utf-8")
    runtime = text.split("#[cfg(test)]", 1)[0]
    for number, line in enumerate(runtime.splitlines(), 1):
        if PATTERN.search(line):
            hits.append(f"{path}:{number}: {line.strip()}")
if hits:
    print("\n".join(hits))
    sys.exit(1)
print("runtime code has no unwrap/expect/panic")
