#!/usr/bin/env python3
"""Prepare a Barretenberg UltraHonk Solidity verifier for AVM library linking.

Barretenberg emits two large libraries (`RelationsLib` and `ZKTranscriptLib`)
as internal helpers. `puya-sol --delegatable --link-library` can move them into
their own AVM apps, but two source-level adjustments are needed:

1. `ZKTranscriptLib.loadProof` is `internal`. Make it `external` so the whole
   transcript library can be linked out of the main verifier.
2. Custom-error arguments on `require` add a lot of AVM bytecode. Strip them;
   the verifier still rejects the same conditions.

The transformation is intentionally strict: if the expected patterns are not
found, it fails instead of producing a verifier that might not link correctly.

Usage: split_honk_verifier.py INPUT.sol OUTPUT.sol
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


LOAD_PROOF_RE = re.compile(
    r"(function\s+loadProof\s*\([^)]*\)\s+)internal(\s+pure\b)"
)


def make_load_proof_external(source: str) -> tuple[str, bool]:
    new_source, count = LOAD_PROOF_RE.subn(r"\1external\2", source, count=1)
    return new_source, count == 1


def strip_require_error_arguments(source: str) -> tuple[str, int]:
    """Remove the second argument of every require(cond, error) call.

    The scanner tracks parentheses and ignores comments and string literals so
    commas inside expressions or messages do not confuse it.
    """
    out: list[str] = []
    i = 0
    n = len(source)
    changed = 0

    while i < n:
        match = re.search(r"\brequire\s*\(", source[i:])
        if not match:
            out.append(source[i:])
            break

        lparen = i + match.end() - 1
        out.append(source[i : lparen + 1])

        j = lparen + 1
        depth = 1
        last_top_level_comma = None
        state = "code"

        while j < n and depth > 0:
            char = source[j]
            nxt = source[j + 1] if j + 1 < n else ""

            if state == "code":
                if char == "/" and nxt == "/":
                    state = "line"
                    j += 2
                    continue
                if char == "/" and nxt == "*":
                    state = "block"
                    j += 2
                    continue
                if char in "'\"":
                    state = char
                    j += 1
                    continue
                if char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                elif char == "," and depth == 1:
                    last_top_level_comma = j
                j += 1
                continue

            if state == "line":
                if char == "\n":
                    state = "code"
                j += 1
                continue

            if state == "block":
                if char == "*" and nxt == "/":
                    state = "code"
                    j += 2
                    continue
                j += 1
                continue

            # String literal.
            if char == "\\":
                j += 2
                continue
            if char == state:
                state = "code"
            j += 1

        if last_top_level_comma is not None:
            out.append(source[lparen + 1 : last_top_level_comma])
            out.append(")")
            changed += 1
        else:
            out.append(source[lparen + 1 : j])

        i = j

    return "".join(out), changed


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2

    source_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])
    source = source_path.read_text()

    source, load_proof_changed = make_load_proof_external(source)
    if not load_proof_changed:
        print(
            "error: could not find ZKTranscriptLib.loadProof(...) internal pure; "
            "the Barretenberg verifier layout may have changed",
            file=sys.stderr,
        )
        return 1

    source, requires_changed = strip_require_error_arguments(source)
    if requires_changed == 0:
        print(
            "error: no require(condition, error) calls found; refusing to emit "
            "an unmodified verifier",
            file=sys.stderr,
        )
        return 1

    output_path.write_text(source)
    print(
        f"prepared {output_path}: made loadProof external, "
        f"stripped {requires_changed} require error arguments"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
