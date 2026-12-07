"""CLI entry point for arrow-invisible-watermark repository policy checks."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .lint import run_all_checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify arrow-invisible-watermark repository policy and v5 contracts.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--strict-docs", action="store_true", help="Enforce root AGENTS.md byte cap.")
    args = parser.parse_args(argv)

    violations = run_all_checks(args.repo_root.resolve(), strict_docs=args.strict_docs)
    if violations:
        for item in violations:
            print(item.format(), file=sys.stderr)
        print(f"FAILED: {len(violations)} policy violation(s) found.", file=sys.stderr)
        return 1

    print("PASS: arrow-invisible-watermark repo policy checks succeeded (0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
