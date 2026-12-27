"""lockpin CLI: init / verify / diff / approve. Exit 0 ok, 1 drift, 2 error."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import build_lock, diff_entries, discover, format_diff, read_lock, write_lock

DEFAULT_LOCK = "lockpin.lock.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lockpin",
        description="Package-lock for MCP tools and agent skills. Pins what you "
        "approved in your repo; CI fails when a committed config, tool snapshot "
        "or skill changes without review. Static scan only — never executes a server.",
    )
    parser.add_argument("--version", action="version", version=f"lockpin {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name, help_text in [
        ("init", "scan and write the lockfile"),
        ("verify", "scan and fail (exit 1) if anything drifted"),
        ("diff", "show drift without failing"),
        ("approve", "accept current state and rewrite the lockfile"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("paths", nargs="*", help="files/dirs to scan (default: .)")
        p.add_argument("--lock", default=DEFAULT_LOCK, help=f"lockfile path (default {DEFAULT_LOCK})")
        p.add_argument("--json", action="store_true", help="machine-readable output (verify/diff)")
    args = parser.parse_args(argv)
    lock_path = Path(args.lock)
    entries, errors = discover([Path(p) for p in (args.paths or ["."])])
    if errors:  # fail closed: never silently pin less than expected
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 2
    if not any(entries.values()):
        print("error: nothing found to lock (no MCP config, tools snapshot or SKILL.md)", file=sys.stderr)
        return 2
    counts = ", ".join(f"{len(v)} {k}" for k, v in entries.items())

    if args.cmd in ("init", "approve"):
        if args.cmd == "init" and lock_path.exists():
            print(f"error: {lock_path} exists; use 'approve' to update it", file=sys.stderr)
            return 2
        if args.cmd == "approve" and lock_path.exists():
            try:
                print(format_diff(diff_entries(read_lock(lock_path)["entries"], entries)))
            except (ValueError, OSError, RecursionError) as e:
                print(f"error: {e}", file=sys.stderr)
                return 2
        try:
            write_lock(build_lock(entries), lock_path)
        except OSError as e:
            print(f"error: cannot write {lock_path}: {e}", file=sys.stderr)
            return 2
        print(f"lockpin: wrote {lock_path} ({counts})")
        return 0

    if not lock_path.exists():
        print(f"error: {lock_path} not found; run 'lockpin init' first", file=sys.stderr)
        return 2
    try:
        old = read_lock(lock_path)["entries"]
    except (ValueError, OSError, RecursionError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    changes = diff_entries(old, entries)
    if args.json:
        print(json.dumps({"ok": not changes, "changes": changes}, indent=2))
    else:
        print(format_diff(changes))
    return 1 if (changes and args.cmd == "verify") else 0


if __name__ == "__main__":
    raise SystemExit(main())
