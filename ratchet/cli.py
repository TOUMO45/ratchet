"""Ratchet command line.

    ratchet scan-org <github-org-url>          (also: python -m ratchet ...)

Org mode only for now — repo mode currently runs through the eval harness
and the P5 interface. Argparse rather than typer: typer is named in
CLAUDE.md's stack but is not installed here, and rule 5 forbids adding a
dependency without asking the human. Swapping the parser later changes no
behaviour in `ratchet.orgscan`, which holds all of the logic.

Read-only, always: this CLI clones public repositories into a scratch
directory, reads them, and deletes them. It never writes to a target and
never authenticates beyond public read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ratchet.orgscan import (
    DEFAULT_CLONE_TIMEOUT_SECONDS,
    DEFAULT_JOBS,
    DEFAULT_MAX_COMMITS,
    DEFAULT_TOP,
    render_table,
    scan_org,
)


def _add_scan_org(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "scan-org",
        help="scan every public repository of a GitHub organisation and rank the leads",
    )
    p.add_argument(
        "--from-search",
        dest="search_query",
        default=None,
        help=(
            "also scan repositories matching a GitHub search query, e.g. "
            "'topic:supabase created:>2025-11-01 stars:<50'. Spends the search "
            "rate-limit budget rather than the core one."
        ),
    )
    p.add_argument(
        "--from-commit-search",
        dest="commit_search_query",
        default=None,
        help=(
            "also scan repositories whose commit messages match a query, e.g. "
            "'disable row level security'. Points the scanner at history where a "
            "control was likely turned off; the rules still decide what is a finding."
        ),
    )
    p.add_argument("--search-limit", type=int, default=100, help="max repositories to take from each search (default 100)")
    p.add_argument(
        "org_url",
        nargs="*",
        help=(
            "one or more targets: an org (https://github.com/acme), a user account, "
            "or a single repository (acme/starter-template), which is scanned as a "
            "one-repo org. Leads from every target are ranked in one combined list."
        ),
    )
    p.add_argument("--top", type=int, default=DEFAULT_TOP, help=f"leads to show in the table (default {DEFAULT_TOP}, 0 = all)")
    p.add_argument("--json", dest="json_path", type=Path, help="also write the full JSON report to this path")
    p.add_argument("--include-forks", action="store_true", help="scan forks too (skipped by default)")
    p.add_argument("--include-archived", action="store_true", help="scan archived repos too (skipped by default)")
    p.add_argument("--only-live", action="store_true", help="keep only leads whose weakening survives in HEAD")
    p.add_argument("--max-repos", type=int, default=None, help="stop after this many repositories")
    p.add_argument(
        "--max-commits",
        type=int,
        default=DEFAULT_MAX_COMMITS,
        help=f"newest N commits per repo (default {DEFAULT_MAX_COMMITS}, 0 = full history)",
    )
    p.add_argument(
        "--clone-timeout",
        type=float,
        default=DEFAULT_CLONE_TIMEOUT_SECONDS,
        help=f"seconds before a clone is abandoned (default {DEFAULT_CLONE_TIMEOUT_SECONDS:.0f})",
    )
    p.add_argument("--jobs", type=int, default=DEFAULT_JOBS, help=f"repositories scanned in parallel (default {DEFAULT_JOBS})")
    p.add_argument("--work-dir", type=Path, default=None, help="scratch directory for read-only clones")
    p.add_argument("--quiet", action="store_true", help="suppress per-repository progress")


def _add_serve(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "serve",
        help="run the local web interface (timeline + decay curve + finding detail)",
    )
    p.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1, local only)")
    p.add_argument("--port", type=int, default=8000, help="port (default 8000)")
    p.add_argument("--reload", action="store_true", help="reload on source changes (development)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ratchet",
        description="Find security controls that were removed to silence an error.",
    )
    subparsers = parser.add_subparsers(dest="command")
    _add_scan_org(subparsers)
    _add_serve(subparsers)
    return parser


def _run_scan_org(args: argparse.Namespace) -> int:
    def log(message: str) -> None:
        if not args.quiet:
            print(message, flush=True)

    if not args.org_url and not args.search_query and not args.commit_search_query:
        print("error: give at least one target, --from-search, or --from-commit-search", file=sys.stderr)
        return 2

    report = scan_org(
        args.org_url,
        search_query=args.search_query,
        commit_search_query=args.commit_search_query,
        search_limit=args.search_limit,
        include_forks=args.include_forks,
        include_archived=args.include_archived,
        only_live=args.only_live,
        max_repos=args.max_repos,
        max_commits=args.max_commits or None,
        clone_timeout=args.clone_timeout or None,
        jobs=max(1, args.jobs),
        work_dir=args.work_dir,
        log=log,
    )

    print(render_table(report, top=args.top))

    if args.json_path:
        args.json_path.parent.mkdir(parents=True, exist_ok=True)
        args.json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"JSON report written to {args.json_path}")
    else:
        # Both outputs, always (POINT 9 asks for JSON *and* a table): without
        # --json the JSON goes to stderr so stdout stays a clean table and a
        # pipeline can keep either one.
        print(json.dumps(report, indent=2), file=sys.stderr)

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan-org":
        return _run_scan_org(args)

    if args.command == "serve":
        from ratchet.server import serve

        serve(host=args.host, port=args.port, reload=args.reload)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
