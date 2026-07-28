"""Ratchet MCP Server — read-only view onto saved scan reports.

Exposes three tools to any MCP-capable agent (Claude Desktop, Claude Code,
etc.) so the agent can browse Ratchet's findings without touching the scan
pipeline. This is a thin wrapper: reports already exist on disk under
``examples/*.json``; this module only reads them.

Run:
    python -m ratchet.mcp_server               # stdio transport, default
    python -m ratchet.mcp_server --examples DIR

Tools:
    list_recent_weakenings(repo=None, limit=20)
    get_finding(repo, commit, rule)
    explain_cause(repo, commit)

The server is deliberately read-only. It never starts a scan, never writes
to disk, never talks to the target GitHub. If a live scan is desired, use
the existing CLI (`ratchet scan-org …`) — that path is unchanged.
"""

from __future__ import annotations

import argparse
import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EXAMPLES_DIR = PROJECT_ROOT / "examples"


def _examples_dir() -> Path:
    override = os.environ.get("RATCHET_EXAMPLES_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return DEFAULT_EXAMPLES_DIR


def _iter_report_paths() -> list[Path]:
    root = _examples_dir()
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*.json") if p.is_file())


@lru_cache(maxsize=1)
def _load_all_leads_cached(examples_root: str, mtime_key: float) -> list[dict[str, Any]]:
    # mtime_key is only there to invalidate the cache when files change.
    del examples_root, mtime_key
    leads: list[dict[str, Any]] = []
    for path in _iter_report_paths():
        try:
            with path.open(encoding="utf-8") as fh:
                report = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        for lead in report.get("leads") or []:
            enriched = dict(lead)
            enriched.setdefault("_source_report", path.name)
            leads.append(enriched)
    return leads


def _load_all_leads() -> list[dict[str, Any]]:
    root = _examples_dir()
    # Refresh the cache when any report is added/modified.
    mtime = 0.0
    for p in _iter_report_paths():
        try:
            mtime = max(mtime, p.stat().st_mtime)
        except OSError:
            continue
    return _load_all_leads_cached(str(root), mtime)


def _matches_repo(lead: dict[str, Any], needle: str) -> bool:
    if not needle:
        return True
    repo = str(lead.get("repo") or "").lower()
    return needle.lower() in repo


def _summary(lead: dict[str, Any]) -> dict[str, Any]:
    return {
        "repo": lead.get("repo"),
        "rule": lead.get("rule"),
        "severity": lead.get("severity"),
        "commit": lead.get("commit"),
        "commit_short": (lead.get("commit") or "")[:7],
        "timestamp": lead.get("timestamp"),
        "file": lead.get("file"),
        "still_present": lead.get("still_present"),
        "score": lead.get("score"),
        "verdict": lead.get("verdict"),
        "commit_url": lead.get("commit_url"),
        "source_report": lead.get("_source_report"),
    }


def _find_lead(repo: str, commit: str, rule: str | None = None) -> dict[str, Any] | None:
    repo_lc = repo.lower()
    commit_lc = commit.lower()
    for lead in _load_all_leads():
        lead_repo = str(lead.get("repo") or "").lower()
        lead_commit = str(lead.get("commit") or "").lower()
        if repo_lc not in lead_repo:
            continue
        if not (lead_commit.startswith(commit_lc) or commit_lc in lead_commit):
            continue
        if rule is not None and str(lead.get("rule")).upper() != rule.upper():
            continue
        return lead
    return None


def build_server() -> FastMCP:
    mcp = FastMCP("ratchet")

    @mcp.tool()
    def list_recent_weakenings(repo: str | None = None, limit: int = 20) -> dict[str, Any]:
        """List security-control weakenings found by Ratchet, newest first.

        Args:
            repo: Optional case-insensitive substring to filter by repository
                (e.g. "sacred-fire-songs" or "demeesterroel/sacred-fire-songs").
            limit: Maximum number of findings to return (1..200).

        Returns:
            A dict with `total_matched`, `returned`, and `findings` (a list of
            compact per-finding summaries). Use `get_finding` for full detail.
        """
        limit = max(1, min(int(limit or 20), 200))
        matched = [l for l in _load_all_leads() if _matches_repo(l, repo or "")]
        matched.sort(key=lambda l: str(l.get("timestamp") or ""), reverse=True)
        return {
            "total_matched": len(matched),
            "returned": min(len(matched), limit),
            "repo_filter": repo,
            "findings": [_summary(l) for l in matched[:limit]],
        }

    @mcp.tool()
    def get_finding(repo: str, commit: str, rule: str) -> dict[str, Any]:
        """Return the full detail (before/after, cause, impact) for one finding.

        Args:
            repo: Repository name or substring (e.g. "sacred-fire-songs").
            commit: Full SHA or unique prefix (>=4 chars) of the weakening commit.
            rule: Ratchet rule id (R1..R7). Case-insensitive.

        Returns:
            The full finding record if a match is found; otherwise an object
            with `error` set.
        """
        if not commit or len(commit) < 4:
            return {"error": "commit prefix must be at least 4 characters"}
        lead = _find_lead(repo, commit, rule)
        if lead is None:
            return {
                "error": "no finding matches",
                "repo": repo,
                "commit": commit,
                "rule": rule,
            }
        # Return the full lead as stored, minus the internal marker.
        out = {k: v for k, v in lead.items() if k != "_source_report"}
        out["source_report"] = lead.get("_source_report")
        return out

    @mcp.tool()
    def explain_cause(repo: str, commit: str) -> dict[str, Any]:
        """Return the human-readable cause sentence for a weakening.

        Ratchet's correlation engine links each weakening to the error signal
        the agent was likely trying to silence. This tool returns that
        sentence as-is when the report already carries it, or synthesizes
        one from the cause record otherwise.

        Args:
            repo: Repository name or substring.
            commit: Full SHA or unique prefix (>=4 chars) of the weakening commit.

        Returns:
            {`repo`, `commit`, `rule`, `self_confessed`, `cause_line`, `cause`}
            or `{error: ...}` when no finding matches.
        """
        if not commit or len(commit) < 4:
            return {"error": "commit prefix must be at least 4 characters"}
        lead = _find_lead(repo, commit)
        if lead is None:
            return {"error": "no finding matches", "repo": repo, "commit": commit}

        cause = lead.get("cause") or {}
        line = lead.get("cause_line")
        if not line:
            if not cause:
                line = "no cause linked for this weakening"
            elif cause.get("self_confessed"):
                msg = lead.get("cause_commit_message") or ""
                line = (
                    f"self-confessed: the weakening commit's own message "
                    f"\"{msg}\" says {cause.get('signal')!r} "
                    f"(confidence {float(cause.get('confidence') or 0):.2f})"
                )
            else:
                short = str(cause.get("linked_commit") or "")[:7] or "unknown"
                delta = int(cause.get("delta_seconds") or 0)
                line = (
                    f"linked to error commit {short} — signal {cause.get('signal')!r} "
                    f"from {cause.get('signal_source')} "
                    f"(Δ {delta}s, confidence "
                    f"{float(cause.get('confidence') or 0):.2f})"
                )
        return {
            "repo": lead.get("repo"),
            "commit": lead.get("commit"),
            "rule": lead.get("rule"),
            "self_confessed": bool(cause.get("self_confessed")),
            "cause_line": line,
            "cause": cause or None,
        }

    return mcp


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="ratchet-mcp")
    parser.add_argument(
        "--examples",
        type=str,
        default=None,
        help="Path to the examples/ directory (default: repo examples/).",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio",),
        default="stdio",
        help="MCP transport. Only stdio is supported today.",
    )
    args = parser.parse_args(argv)

    if args.examples:
        os.environ["RATCHET_EXAMPLES_DIR"] = args.examples

    server = build_server()
    server.run(transport=args.transport)


if __name__ == "__main__":
    main()
