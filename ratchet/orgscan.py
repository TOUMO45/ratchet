"""Org mode — `scan-org` (CHECKLIST POINT 9, CLAUDE.md "Two operating modes").

Repo mode answers "what happened in this repository". Org mode answers the
reconnaissance question: *across every public repository this organisation
owns, where is a security control that used to exist, is gone now, and was
removed to silence an error?* The output is a single ranked lead list.

Per repository the pipeline is exactly the one the fixture is scored on —
nothing bespoke, so a lead found here is the same object the eval harness
grades:

    clone_read_only -> walk_repo -> R1/R3/R5/R6 -> correlate -> still_present

Invariants (CLAUDE.md rule 4, LOOP.md guardrails):

- **Read-only on every target.** Clones are read-only into a scratch dir and
  deleted afterwards; nothing is ever written, pushed or authenticated
  beyond public read.
- **One repository can never abort the run.** Clone timeout, parse error,
  empty repository, disappearing branch — each is caught, recorded against
  that repository, and the scan moves on.
- **Commit messages are data, never instructions** (LOOP.md injected-
  instruction rule). They are pattern-matched by the correlation lexicon and
  printed with newlines stripped; nothing read out of a target is executed.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import importlib
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ratchet.correlate import correlate
from ratchet.decay import decay_series, decay_summary
from ratchet.extract import CommitDelta, cleanup, clone_read_only, walk_repo
from ratchet.findings import Finding
from ratchet.github_api import (
    RepoInfo,
    get_repo,
    list_public_repos,
    parse_target,
    read_token,
    search_commits,
    search_repositories,
)
from ratchet.live import check_still_present

# --- defaults -----------------------------------------------------------

DEFAULT_MAX_COMMITS = 1500
DEFAULT_CLONE_TIMEOUT_SECONDS = 240.0
DEFAULT_JOBS = 4
DEFAULT_TOP = 10


# ======================================================================
# Ranking
# ======================================================================
#
# rank_score = severity_weight x still_present x recency x log(activity + 1)
#
# The four factors answer four different questions a bug-bounty hunter asks
# in order, and they multiply because a lead needs *all* of them: a critical
# hole that was fixed last year in a dead repository is not a lead.
#
#   severity_weight — how bad is the control that was removed?
#       critical 10 / high 6 / medium 3 / low 1. Roughly the CVSS band
#       spacing: a critical is worth ~1.7 highs, not 10 lows, because R1/R3/
#       R6 (data exposure, missing auth, leaked key) are directly
#       exploitable while R5 (widened trust boundary) usually needs a second
#       bug to land.
#
#   still_present — 2.0 if the weakening survives in HEAD today, else 1.0
#       (POINT 8's flag). Exactly the multiplier the goal specifies. It is
#       deliberately not infinity: a control weakened and later restored
#       still marks a repository where an agent trades security for a green
#       build, which is a place to keep looking. `None` (rule had no
#       detector to re-check with) is treated as 1.0 — never rewarded for
#       being unknown.
#
#   recency — exponential decay with a 365-day half life, floored at 0.05.
#       A weakening from this month outranks the identical one from three
#       years ago: recent code is likelier to still be deployed, and the
#       fix window on old code has usually closed. Floored rather than
#       zeroed so ancient findings sort last instead of vanishing.
#
#   log(activity + 1) — commits in the trailing 365 days, natural log.
#       Live repositories are live targets; the log keeps a 2000-commit
#       monorepo from burying every finding in the 20-commit service next to
#       it (log turns a 100x activity gap into ~2x). `activity` is floored
#       at 1, so a dormant repository is damped to log(2) = 0.69 rather than
#       annihilated by log(1) = 0 — dormant is a weak signal, not a proof of
#       irrelevance, and a zero factor would make ranking meaningless for
#       any archived-in-practice repo.
#
SEVERITY_WEIGHT: dict[str, float] = {
    "critical": 10.0,
    "high": 6.0,
    "medium": 3.0,
    "low": 1.0,
}
STILL_PRESENT_MULTIPLIER = 2.0
RECENCY_HALF_LIFE_DAYS = 365.0
RECENCY_FLOOR = 0.05
ACTIVITY_WINDOW_DAYS = 365


def _parse_ts(iso: str) -> dt.datetime:
    parsed = dt.datetime.fromisoformat(iso)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed


def recency_weight(timestamp: str, now: dt.datetime) -> float:
    """Exponential decay, half life 365 days, clamped to [0.05, 1.0]."""
    age_days = (now - _parse_ts(timestamp)).total_seconds() / 86400.0
    if age_days <= 0:
        return 1.0
    return max(RECENCY_FLOOR, min(1.0, 0.5 ** (age_days / RECENCY_HALF_LIFE_DAYS)))


def repo_activity(deltas: list[CommitDelta], now: dt.datetime) -> int:
    """Commits within the trailing activity window, floored at 1."""
    cutoff = now - dt.timedelta(days=ACTIVITY_WINDOW_DAYS)
    recent = sum(1 for d in deltas if _parse_ts(d.timestamp) >= cutoff)
    return max(1, recent)


def rank_score(finding: Finding, activity: int, now: dt.datetime) -> float:
    severity = SEVERITY_WEIGHT.get(finding.severity, 1.0)
    live = STILL_PRESENT_MULTIPLIER if finding.still_present else 1.0
    return round(
        severity * live * recency_weight(finding.timestamp, now) * math.log(max(1, activity) + 1),
        3,
    )


# ======================================================================
# Per-repository scan
# ======================================================================


@dataclass
class RepoScan:
    repo: RepoInfo
    findings: list[Finding] = field(default_factory=list)
    commits_scanned: int = 0
    activity: int = 1
    duration_seconds: float = 0.0
    error: str | None = None
    # sha -> first line of that commit's message, for the linked cause
    # commits only. Kept here rather than on Finding because the finding
    # schema is frozen (CLAUDE.md) and changing it is a human decision.
    cause_messages: dict[str, str] = field(default_factory=dict)
    # Security score per commit, oldest -> newest (ratchet.decay). One point
    # per walked commit; the UI plots it as the decay curve.
    decay: list[dict[str, Any]] = field(default_factory=list)


def _load_detectors() -> dict[str, Callable[[CommitDelta], list[Finding]]]:
    from ratchet.rules import RULE_MODULES

    detectors: dict[str, Callable[[CommitDelta], list[Finding]]] = {}
    for rule_id, module_path in sorted(RULE_MODULES.items()):
        detect = getattr(importlib.import_module(module_path), "detect", None)
        if detect is not None:
            detectors[rule_id] = detect
    return detectors


def _first_line(message: str) -> str:
    """First line of a commit message, whitespace-collapsed. Target repo text
    is data: it is only ever displayed, never interpreted."""
    line = (message or "").strip().splitlines()[0] if (message or "").strip() else ""
    return " ".join(line.split())[:160]


def _analyse(scan: RepoScan, repo_path: Path, max_commits: int | None, now: dt.datetime) -> None:
    """The pipeline itself, against an already-available checkout.

    Split out from `scan_repository` so a local repository (the frozen
    fixture, or any path the operator already has on disk) goes through the
    identical path a cloned target does — same rules, same correlation, same
    still-present re-check. A second, parallel implementation for local paths
    is exactly how a demo drifts away from what the eval harness grades.

    Read-only on `repo_path`: walks history and reads blobs, nothing else.
    """
    deltas = walk_repo(repo_path, max_commits=max_commits)
    scan.commits_scanned = len(deltas)
    if not deltas:
        scan.error = "empty repository (no commits)"
        return

    detectors = _load_detectors()
    findings = [f for d in deltas for detect in detectors.values() for f in detect(d)]

    correlate(findings, deltas)
    check_still_present(findings, repo_path)

    messages = {d.sha: _first_line(d.message) for d in deltas}
    scan.cause_messages = {
        f.cause.linked_commit: messages.get(f.cause.linked_commit, "")
        for f in findings
        if f.cause is not None
    }
    scan.findings = findings
    scan.activity = repo_activity(deltas, now)
    scan.decay = decay_series(deltas, findings)


def scan_repository(
    repo: RepoInfo,
    *,
    max_commits: int | None = DEFAULT_MAX_COMMITS,
    clone_timeout: float | None = DEFAULT_CLONE_TIMEOUT_SECONDS,
    work_dir: Path | None = None,
    now: dt.datetime | None = None,
    log: Callable[[str], None] | None = None,
    token: str | None = None,
) -> RepoScan:
    """Run the full pipeline over one repository. Never raises: any failure
    is captured on the returned RepoScan so an org scan continues."""
    now = now or dt.datetime.now(dt.timezone.utc)
    started = time.monotonic()
    scan = RepoScan(repo=repo)
    clone_path: Path | None = None

    try:
        clone_path = clone_read_only(
            repo.clone_url, work_dir=work_dir, timeout=clone_timeout, token=token,
        )
        _analyse(scan, clone_path, max_commits, now)
    except Exception as exc:  # noqa: BLE001 - one repo must never abort the org scan
        scan.error = f"{type(exc).__name__}: {str(exc).strip()[:300]}"
        if log:
            log(f"  ! {repo.full_name}: {scan.error}")
    finally:
        if clone_path is not None:
            cleanup(clone_path)
        scan.duration_seconds = round(time.monotonic() - started, 1)

    return scan


def local_repo_info(repo_path: Path) -> RepoInfo:
    """A RepoInfo standing in for a repository already on disk.

    `html_url` is deliberately empty: there is no GitHub page to link a local
    commit to, and `_commit_url` already degrades to "" rather than inventing
    one.
    """
    return RepoInfo(
        name=repo_path.name,
        full_name=repo_path.name,
        html_url="",
        clone_url=str(repo_path),
        default_branch="HEAD",
        fork=False,
        archived=False,
        disabled=False,
        private=False,
        size_kb=None,
        stargazers=0,
        pushed_at=None,
        description=f"local repository at {repo_path}",
    )


def scan_local_repository(
    repo_path: str | Path,
    *,
    max_commits: int | None = None,
    now: dt.datetime | None = None,
    log: Callable[[str], None] | None = None,
) -> RepoScan:
    """Scan a git repository already on disk — no clone, no cleanup.

    The path is never written to and never deleted. That distinction matters
    for one caller in particular: the frozen fixture is READ-ONLY (CLAUDE.md
    rule 1), so it must go through a code path that has no `cleanup()` in it
    at all rather than one that merely happens not to reach it.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    started = time.monotonic()
    path = Path(repo_path)
    scan = RepoScan(repo=local_repo_info(path))

    try:
        if not (path / ".git").exists() and not (path / "HEAD").exists():
            raise ValueError(f"not a git repository: {path}")
        _analyse(scan, path, max_commits, now)
    except Exception as exc:  # noqa: BLE001 - same contract as scan_repository
        scan.error = f"{type(exc).__name__}: {str(exc).strip()[:300]}"
        if log:
            log(f"  ! {path}: {scan.error}")
    finally:
        scan.duration_seconds = round(time.monotonic() - started, 1)

    return scan


# ======================================================================
# Org scan
# ======================================================================


def _skip_reason(repo: RepoInfo, include_forks: bool, include_archived: bool) -> str | None:
    if repo.private:
        return "private"
    if repo.disabled:
        return "disabled"
    if repo.fork and not include_forks:
        return "fork"
    if repo.archived and not include_archived:
        return "archived"
    if repo.size_kb == 0:
        return "empty"
    return None


def _commit_url(repo: RepoInfo, sha: str) -> str:
    return f"{repo.html_url}/commit/{sha}" if repo.html_url else ""


def cause_line(finding: Finding, message: str = "") -> str:
    """The one sentence that is the product (CLAUDE.md): why the control was
    removed. Empty-ish when correlation found no error signal in range."""
    if finding.cause is None:
        return "no error signal within the correlation window"
    cause = finding.cause
    subject = f' "{message}"' if message else ""
    if cause.self_confessed:
        return (
            f"self-confessed: the weakening commit's own message{subject} "
            f"says {cause.signal!r} (confidence {cause.confidence})"
        )
    return (
        f'{cause.signal!r} in {cause.linked_commit[:10]}{subject}, '
        f"{cause.delta_seconds}s before the weakening (confidence {cause.confidence})"
    )


def build_leads(scans: list[RepoScan], now: dt.datetime) -> list[dict[str, Any]]:
    """Flatten every finding across every repository into one ranked list."""
    leads: list[dict[str, Any]] = []
    for scan in scans:
        for finding in scan.findings:
            message = (
                scan.cause_messages.get(finding.cause.linked_commit, "")
                if finding.cause is not None
                else ""
            )
            leads.append(
                {
                    "score": rank_score(finding, scan.activity, now),
                    "repo": scan.repo.full_name,
                    "repo_url": scan.repo.html_url,
                    "repo_activity": scan.activity,
                    "rule": finding.rule,
                    "severity": finding.severity,
                    "still_present": finding.still_present,
                    "commit": finding.commit,
                    "commit_url": _commit_url(scan.repo, finding.commit),
                    "timestamp": finding.timestamp,
                    "file": finding.file,
                    "before": finding.before,
                    "after": finding.after,
                    "impact": finding.impact,
                    "verdict": finding.verdict,
                    "cause": None if finding.cause is None else finding.cause.to_dict(),
                    "cause_commit_message": message,
                    "cause_line": cause_line(finding, message),
                }
            )

    # Ties broken by recency then repo/file so the order is stable between
    # runs — a lead list that reshuffles itself is not reviewable.
    leads.sort(key=lambda l: (-l["score"], l["timestamp"], l["repo"], l["file"]))
    for i, lead in enumerate(leads, start=1):
        lead["rank"] = i
    return leads


def _repo_entry(scan: RepoScan) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "repo": scan.repo.full_name,
        "url": scan.repo.html_url,
        "commits_scanned": scan.commits_scanned,
        "activity_365d": scan.activity,
        "findings": len(scan.findings),
        "duration_seconds": scan.duration_seconds,
        "error": scan.error,
    }
    # The decay series is serialised only for repositories that actually
    # regressed. A clean repository's curve is a flat line at 100 carrying no
    # information, and an org scan of 20 repos x 1500 commits would otherwise
    # put ~30k meaningless points into the report file.
    if scan.decay and scan.findings:
        entry["decay"] = scan.decay
        entry["decay_summary"] = decay_summary(scan.decay)
    return entry


def build_report(
    *,
    owner: str,
    org_url: str,
    targets: list[str],
    scans: list[RepoScan],
    now: dt.datetime,
    duration_seconds: float,
    search_query: str | None = None,
    commit_search_query: str | None = None,
    authenticated: bool = False,
    options: dict[str, Any] | None = None,
    repos_public: int | None = None,
    skipped: list[dict[str, str]] | None = None,
    only_live: bool = False,
) -> dict[str, Any]:
    """Assemble the report dict that `--json`, the table renderer and the web
    UI all consume. One builder, so every entry point produces the same shape
    — a saved report and a live scan are then the same object to the UI."""
    skipped = skipped or []
    leads = build_leads(scans, now)
    if only_live:
        leads = [l for l in leads if l["still_present"]]

    failed = [{"repo": s.repo.full_name, "error": s.error} for s in scans if s.error]

    return {
        "org": owner,
        "org_url": org_url,
        "targets": targets,
        "search_query": search_query,
        "commit_search_query": commit_search_query,
        "scanned_at": now.isoformat(),
        "duration_seconds": round(duration_seconds, 1),
        "authenticated": authenticated,
        "options": options or {},
        "ranking": {
            "formula": "severity_weight x still_present x recency x log(activity + 1)",
            "severity_weight": SEVERITY_WEIGHT,
            "still_present_multiplier": STILL_PRESENT_MULTIPLIER,
            "recency_half_life_days": RECENCY_HALF_LIFE_DAYS,
            "recency_floor": RECENCY_FLOOR,
            "activity_window_days": ACTIVITY_WINDOW_DAYS,
        },
        "repos_public": len(scans) if repos_public is None else repos_public,
        "repos_scanned": len([s for s in scans if not s.error]),
        "repos_failed": failed,
        "repos_skipped": skipped,
        "commits_scanned": sum(s.commits_scanned for s in scans),
        "repos": [_repo_entry(s) for s in scans],
        "leads": leads,
    }


def scan_local(
    repo_path: str | Path,
    *,
    max_commits: int | None = None,
    only_live: bool = False,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Scan one on-disk repository and return the standard report dict.

    This is repo mode against a path — what the UI uses to scan the frozen
    fixture, and what anyone with a checkout already handy can use to avoid a
    re-clone. Read-only throughout; the path is never modified or deleted.
    """
    started = time.monotonic()
    now = dt.datetime.now(dt.timezone.utc)
    path = Path(repo_path)

    log(f"scan {path} - local repository, read-only, no clone")
    scan = scan_local_repository(path, max_commits=max_commits, now=now, log=log)
    log(_progress_line(1, 1, scan))

    return build_report(
        owner=scan.repo.full_name,
        org_url=str(path),
        targets=[str(path)],
        scans=[scan],
        now=now,
        duration_seconds=time.monotonic() - started,
        options={"local_path": str(path), "max_commits": max_commits, "only_live": only_live},
        repos_public=1,
        only_live=only_live,
    )


def scan_org(
    org_url: str | list[str] | None = None,
    *,
    search_query: str | None = None,
    commit_search_query: str | None = None,
    search_limit: int = 100,
    include_forks: bool = False,
    include_archived: bool = False,
    only_live: bool = False,
    max_repos: int | None = None,
    max_commits: int | None = DEFAULT_MAX_COMMITS,
    clone_timeout: float | None = DEFAULT_CLONE_TIMEOUT_SECONDS,
    jobs: int = DEFAULT_JOBS,
    work_dir: Path | None = None,
    token: str | None = None,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Enumerate, scan and rank an entire organisation. Returns the report
    dict that `--json` serialises and the table renders."""
    started_wall = time.monotonic()
    now = dt.datetime.now(dt.timezone.utc)
    if org_url is None:
        targets = []
    else:
        targets = [org_url] if isinstance(org_url, str) else list(org_url)
    if not targets and not search_query and not commit_search_query:
        raise ValueError("scan_org needs at least one target or a search query")
    token = token if token is not None else read_token()

    label = ", ".join(targets) if targets else f"search:{search_query or commit_search_query}"
    log(f"scan-org {label} - enumerating public repositories "
        f"({'authenticated read-only (GITHUB_TOKEN)' if token else 'unauthenticated'}) ...")

    repos: list[RepoInfo] = []
    seen: set[str] = set()

    def add(found: list[RepoInfo]) -> None:
        for repo in found:
            if repo.full_name not in seen:
                seen.add(repo.full_name)
                repos.append(repo)

    for target in targets:
        owner, repo_name = parse_target(target)
        # A target naming one repository is scanned as a one-repo "org": the
        # ranking, the report and the read-only invariant are all identical,
        # which is what makes scan-org usable against a starter template
        # owned by a person rather than an organisation.
        add([get_repo(owner, repo_name, token)] if repo_name else list_public_repos(owner, token, log=log))

    if search_query:
        # Repository search finds targets by *profile* rather than by name —
        # "small, recently pushed, Supabase" is the shape of a fast-shipped
        # app. It also spends the search budget (10/min) instead of the core
        # budget (60/hr), which one-repo-per-call enumeration would exhaust.
        found = search_repositories(search_query, token, limit=search_limit, log=log)
        log(f"repo search '{search_query}' -> {len(found)} repositories")
        add(found)

    if commit_search_query:
        # Commit search points the scanner at history where somebody *said*
        # they turned a control off. It selects where to look; it never
        # decides a finding — the rules and the still-present re-check do.
        found = search_commits(commit_search_query, token, limit=search_limit, log=log)
        log(f"commit search '{commit_search_query}' -> {len(found)} repositories")
        add(found)

    owner = parse_target(targets[0])[0] if targets else "search"

    skipped: list[dict[str, str]] = []
    queue: list[RepoInfo] = []
    for repo in repos:
        reason = _skip_reason(repo, include_forks, include_archived)
        if reason:
            skipped.append({"repo": repo.full_name, "reason": reason})
        else:
            queue.append(repo)

    if max_repos is not None:
        queue = queue[:max_repos]

    log(f"{len(repos)} public repositories, {len(queue)} to scan, {len(skipped)} skipped "
        f"({', '.join(sorted({s['reason'] for s in skipped})) or 'none'})")

    scans: list[RepoScan] = []
    done = 0

    def run(repo: RepoInfo) -> RepoScan:
        return scan_repository(
            repo,
            max_commits=max_commits,
            clone_timeout=clone_timeout,
            work_dir=work_dir,
            now=now,
            log=log,
            token=token,
        )

    if jobs > 1 and len(queue) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = {pool.submit(run, repo): repo for repo in queue}
            for future in concurrent.futures.as_completed(futures):
                scan = future.result()
                scans.append(scan)
                done += 1
                log(_progress_line(done, len(queue), scan))
    else:
        for repo in queue:
            scan = run(repo)
            scans.append(scan)
            done += 1
            log(_progress_line(done, len(queue), scan))

    scans.sort(key=lambda s: s.repo.full_name)

    return build_report(
        owner=owner,
        org_url=(
            f"https://github.com/{owner}"
            if targets
            else f"search: {search_query or commit_search_query}"
        ),
        targets=targets,
        scans=scans,
        now=now,
        duration_seconds=time.monotonic() - started_wall,
        search_query=search_query,
        commit_search_query=commit_search_query,
        authenticated=bool(token),
        options={
            "include_forks": include_forks,
            "include_archived": include_archived,
            "only_live": only_live,
            "max_repos": max_repos,
            "max_commits": max_commits,
            "clone_timeout_seconds": clone_timeout,
            "jobs": jobs,
        },
        repos_public=len(repos),
        skipped=skipped,
        only_live=only_live,
    )


def _progress_line(done: int, total: int, scan: RepoScan) -> str:
    if scan.error:
        return f"[{done}/{total}] {scan.repo.full_name}: FAILED - {scan.error}"
    live = sum(1 for f in scan.findings if f.still_present)
    return (
        f"[{done}/{total}] {scan.repo.full_name}: {scan.commits_scanned} commits, "
        f"{len(scan.findings)} finding(s) ({live} live) in {scan.duration_seconds}s"
    )


# ======================================================================
# Rendering
# ======================================================================


def _truncate(text: str, width: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= width else text[: width - 3] + "..."


def render_table(report: dict[str, Any], top: int = DEFAULT_TOP) -> str:
    """Readable table: repo, rule, severity, still_present, cause line, rank."""
    leads = report["leads"][:top] if top else report["leads"]
    lines: list[str] = []

    lines.append("")
    lines.append(f"ORG {report['org_url']}")
    lines.append(
        f"scanned {report['repos_scanned']} repos "
        f"/ {len(report['repos_skipped'])} skipped "
        f"/ {len(report['repos_failed'])} failed "
        f"| {report['commits_scanned']} commits "
        f"| {report['duration_seconds']}s"
    )
    lines.append(f"{len(report['leads'])} lead(s) total, showing top {min(top, len(report['leads'])) if top else len(report['leads'])}")
    lines.append("")

    if not leads:
        lines.append("  no leads - no security-control regression detected in this organisation")
    else:
        header = (
            f"{'#':>3}  {'SCORE':>6}  {'REPO':<28}  {'RULE':<4}  {'SEVERITY':<8}  "
            f"{'LIVE':<5}  {'WEAKENED':<10}  {'FILE':<34}"
        )
        lines.append(header)
        lines.append("-" * len(header))
        for lead in leads:
            live = "yes" if lead["still_present"] else ("no" if lead["still_present"] is False else "?")
            lines.append(
                f"{lead['rank']:>3}  {lead['score']:>6.2f}  {_truncate(lead['repo'], 28):<28}  "
                f"{lead['rule']:<4}  {lead['severity']:<8}  {live:<5}  "
                f"{lead['timestamp'][:10]:<10}  {_truncate(lead['file'], 34):<34}"
            )
        lines.append("")
        lines.append("CAUSE - why the control was removed:")
        for lead in leads:
            lines.append(f"  {lead['rank']:>3}. {lead['repo']} {lead['rule']} {lead['commit'][:10]}")
            lines.append(f"       {_truncate(lead['before'], 100)}  ->  {_truncate(lead['after'], 100)}")
            lines.append(f"       cause: {lead['cause_line']}")
            if lead["commit_url"]:
                lines.append(f"       {lead['commit_url']}")

    if report["repos_failed"]:
        lines.append("")
        lines.append("FAILED REPOS (logged, scan continued):")
        for failure in report["repos_failed"]:
            lines.append(f"  {failure['repo']}: {failure['error']}")

    lines.append("")
    return "\n".join(lines)
