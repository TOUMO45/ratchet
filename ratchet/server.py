"""P5 — the local web interface (CHECKLIST POINT 11).

A single-page app plus the small JSON API behind it:

    GET  /                     the UI
    POST /api/scan             start a scan, returns a job id
    GET  /api/scan/{job_id}    status + progress log, and the report when done
    GET  /api/reports          saved reports in examples/
    GET  /api/reports/{name}   one saved report

Scans run on a background thread and stream their progress through the same
`log` callback the CLI prints, so the browser sees exactly what `python -m
ratchet scan-org` prints in a terminal — one implementation, two front ends.

Deliberately local-only (CLAUDE.md anti-goals: "No plugin system, no
multi-tenant, no auth, no database. Local tool."). It binds to 127.0.0.1 by
default and holds jobs in memory; closing the process forgets them. The scan
itself keeps every invariant the CLI has: read-only on targets, a failed
repository is recorded rather than fatal, and target text is displayed but
never interpreted.
"""

from __future__ import annotations

import datetime as dt
import json
import threading
import traceback
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ratchet.orgscan import (
    DEFAULT_CLONE_TIMEOUT_SECONDS,
    DEFAULT_JOBS,
    DEFAULT_MAX_COMMITS,
    scan_local,
    scan_org,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = Path(__file__).resolve().parent / "web"
EXAMPLES_DIR = PROJECT_ROOT / "examples"

# The fixture is offered as a one-click target in the UI: it is the only
# repository whose expected result is known exactly, which makes it the
# honest thing to demo the interface against.
FIXTURE_PATH = PROJECT_ROOT / "fixtures" / "ground-truth"


# ======================================================================
# Jobs
# ======================================================================


@dataclass
class Job:
    id: str
    target: str
    status: str = "running"  # running | done | error
    lines: list[str] = field(default_factory=list)
    report: dict[str, Any] | None = None
    error: str | None = None
    started_at: str = ""
    finished_at: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def log(self, message: str) -> None:
        with self.lock:
            self.lines.append(message)

    def snapshot(self, since: int = 0) -> dict[str, Any]:
        with self.lock:
            return {
                "id": self.id,
                "target": self.target,
                "status": self.status,
                "lines": self.lines[since:],
                "line_count": len(self.lines),
                "report": self.report,
                "error": self.error,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
            }


JOBS: dict[str, Job] = {}
JOBS_LOCK = threading.Lock()


def split_targets(raw: str) -> list[str]:
    """Split the input box into targets.

    One field accepts all three shapes the charter names — a single repo, an
    org, or several of either — because making the user pick a mode first is
    a question the text itself already answers.
    """
    parts = [p.strip() for chunk in raw.replace(",", "\n").split("\n") for p in chunk.split()]
    return [p for p in parts if p]


def looks_local(target: str) -> Path | None:
    """The target as a local git repository path, or None.

    Checked before anything network-shaped so the frozen fixture (a relative
    path, not a URL) resolves without a special case in the UI.
    """
    if target.startswith(("http://", "https://", "git@")):
        return None
    candidate = Path(target)
    if not candidate.is_absolute():
        candidate = (PROJECT_ROOT / candidate).resolve()
    if candidate.is_dir() and ((candidate / ".git").exists() or (candidate / "HEAD").exists()):
        return candidate
    return None


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=4000)
    only_live: bool = False
    include_forks: bool = False
    include_archived: bool = False
    max_repos: int | None = None
    max_commits: int | None = DEFAULT_MAX_COMMITS
    clone_timeout: float | None = DEFAULT_CLONE_TIMEOUT_SECONDS
    jobs: int = DEFAULT_JOBS


def _run_scan(job: Job, request: ScanRequest) -> None:
    """Body of the background thread. Never raises out of the thread: a crash
    is recorded on the job and surfaced in the UI, same contract org mode
    gives a single failing repository."""
    try:
        targets = split_targets(request.target)
        local = looks_local(targets[0]) if len(targets) == 1 else None

        if local is not None:
            report = scan_local(
                local,
                max_commits=request.max_commits or None,
                only_live=request.only_live,
                log=job.log,
            )
        else:
            report = scan_org(
                targets,
                include_forks=request.include_forks,
                include_archived=request.include_archived,
                only_live=request.only_live,
                max_repos=request.max_repos,
                max_commits=request.max_commits or None,
                clone_timeout=request.clone_timeout or None,
                jobs=max(1, request.jobs),
                log=job.log,
            )

        with job.lock:
            job.report = report
            job.status = "done"
    except Exception as exc:  # noqa: BLE001 - reported, never a 500 mid-stream
        job.log(f"scan failed: {type(exc).__name__}: {exc}")
        with job.lock:
            job.error = f"{type(exc).__name__}: {exc}"
            job.status = "error"
        traceback.print_exc()
    finally:
        with job.lock:
            job.finished_at = dt.datetime.now(dt.timezone.utc).isoformat()


# ======================================================================
# App
# ======================================================================


def create_app() -> FastAPI:
    app = FastAPI(title="Ratchet", docs_url=None, redoc_url=None)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "ok": True,
            "fixture_available": FIXTURE_PATH.is_dir(),
            "fixture_path": str(FIXTURE_PATH.relative_to(PROJECT_ROOT)),
            "examples_dir": str(EXAMPLES_DIR),
        }

    @app.post("/api/scan")
    def start_scan(request: ScanRequest) -> dict[str, str]:
        if not split_targets(request.target):
            raise HTTPException(status_code=400, detail="give at least one target")

        job = Job(
            id=uuid.uuid4().hex[:12],
            target=request.target.strip(),
            started_at=dt.datetime.now(dt.timezone.utc).isoformat(),
        )
        with JOBS_LOCK:
            JOBS[job.id] = job

        threading.Thread(target=_run_scan, args=(job, request), daemon=True).start()
        return {"job_id": job.id}

    @app.get("/api/scan/{job_id}")
    def scan_status(job_id: str, since: int = 0) -> dict[str, Any]:
        with JOBS_LOCK:
            job = JOBS.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="no such job")
        return job.snapshot(since=max(0, since))

    @app.get("/api/reports")
    def list_reports() -> dict[str, Any]:
        """Saved reports in examples/ — the artifacts from real hunts."""
        if not EXAMPLES_DIR.is_dir():
            return {"reports": []}

        reports: list[dict[str, Any]] = []
        for path in sorted(EXAMPLES_DIR.glob("*.json")):
            entry: dict[str, Any] = {
                "name": path.name,
                "size_bytes": path.stat().st_size,
                "leads": None,
                "org": None,
                "scanned_at": None,
            }
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                entry["leads"] = len(data.get("leads") or [])
                entry["org"] = data.get("org")
                entry["scanned_at"] = data.get("scanned_at")
                entry["repos_scanned"] = data.get("repos_scanned")
            except Exception as exc:  # noqa: BLE001 - a bad file must not hide the good ones
                entry["error"] = f"{type(exc).__name__}: {exc}"
            reports.append(entry)

        reports.sort(key=lambda r: r["name"], reverse=True)
        return {"reports": reports}

    @app.get("/api/reports/{name}")
    def get_report(name: str) -> JSONResponse:
        # Name-only lookup inside examples/: the UI picks from the list this
        # server produced, so anything with a path separator in it is not a
        # request this UI can legitimately make.
        if "/" in name or "\\" in name or name.startswith("."):
            raise HTTPException(status_code=400, detail="invalid report name")
        path = (EXAMPLES_DIR / name).resolve()
        if path.parent != EXAMPLES_DIR.resolve() or not path.is_file():
            raise HTTPException(status_code=404, detail="no such report")
        try:
            return JSONResponse(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=422, detail=f"report is not valid JSON: {exc}") from exc

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    return app


app = create_app()


def serve(host: str = "127.0.0.1", port: int = 8000, reload: bool = False) -> None:
    import uvicorn

    print(f"Ratchet UI  ->  http://{host}:{port}")
    uvicorn.run("ratchet.server:app" if reload else app, host=host, port=port, reload=reload)


if __name__ == "__main__":
    serve()
