"""GitHub REST client for org mode (CHECKLIST POINT 9).

Enumerates the **public** repositories of an organisation (or a user
account, which the same URL shape can name) so `scan-org` knows what to
clone.

Deliberate properties, each one a CLAUDE.md invariant made concrete:

- **Read-only, GET only.** There is no request method here other than GET.
  Nothing in this module can create, modify or delete anything on GitHub.
- **Unauthenticated by default.** A token is used only if the environment
  provides `GITHUB_TOKEN`, and it is only ever sent to api.github.com. The
  token buys rate limit (60 -> 5000 requests/hour), nothing else: no scope
  beyond public read is required or requested.
- **Standard library only.** `requests` is installed in this environment but
  is not a declared dependency of Ratchet, and CLAUDE.md rule 5 forbids
  adding one without asking the human, so this uses `urllib.request`.
- **Backoff.** Rate-limit responses (403/429 with a reset header) are waited
  out up to a cap; transient 5xx/network errors are retried with exponential
  backoff and jitter. Everything else raises immediately with the status.
"""

from __future__ import annotations

import http.client
import json
import os
import random
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Iterator

API_ROOT = "https://api.github.com"
USER_AGENT = "ratchet-security-decay-scanner"

# Retry policy for transient failures (5xx, network). Rate limiting is
# handled separately, off the reset timestamp GitHub returns.
MAX_ATTEMPTS = 5
BACKOFF_BASE_SECONDS = 2.0
# Never sleep longer than this waiting for a rate-limit window to reopen —
# beyond it, fail loudly rather than hang a scan for the better part of an
# hour. Unauthenticated limits reset hourly; `GITHUB_TOKEN` avoids this.
MAX_RATE_LIMIT_WAIT_SECONDS = 300.0


class GitHubError(RuntimeError):
    """Any non-retryable API failure (404, 401, malformed response...)."""


class RateLimitExceeded(GitHubError):
    """Rate limited for longer than MAX_RATE_LIMIT_WAIT_SECONDS."""


@dataclass
class RepoInfo:
    """The subset of GitHub's repo object org mode actually uses."""

    name: str
    full_name: str
    html_url: str
    clone_url: str
    default_branch: str
    fork: bool
    archived: bool
    disabled: bool
    private: bool
    size_kb: int | None  # None = unknown (partial object from commit search)
    stargazers: int
    pushed_at: str | None
    description: str | None

    @classmethod
    def from_api(cls, raw: dict[str, Any]) -> "RepoInfo":
        html_url = raw.get("html_url") or ""
        # Repo objects embedded in commit-search results are partial: no
        # clone_url, no size, no archived flag. Derive what is derivable and
        # leave the rest unknown rather than defaulting size to 0, which the
        # skip rules would read as "empty repository".
        clone_url = raw.get("clone_url") or (f"{html_url}.git" if html_url else "")
        size = raw.get("size")
        return cls(
            name=raw.get("name") or "",
            full_name=raw.get("full_name") or "",
            html_url=html_url,
            clone_url=clone_url,
            default_branch=raw.get("default_branch") or "",
            fork=bool(raw.get("fork")),
            archived=bool(raw.get("archived")),
            disabled=bool(raw.get("disabled")),
            private=bool(raw.get("private")),
            size_kb=None if size is None else int(size),
            stargazers=int(raw.get("stargazers_count") or 0),
            pushed_at=raw.get("pushed_at"),
            description=raw.get("description"),
        )


# --- URL parsing --------------------------------------------------------

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def _url_parts(url: str) -> tuple[list[str], bool]:
    """(path segments, owner_only) for a pasted GitHub URL. `owner_only` is
    True when the URL shape names an account listing (`/orgs/acme/...`) so
    trailing segments like `repositories` are never mistaken for a repo."""
    text = (url or "").strip().strip("<>").rstrip("/")
    if not text:
        raise ValueError("empty GitHub URL")

    text = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", text)
    text = re.sub(r"^(?:www\.|api\.)?github\.com/", "", text, flags=re.IGNORECASE)
    parts = [p for p in text.split("/") if p]

    owner_only = False
    if parts and parts[0] in ("orgs", "users", "org", "user"):
        parts, owner_only = parts[1:], True
    elif parts and parts[0] == "repos":  # api.github.com/repos/owner/name
        parts = parts[1:]
    if not parts:
        raise ValueError(f"could not find an account name in {url!r}")
    return parts, owner_only


def parse_org_url(url: str) -> str:
    """Extract the owner (org or user) login from any of the shapes a human
    pastes: a bare login, `github.com/acme`, `https://github.com/acme/`,
    `https://github.com/orgs/acme/repositories`, or an api.github.com URL.
    Raises ValueError if no plausible login is present."""
    owner = _url_parts(url)[0][0]
    if not _OWNER_RE.match(owner):
        raise ValueError(f"{owner!r} is not a valid GitHub organisation or user name")
    return owner


def parse_target(url: str) -> tuple[str, str | None]:
    """(owner, repo) for a scan target. `repo` is None for a whole account,
    or a name when the URL points at one repository — a single repo is then
    scanned as a one-repo "org", which is what makes `scan-org` usable
    against a starter template that belongs to a person rather than an
    organisation."""
    parts, owner_only = _url_parts(url)
    owner = parts[0]
    if not _OWNER_RE.match(owner):
        raise ValueError(f"{owner!r} is not a valid GitHub organisation or user name")

    if owner_only or len(parts) < 2:
        return owner, None

    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    if not repo or repo in ("repositories", "settings", "packages", "projects"):
        return owner, None
    return owner, repo


# --- HTTP ---------------------------------------------------------------


def _headers(token: str | None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def read_token(env: dict[str, str] | None = None) -> str | None:
    """The optional read-only token, from GITHUB_TOKEN. Absent = anonymous
    public read, which is the default posture."""
    source = os.environ if env is None else env
    token = (source.get("GITHUB_TOKEN") or "").strip()
    return token or None


def _rate_limit_wait_seconds(headers: Any, now: float) -> float | None:
    """Seconds to wait before retrying a 403/429, or None if the response
    wasn't actually a rate-limit rejection."""
    retry_after = headers.get("retry-after")
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            pass
    if (headers.get("x-ratelimit-remaining") or "").strip() == "0":
        reset = headers.get("x-ratelimit-reset")
        try:
            return max(0.0, float(reset) - now)
        except (TypeError, ValueError):
            return 60.0
    return None


def _get(
    url: str,
    token: str | None,
    *,
    timeout: float = 30.0,
    sleep: Callable[[float], None] = time.sleep,
    log: Callable[[str], None] | None = None,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> tuple[Any, dict[str, str]]:
    """GET `url`, returning (parsed json, headers). Retries rate limits and
    transient failures; raises GitHubError on anything else."""
    request = urllib.request.Request(url, headers=_headers(token), method="GET")

    last_error: Exception | None = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            with opener(request, timeout=timeout) as response:
                headers = {k.lower(): v for k, v in dict(response.headers).items()}
                return json.loads(response.read().decode("utf-8")), headers
        except urllib.error.HTTPError as exc:  # noqa: PERF203 - retry loop
            headers = {k.lower(): v for k, v in dict(exc.headers or {}).items()}
            if exc.code in (403, 429):
                wait = _rate_limit_wait_seconds(headers, time.time())
                if wait is not None:
                    if wait > MAX_RATE_LIMIT_WAIT_SECONDS:
                        raise RateLimitExceeded(
                            f"rate limited for {wait:.0f}s (> {MAX_RATE_LIMIT_WAIT_SECONDS:.0f}s cap). "
                            "Set GITHUB_TOKEN (public read is enough) to raise the limit."
                        ) from exc
                    if log:
                        log(f"rate limited, waiting {wait:.0f}s before retrying {url}")
                    sleep(wait + 1.0)
                    last_error = exc
                    continue
            if exc.code >= 500:
                last_error = exc
            else:
                raise GitHubError(f"GET {url} -> HTTP {exc.code} {exc.reason}") from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            ConnectionError,
            # A chunked response can be truncated mid-read (IncompleteRead) —
            # seen for real on a large commit-search page. That is transient
            # and belongs in the retry path, not in a traceback that takes
            # the whole scan down with it.
            http.client.HTTPException,
            json.JSONDecodeError,
        ) as exc:
            last_error = exc

        if attempt < MAX_ATTEMPTS:
            delay = BACKOFF_BASE_SECONDS ** attempt + random.uniform(0, 0.5)
            if log:
                log(f"{type(last_error).__name__} on {url}; retry {attempt}/{MAX_ATTEMPTS - 1} in {delay:.1f}s")
            sleep(delay)

    raise GitHubError(f"GET {url} failed after {MAX_ATTEMPTS} attempts: {last_error}")


_NEXT_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


def _paginate(
    url: str,
    token: str | None,
    **kwargs: Any,
) -> Iterator[dict[str, Any]]:
    """Yield every item across GitHub's `Link: rel="next"` pagination."""
    seen: set[str] = set()
    while url and url not in seen:
        seen.add(url)
        payload, headers = _get(url, token, **kwargs)
        if not isinstance(payload, list):
            raise GitHubError(f"expected a JSON array from {url}, got {type(payload).__name__}")
        yield from payload
        match = _NEXT_LINK_RE.search(headers.get("link", ""))
        url = match.group(1) if match else ""


def list_public_repos(
    owner: str,
    token: str | None = None,
    *,
    per_page: int = 100,
    **kwargs: Any,
) -> list[RepoInfo]:
    """Every public repository owned by `owner`, org or user account.

    Tries the org endpoint first and falls back to the user endpoint on 404,
    so `scan-org https://github.com/some-person` works too rather than dying
    on a technicality.
    """
    org_url = f"{API_ROOT}/orgs/{owner}/repos?per_page={per_page}&type=public&sort=full_name"
    try:
        raw = list(_paginate(org_url, token, **kwargs))
    except GitHubError as exc:
        if "HTTP 404" not in str(exc):
            raise
        user_url = f"{API_ROOT}/users/{owner}/repos?per_page={per_page}&type=owner&sort=full_name"
        raw = list(_paginate(user_url, token, **kwargs))

    # `type=public` is belt; this is braces — a private repo must never reach
    # the clone stage, and the API is the only thing asserting visibility.
    return [RepoInfo.from_api(r) for r in raw if not r.get("private")]


def get_repo(owner: str, repo: str, token: str | None = None, **kwargs: Any) -> RepoInfo:
    """One repository, for the single-repo form of a scan target."""
    payload, _ = _get(f"{API_ROOT}/repos/{owner}/{repo}", token, **kwargs)
    if not isinstance(payload, dict) or payload.get("private"):
        raise GitHubError(f"{owner}/{repo} is not a readable public repository")
    return RepoInfo.from_api(payload)


def search_repositories(
    query: str,
    token: str | None = None,
    *,
    limit: int = 100,
    sort: str = "updated",
    **kwargs: Any,
) -> list[RepoInfo]:
    """Repository search, for finding scan targets by profile rather than by
    name (e.g. recently-pushed Supabase templates with few stars).

    Read-only like everything else here. Note the search endpoint has its own
    much tighter budget than the core API — 10 requests/minute unauthenticated
    — so callers should ask for one broad page rather than paging eagerly.
    """
    url = (
        f"{API_ROOT}/search/repositories?q={urllib.parse.quote(query)}"
        f"&per_page={min(100, limit)}&sort={sort}&order=desc"
    )
    payload, _ = _get(url, token, **kwargs)
    items = (payload or {}).get("items", []) if isinstance(payload, dict) else []
    return [RepoInfo.from_api(item) for item in items if not item.get("private")][:limit]


def search_commits(
    query: str,
    token: str | None = None,
    *,
    limit: int = 100,
    sort: str = "committer-date",
    **kwargs: Any,
) -> list[RepoInfo]:
    """Repositories whose *commit messages* match `query`, newest first.

    This is a discovery lens aimed at what Ratchet actually detects: a search
    for "disable row level security" finds the moment somebody said they
    turned a control off. Search alone proves nothing — a message is not a
    diff, and plenty of such commits add RLS, revert cleanly, or only touch a
    doc. It just points the scanner at history where a regression is likely;
    the rules, the correlation engine and the still-present re-check are what
    decide whether there is a finding.

    Returns deduplicated repositories, not commits. Repo objects here are
    partial (see RepoInfo.from_api).
    """
    # Commit-search items embed the whole commit *and* repo object, so a
    # 100-item page is multi-megabyte; smaller pages are markedly less prone
    # to truncation mid-read.
    url = (
        f"{API_ROOT}/search/commits?q={urllib.parse.quote(query)}"
        f"&per_page={min(50, limit)}&sort={sort}&order=desc"
    )
    payload, _ = _get(url, token, **kwargs)
    items = (payload or {}).get("items", []) if isinstance(payload, dict) else []

    repos: list[RepoInfo] = []
    seen: set[str] = set()
    for item in items:
        raw = (item or {}).get("repository") or {}
        if raw.get("private") or not raw.get("full_name"):
            continue
        if raw["full_name"] in seen:
            continue
        seen.add(raw["full_name"])
        repos.append(RepoInfo.from_api(raw))
    return repos[:limit]


def rate_limit_status(token: str | None = None, **kwargs: Any) -> dict[str, Any]:
    """Current core rate-limit budget — used for the scan header line."""
    payload, _ = _get(f"{API_ROOT}/rate_limit", token, **kwargs)
    core = (payload or {}).get("resources", {}).get("core", {})
    return {
        "limit": core.get("limit"),
        "remaining": core.get("remaining"),
        "reset": core.get("reset"),
    }
