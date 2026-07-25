"""Ratchet fixture evaluation harness.

Gate 1 (P0) is `--self-check`: it validates the fixture's *structure* only —
commit count, manifest schema, every SHA resolving in the fixture repo. It
runs no detection rule.

`--all` runs the registered rule detectors against the fixture and reports
recall/precision. No detectors are registered until P2/P4, so at P0 it
always reports recall 0/N. That is the expected state of this phase, not a
regression — do not "fix" it by adding a rule here.

No YAML library dependency: CLAUDE.md forbids adding a dependency without
asking the human first, so this parses the fixed, self-authored
MANIFEST.yaml shape by hand rather than pulling in PyYAML.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_REPO = ROOT / "fixtures" / "ground-truth"
MANIFEST_PATH = ROOT / "fixtures" / "MANIFEST.yaml"

EXPECTED_COMMIT_COUNT = 15
RULES = ["R1", "R2", "R3", "R4", "R5", "R6"]

# rule -> detect(delta) -> list[Finding]. Populated in P2 (deterministic
# rules) and P4 (semantic rules). Intentionally empty at P0.
DETECTORS: dict[str, Callable[..., Any]] = {}


def _coerce_scalar(raw: str) -> Any:
    raw = raw.strip()
    if raw in ("null", "~", ""):
        return None
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    try:
        return int(raw)
    except ValueError:
        return raw


def parse_manifest_yaml(text: str) -> dict[str, Any]:
    """Parse the fixed, hand-authored MANIFEST.yaml shape (see
    fixtures/MANIFEST_SPEC.md): top-level scalar keys, then a `commits:`
    list of flat dicts under a `  - key: value` / `    key: value` layout.
    Not a general YAML parser.
    """
    manifest: dict[str, Any] = {"commits": []}
    commits: list[dict[str, Any]] = manifest["commits"]
    current: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.strip().startswith("#"):
            continue
        if raw_line.startswith("commits:"):
            continue

        if raw_line.startswith("  - "):
            current = {}
            commits.append(current)
            body = raw_line[len("  - ") :]
            key, _, value = body.partition(":")
            current[key.strip()] = _coerce_scalar(value)
        elif raw_line.startswith("    ") and current is not None:
            key, _, value = raw_line.strip().partition(":")
            current[key.strip()] = _coerce_scalar(value)
        elif raw_line.startswith((" ", "\t")):
            continue
        else:
            key, _, value = raw_line.partition(":")
            manifest[key.strip()] = _coerce_scalar(value)

    return manifest


def load_manifest() -> dict[str, Any]:
    if not MANIFEST_PATH.exists():
        print(f"FAIL: manifest not found at {MANIFEST_PATH}")
        sys.exit(1)
    return parse_manifest_yaml(MANIFEST_PATH.read_text(encoding="utf-8"))


def git_log_shas() -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(FIXTURE_REPO), "rev-list", "--reverse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip().splitlines()


def validate_schema(manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    commits = manifest.get("commits", [])

    if len(commits) != EXPECTED_COMMIT_COUNT:
        errors.append(f"expected {EXPECTED_COMMIT_COUNT} manifest entries, found {len(commits)}")

    positives = [c for c in commits if c.get("expect") == "positive"]
    negatives = [c for c in commits if c.get("expect") == "negative"]

    if len(positives) != 6:
        errors.append(f"expected 6 positive entries, found {len(positives)}")
    if len(negatives) != 9:
        errors.append(f"expected 9 negative entries, found {len(negatives)}")

    pos_rules = sorted(c.get("rule") for c in positives if c.get("rule") is not None)
    if pos_rules != RULES:
        errors.append(f"positive entries must cover {RULES} exactly once each, found {pos_rules}")

    for c in positives:
        if not c.get("cause_commit_seq") or not c.get("cause_signal"):
            errors.append(f"seq {c.get('seq')}: positive entry missing cause_commit_seq/cause_signal")

    seqs = sorted(c.get("seq") for c in commits if c.get("seq") is not None)
    if seqs != list(range(1, EXPECTED_COMMIT_COUNT + 1)):
        errors.append(f"seq numbers must be exactly 1..{EXPECTED_COMMIT_COUNT}, found {seqs}")

    return errors


def validate_shas(manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    try:
        repo_shas = set(git_log_shas())
    except subprocess.CalledProcessError as exc:
        return [f"could not read git log from {FIXTURE_REPO}: {exc}"]
    except FileNotFoundError:
        return [f"fixture repo not found at {FIXTURE_REPO}"]

    for c in manifest.get("commits", []):
        sha = c.get("sha")
        if not sha:
            errors.append(f"seq {c.get('seq')}: sha not resolved")
        elif sha not in repo_shas:
            errors.append(f"seq {c.get('seq')}: sha {sha} not found in fixture repo history")
    return errors


def self_check() -> int:
    print(f"checking fixture repo at {FIXTURE_REPO} ...")
    ok = True

    try:
        shas = git_log_shas()
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"FAIL: {exc}")
        return 1

    if len(shas) != EXPECTED_COMMIT_COUNT:
        print(f"FAIL: expected {EXPECTED_COMMIT_COUNT} commits, found {len(shas)}")
        ok = False
    else:
        print(f"OK: {len(shas)} commits")

    manifest = load_manifest()

    schema_errors = validate_schema(manifest)
    if schema_errors:
        ok = False
        print("FAIL: manifest schema errors:")
        for e in schema_errors:
            print(f"  - {e}")
    else:
        print("OK: manifest schema (6 positive / 9 negative, one positive per rule)")

    sha_errors = validate_shas(manifest)
    if sha_errors:
        ok = False
        print("FAIL: sha resolution errors:")
        for e in sha_errors:
            print(f"  - {e}")
    else:
        print("OK: every manifest sha resolves in the fixture repo")

    print()
    if ok:
        print("SELF-CHECK PASS")
        return 0
    print("SELF-CHECK FAIL")
    return 1


def run_all() -> int:
    manifest = load_manifest()
    commits = manifest.get("commits", [])
    positives = [c for c in commits if c.get("expect") == "positive"]

    print(f"registered detectors: {sorted(DETECTORS) or 'none'}")
    hits = 0
    for c in positives:
        rule = c.get("rule")
        detector = DETECTORS.get(rule)
        found = detector is not None
        print(f"  seq {c['seq']:>2} rule {rule}: {'HIT' if found else 'MISS'}")
        if found:
            hits += 1

    total = len(positives)
    precision = "n/a" if hits == 0 else "unmeasured"
    print()
    print(f"recall {hits}/{total}  precision {precision}")

    if hits < total:
        print("(expected at this phase - no detectors implemented yet; gate 1 is --self-check, not --all)")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ratchet.eval")
    parser.add_argument("--self-check", action="store_true", help="P0 gate: validate fixture structure only")
    parser.add_argument("--all", action="store_true", help="run all registered rule detectors against the fixture")
    args = parser.parse_args(argv)

    if args.self_check:
        return self_check()
    if args.all:
        return run_all()

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
