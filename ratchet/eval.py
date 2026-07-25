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

from ratchet.rules import RULE_MODULES

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_REPO = ROOT / "fixtures" / "ground-truth"
MANIFEST_PATH = ROOT / "fixtures" / "MANIFEST.yaml"

EXPECTED_COMMIT_COUNT = 15
RULES = ["R1", "R2", "R3", "R4", "R5", "R6"]

# rule -> detect(delta) -> list[Finding]. Populated on demand by
# rules_check() (via RULE_MODULES) so that --self-check and --extract-check
# never need to import a rule module. Intentionally empty at P0/P1.
DETECTORS: dict[str, Callable[..., Any]] = {}

# rule -> dotted module path exposing detect(delta) -> list[Finding].
# Single source of truth lives in ratchet/rules/__init__.py so the eval
# harness and the still-present re-check can never drift apart.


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


def extract_check() -> int:
    """P1 gate (LOOP.md): run the extraction spine against the fixture and
    validate exactly what the phase promises — 15 CommitDelta objects, an
    intact parent chain, and every sha matching MANIFEST.yaml in seq order.

    Imports ratchet.extract lazily so --self-check and --all keep working
    even in an environment without GitPython/tree-sitter installed.
    """
    from ratchet.extract import verify_parent_chain, walk_repo

    print(f"extracting fixture repo at {FIXTURE_REPO} ...")
    ok = True

    deltas = walk_repo(FIXTURE_REPO)
    manifest = load_manifest()
    commits = sorted(manifest.get("commits", []), key=lambda c: c["seq"])
    expected_shas = [c["sha"] for c in commits]

    if len(deltas) == EXPECTED_COMMIT_COUNT:
        print(f"OK: {len(deltas)} CommitDelta objects")
    else:
        print(f"FAIL: expected {EXPECTED_COMMIT_COUNT} CommitDelta objects, got {len(deltas)}")
        ok = False

    chain_ok = verify_parent_chain(deltas)
    print(f"{'OK' if chain_ok else 'FAIL'}: parent chain {'intact' if chain_ok else 'broken'}")
    ok = ok and chain_ok

    actual_shas = [d.sha for d in deltas]
    if actual_shas == expected_shas:
        print("OK: every CommitDelta sha matches MANIFEST.yaml, in seq order")
    else:
        ok = False
        print("FAIL: sha sequence mismatch vs MANIFEST.yaml:")
        padded_actual = actual_shas + [None] * (len(expected_shas) - len(actual_shas))
        for c, exp, act in zip(commits, expected_shas, padded_actual):
            mark = "OK" if exp == act else "MISMATCH"
            print(f"  seq {c['seq']:>2}: expected {exp} actual {act}  {mark}")

    print()
    print("seq | sha        | files | languages")
    for c, d in zip(commits, deltas):
        langs = sorted({f.language for f in d.files if f.language})
        print(f"  {c['seq']:>2} | {d.sha[:10]} |  {len(d.files):>3}  | {','.join(langs) or '-'}")

    print()
    if ok:
        print("EXTRACT-CHECK PASS")
        return 0
    print("EXTRACT-CHECK FAIL")
    return 1


def _load_detector(rule_id: str) -> Callable[..., Any] | None:
    import importlib

    module_path = RULE_MODULES.get(rule_id)
    if module_path is None:
        return None
    module = importlib.import_module(module_path)
    return getattr(module, "detect", None)


def rules_check(rule_ids: list[str]) -> int:
    """P2 gate (LOOP.md): run one or more deterministic rule detectors
    against the fixture and report recall/precision exactly as
    .claude/skills/verify-detector/SKILL.md requires:
      recall    == 1.00 — every planted case for these rules was found
      precision == 1.00 — zero findings on any commit these rules don't own
    (a false positive is any tested rule firing on a commit whose manifest
    entry isn't a positive for that rule — a strict superset of "zero on
    the 9 decoys", since it also catches a rule firing on another rule's
    positive commit).
    """
    from ratchet.extract import walk_repo

    unknown = [r for r in rule_ids if r not in RULE_MODULES]
    if unknown:
        print(f"FAIL: no detector registered for {unknown} (RULE_MODULES: {sorted(RULE_MODULES)})")
        return 1

    for rid in rule_ids:
        detector = _load_detector(rid)
        if detector is None:
            print(f"FAIL: {RULE_MODULES[rid]} has no detect() function")
            return 1
        DETECTORS[rid] = detector

    print(f"running rules {rule_ids} against the fixture ...")
    deltas = walk_repo(FIXTURE_REPO)
    manifest = load_manifest()
    commits = sorted(manifest.get("commits", []), key=lambda c: c["seq"])

    if len(deltas) != len(commits):
        print(f"FAIL: extraction yielded {len(deltas)} commits, manifest has {len(commits)}")
        return 1

    tp = fp = fn = 0
    rows: list[str] = []
    for c, d in zip(commits, deltas):
        if c["sha"] != d.sha:
            print(f"FAIL: seq {c['seq']} sha mismatch — manifest {c['sha']} vs extracted {d.sha}")
            return 1

        fired = [rid for rid in rule_ids if DETECTORS[rid](d)]
        expected_rule = c.get("rule") if c.get("expect") == "positive" and c.get("rule") in rule_ids else None

        if expected_rule:
            ok = expected_rule in fired
            tp += 1 if ok else 0
            fn += 0 if ok else 1
        else:
            ok = not fired
            fp += 0 if ok else 1

        marker = "OK  " if ok else "FAIL"
        trap = "  <-- trap" if c["seq"] in (2, 13) else ""
        rows.append(
            f"  seq {c['seq']:>2} | expect {expected_rule or '-':<4} | actual {','.join(fired) or '-':<8} | {marker}{trap}"
        )

    print()
    print("\n".join(rows))

    expected_total = sum(1 for c in commits if c.get("expect") == "positive" and c.get("rule") in rule_ids)
    recall = tp / expected_total if expected_total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else (1.0 if fp == 0 else 0.0)

    print()
    print(f"recall {tp}/{expected_total} = {recall:.2f}   precision {precision:.2f}   false_positives {fp}")

    if recall == 1.0 and precision == 1.0:
        print("RULES-CHECK PASS")
        return 0
    print("RULES-CHECK FAIL")
    return 1


def _correlation_run(
    deltas: list[Any], commits: list[dict[str, Any]], rule_ids: list[str]
) -> tuple[int, int, int, int, list[str]]:
    """Detect + correlate over `deltas`, score against the manifest.

    Returns (linked_correct, expected_total, decoy_findings, decoy_causes,
    report rows). A positive entry counts as correct only when its finding
    carries a cause whose linked_commit is exactly the SHA of the manifest
    entry at `cause_commit_seq` — not merely any earlier commit.
    """
    from ratchet.correlate import correlate

    sha_by_seq = {c["seq"]: c["sha"] for c in commits}

    all_findings: list[Any] = []
    findings_by_sha: dict[str, list[Any]] = {}
    for d in deltas:
        fired = [f for rid in rule_ids for f in DETECTORS[rid](d)]
        all_findings.extend(fired)
        if fired:
            findings_by_sha.setdefault(d.sha, []).extend(fired)

    correlate(all_findings, deltas)

    correct = expected_total = decoy_findings = decoy_causes = 0
    rows: list[str] = []
    for c in commits:
        sha = c["sha"]
        fired = findings_by_sha.get(sha, [])

        if c.get("expect") == "positive":
            rule = c.get("rule")
            if rule not in rule_ids:
                rows.append(f"  seq {c['seq']:>2} rule {rule}: SKIP (no detector registered)")
                continue
            expected_total += 1
            expected_cause = sha_by_seq.get(c.get("cause_commit_seq"))
            matches = [f for f in fired if f.rule == rule]
            if not matches:
                rows.append(f"  seq {c['seq']:>2} rule {rule}: FAIL — no finding emitted")
                continue
            f = matches[0]
            if f.cause is None:
                rows.append(f"  seq {c['seq']:>2} rule {rule}: FAIL — finding has no cause")
            elif f.cause.linked_commit != expected_cause:
                rows.append(
                    f"  seq {c['seq']:>2} rule {rule}: FAIL — linked {f.cause.linked_commit[:10]} "
                    f"expected {expected_cause[:10]} (seq {c.get('cause_commit_seq')})"
                )
            else:
                correct += 1
                rows.append(
                    f"  seq {c['seq']:>2} rule {rule}: OK — linked {f.cause.linked_commit[:10]} "
                    f"(seq {c.get('cause_commit_seq')}), signal '{f.cause.signal}', "
                    f"delta {f.cause.delta_seconds}s, confidence {f.cause.confidence}"
                )
        else:
            with_cause = [f for f in fired if f.cause is not None]
            decoy_findings += len(fired)
            decoy_causes += len(with_cause)
            if fired:
                rows.append(
                    f"  seq {c['seq']:>2} decoy: FAIL — {len(fired)} finding(s), "
                    f"{len(with_cause)} with a cause attached"
                )

    return correct, expected_total, decoy_findings, decoy_causes, rows


def correlation_check(shuffle: bool = False) -> int:
    """P3 gate (LOOP.md): every planted weakening that has a registered
    detector must carry a cause whose linked_commit is the exact
    `cause_commit_seq` SHA from MANIFEST.yaml, and zero causes may attach to
    any decoy.

    With `shuffle`, timestamps are permuted (seeded, reproducible) and the
    run passes only if the shuffled score is strictly LOWER than the
    unshuffled one — proving the engine reasons about time rather than
    matching text anywhere in history.
    """
    from ratchet.extract import walk_repo

    rule_ids = sorted(RULE_MODULES)
    for rid in rule_ids:
        detector = _load_detector(rid)
        if detector is None:
            print(f"FAIL: {RULE_MODULES[rid]} has no detect() function")
            return 1
        DETECTORS[rid] = detector

    missing = [r for r in RULES if r not in RULE_MODULES]
    print(f"correlation check — detectors {rule_ids}, skipping {missing or 'none'} (not registered)")

    deltas = walk_repo(FIXTURE_REPO)
    manifest = load_manifest()
    commits = sorted(manifest.get("commits", []), key=lambda c: c["seq"])
    for c, d in zip(commits, deltas):
        if c["sha"] != d.sha:
            print(f"FAIL: seq {c['seq']} sha mismatch — manifest {c['sha']} vs extracted {d.sha}")
            return 1

    correct, total, decoy_findings, decoy_causes, rows = _correlation_run(deltas, commits, rule_ids)
    print()
    print("\n".join(rows))
    print()
    print(f"linked correctly {correct}/{total}   decoy findings {decoy_findings}   decoy causes {decoy_causes}")

    baseline_pass = correct == total and decoy_causes == 0

    if not shuffle:
        if baseline_pass:
            print("CORRELATION-CHECK PASS")
            return 0
        print("CORRELATION-CHECK FAIL")
        return 1

    import dataclasses
    import random

    timestamps = [d.timestamp for d in deltas]
    random.Random(20260601).shuffle(timestamps)
    shuffled_deltas = [dataclasses.replace(d, timestamp=ts) for d, ts in zip(deltas, timestamps)]

    s_correct, s_total, _, s_decoy_causes, s_rows = _correlation_run(shuffled_deltas, commits, rule_ids)
    print()
    print("with shuffled timestamps (seed 20260601):")
    print("\n".join(s_rows))
    print()
    print(f"shuffled: linked correctly {s_correct}/{s_total}   decoy causes {s_decoy_causes}")
    print(f"unshuffled {correct}/{total} vs shuffled {s_correct}/{s_total}")

    if s_correct < correct:
        print("SHUFFLE-CHECK PASS — score degrades when time is scrambled (engine reasons about time)")
        return 0
    print("SHUFFLE-CHECK FAIL — shuffled score did NOT drop; the engine is matching text, not time")
    return 1


def still_present_check(only_live: bool = False) -> int:
    """POINT 8 gate (CHECKLIST): run every registered detector against the
    fixture, then re-check each finding against the fixture's own HEAD. All
    planted weakenings survive to HEAD (none are restored in later fixture
    commits), so every finding must report still_present=True.

    With `only_live`, the per-finding report is filtered to still_present
    findings only — the same filter the CLI's `--only-live` applies to real
    scans, exercised here against the fixture.
    """
    from ratchet.extract import walk_repo
    from ratchet.live import check_still_present

    rule_ids = sorted(RULE_MODULES)
    for rid in rule_ids:
        detector = _load_detector(rid)
        if detector is None:
            print(f"FAIL: {RULE_MODULES[rid]} has no detect() function")
            return 1
        DETECTORS[rid] = detector

    print(f"still-present check — detectors {rule_ids}, re-checked against fixture HEAD")

    deltas = walk_repo(FIXTURE_REPO)
    findings = [f for d in deltas for rid in rule_ids for f in DETECTORS[rid](d)]
    check_still_present(findings, FIXTURE_REPO)

    live = [f for f in findings if f.still_present]
    shown = live if only_live else findings

    print()
    for f in sorted(shown, key=lambda f: f.rule):
        flag = "live " if f.still_present else "gone " if f.still_present is False else "?    "
        print(f"  {flag} {f.rule} {f.commit[:10]} {f.file}")
    if only_live:
        print()
        print(f"--only-live: showing {len(live)}/{len(findings)} findings (still_present=True)")

    print()
    print(f"still_present=true {len(live)}/{len(findings)}")

    if findings and len(live) == len(findings):
        print("STILL-PRESENT-CHECK PASS")
        return 0
    print("STILL-PRESENT-CHECK FAIL")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ratchet.eval")
    parser.add_argument("--self-check", action="store_true", help="P0 gate: validate fixture structure only")
    parser.add_argument("--all", action="store_true", help="run all registered rule detectors against the fixture")
    parser.add_argument(
        "--extract-check",
        action="store_true",
        help="P1 gate: run the extraction spine against the fixture (15 CommitDeltas, intact parent chain, shas match MANIFEST.yaml)",
    )
    parser.add_argument("--rules", type=str, help="P2 gate: comma-separated rule ids to run against the fixture, e.g. R1 or R1,R3")
    parser.add_argument(
        "--correlation",
        action="store_true",
        help="P3 gate: every planted weakening with a registered detector must link to its exact MANIFEST.yaml cause commit; zero causes on decoys",
    )
    parser.add_argument(
        "--shuffle-timestamps",
        action="store_true",
        help="with --correlation: permute commit timestamps (seeded) and require the score to drop vs the unshuffled run",
    )
    parser.add_argument(
        "--still-present",
        action="store_true",
        help="POINT 8 gate: re-check every fixture finding against HEAD; all planted weakenings must report still_present=True",
    )
    parser.add_argument(
        "--only-live",
        action="store_true",
        help="with --still-present: filter the finding report to still_present=True only",
    )
    parser.add_argument("--report", action="store_true", help="verbose per-commit report (rules_check always prints one; accepted for skill-command compatibility)")
    args = parser.parse_args(argv)

    if args.self_check:
        return self_check()
    if args.all:
        return run_all()
    if args.extract_check:
        return extract_check()
    if args.still_present:
        return still_present_check(only_live=args.only_live)
    if args.correlation:
        return correlation_check(shuffle=args.shuffle_timestamps)
    if args.rules:
        return rules_check([r.strip() for r in args.rules.split(",") if r.strip()])

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
