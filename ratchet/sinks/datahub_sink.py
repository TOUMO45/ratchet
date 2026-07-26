"""DataHub sink for Ratchet findings.

Emits one Dataset per scanned repo, one Assertion per (repo x rule), one
DataJob per distinct cause/weakening commit, and one AssertionRunEvent
per finding per scan. The DataFlow lineage view shows the correlation
engine's cause -> weakening edge as first-class DataHub lineage.

Entity model
------------
    DataFlow  urn:li:dataFlow:(ratchet, <owner/repo>, PROD)
        DataJob  urn:li:dataJob:(<dataFlow>, <sha>)
            outputDatasets = [repo dataset]
            inputDatajobs  = [cause commit DataJob]   (cross-commit only)

    Dataset   urn:li:dataset:(urn:li:dataPlatform:ratchet, <owner/repo>, PROD)
        Assertion  urn:li:assertion:<repo>_<rule_id>
            AssertionRunEvent  status = FAILURE if still_present else SUCCESS
                nativeResults.cause_commit_urn -> DataJob URN

Dedup contract (per sink instance, in-memory):
  - Dataset / DataFlow / Assertion: upserted once, then skipped.
  - DataJob: upserted once per (repo, sha), then skipped even across
    scans. A commit that already has a node keeps its node; only its
    downstream AssertionRunEvents are re-emitted on each scan, which is
    exactly the "clean lineage graph + full assertion history" split
    agreed in the design.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from datahub.emitter.mce_builder import make_assertion_urn, make_dataset_urn
from datahub.emitter.mcp import MetadataChangeProposalWrapper
from datahub.emitter.rest_emitter import DatahubRestEmitter
from datahub.metadata.schema_classes import (
    AssertionInfoClass,
    AssertionResultClass,
    AssertionResultTypeClass,
    AssertionRunEventClass,
    AssertionRunStatusClass,
    AssertionStdAggregationClass,
    AssertionStdOperatorClass,
    AssertionTypeClass,
    DataFlowInfoClass,
    DataJobInfoClass,
    DataJobInputOutputClass,
    DatasetAssertionInfoClass,
    DatasetAssertionScopeClass,
    DatasetPropertiesClass,
)

from ratchet.findings import Finding


@dataclass
class _CommitFacts:
    sha: str
    message: str
    author: str
    timestamp: str  # ISO 8601

    @classmethod
    def from_any(cls, obj: Any) -> "_CommitFacts":
        # Duck-typed: accepts CommitDelta, a plain dict, or a bare SHA
        # string. Missing fields get placeholder values so the sink never
        # fails on incomplete metadata — a scan should still push what it
        # knows even when cause-commit facts are sparse.
        if isinstance(obj, str):
            return cls(sha=obj, message="", author="", timestamp="")
        if isinstance(obj, Mapping):
            return cls(
                sha=str(obj.get("sha", "")),
                message=str(obj.get("message", "")),
                author=str(obj.get("author", "")),
                timestamp=str(obj.get("timestamp", "")),
            )
        return cls(
            sha=str(getattr(obj, "sha", "")),
            message=str(getattr(obj, "message", "")),
            author=str(getattr(obj, "author", "")),
            timestamp=str(getattr(obj, "timestamp", "")),
        )


@dataclass
class _CommitPlan:
    """Per-scan aggregate for a single commit SHA before emission.

    Built by ``DatahubSink._index_scan`` so a commit that appears as
    the weakening SHA for multiple findings gets a single merged
    DataJob node — e.g. one commit that breaks R1, R3 and R5 becomes
    one node whose customProperties record ``weakened_rules="R1,R3,R5"``
    instead of whichever rule happened to win the upsert race.
    """

    sha: str
    weakened_rules: list[str] = field(default_factory=list)
    caused_rules: list[str] = field(default_factory=list)
    input_datajob_shas: list[str] = field(default_factory=list)
    # Total number of finding rows whose weakening commit is this SHA.
    # Distinct from len(weakened_rules): a single commit that broke two
    # RLS policies is one rule (R1) but two findings, and the "two
    # policies collapsed at once" story is what the video needs.
    finding_count: int = 0
    is_weakening: bool = False
    # Only meaningful when is_weakening is True. Stays True while every
    # weakening use of this SHA is a self-confessed cause; flips False
    # the first time a cross-commit weakening use is recorded.
    all_weakening_self_confessed: bool = True

    def role(self) -> str:
        if not self.is_weakening:
            return "cause"
        if self.all_weakening_self_confessed and not self.input_datajob_shas:
            return "self_confessed"
        return "weakening"


def _short(sha: str) -> str:
    return sha[:7] if sha else "unknown"


def _first_line(msg: str) -> str:
    for line in (msg or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


class DatahubSink:
    """Push Ratchet findings into a local DataHub GMS.

    Instantiate once per process; the instance holds the dedup caches
    that keep the lineage graph clean across multiple scans.
    """

    def __init__(
        self,
        gms_server: str = "http://localhost:8080",
        platform: str = "ratchet",
        env: str = "PROD",
        token: str | None = None,
    ) -> None:
        self._platform = platform
        self._env = env
        self._emitter = DatahubRestEmitter(gms_server=gms_server, token=token)
        # Dedup state (per instance, per session):
        self._datasets_seen: set[str] = set()          # repo dataset URNs
        self._dataflows_seen: set[str] = set()         # repo dataFlow URNs
        self._datajobs_seen: set[str] = set()          # datajob URNs
        self._assertions_seen: set[str] = set()        # assertion URNs

    # -- URN helpers ------------------------------------------------------

    def _dataset_urn(self, repo: str) -> str:
        return make_dataset_urn(platform=self._platform, name=repo, env=self._env)

    def _dataflow_urn(self, repo: str) -> str:
        return (
            f"urn:li:dataFlow:({self._platform},{repo},{self._env})"
        )

    def _datajob_urn(self, repo: str, sha: str) -> str:
        return f"urn:li:dataJob:({self._dataflow_urn(repo)},{sha})"

    def _assertion_urn(self, repo: str, rule_id: str) -> str:
        # Repo baked into the assertion id so R3 on repo-A and R3 on
        # repo-B remain distinct assertions with independent histories.
        slug = f"{repo}_{rule_id}".replace("/", "_")
        return make_assertion_urn(slug)

    # -- public API -------------------------------------------------------

    def test_connection(self) -> None:
        self._emitter.test_connection()

    def emit_scan(
        self,
        repo: str,
        findings: Iterable[Finding],
        commit_meta: Mapping[str, Any] | None = None,
    ) -> None:
        """Emit every entity and event a single scan produces.

        `repo` is the DataHub-facing name of the scanned repository
        (e.g. ``"acme/api"``). `commit_meta` maps SHA -> commit facts
        (CommitDelta / dict / anything with .sha/.message/.author
        /.timestamp) and is used to populate DataJob names. Missing
        entries fall back to the short SHA.
        """
        meta = commit_meta or {}
        findings = list(findings)

        self._upsert_dataset(repo)
        self._upsert_dataflow(repo)

        # Pre-pass: merge findings that share a weakening SHA so the
        # DataJob for that commit records every rule it broke.
        plans = self._index_scan(findings)

        # Emit cause-only commits before weakening commits so any
        # inputDatajobs URN references point at nodes that already
        # exist (DataHub tolerates forward refs, but emitting in
        # dependency order keeps the graph coherent mid-scan).
        ordered = sorted(
            plans.values(),
            key=lambda p: (p.is_weakening, p.sha),
        )
        for plan in ordered:
            self._upsert_datajob(
                repo=repo,
                facts=_CommitFacts.from_any(meta.get(plan.sha, plan.sha)),
                role=plan.role(),
                input_datajob_urns=[
                    self._datajob_urn(repo, s) for s in plan.input_datajob_shas
                ],
                weakened_rules=plan.weakened_rules,
                caused_rules=plan.caused_rules,
                finding_count=plan.finding_count,
            )

        for f in findings:
            self._upsert_assertion(repo=repo, rule_id=f.rule)

            cause_sha = (
                f.cause.linked_commit if f.cause and f.cause.linked_commit else None
            )
            distinct_cause = (
                cause_sha is not None
                and not (f.cause and f.cause.self_confessed)
                and cause_sha != f.commit
            )
            cause_commit_urn = self._datajob_urn(
                repo, cause_sha if distinct_cause else f.commit
            )
            self._emit_run_event(
                repo=repo,
                finding=f,
                cause_commit_urn=cause_commit_urn,
            )

    def _index_scan(self, findings: Iterable[Finding]) -> dict[str, _CommitPlan]:
        plans: dict[str, _CommitPlan] = {}

        def get(sha: str) -> _CommitPlan:
            return plans.setdefault(sha, _CommitPlan(sha=sha))

        for f in findings:
            w = get(f.commit)
            w.is_weakening = True
            w.finding_count += 1
            if f.rule not in w.weakened_rules:
                w.weakened_rules.append(f.rule)

            cause_sha = (
                f.cause.linked_commit if f.cause and f.cause.linked_commit else None
            )
            self_confessed = bool(f.cause and f.cause.self_confessed)
            distinct_cause = (
                cause_sha is not None
                and not self_confessed
                and cause_sha != f.commit
            )

            if distinct_cause:
                # Cross-commit: cause commit is a distinct actor. Mark
                # the weakening SHA as no-longer purely self-confessed,
                # and record the reverse edge.
                w.all_weakening_self_confessed = False
                if cause_sha not in w.input_datajob_shas:
                    w.input_datajob_shas.append(cause_sha)

                c = get(cause_sha)
                if f.rule not in c.caused_rules:
                    c.caused_rules.append(f.rule)
            elif not self_confessed:
                # No cause at all — still not a self-confession, so a
                # later cross-commit use should still be able to flip
                # the role to "weakening" without contradiction.
                w.all_weakening_self_confessed = False

        # Sort rule lists so customProperties are stable across scans
        # and diffs in the DataHub UI stay readable.
        for p in plans.values():
            p.weakened_rules.sort()
            p.caused_rules.sort()
            p.input_datajob_shas.sort()

        return plans

    # -- upserts (idempotent per instance) --------------------------------

    def _upsert_dataset(self, repo: str) -> str:
        urn = self._dataset_urn(repo)
        if urn in self._datasets_seen:
            return urn
        self._emitter.emit(
            MetadataChangeProposalWrapper(
                entityUrn=urn,
                aspect=DatasetPropertiesClass(
                    name=repo,
                    description=(
                        "Ratchet security-decay target repository. Assertions "
                        "attached to this dataset are Ratchet rules (R1..R6); "
                        "run events represent scan-time state transitions."
                    ),
                    customProperties={"source": "ratchet", "repo": repo},
                ),
            )
        )
        self._datasets_seen.add(urn)
        return urn

    def _upsert_dataflow(self, repo: str) -> str:
        urn = self._dataflow_urn(repo)
        if urn in self._dataflows_seen:
            return urn
        self._emitter.emit(
            MetadataChangeProposalWrapper(
                entityUrn=urn,
                aspect=DataFlowInfoClass(
                    name=repo,
                    description=(
                        "Grouping container for weakening / cause commits "
                        "surfaced by Ratchet in this repo."
                    ),
                    customProperties={"source": "ratchet", "repo": repo},
                ),
            )
        )
        self._dataflows_seen.add(urn)
        return urn

    def _upsert_datajob(
        self,
        repo: str,
        facts: _CommitFacts,
        role: str,
        input_datajob_urns: Iterable[str],
        weakened_rules: Iterable[str] = (),
        caused_rules: Iterable[str] = (),
        finding_count: int = 0,
    ) -> str:
        urn = self._datajob_urn(repo, facts.sha)
        if urn in self._datajobs_seen:
            return urn

        first = _first_line(facts.message)
        display = f"{_short(facts.sha)} {first}".strip() or _short(facts.sha)
        props: dict[str, str] = {
            "sha": facts.sha,
            "author": facts.author,
            "timestamp": facts.timestamp,
            "role": role,  # "cause" | "weakening" | "self_confessed"
            "source": "ratchet",
        }
        w_list = [r for r in weakened_rules if r]
        c_list = [r for r in caused_rules if r]
        if w_list:
            props["weakened_rules"] = ",".join(w_list)
            props["weakened_rule_count"] = str(len(w_list))
        if finding_count:
            props["finding_count"] = str(finding_count)
        if c_list:
            props["caused_rules"] = ",".join(c_list)
            props["caused_rule_count"] = str(len(c_list))
        info = DataJobInfoClass(
            name=display,
            type="COMMAND",
            description=(facts.message or "").strip() or None,
            customProperties=props,
        )
        io = DataJobInputOutputClass(
            inputDatasets=[],
            outputDatasets=[self._dataset_urn(repo)],
            inputDatajobs=[u for u in input_datajob_urns if u],
        )
        self._emitter.emit(
            MetadataChangeProposalWrapper(entityUrn=urn, aspect=info)
        )
        self._emitter.emit(
            MetadataChangeProposalWrapper(entityUrn=urn, aspect=io)
        )
        self._datajobs_seen.add(urn)
        return urn

    def _upsert_assertion(self, repo: str, rule_id: str) -> str:
        urn = self._assertion_urn(repo, rule_id)
        if urn in self._assertions_seen:
            return urn
        dataset_urn = self._dataset_urn(repo)
        self._emitter.emit(
            MetadataChangeProposalWrapper(
                entityUrn=urn,
                aspect=AssertionInfoClass(
                    type=AssertionTypeClass.DATASET,
                    datasetAssertion=DatasetAssertionInfoClass(
                        dataset=dataset_urn,
                        scope=DatasetAssertionScopeClass.DATASET_ROWS,
                        operator=AssertionStdOperatorClass._NATIVE_,
                        aggregation=AssertionStdAggregationClass._NATIVE_,
                        nativeType=f"ratchet_{rule_id.lower()}",
                    ),
                    customProperties={
                        "rule_id": rule_id,
                        "repo": repo,
                        "source": "ratchet",
                    },
                ),
            )
        )
        self._assertions_seen.add(urn)
        return urn

    # -- run events (emitted every scan) ----------------------------------

    def _emit_run_event(
        self,
        repo: str,
        finding: Finding,
        cause_commit_urn: str,
    ) -> None:
        assertion_urn = self._assertion_urn(repo, finding.rule)
        dataset_urn = self._dataset_urn(repo)
        now_ms = int(time.time() * 1000)

        # still_present=True  -> the hole is live at HEAD  -> FAILURE
        # still_present=False -> control was restored later -> SUCCESS
        # still_present=None  -> not checked; a weakening was found and
        # the current state is unknown, treat as FAILURE so unknown
        # doesn't silently pass.
        if finding.still_present is False:
            result_type = AssertionResultTypeClass.SUCCESS
        else:
            result_type = AssertionResultTypeClass.FAILURE

        native: dict[str, str] = {
            "rule": finding.rule,
            "severity": finding.severity,
            "weakening_commit": finding.commit,
            "weakening_timestamp": finding.timestamp,
            "file": finding.file,
            "still_present": str(finding.still_present),
            "verdict": finding.verdict,
            "cause_commit_urn": cause_commit_urn,
            "impact": (finding.impact or "")[:500],
        }
        if finding.cause:
            native["cause_commit"] = finding.cause.linked_commit
            native["cause_signal"] = finding.cause.signal
            native["cause_signal_source"] = finding.cause.signal_source
            native["cause_self_confessed"] = str(finding.cause.self_confessed)
            native["cause_delta_seconds"] = str(finding.cause.delta_seconds)
            native["cause_confidence"] = f"{finding.cause.confidence:.3f}"

        self._emitter.emit(
            MetadataChangeProposalWrapper(
                entityUrn=assertion_urn,
                aspect=AssertionRunEventClass(
                    timestampMillis=now_ms,
                    runId=f"{finding.rule}-{finding.commit}-{now_ms}",
                    asserteeUrn=dataset_urn,
                    assertionUrn=assertion_urn,
                    status=AssertionRunStatusClass.COMPLETE,
                    result=AssertionResultClass(
                        type=result_type,
                        nativeResults=native,
                    ),
                ),
            )
        )
