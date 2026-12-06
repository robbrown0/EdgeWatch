from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

POLICY_VERSION = "edgewatch-intelligent-blocking-v1"
MODES = {"disabled", "shadow", "enforce"}
DURATION_BUCKETS = (300, 900, 3600, 21600, 86400, 259200, 604800, 2592000)
ELIGIBLE_RELEVANCE = "inbound_client"

SCHEMA = """
CREATE TABLE IF NOT EXISTS intelligent_config (
 id INTEGER PRIMARY KEY CHECK(id=1),
 mode TEXT NOT NULL CHECK(mode IN ('disabled','shadow','enforce')) DEFAULT 'shadow',
 reputation_kill_switch INTEGER NOT NULL CHECK(reputation_kill_switch IN (0,1)) DEFAULT 0,
 max_reputation_contribution INTEGER NOT NULL CHECK(max_reputation_contribution BETWEEN 0 AND 30) DEFAULT 30,
 max_auto_block_seconds INTEGER NOT NULL DEFAULT 604800,
 max_evidence_age_seconds INTEGER NOT NULL DEFAULT 86400,
 require_corroboration INTEGER NOT NULL CHECK(require_corroboration IN (0,1)) DEFAULT 1,
 allow_delayed_extension INTEGER NOT NULL CHECK(allow_delayed_extension IN (0,1)) DEFAULT 1,
 allow_30_day_blocks INTEGER NOT NULL CHECK(allow_30_day_blocks IN (0,1)) DEFAULT 0,
 policy_version TEXT NOT NULL,
 updated_at INTEGER NOT NULL,
 updated_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intelligent_decisions (
 decision_id TEXT PRIMARY KEY,
 evaluated_at INTEGER NOT NULL,
 source_ip TEXT NOT NULL,
 protection_event_id TEXT NOT NULL,
 service_id TEXT NOT NULL,
 policy_id TEXT NOT NULL,
 local_risk INTEGER NOT NULL,
 local_severity TEXT NOT NULL,
 reputation_score INTEGER,
 reputation_risk INTEGER,
 reputation_verdict TEXT NOT NULL,
 reputation_confidence INTEGER,
 reputation_evidence_age INTEGER,
 provider_count INTEGER NOT NULL DEFAULT 0,
 provider_corroboration INTEGER NOT NULL DEFAULT 0,
 history_risk INTEGER NOT NULL DEFAULT 0,
 repeat_offense_count INTEGER NOT NULL DEFAULT 0,
 combined_risk INTEGER NOT NULL,
 combined_confidence INTEGER NOT NULL,
 recommended_action TEXT NOT NULL,
 recommended_duration INTEGER,
 actual_action TEXT NOT NULL,
 actual_duration INTEGER,
 enforcement_mode TEXT NOT NULL,
 enforcement_eligible INTEGER NOT NULL DEFAULT 0,
 human_readable_summary TEXT NOT NULL,
 reason_codes TEXT NOT NULL,
 duration_factors TEXT NOT NULL,
 policy_version TEXT NOT NULL,
 enforcement_result TEXT NOT NULL,
 reputation_changed_decision INTEGER NOT NULL DEFAULT 0,
 reputation_changed_duration INTEGER NOT NULL DEFAULT 0,
 stale_reputation INTEGER NOT NULL DEFAULT 0,
 provider_disagreement INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_intelligent_decisions_time ON intelligent_decisions(evaluated_at DESC, decision_id DESC);
CREATE INDEX IF NOT EXISTS idx_intelligent_decisions_ip ON intelligent_decisions(source_ip, evaluated_at DESC);
CREATE INDEX IF NOT EXISTS idx_intelligent_decisions_action ON intelligent_decisions(actual_action, evaluated_at DESC);
CREATE INDEX IF NOT EXISTS idx_intelligent_decisions_service ON intelligent_decisions(service_id, evaluated_at DESC);
CREATE INDEX IF NOT EXISTS idx_intelligent_decisions_mode ON intelligent_decisions(enforcement_mode, evaluated_at DESC, decision_id DESC);
CREATE INDEX IF NOT EXISTS idx_intelligent_decisions_policy ON intelligent_decisions(policy_id, evaluated_at DESC, decision_id DESC);
CREATE TABLE IF NOT EXISTS decision_evidence (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 decision_id TEXT NOT NULL,
 evidence_type TEXT NOT NULL,
 source_name TEXT NOT NULL,
 verdict TEXT NOT NULL,
 risk INTEGER,
 confidence INTEGER,
 evidence_age INTEGER,
 reason_code TEXT NOT NULL,
 summary TEXT NOT NULL,
 FOREIGN KEY(decision_id) REFERENCES intelligent_decisions(decision_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_decision_evidence_decision ON decision_evidence(decision_id, id);
CREATE TABLE IF NOT EXISTS block_duration_adjustments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 decision_id TEXT NOT NULL,
 block_id INTEGER,
 original_expires_at INTEGER,
 revised_expires_at INTEGER,
 original_duration INTEGER,
 revised_duration INTEGER,
 reason TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 enrichment_marker TEXT NOT NULL UNIQUE,
 FOREIGN KEY(decision_id) REFERENCES intelligent_decisions(decision_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_duration_adjustments_block ON block_duration_adjustments(block_id, created_at DESC);
"""


@dataclass(frozen=True)
class IntelligentPolicy:
    mode: str = "shadow"
    reputation_kill_switch: bool = False
    max_reputation_contribution: int = 30
    max_auto_block_seconds: int = 604800
    max_evidence_age_seconds: int = 86400
    require_corroboration: bool = True
    allow_delayed_extension: bool = True
    allow_30_day_blocks: bool = False
    policy_version: str = POLICY_VERSION


@dataclass
class Decision:
    decision_id: str
    evaluated_at: int
    source_ip: str
    protection_event_id: str
    service_id: str
    policy_id: str
    local_risk: int
    local_severity: str
    reputation_score: int | None
    reputation_risk: int | None
    reputation_verdict: str
    reputation_confidence: int | None
    reputation_evidence_age: int | None
    provider_count: int
    provider_corroboration: bool
    history_risk: int
    repeat_offense_count: int
    combined_risk: int
    combined_confidence: int
    recommended_action: str
    recommended_duration: int | None
    actual_action: str
    actual_duration: int | None
    enforcement_mode: str
    enforcement_eligible: bool
    human_readable_summary: str
    reason_codes: list[str] = field(default_factory=list)
    duration_factors: list[dict[str, Any]] = field(default_factory=list)
    policy_version: str = POLICY_VERSION
    enforcement_result: str = "not_eligible"
    reputation_changed_decision: bool = False
    reputation_changed_duration: bool = False
    stale_reputation: bool = False
    provider_disagreement: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def initialize_schema(connection: sqlite3.Connection, *, now: int | None = None) -> None:
    now = int(now or time.time())
    connection.executescript(SCHEMA)
    connection.execute(
        """INSERT OR IGNORE INTO intelligent_config(
        id,mode,reputation_kill_switch,max_reputation_contribution,max_auto_block_seconds,
        max_evidence_age_seconds,require_corroboration,allow_delayed_extension,
        allow_30_day_blocks,policy_version,updated_at,updated_by)
        VALUES(1,'shadow',0,30,604800,86400,1,1,0,?,?,?)""",
        (POLICY_VERSION, now, "0.6.0-r6-upgrade"),
    )


def load_policy(connection: sqlite3.Connection) -> IntelligentPolicy:
    row = connection.execute("SELECT * FROM intelligent_config WHERE id=1").fetchone()
    if row is None:
        initialize_schema(connection)
        row = connection.execute("SELECT * FROM intelligent_config WHERE id=1").fetchone()
    return IntelligentPolicy(
        mode=str(row["mode"]),
        reputation_kill_switch=bool(row["reputation_kill_switch"]),
        max_reputation_contribution=int(row["max_reputation_contribution"]),
        max_auto_block_seconds=int(row["max_auto_block_seconds"]),
        max_evidence_age_seconds=int(row["max_evidence_age_seconds"]),
        require_corroboration=bool(row["require_corroboration"]),
        allow_delayed_extension=bool(row["allow_delayed_extension"]),
        allow_30_day_blocks=bool(row["allow_30_day_blocks"]),
        policy_version=str(row["policy_version"]),
    )


def update_policy(connection: sqlite3.Connection, values: Mapping[str, Any], actor: str, now: int | None = None) -> IntelligentPolicy:
    now = int(now or time.time())
    current = load_policy(connection)
    mode = str(values.get("mode", current.mode)).lower()
    if mode not in MODES:
        raise ValueError("Invalid Intelligent Blocking mode")
    max_contribution = int(values.get("max_reputation_contribution", current.max_reputation_contribution))
    if not 0 <= max_contribution <= 30:
        raise ValueError("Maximum reputation contribution must be between 0 and 30")
    max_duration = int(values.get("max_auto_block_seconds", current.max_auto_block_seconds))
    allowed = set(DURATION_BUCKETS[:-1]) | ({DURATION_BUCKETS[-1]} if bool(values.get("allow_30_day_blocks", current.allow_30_day_blocks)) else set())
    if max_duration not in allowed:
        raise ValueError("Maximum duration must be an approved duration bucket")
    connection.execute(
        """UPDATE intelligent_config SET mode=?,reputation_kill_switch=?,max_reputation_contribution=?,
        max_auto_block_seconds=?,max_evidence_age_seconds=?,require_corroboration=?,allow_delayed_extension=?,
        allow_30_day_blocks=?,policy_version=?,updated_at=?,updated_by=? WHERE id=1""",
        (
            mode, int(bool(values.get("reputation_kill_switch", current.reputation_kill_switch))),
            max_contribution, max_duration,
            max(300, min(604800, int(values.get("max_evidence_age_seconds", current.max_evidence_age_seconds)))),
            int(bool(values.get("require_corroboration", current.require_corroboration))),
            int(bool(values.get("allow_delayed_extension", current.allow_delayed_extension))),
            int(bool(values.get("allow_30_day_blocks", current.allow_30_day_blocks))),
            POLICY_VERSION, now, str(actor)[:254],
        ),
    )
    return load_policy(connection)


def provider_neutral_summary(row: Mapping[str, Any] | None, now: int, max_age: int) -> dict[str, Any]:
    if not row:
        return {"reputation_score": None, "reputation_risk": None, "verdict": "unknown", "confidence": None,
                "provider_count": 0, "malicious_count": 0, "suspicious_count": 0, "informational_count": 0,
                "evidence_age_seconds": None, "security_relevance": "unknown_context", "enforcement_eligible": False,
                "reason_codes": ["reputation_unavailable"], "stale": False, "provider_disagreement": False}
    checked = int(row.get("last_checked") or 0)
    age = None if checked <= 0 else max(0, now - checked)
    risk = row.get("reputation_risk")
    verdict = str(row.get("verdict") or "unknown")
    provider_count = int(row.get("provider_count") or 0)
    malicious = int(row.get("malicious_count") or 0)
    suspicious = int(row.get("suspicious_count") or 0)
    stale = age is None or age > max_age
    reason_codes: list[str] = []
    if malicious >= 2:
        reason_codes.append("provider_corroboration")
    if malicious:
        reason_codes.append("provider_malicious")
    elif suspicious:
        reason_codes.append("provider_suspicious")
    if stale:
        reason_codes.append("stale_reputation")
    return {
        "reputation_score": row.get("score"), "reputation_risk": risk, "verdict": verdict,
        "confidence": min(100, 50 + provider_count * 15) if provider_count else None,
        "provider_count": provider_count, "malicious_count": malicious, "suspicious_count": suspicious,
        "informational_count": 0, "evidence_age_seconds": age,
        "security_relevance": str(row.get("security_relevance") or "unknown_context"),
        "enforcement_eligible": bool(row.get("enforcement_eligible")), "reason_codes": reason_codes,
        "stale": stale, "provider_disagreement": "differ" in str(row.get("summary") or "").lower(),
    }


def _reputation_contribution(summary: Mapping[str, Any], policy: IntelligentPolicy) -> tuple[int, list[str]]:
    if policy.reputation_kill_switch or policy.mode == "disabled" or summary.get("stale"):
        return 0, []
    risk = summary.get("reputation_risk")
    if risk is None or int(summary.get("provider_count") or 0) == 0:
        return 0, []
    verdict = str(summary.get("verdict") or "unknown")
    malicious = int(summary.get("malicious_count") or 0)
    suspicious = int(summary.get("suspicious_count") or 0)
    raw = 0
    codes: list[str] = []
    if malicious >= 2:
        raw, codes = 30, ["reputation_malicious_corroborated"]
    elif malicious == 1:
        raw, codes = 22, ["reputation_malicious_single_provider"]
    elif suspicious >= 1 or verdict in {"suspicious", "high_risk", "low_concern"}:
        raw, codes = 12, ["reputation_suspicious"]
    return min(raw, policy.max_reputation_contribution), codes


def _bucket(seconds: int, maximum: int, allow_30_day: bool) -> int:
    ceiling = min(maximum, 2592000 if allow_30_day else 604800)
    permitted = [item for item in DURATION_BUCKETS if item <= ceiling]
    for item in permitted:
        if seconds <= item:
            return item
    return permitted[-1]


def calculate_duration(base_seconds: int, local_severity: str, summary: Mapping[str, Any], repeat_count: int,
                       policy: IntelligentPolicy) -> tuple[int, list[dict[str, Any]]]:
    value = max(300, int(base_seconds))
    factors: list[dict[str, Any]] = [{"factor": "base_policy", "seconds": value, "explanation": "Existing policy base duration"}]
    if local_severity == "confirmed":
        factors.append({"factor": "confirmed_local_evidence", "multiplier": 1.0, "explanation": "Confirmed local evidence retained"})
    if not summary.get("stale") and not policy.reputation_kill_switch:
        malicious = int(summary.get("malicious_count") or 0)
        if malicious >= 2:
            value = int(value * 2.0)
            factors.append({"factor": "provider_corroboration", "multiplier": 2.0, "explanation": "Two or more malicious providers"})
        elif malicious == 1:
            value = int(value * 1.5)
            factors.append({"factor": "single_malicious_provider", "multiplier": 1.5, "explanation": "One malicious provider"})
    if repeat_count >= 2:
        multiplier = 2.0 if repeat_count < 5 else 3.0
        value = int(value * multiplier)
        factors.append({"factor": "repeat_offender", "multiplier": multiplier, "explanation": f"{repeat_count} qualifying offenses in history"})
    rounded = _bucket(value, policy.max_auto_block_seconds, policy.allow_30_day_blocks)
    factors.append({"factor": "policy_bucket", "seconds": rounded, "explanation": "Rounded to an approved duration bucket"})
    if rounded == policy.max_auto_block_seconds:
        factors.append({"factor": "configured_maximum", "seconds": rounded, "explanation": "Configured maximum applied"})
    return rounded, factors


def evaluate(*, ip: str, event_key: str, policy_id: str, service_id: str, local_risk: int,
             local_severity: str, base_seconds: int, threshold_met: bool, summary: Mapping[str, Any] | None,
             repeat_count: int, policy: IntelligentPolicy, now: int | None = None) -> Decision:
    now = int(now or time.time())
    rep = provider_neutral_summary(summary, now, policy.max_evidence_age_seconds) if summary is not None else provider_neutral_summary(None, now, policy.max_evidence_age_seconds)
    local_risk = max(0, min(100, int(local_risk)))
    eligible_context = bool(rep["enforcement_eligible"] and rep["security_relevance"] == ELIGIBLE_RELEVANCE)
    rep_contribution, rep_codes = _reputation_contribution(rep, policy)
    combined = min(100, local_risk + rep_contribution + min(10, max(0, repeat_count - 1) * 2))
    corroborated = int(rep["malicious_count"]) >= 2
    assisted_candidate = local_severity in {"suspicious", "likely_malicious"} and combined >= 70 and eligible_context
    if policy.require_corroboration and local_severity == "suspicious":
        assisted_candidate = assisted_candidate and corroborated
    deterministic = bool(threshold_met or local_severity == "confirmed")
    recommended_block = deterministic or assisted_candidate
    duration, factors = calculate_duration(base_seconds, local_severity, rep, repeat_count, policy) if recommended_block else (None, [])
    reputation_changed_decision = bool(assisted_candidate and not deterministic)
    reputation_changed_duration = bool(deterministic and duration and policy.mode == "enforce" and duration > calculate_duration(base_seconds, local_severity, {}, repeat_count, policy)[0])
    if policy.mode == "enforce" and recommended_block and (deterministic or eligible_context):
        actual_action, actual_duration, result = "block", duration, "applied"
    elif policy.mode == "shadow" and reputation_changed_decision:
        actual_action, actual_duration, result = "none", None, "not_applied_shadow"
    elif deterministic:
        actual_action, actual_duration, result = "block", _bucket(base_seconds, policy.max_auto_block_seconds, policy.allow_30_day_blocks), "applied"
    else:
        actual_action, actual_duration, result = "none", None, "not_eligible"
    if policy.reputation_kill_switch and deterministic:
        actual_duration = _bucket(base_seconds, policy.max_auto_block_seconds, policy.allow_30_day_blocks)
        reputation_changed_duration = False
    reason_codes = (["local_confirmed"] if deterministic else ["local_suspicious"]) + rep_codes
    if not eligible_context and rep_contribution:
        reason_codes.append("reputation_not_enforcement_eligible")
    digest = hashlib.sha256(f"{event_key}|{policy.policy_version}|{now}".encode()).hexdigest()[:32]
    summary_text = (
        "Local evidence was sufficient for deterministic protection."
        if deterministic else
        "Local suspicious evidence and eligible reputation evidence produced a temporary block recommendation."
        if assisted_candidate else
        "The event did not meet Intelligent Blocking enforcement requirements."
    )
    return Decision(
        decision_id=digest, evaluated_at=now, source_ip=ip, protection_event_id=event_key,
        service_id=service_id, policy_id=policy_id, local_risk=local_risk, local_severity=local_severity,
        reputation_score=rep["reputation_score"], reputation_risk=rep["reputation_risk"],
        reputation_verdict=str(rep["verdict"]), reputation_confidence=rep["confidence"],
        reputation_evidence_age=rep["evidence_age_seconds"], provider_count=int(rep["provider_count"]),
        provider_corroboration=corroborated, history_risk=min(100, repeat_count * 10),
        repeat_offense_count=repeat_count, combined_risk=combined,
        combined_confidence=min(100, 55 + (20 if deterministic else 0) + (15 if corroborated else 0)),
        recommended_action="block" if recommended_block else "observe", recommended_duration=duration,
        actual_action=actual_action, actual_duration=actual_duration, enforcement_mode=policy.mode,
        enforcement_eligible=bool(deterministic or eligible_context), human_readable_summary=summary_text,
        reason_codes=reason_codes, duration_factors=factors, policy_version=policy.policy_version,
        enforcement_result=result, reputation_changed_decision=reputation_changed_decision,
        reputation_changed_duration=reputation_changed_duration, stale_reputation=bool(rep["stale"]),
        provider_disagreement=bool(rep["provider_disagreement"]),
    )


def store_decision(connection: sqlite3.Connection, decision: Decision) -> None:
    data = decision.to_dict()
    data["reason_codes"] = json.dumps(data["reason_codes"], separators=(",", ":"))
    data["duration_factors"] = json.dumps(data["duration_factors"], separators=(",", ":"))
    for key in ("provider_corroboration", "enforcement_eligible", "reputation_changed_decision",
                "reputation_changed_duration", "stale_reputation", "provider_disagreement"):
        data[key] = int(bool(data[key]))
    columns = list(data)
    connection.execute(
        f"INSERT INTO intelligent_decisions({','.join(columns)}) VALUES({','.join('?' for _ in columns)})",  # nosec B608: fixed SQL fragments; values are bound separately
        tuple(data[column] for column in columns),
    )


def decode_decision(row: Mapping[str, Any]) -> dict[str, Any]:
    item = dict(row)
    for key in ("reason_codes", "duration_factors"):
        try:
            item[key] = json.loads(item.get(key) or "[]")
        except (TypeError, json.JSONDecodeError):
            item[key] = []
    for key in ("provider_corroboration", "enforcement_eligible", "reputation_changed_decision",
                "reputation_changed_duration", "stale_reputation", "provider_disagreement"):
        item[key] = bool(item.get(key))
    return item
