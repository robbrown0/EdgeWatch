from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

THREAT_FINDING_MAX_AGE_SECONDS = 15 * 60
THREAT_TOTAL_SCORE_CAP = 22
THREAT_FINDING_LIMIT = 3

_SCANNER_AGENTS = {
    "acunetix": "Acunetix",
    "censysinspect": "Censys scanner",
    "dirbuster": "DirBuster",
    "feroxbuster": "feroxbuster",
    "gobuster": "Gobuster",
    "masscan": "masscan",
    "nessus": "Nessus",
    "nikto": "Nikto",
    "nmap scripting engine": "Nmap NSE",
    "nuclei": "Nuclei",
    "researchscan": "research scanner",
    "shodan": "Shodan scanner",
    "sqlmap": "sqlmap",
    "zgrab": "ZGrab",
}

_SECRET_EXACT_PATHS = {
    "/.aws/credentials",
    "/.docker/config.json",
    "/.env",
    "/.env.local",
    "/.git/config",
    "/.npmrc",
    "/.ssh/id_rsa",
    "/actuator/env",
    "/actuator/heapdump",
    "/config/secrets.yml",
    "/credentials.json",
    "/id_rsa",
    "/wp-config.php",
}
_SECRET_PREFIXES = (
    "/.git/",
    "/.svn/",
    "/.well-known/../",
    "/backup/",
)
_SECRET_SUFFIXES = (
    ".bak",
    ".key",
    ".old",
    ".pem",
    ".sql",
    ".swp",
    "~",
)
_TRAVERSAL_MARKERS = (
    "../",
    "..%2f",
    "%2e%2e",
    "%252e%252e",
    "/etc/passwd",
    "/proc/self/environ",
    "file://",
    "php://",
)
_METADATA_MARKERS = (
    "/latest/meta-data",
    "/computemetadata/v1",
    "/metadata/identity",
    "/metadata/instance",
    "169.254.169.254",
)
_INFO_DISCOVERY_PATHS = {
    "/server-info",
    "/server-status",
    "/actuator",
    "/actuator/health",
    "/actuator/mappings",
}
_ADMIN_PROBE_MARKERS = (
    "/administrator",
    "/adminer",
    "/cgi-bin/",
    "/cpanel",
    "/jenkins",
    "/manager/html",
    "/phpmyadmin",
    "/solr/admin",
    "/webmin",
    "/wp-login.php",
    "/xmlrpc.php",
)
_EXPLOIT_PATH_MARKERS = (
    "/autodiscover/autodiscover.json",
    "/boaform/admin/formlogin",
    "/console/",
    "/hudson/script",
    "/vendor/phpunit/",
)
_UNEXPECTED_METHODS = {"CONNECT", "DEBUG", "TRACK", "TRACE"}


def _text(value: object) -> str:
    return str(value or "").strip()


def _number(value: object, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _safe_observation(activity: Mapping[str, object]) -> dict[str, object]:
    return {
        "ip": _text(activity.get("ip"))[:64],
        "host": _text(activity.get("host"))[:255],
        "method": _text(activity.get("method"))[:24],
        "path": _text(activity.get("path"))[:500] or "/",
        "status": activity.get("status"),
        "site": _text(activity.get("site"))[:160],
        "observed_ts": _number(activity.get("ts")),
    }


def _assessment(
    *,
    level: str,
    severity: str,
    points: int,
    category: str,
    intent: str,
    confidence: str,
    summary: str,
    evidence: list[str],
    rule_ids: list[str],
    activity: Mapping[str, object],
) -> dict[str, object]:
    return {
        "level": level,
        "severity": severity,
        "risk_points": max(0, min(22, int(points))),
        "category": category,
        "intent": intent,
        "confidence": confidence,
        "summary": summary,
        "evidence": evidence[:8],
        "rule_ids": sorted(set(rule_ids)),
        "observed": _safe_observation(activity),
        "seen_count": 1,
        "boundary": (
            "Pattern match from sanitized HTTP request context. "
            "This is not proof that exploitation or compromise succeeded."
        ),
    }


def assess_http_activity(activity: Mapping[str, object]) -> dict[str, object]:
    """Classify sanitized Caddy request context without inspecting payloads.

    Only path, method, status, configured activity kind, and User-Agent are used.
    Query strings, request bodies, cookies, authorization values, and packet
    payloads are neither inspected nor stored by this classifier.
    """

    path = _text(activity.get("path")) or "/"
    path_lower = path.lower()
    method = _text(activity.get("method")).upper()
    user_agent = _text(activity.get("user_agent"))
    user_agent_lower = user_agent.lower()
    kind = _text(activity.get("kind")).lower()
    status = _number(activity.get("status"), -1)

    rules: list[dict[str, Any]] = []

    def add_rule(
        rule_id: str,
        points: int,
        category: str,
        intent: str,
        confidence: str,
        evidence: str,
    ) -> None:
        rules.append(
            {
                "rule_id": rule_id,
                "points": points,
                "category": category,
                "intent": intent,
                "confidence": confidence,
                "evidence": evidence,
            }
        )

    if any(marker in path_lower for marker in _TRAVERSAL_MARKERS):
        add_rule(
            "http-path-traversal",
            11,
            "Path traversal",
            "Read local files or process environment data",
            "high",
            "The sanitized request path matched a traversal or local-file access pattern.",
        )

    if any(marker in path_lower for marker in _METADATA_MARKERS):
        add_rule(
            "http-cloud-metadata",
            11,
            "Cloud metadata discovery",
            "Reach cloud instance metadata or temporary credentials",
            "high",
            "The request path matched a cloud metadata discovery pattern.",
        )

    secret_match = path_lower in _SECRET_EXACT_PATHS
    secret_match = secret_match or any(path_lower.startswith(prefix) for prefix in _SECRET_PREFIXES)
    secret_match = secret_match or any(path_lower.endswith(suffix) for suffix in _SECRET_SUFFIXES)
    if secret_match:
        add_rule(
            "http-secret-discovery",
            10,
            "Secret discovery",
            "Harvest configuration, credentials, keys, or backup files",
            "high",
            "The request path matched a known configuration or secret-harvesting pattern.",
        )

    if path_lower in _INFO_DISCOVERY_PATHS:
        add_rule(
            "http-information-discovery",
            5,
            "Information discovery",
            "Collect server, framework, or application details for later targeting",
            "medium",
            (
                "The request path matched an endpoint commonly probed for server "
                "or application details."
            ),
        )

    exploit_match = any(marker in path_lower for marker in _EXPLOIT_PATH_MARKERS)
    exploit_match = exploit_match or "${jndi:" in path_lower or "${jndi:" in user_agent_lower
    if exploit_match:
        add_rule(
            "http-exploit-probe",
            7,
            "Exploit reconnaissance",
            "Test a commonly exploited application endpoint or injection pattern",
            "medium",
            "The request context matched a commonly probed exploit endpoint or injection pattern.",
        )

    if any(marker in path_lower for marker in _ADMIN_PROBE_MARKERS):
        add_rule(
            "http-admin-surface-probe",
            3,
            "Administrative surface reconnaissance",
            "Find an exposed administration or CMS login surface",
            "medium",
            "The request path matched a commonly scanned administration endpoint.",
        )

    if method in {"GET", "HEAD"}:
        if path_lower in {"/openapi.json", "/swagger/v1/swagger.json", "/v3/api-docs"}:
            add_rule("http-api-schema-discovery", 3, "API schema discovery",
                     "Inspect published API metadata", "low",
                     "A schema endpoint was requested. Legitimate clients also use it.")
        if path_lower in {"/debug/pprof/", "/debug/vars", "/actuator/threaddump"}:
            add_rule("http-runtime-discovery", 3, "Runtime diagnostics discovery",
                     "Inspect runtime diagnostics", "low",
                     "A diagnostic endpoint was requested. Monitoring tools also use it.")

    scanner_name = ""
    for marker, name in _SCANNER_AGENTS.items():
        if marker in user_agent_lower:
            scanner_name = name
            break
    if scanner_name:
        add_rule(
            "http-known-scanner-agent",
            3,
            "Automated scanning",
            "Enumerate public services and known weaknesses",
            "medium",
            f"The User-Agent identified {scanner_name} or a compatible automated scanner.",
        )

    if method in _UNEXPECTED_METHODS:
        add_rule(
            "http-unexpected-method",
            3,
            "HTTP method probing",
            "Test proxy or diagnostic methods that are unusual for this service",
            "medium",
            f"HTTP method {method} is unusual for the monitored public services.",
        )

    if not rules:
        plex = kind.startswith("plex")
        return _assessment(
            level="none",
            severity="info",
            points=0,
            category="Expected service activity" if plex else "Unclassified request",
            intent="Use the configured Plex service" if plex else "Access a public service",
            confidence="medium" if plex else "low",
            summary=(
                "No supported attack or information-harvesting pattern matched "
                "this sanitized request context."
            ),
            evidence=[
                (
                    "The request was classified by a configured Plex Caddy activity source."
                    if plex
                    else "The request did not match the current conservative threat rules."
                ),
                (
                    "EdgeWatch inspected no query string, request body, cookie, "
                    "authorization value, or packet payload."
                ),
            ],
            rule_ids=[],
            activity=activity,
        )

    rules.sort(key=lambda item: int(item["points"]), reverse=True)
    primary = rules[0]
    raw_points = max(int(item["points"]) for item in rules)
    distinct_rules = {str(item["rule_id"]) for item in rules}
    if len(distinct_rules) >= 2:
        raw_points += 2
    if 200 <= status < 400 and raw_points >= 5:
        raw_points += 2
    raw_points = min(13, raw_points)

    level = "high" if raw_points >= 10 else "medium" if raw_points >= 5 else "low"
    evidence = [str(item["evidence"]) for item in rules]
    if status >= 400:
        evidence.append(
            f"Caddy returned HTTP {status}, which suggests the requested "
            "resource was rejected or not found."
        )
    elif 200 <= status < 400:
        evidence.append(
            f"Caddy returned HTTP {status}; a successful response increases "
            "the request's relevance."
        )
    evidence.append(
        "The conclusion is a pattern assessment, not confirmation of a successful attack."
    )

    return _assessment(
        level=level,
        severity=level,
        points=raw_points,
        category=str(primary["category"]),
        intent=str(primary["intent"]),
        confidence=str(primary["confidence"]),
        summary=(
            f"This request resembles {str(primary['category']).lower()} activity "
            "based on its sanitized HTTP context."
        ),
        evidence=evidence,
        rule_ids=[str(item["rule_id"]) for item in rules],
        activity=activity,
    )


def merge_threat_assessments(previous: object, current: object) -> dict[str, object]:
    """Retain the most relevant recent assessment without double-counting one event."""

    prior = dict(previous) if isinstance(previous, Mapping) else {}
    latest = dict(current) if isinstance(current, Mapping) else {}
    if not prior:
        return latest
    if not latest:
        return prior

    prior_points = _number(prior.get("risk_points"))
    latest_points = _number(latest.get("risk_points"))
    prior_observed = prior.get("observed") if isinstance(prior.get("observed"), Mapping) else {}
    latest_observed = latest.get("observed") if isinstance(latest.get("observed"), Mapping) else {}
    prior_ts = _number(prior_observed.get("observed_ts"))
    latest_ts = _number(latest_observed.get("observed_ts"))

    choose_latest = latest_points > prior_points or (
        latest_points == prior_points and latest_ts >= prior_ts
    )
    chosen = latest if choose_latest else prior
    other = prior if choose_latest else latest
    result = dict(chosen)

    chosen_rules = {str(value) for value in chosen.get("rule_ids", []) if value}
    other_rules = {str(value) for value in other.get("rule_ids", []) if value}
    result["rule_ids"] = sorted(chosen_rules | other_rules)

    count = max(1, _number(prior.get("seen_count"), 1))
    same_event = latest_ts == prior_ts and latest_ts > 0
    if not same_event and latest_ts > prior_ts and chosen_rules.intersection(other_rules):
        count += 1
    result["seen_count"] = count
    return result


def threat_findings(activities: Iterable[object], now_epoch: int) -> list[dict[str, object]]:
    """Aggregate recent per-source assessments into bounded posture findings."""

    grouped: dict[str, list[dict[str, object]]] = defaultdict(list)
    for value in activities:
        if not isinstance(value, Mapping):
            continue
        threat = value.get("threat")
        if not isinstance(threat, Mapping):
            continue
        points = _number(threat.get("risk_points"))
        observed = threat.get("observed") if isinstance(threat.get("observed"), Mapping) else {}
        observed_ts = _number(observed.get("observed_ts"))
        if points <= 0 or observed_ts <= 0:
            continue
        age = max(0, int(now_epoch) - observed_ts)
        if age > THREAT_FINDING_MAX_AGE_SECONDS:
            continue
        category = _text(threat.get("category")) or "Suspicious HTTP activity"
        grouped[category].append(dict(threat))

    candidates: list[dict[str, object]] = []
    for category, rows in grouped.items():
        rows.sort(
            key=lambda item: (
                _number(item.get("risk_points")),
                _number(
                    item.get("observed", {}).get("observed_ts")
                    if isinstance(item.get("observed"), Mapping)
                    else 0
                ),
            ),
            reverse=True,
        )
        primary = rows[0]
        points = min(13, max(_number(item.get("risk_points")) for item in rows))
        severity = "high" if points >= 10 else "medium" if points >= 5 else "low"
        evidence: list[str] = []
        for row in rows:
            row_evidence = row.get("evidence", [])
            for item in row_evidence if isinstance(row_evidence, list) else []:
                text = _text(item)
                if text and text not in evidence:
                    evidence.append(text)
                if len(evidence) >= 6:
                    break
            if len(evidence) >= 6:
                break
        source_count = len(rows)
        intent = _text(primary.get("intent")) or "Probe the public service"
        candidates.append(
            {
                "severity": severity,
                "title": f"{category} pattern observed",
                "detail": (
                    f"EdgeWatch observed {source_count} recent public source"
                    f"{'s' if source_count != 1 else ''} whose sanitized HTTP context "
                    f"resembled {category.lower()}. Likely intent: {intent}. "
                    "This is a pattern assessment, not proof of successful exploitation."
                ),
                "remediation": (
                    "Review the related connection evidence and HTTP status. "
                    "Prioritize successful responses, "
                    "repeated attempts, or paths that exist on the service. "
                    "Internet background scanning is common."
                ),
                "fingerprint": "http-threat-"
                + "-".join(part for part in category.lower().replace("/", " ").split() if part),
                "score": points,
                "risk_points": points,
                "category": category,
                "intent": intent,
                "confidence": _text(primary.get("confidence")) or "medium",
                "evidence": evidence,
                "source_count": source_count,
                "observed": primary.get("observed", {}),
            }
        )

    candidates.sort(key=lambda item: _number(item.get("score")), reverse=True)
    findings: list[dict[str, object]] = []
    remaining = THREAT_TOTAL_SCORE_CAP
    for item in candidates[:THREAT_FINDING_LIMIT]:
        allocated = min(_number(item.get("score")), remaining)
        if allocated <= 0:
            break
        item["score"] = allocated
        item["risk_points"] = allocated
        findings.append(item)
        remaining -= allocated
    return findings
