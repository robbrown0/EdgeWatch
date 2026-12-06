#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from edgewatch.config import load_config, load_secrets
from edgewatch.reputation import ReputationEngine, ReputationStorage


def main() -> None:
    parser = argparse.ArgumentParser(description="Show safe EdgeWatch reputation diagnostics")
    parser.add_argument("--config", type=Path, default=Path("/etc/edgewatch/config.toml"))
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of a readable summary")
    args = parser.parse_args()

    config = load_config(args.config)
    secrets = load_secrets(config.secrets_path)
    engine = ReputationEngine(
        config.reputation,
        secrets.reputation,
        ReputationStorage(config.data_dir / "control" / "reputation.db"),
    )
    status = engine.status(recent_limit=0)
    payload = {
        "mode": status["mode"],
        "enforcement_enabled": status["enforcement_enabled"],
        "provider_status": status["provider_status"],
        "diagnostics": status["diagnostics"],
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    diagnostics = payload["diagnostics"]
    print("EdgeWatch reputation diagnostics")
    print(f"Mode: {payload['mode']}")
    print(f"Enforcement enabled: {payload['enforcement_enabled']}")
    labels = (
        ("Total observed IPs", "total_observed_ips"),
        ("Inbound IPs", "inbound_ips"),
        ("Outbound IPs", "outbound_ips"),
        ("Unknown direction IPs", "unknown_direction_ips"),
        ("Manual queries", "manual_queries"),
        ("Not applicable provider checks", "not_applicable_provider_checks"),
        ("Provider errors", "provider_errors"),
        ("Cache hits today", "cache_hits_today"),
        ("Cache misses today", "cache_misses_today"),
        ("Enforcement eligible IPs", "enforcement_eligible_ips"),
        ("Informational only IPs", "informational_only_ips"),
        ("Database size bytes", "database_size_bytes"),
        ("Oldest observation", "oldest_observation"),
        ("Newest observation", "newest_observation"),
    )
    for label, key in labels:
        print(f"{label}: {diagnostics.get(key, 0)}")
    print("Provider query counts today:")
    for provider, count in sorted(diagnostics.get("provider_query_counts_today", {}).items()):
        print(f"  {provider}: {count}")


if __name__ == "__main__":
    main()
