"""Correlate sanitized access log evidence, independently of enforcement."""
from collections import defaultdict
from ipaddress import ip_address, ip_network

# Central's Caddy trusted_proxies list. Keep in sync when updating origin trust.
PROXY_NETWORKS = tuple(map(ip_network, ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"]))
PROTECTED_IPS = {"98.29.125.176", "172.245.240.29"}
NAMES = {"http-route-scan": "Distinct route probing",
         "http-sensitive-sweep": "Sensitive-file sweep",
         "http-proxy-probing": "Open-proxy probing"}

def protected(address):
    try:
        ip = ip_address(address)
    except ValueError:
        return True
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return str(ip) in PROTECTED_IPS or any(ip in net for net in PROXY_NETWORKS)

def secret_family(path):
    if path.startswith(("/.git/", "/.svn/")):
        return "repository"
    if path.startswith("/backup/") or path.endswith((".bak", ".old", ".sql", ".swp", "~")):
        return "backup"
    if path.startswith(("/.ssh/", "/.aws/")) or path.endswith((".pem", ".key")):
        return "keys"
    return "configuration"

def routine(path):
    prefixes = ("/oauth2/", "/static/", "/assets/", "/:/", "/library/",
                "/photo/", "/video/", "/audio/", "/artwork/", "/covers/")
    return path.startswith(prefixes) or path.endswith((".png", ".jpg", ".webp", ".svg",
            ".ico", ".css", ".js", ".woff2", ".m4s", ".ts", ".mp3", ".m3u8"))

def correlated(events, now):
    groups = defaultdict(list)
    for row in events:
        if now - 120 <= row["ts"] <= now and row["host"]:
            groups[row["ip"], row["host"], row["direct_peer"]].append(row)
    for rows in groups.values():
        paths, families, proxy = {}, {}, {}
        successful_sensitive = None
        corroborated = False
        for row in sorted(rows, key=lambda r: r["ts"]):
            path = row["path"].lower()
            rules = row["threat"]["rule_ids"]
            if row["status"] in (400, 403, 404) and not routine(path):
                paths[path] = row
                corroborated |= bool(set(rules) - {"http-known-scanner-agent"})
            if "http-secret-discovery" in rules:
                families[secret_family(path)] = row
                if isinstance(row["status"], int) and 200 <= row["status"] < 300:
                    successful_sensitive = row
            if row["foreign_proxy_target"]:
                proxy[row["proxy_target_id"]] = row
        for key, members, minimum, points in (
            ("http-route-scan", paths, 10, 5 + 3 * corroborated),
            ("http-sensitive-sweep", families, 3, 10),
            ("http-proxy-probing", proxy, 2, 9),
        ):
            if len(members) < minimum:
                continue
            row = max(members.values(), key=lambda r: r["ts"])
            if key == "http-sensitive-sweep" and successful_sensitive:
                row = successful_sensitive
            base = row["threat"]
            evidence = f"{len(members)} distinct " + {
                "http-route-scan": "unexpected rejected paths",
                "http-sensitive-sweep": "sensitive file categories",
                "http-proxy-probing": "foreign proxy targets",
            }[key] + " on this host in two minutes."
            if key == "http-sensitive-sweep" and successful_sensitive:
                evidence += " A sensitive path returned 2xx. Verify the resource and generic-page behavior."
            level = "high" if points >= 8 else "medium"
            yield {**row, "threat": {**base, "rule_ids": [key], "category": NAMES[key],
                   "risk_points": points, "level": level, "severity": level,
                   "intent": NAMES[key], "confidence": level, "summary": evidence,
                   "evidence": [evidence], "seen_count": len(members)}}
