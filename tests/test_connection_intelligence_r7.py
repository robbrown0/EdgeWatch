from __future__ import annotations

import hashlib
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from edgewatch import attribution_helper, serve
from edgewatch.config import PeerAlias
from edgewatch.connection_engine import ConnectionIntelligenceEngine
from edgewatch.dns_evidence import (
    TYPE_A,
    DnsEvidenceError,
    DnsEvidenceResolver,
    parse_response,
    query_dns,
)
from edgewatch.flow_intelligence import socket_observation
from edgewatch.flow_sources import ConntrackFlow, RouteResolver, forwarded_observation, observed_network_flow
from edgewatch.flow_storage import FlowStorage
from edgewatch.parsers import SocketFlow, parse_ss_connections
from edgewatch.viewer import ViewerRepository


class StaticRoutes(RouteResolver):
    def __init__(self):
        super().__init__(lambda argv, timeout: (0, "[]", ""))

    def lookup(self, address: str, *, source: str = ""):
        if address.startswith("10.") or address.startswith("fd"):
            return {"interface": "wg0", "gateway": "", "source": source}
        return {"interface": "eth0", "gateway": "192.0.2.1", "source": source}


def local_observation(*, remote_port=443, inode=10, pid=123, process="oauth2-proxy", netns="netns:1", now=1000):
    flow = SocketFlow(
        local_host="2001:db8::10",
        local_port=52000 + inode,
        remote_host="2603:1037:1:8::3",
        remote_port=remote_port,
        process=process,
        pid=pid,
        uid=995,
        inode=inode,
        socket_cookie=f"cookie{inode}",
        cgroup="/system.slice/oauth2-proxy.service",
        netns=netns,
        process_start_time=777,
        username="oauth2-proxy",
        executable="oauth2-proxy",
        systemd_unit="oauth2-proxy.service",
    )
    return socket_observation(
        flow,
        now=now,
        listener_ports=set(),
        local_addresses={"2001:db8::10", "127.0.0.1", "::1"},
        host_netns="netns:1",
        geo={"organization": "Microsoft Corporation", "city": "Ashburn", "region": "Virginia", "country": "United States"},
        dns_evidence=[{
            "hostname": "login.microsoftonline.com",
            "address": "2603:1037:1:8::3",
            "current": True,
            "expires_at": 1300,
        }],
    )


class ParserR7Tests(unittest.TestCase):
    def test_ss_parser_collects_allowlisted_ownership_metadata(self):
        rows = parse_ss_connections(
            'tcp ESTAB 0 0 [2001:db8::10]:52194 [2603:1037:1:8::3]:443 '
            'users:(("oauth2-proxy",pid=548963,fd=9)) uid:995 ino:3683589 sk:a948 '
            'cgroup:/system.slice/oauth2-proxy.service\n'
        )
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.process, "oauth2-proxy")
        self.assertEqual(row.pid, 548963)
        self.assertEqual(row.fd, 9)
        self.assertEqual(row.uid, 995)
        self.assertEqual(row.inode, 3683589)
        self.assertEqual(row.socket_cookie, "a948")
        self.assertEqual(row.systemd_unit, "")
        self.assertEqual(row.cgroup, "/system.slice/oauth2-proxy.service")

    def test_distinct_socket_cookie_creates_distinct_flow_identity(self):
        first = local_observation(inode=10)
        second = local_observation(inode=11)
        self.assertNotEqual(first["flow_id"], second["flow_id"])
        self.assertEqual(first["aggregate_id"], second["aggregate_id"])

    def test_container_namespace_is_stronger_than_generic_local_process(self):
        flow = SocketFlow(
            local_host="172.17.0.2", local_port=40000, remote_host="8.8.8.8", remote_port=443,
            process="python", pid=10, inode=20, netns="netns:2", container_runtime="docker",
            container_id="a" * 64, cgroup="/system.slice/docker-" + "a" * 64 + ".scope",
        )
        item = socket_observation(
            flow, now=1000, listener_ports=set(), local_addresses={"172.17.0.1"}, host_netns="netns:1"
        )
        self.assertEqual(item["origin_type"], "container_or_namespace")
        self.assertEqual(item["containers"][0]["runtime"], "docker")

    def test_inbound_proxy_flow_is_client_side_and_location_is_not_infrastructure(self):
        flow = SocketFlow(
            "192.0.2.10", 443, "198.51.100.44", 52000,
            "caddy", 101, inode=55, systemd_unit="caddy.service",
        )
        item = socket_observation(
            flow, now=1000, listener_ports={443}, local_addresses={"192.0.2.10"},
            geo={"city": "Client City", "region": "Client Region", "country": "US"},
        )
        self.assertEqual(item["origin_type"], "reverse_proxy_client")
        self.assertEqual(item["direction_key"], "inbound_node")
        self.assertEqual(item["proxy_role"], "client_side")
        self.assertEqual(item["client_location"]["city"], "Client City")
        self.assertEqual(item["infrastructure_location"], {})

    def test_outbound_proxy_flow_remains_upstream_local_process(self):
        flow = SocketFlow(
            "192.0.2.10", 52000, "203.0.113.50", 443,
            "oauth2-proxy", 102, inode=56, systemd_unit="oauth2-proxy.service",
        )
        item = socket_observation(
            flow, now=1000, listener_ports={443}, local_addresses={"192.0.2.10"},
            geo={"city": "Cloud City", "country": "US"},
        )
        self.assertEqual(item["origin_type"], "local_process")
        self.assertEqual(item["direction_key"], "outbound_node")
        self.assertEqual(item["proxy_role"], "upstream")
        self.assertEqual(item["infrastructure_location"]["city"], "Cloud City")
        self.assertEqual(item["client_location"], {})

    def test_provider_prefix_alone_does_not_claim_identity_platform(self):
        flow = SocketFlow("192.0.2.10", 50000, "20.190.128.1", 443, "curl", 99, inode=5)
        item = socket_observation(
            flow, now=1000, listener_ports=set(), local_addresses={"192.0.2.10"},
            geo={"organization": "Microsoft Corporation"}, dns_evidence=[]
        )
        self.assertEqual(item["service_family"], "Microsoft infrastructure")
        self.assertNotEqual(item["activity_classification"], "Likely OAuth or OIDC authentication traffic")


class DnsEvidenceR7Tests(unittest.TestCase):
    def test_real_loopback_dns_response_parses_ascii_question_and_answer(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        errors: list[BaseException] = []

        def respond() -> None:
            try:
                request, peer = server.recvfrom(4096)
                transaction_id = struct.unpack("!H", request[:2])[0]
                question = request[12:]
                response = (
                    struct.pack("!HHHHHH", transaction_id, 0x8180, 1, 1, 0, 0)
                    + question
                    + b"\xc0\x0c"
                    + struct.pack("!HHIH", TYPE_A, 1, 30, 4)
                    + socket.inet_aton("203.0.113.10")
                )
                server.sendto(response, peer)
            except BaseException as exc:  # Test thread must report failures to the parent.
                errors.append(exc)
            finally:
                server.close()

        thread = threading.Thread(target=respond, daemon=True)
        thread.start()
        answers = query_dns(
            "login.microsoftonline.com",
            TYPE_A,
            "127.0.0.1",
            timeout=1.0,
            port=port,
        )
        thread.join(timeout=2.0)
        self.assertFalse(errors)
        self.assertEqual(
            answers,
            [{
                "name": "login.microsoftonline.com",
                "type": TYPE_A,
                "ttl": 30,
                "value": "203.0.113.10",
            }],
        )

    def test_malformed_dns_label_is_bounded_parser_failure_not_unicodeerror(self):
        transaction_id = 0x1234
        packet = (
            struct.pack("!HHHHHH", transaction_id, 0x8180, 1, 0, 0, 0)
            + b"\x01\xff\x00"
            + struct.pack("!HH", TYPE_A, 1)
        )
        with self.assertRaises(DnsEvidenceError):
            parse_response(packet, transaction_id)

    def test_dns_failures_are_rate_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = FlowStorage(Path(folder) / "connections.db")
            storage.initialize()
            resolver = DnsEvidenceResolver(storage, failure_retry_seconds=60)
            with patch(
                "edgewatch.dns_evidence.resolve_hostname",
                side_effect=DnsEvidenceError("controlled failure"),
            ) as resolve:
                self.assertEqual(resolver.refresh(["login.microsoftonline.com"], now=1000), [])
                self.assertEqual(resolver.refresh(["login.microsoftonline.com"], now=1010), [])
                self.assertEqual(resolve.call_count, 1)
                status = resolver.status(now=1010)
                self.assertEqual(status["failure_count"], 1)
                self.assertEqual(
                    status["failures"]["login.microsoftonline.com"]["retry_in_seconds"],
                    50,
                )
                self.assertEqual(resolver.refresh(["login.microsoftonline.com"], now=1060), [])
                self.assertEqual(resolve.call_count, 2)

    def test_dns_exception_does_not_stop_flow_lifecycle_collection(self):
        with tempfile.TemporaryDirectory() as folder:
            storage = FlowStorage(Path(folder) / "connections.db")
            storage.initialize()
            engine = ConnectionIntelligenceEngine.__new__(ConnectionIntelligenceEngine)
            engine.config = SimpleNamespace(service_port_names=(), peer_aliases=())
            engine.storage = storage
            engine.geoip = SimpleNamespace(lookup=lambda _address: {})
            engine.command_runner = lambda _argv, _timeout: (1, "", "unavailable")
            engine.attribution_socket = Path(folder) / "attribution.sock"
            engine.dns = MagicMock()
            engine.dns.refresh.side_effect = RuntimeError("unexpected resolver defect")
            engine.dns.last_errors = {}
            engine.dns.evidence_for_address.return_value = []
            engine.host_netns = "netns:1"
            engine.last_collection = {}
            engine.identity_hostnames = ("login.microsoftonline.com",)
            engine._local_addresses = lambda: ({"127.0.0.1", "::1"}, True)
            engine._socket_flows = lambda: ([], True, {"direct": 0, "helper": 0, "failed": 0})
            engine._conntrack_text = lambda: ("", False, "conntrack unavailable")
            engine._neighbor_rows = lambda: []

            result = engine.collect({"security": {"listeners": []}}, now=1000)
            self.assertTrue(result["collection_ok"])
            self.assertIn("RuntimeError", result["dns_refresh_error"])
            self.assertEqual(result["model_version"], "edgewatch.connection.v1")
            self.assertIsInstance(result["lifecycle"], dict)

    def test_uvicorn_graceful_shutdown_is_bounded_below_systemd_timeout(self):
        config = SimpleNamespace(bind_host="127.0.0.1", bind_port=8765)
        with patch.object(serve, "load_config", return_value=config), patch.object(serve.uvicorn, "run") as run:
            self.assertEqual(serve.main(["--config", "/tmp/edgewatch-test.toml"]), 0)
        self.assertEqual(run.call_args.kwargs["timeout_graceful_shutdown"], 5.0)
        self.assertLess(run.call_args.kwargs["timeout_graceful_shutdown"], 15.0)


class ForwardedR7Tests(unittest.TestCase):
    def test_forwarded_client_preserves_original_and_nat_tuples(self):
        flow = ConntrackFlow(
            protocol="tcp", family="IPv4", state="ESTABLISHED",
            original_src="10.7.0.2", original_dst="8.8.8.8", original_sport=51500, original_dport=443,
            reply_src="8.8.8.8", reply_dst="198.51.100.20", reply_sport=443, reply_dport=61000,
            conntrack_id="1234",
        )
        item = forwarded_observation(
            flow, now=1000, local_addresses={"198.51.100.20"},
            aliases=[PeerAlias(name="internal-device-a", allowed_ip="10.7.0.2/32", scope="wireguard")],
            route_resolver=StaticRoutes(),
        )
        self.assertIsNotNone(item)
        assert item is not None
        self.assertEqual(item["origin_type"], "forwarded_client")
        self.assertEqual(item["direction_key"], "outbound_forwarded")
        self.assertEqual(item["origin_device"]["canonical_name"], "internal-device-a")
        self.assertEqual(item["ingress_interface"], "wg0")
        self.assertEqual(item["egress_interface"], "eth0")
        self.assertEqual(item["processes"], [])
        self.assertEqual(item["process_details"], {})
        self.assertEqual(item["original_source"]["address"], "10.7.0.2")
        self.assertEqual(item["translated_source"]["address"], "198.51.100.20")

    def test_locally_originated_conntrack_row_is_not_duplicated(self):
        flow = ConntrackFlow(
            protocol="tcp", family="IPv4", state="ESTABLISHED",
            original_src="198.51.100.20", original_dst="8.8.8.8", original_sport=51500, original_dport=443,
            reply_src="8.8.8.8", reply_dst="198.51.100.20", reply_sport=443, reply_dport=51500,
        )
        item = forwarded_observation(
            flow, now=1000, local_addresses={"198.51.100.20"}, aliases=[], route_resolver=StaticRoutes()
        )
        self.assertIsNone(item)

    def test_external_telemetry_never_claims_process(self):
        item = observed_network_flow(
            {
                "external_flow_id": "abc", "protocol": "tcp",
                "source_address": "10.1.2.3", "source_port": 50000,
                "destination_address": "8.8.8.8", "destination_port": 443,
            },
            now=110, source_name="ipfix",
        )
        self.assertEqual(item["origin_type"], "observed_network_flow")
        self.assertEqual(item["processes"], [])
        self.assertEqual(item["telemetry_source"], "ipfix")


class StorageR7Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "connections.db"
        self.storage = FlowStorage(self.path)
        self.storage.initialize()

    def tearDown(self):
        self.temp.cleanup()

    def test_repeated_samples_compact_into_one_flow(self):
        item = local_observation(now=1000)
        result = self.storage.observe([item], now=1000)
        self.assertEqual(result["opened"], 1)
        result = self.storage.observe([item], now=1060)
        self.assertEqual(result["unchanged"], 1)
        counts = self.storage.counts()
        self.assertEqual(counts["active_flows"], 1)
        self.assertEqual(counts["historical_flows"], 1)
        self.assertEqual(counts["collection_samples"], 2)
        self.assertEqual(counts["lifecycle_events"], 1)

    def test_two_sockets_same_destination_remain_two_active_flows(self):
        self.storage.observe([local_observation(inode=10), local_observation(inode=11)], now=1000)
        rows = self.storage.viewer_aggregates(scope="active")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["active_flow_count"], 2)
        self.assertEqual(rows[0]["historical_flow_count"], 2)

    def test_close_lifecycle_reduces_active_count_and_preserves_history(self):
        a = local_observation(inode=10)
        b = local_observation(inode=11)
        self.storage.observe([a, b], now=1000)
        self.storage.observe([a], now=1060)
        rows = self.storage.viewer_aggregates(scope="active")
        self.assertEqual(rows[0]["active_flow_count"], 1)
        self.assertEqual(rows[0]["historical_flow_count"], 2)
        self.assertEqual(self.storage.counts()["lifecycle_events"], 3)

    def test_material_update_is_transactional(self):
        item = local_observation(now=1000)
        self.storage.observe([item], now=1000)
        changed = dict(item)
        changed["provider"] = "Contoso Cloud"
        result = self.storage.observe([changed], now=1010)
        self.assertEqual(result["updated"], 1)
        detail = self.storage.connection_detail(self.storage.viewer_aggregates()[0]["connection_id"])
        self.assertEqual(detail["provider"], "Contoso Cloud")

    def test_sensitive_metadata_is_rejected(self):
        item = local_observation()
        item["authorization"] = "Bearer secret"
        with self.assertRaises(ValueError):
            self.storage.observe([item], now=1000)

    def test_alias_is_confirmed_and_history_is_preserved(self):
        forwarded = ConntrackFlow(
            protocol="tcp", family="IPv4", state="ESTABLISHED",
            original_src="10.7.0.2", original_dst="8.8.8.8", original_sport=51500, original_dport=443,
            reply_src="8.8.8.8", reply_dst="198.51.100.20", reply_sport=443, reply_dport=61000,
            conntrack_id="1",
        )
        item = forwarded_observation(
            forwarded, now=1000, local_addresses={"198.51.100.20"}, aliases=[], route_resolver=StaticRoutes()
        )
        assert item is not None
        self.storage.observe([item], now=1000)
        self.storage.set_device_alias(address="10.7.0.2", canonical_name="internal-device-a", actor="admin@example.com")
        row = self.storage.viewer_aggregates()[0]
        self.assertEqual(row["origin_device"]["canonical_name"], "internal-device-a")
        self.assertEqual(row["origin_device"]["identity_confidence"], "Confirmed")

    def test_dns_ttl_state_is_explicit(self):
        self.storage.upsert_dns_evidence([{
            "hostname": "login.microsoftonline.com", "address": "2603:1037:1:8::3", "address_family": "IPv6",
            "resolved_at": 1000, "expires_at": 1060, "ttl_seconds": 60, "source": "configured_endpoint", "status": "ok",
        }])
        self.assertTrue(self.storage.dns_for_address("2603:1037:1:8::3", now=1059)[0]["current"])
        self.assertFalse(self.storage.dns_for_address("2603:1037:1:8::3", now=1060)[0]["current"])

    def test_connection_detail_is_not_limited_to_first_one_hundred_aggregates(self):
        rows = []
        for index in range(150):
            item = local_observation(inode=1000 + index, pid=2000 + index)
            item["aggregate_id"] = f"agg_many_{index:03d}"
            rows.append(item)
        self.storage.observe(rows, now=1000)
        target = "agg_many_149"
        connection_id = "conn_" + hashlib.sha256(target.encode("utf-8")).hexdigest()[:20]
        detail = self.storage.connection_detail(connection_id)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["aggregate_id"], target)

    def test_viewer_repository_uses_normalized_model_when_available(self):
        self.storage.observe([local_observation()], now=1000)
        repo = ViewerRepository(Path(self.temp.name) / "none-protection.db", Path(self.temp.name) / "none-reputation.db", self.path)
        rows = repo.connection_summaries({}, now=1000)
        self.assertEqual(rows[0]["origin_type"], "local_process")
        self.assertEqual(rows[0]["active_flow_count"], 1)
        self.assertEqual(rows[0]["services"], ["HTTPS"])


class AttributionHelperR7Tests(unittest.TestCase):
    def selector(self, **updates):
        value = {
            "protocol": "tcp",
            "local_address": "192.0.2.10",
            "local_port": 52000,
            "remote_address": "203.0.113.10",
            "remote_port": 443,
            "socket_inode": 12345,
            "socket_cookie": "a948",
        }
        value.update(updates)
        return value

    def test_self_test_is_read_only_and_has_no_selector_requirement(self):
        self.assertEqual(
            attribution_helper.handle_request({"action": "self-test"}),
            {"ok": True, "helper": "edgewatch-attribution", "mode": "read-only"},
        )

    def test_arbitrary_pid_path_and_command_fields_are_rejected(self):
        for extra in ({"pid": 1}, {"proc_path": "/proc/1/environ"}, {"command": "id"}):
            with self.assertRaises(ValueError):
                attribution_helper.handle_request({"action": "self-test", **extra})
        for extra in ({"pid": 1}, {"path": "/proc/1/cmdline"}, {"argv": ["id"]}):
            with self.assertRaises(ValueError):
                attribution_helper.handle_request({
                    "action": "attribute-batch",
                    "sockets": [{**self.selector(), **extra}],
                })

    def test_selector_count_and_values_are_bounded(self):
        with self.assertRaises(ValueError):
            attribution_helper.handle_request({
                "action": "attribute-batch",
                "sockets": [self.selector()] * 257,
            })
        for updates in (
            {"protocol": "raw"},
            {"local_port": 0},
            {"remote_port": 65536},
            {"socket_inode": -1},
            {"socket_cookie": "not-hex"},
        ):
            with self.assertRaises(ValueError):
                attribution_helper.handle_request({
                    "action": "attribute-batch",
                    "sockets": [self.selector(**updates)],
                })

    def test_stale_socket_is_reported_without_pid_guessing(self):
        with patch("edgewatch.attribution_helper._run_ss", return_value=[]):
            result = attribution_helper.handle_request({
                "action": "attribute-batch",
                "sockets": [self.selector()],
            })
        self.assertEqual(result["results"], [{"matched": False, "failure_reason": "socket_closed"}])

    def test_ambiguous_tuple_without_kernel_identity_preserves_unknown(self):
        flows = [
            SocketFlow("192.0.2.10", 52000, "203.0.113.10", 443, "one", 10),
            SocketFlow("192.0.2.10", 52000, "203.0.113.10", 443, "two", 11),
        ]
        selector = self.selector(socket_inode=None, socket_cookie="")
        with patch("edgewatch.attribution_helper._run_ss", return_value=flows):
            result = attribution_helper.handle_request({
                "action": "attribute-batch", "sockets": [selector]
            })
        self.assertEqual(result["results"], [{"matched": False, "failure_reason": "inode_not_found"}])



class SecurityContractR7Tests(unittest.TestCase):
    def test_helper_units_use_socket_permissions_and_no_shell(self):
        root = Path(__file__).resolve().parents[1]
        socket_unit = (root / "deploy" / "edgewatch-attribution.socket").read_text()
        service_unit = (root / "deploy" / "edgewatch-attribution@.service").read_text()
        helper = (root / "edgewatch" / "attribution_helper.py").read_text()
        self.assertIn("SocketMode=0660", socket_unit)
        self.assertIn("SocketGroup=edgewatch", socket_unit)
        self.assertIn("NoNewPrivileges=true", service_unit)
        self.assertNotIn("shell=True", helper)
        self.assertNotIn("/cmdline", helper)
        self.assertNotIn("/environ", helper)

    def test_viewer_uses_separate_client_and_infrastructure_location_labels(self):
        js = (Path(__file__).resolve().parents[1] / "edgewatch/static/viewer-dashboard-0.6.1-r1.js").read_text()
        self.assertIn("Remote infrastructure location", js)
        self.assertIn("Client location", js)
        self.assertNotIn('["Direction", detail.direction?.label || detail.connection_direction], ["Location", detail.location]', js)


if __name__ == "__main__":
    unittest.main()
