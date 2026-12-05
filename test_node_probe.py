import hashlib
import io
import os
import socket
import subprocess
import sys
import unittest
from contextlib import contextmanager, nullcontext
from unittest.mock import patch

from node_probe import (
    DOWNLOAD_BLOCK,
    Throughput,
    collect_round,
    domain_entry,
    exit_probe,
    explicit_paths,
    health_probe,
    ipv4_probe_paths,
    measure_download,
    sample_speed,
    speed_band,
    speed_evidence,
    validate_settings,
    verified_ipv4_proxies,
)
from qualification import HOUR, Observation
from source_fetch import owns_listener

NODE = {"name": "main", "server": "192.0.2.1", "port": 443, "type": "ss",
        "client-fingerprint": "chrome"}


class Download(io.BytesIO):
    status = 200

    def __init__(self, contents):
        super().__init__(contents)
        self.length = len(contents)

    def getheader(self, name, default=None):
        return default


class ProbeTest(unittest.TestCase):
    def test_exit_reflectors_distinguish_country_consensus_from_ip_consensus(self):
        targets = {"trace": "https://trace.test", "json": "https://geo.test"}
        trace = b"ip=8.8.8.8\nloc=US\ncolo=SIN\n"
        for geo, expected in (
            (b'{"ip":"8.8.8.8","country_code":"US","success":true}', ("success", "US", "8.8.8.8")),
            (b'{"ip":"8.8.8.8","country_code":"SG","success":true}', ("failed", None, None)),
            (b'{"ip":"2606:4700::1","country_code":"US","success":true}', ("success", "US", None)),
            (b'{"ip":"8.8.8.8","country_code":"US","success":false}', ("unknown", "US", None)),
        ):
            with (self.subTest(geo=geo),
                  patch("node_probe.response", side_effect=[Download(trace), Download(geo)]) as request):
                result = exit_probe(targets, 3000, 4)
                self.assertEqual((result.result, result.country, result.ip), expected)
                self.assertEqual([call.args[1] for call in request.call_args_list], [3000, 3000])
        with patch("node_probe.response", return_value=Download(b"ip=192.0.2.5\nloc=US\n")):
            self.assertIsNone(exit_probe(targets, 3000, 4).country)

    def test_exit_checks_second_source_after_first_rate_limit(self):
        limited = Download(b"rate limited")
        limited.status = 429
        geo = Download(b'{"ip":"8.8.8.8","country_code":"US","success":true}')
        with patch("node_probe.response", side_effect=[limited, geo]) as request:
            result = exit_probe({"trace": "trace", "json": "geo"}, 3000, 4)
        self.assertEqual(result.checks, {"trace": "http_429", "json": "US"})
        self.assertEqual((result.country, result.ip, request.call_count), ("US", None, 2))

    def test_loopback_probe_listener_belongs_to_expected_process(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            self.assertFalse(owns_listener(os.getpid(), port))
            listener.listen()
            self.assertTrue(owns_listener(os.getpid(), port))
            code = ("from source_fetch import owns_listener; import os;"
                    f"assert not owns_listener(os.getpid(), {port})")
            subprocess.run([sys.executable, "-c", code], check=True, timeout=5)

    def test_exact_path_graph_detects_changed_fingerprint_and_dialer(self):
        child = NODE | {"name": "child", "dialer-proxy": "main"}
        paths = explicit_paths([NODE, child])
        self.assertEqual(paths["child"][0], [NODE, child])
        changed = explicit_paths([NODE | {"client-fingerprint": "firefox"}, child])
        self.assertNotEqual(paths["child"][1], changed["child"][1])
        self.assertEqual(explicit_paths([child]), {})
        self.assertEqual(explicit_paths([NODE | {"dialer-proxy": "child"}, child]), {})

    def test_dns_requires_confirmed_absence_of_ipv4_and_positive_ipv6(self):
        ipv4, ipv6 = socket.AF_INET, socket.AF_INET6
        for answers, expected in (
            ({ipv4: [object()]}, "ipv4_candidate"),
            ({ipv4: socket.gaierror(socket.EAI_NONAME, "no address"), ipv6: [object()]}, "ipv6_only_dns"),
            ({ipv4: socket.gaierror(socket.EAI_AGAIN, "temporary failure"), ipv6: [object()]}, "unconfirmed_dns"),
            ({ipv4: socket.gaierror(socket.EAI_NONAME, "no address"), ipv6: []}, "unconfirmed_dns"),
        ):
            def resolve(host, port, family, kind, answers=answers):
                value = answers[family]
                if isinstance(value, Exception):
                    raise value
                return value

            with self.subTest(expected=expected), patch("node_probe.net.getaddrinfo", side_effect=resolve):
                self.assertEqual(domain_entry("dns.test"), expected)
        with patch("node_probe.address_available", side_effect=[False, True, True]):
            self.assertEqual(domain_entry("dns.test"), "unconfirmed_dns")

    def test_ipv4_probe_pins_only_first_hop_and_excludes_hard_ipv6_entries(self):
        front = NODE | {"server": "dual.test", "ip-version": "ipv6-prefer"}
        child = NODE | {"name": "child", "server": "2001:db8::2", "dialer-proxy": "main"}
        nodes = [front, child, NODE | {"name": "literal", "server": "[2001:db8::1]"},
                 NODE | {"name": "config", "server": "dual.test", "ip-version": "ipv6"},
                 NODE | {"name": "dns", "server": "v6.test"},
                 NODE | {"name": "unconfirmed", "server": "temporary.test"},
                 NODE | {"name": "mapped", "server": "::ffff:192.0.2.2"}]
        states = {"dual.test": "ipv4_candidate", "v6.test": "ipv6_only_dns",
                  "temporary.test": "unconfirmed_dns"}
        paths = explicit_paths(nodes)
        with patch("node_probe.domain_entry", side_effect=states.__getitem__) as resolve:
            eligible, counts = ipv4_probe_paths(paths, 2)
        self.assertEqual(set(eligible), {"main", "child", "unconfirmed", "mapped"})
        self.assertEqual(counts["ipv6_only_dns"], 1)
        self.assertEqual(resolve.call_count, 3)
        self.assertEqual(eligible["child"], ([front | {"ip-version": "ipv4"}, child], paths["child"][1]))
        self.assertEqual(front["ip-version"], "ipv6-prefer")

    def test_ipv6_only_transition_revokes_even_old_ipv4_proof_during_outage(self):
        blocked = NODE | {"name": "newly-v6", "server": "only6.test"}
        maybe = NODE | {"name": "temporary", "server": "transient.test"}
        old = NODE | {"name": "before-policy"}
        proxies = [blocked, maybe, old]
        paths = explicit_paths(proxies)
        now = 24 * HOUR
        previous = {"ipv4_verified": {paths[n][1]: now - HOUR for n in ("newly-v6", "temporary")},
                    "records": [{"identity": ident, "metric": "health", "observed_at": now - HOUR}
                                for _, ident in paths.values()]}
        dns = {"only6.test": "ipv6_only_dns", "transient.test": "unconfirmed_dns"}
        with (patch("node_probe.domain_entry", side_effect=dns.__getitem__),
              patch("node_probe.epoch_ms", return_value=now),
              patch("node_probe.controlled_targets", return_value=[]),
              patch("node_probe.collect_node") as collect):
            record = collect_round(proxies, {"health": ["a", "b"], "concurrency": 1}, previous)
        self.assertTrue(record["outage"])
        collect.assert_not_called()
        self.assertEqual(verified_ipv4_proxies(proxies, record["ipv4_verified"], now), [maybe])
        self.assertEqual(verified_ipv4_proxies(proxies, record["ipv4_verified"], now + 12 * HOUR), [])

    def test_formal_speed_needs_expected_bytes_and_window(self):
        payload = b"example chunk" * 128
        digest = hashlib.sha256(payload).hexdigest()

        @contextmanager
        def fake(url, port, timeout, tls, headers):
            self.assertEqual(port, 3000)
            self.assertEqual(headers, {})
            yield Download(payload)

        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 3]):
            self.assertEqual(measure_download("https://fixture.test", 3000, 4, len(payload), digest, 1),
                             Throughput(len(payload), 2, True))
        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 3]):
            self.assertFalse(measure_download("https://fixture.test", 3000, 4, len(payload), "a" * 64, 1).valid)
        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 1.5]):
            self.assertFalse(measure_download("https://fixture.test", 3000, 4, len(payload), digest, 1).valid)

    def test_health_rate_limit_is_not_a_node_failure(self):
        with patch("node_probe.small_probe", return_value=(429, 0.5)):
            self.assertEqual(health_probe(["https://health.test"], 3000, 3),
                             ("unknown", None, {"https://health.test": "unknown"}))

    def test_health_confirms_transport_failure_on_both_targets_before_exclusion(self):
        p, b = targets = ["https://primary.test", "https://backup.test"]
        for retry, result in (
            ([TimeoutError(), (204, 0.2), (204, 0.3), (204, 0.4)],
             ("success", (b, 0.3), {p: "failed", b: "success"})),
            ([TimeoutError(), (429, 0.2)], ("unknown", None, {p: "failed", b: "unknown"})),
            ([TimeoutError(), TimeoutError()], ("failed", None, dict.fromkeys(targets, "failed"))),
        ):
            with self.subTest(result=result[0]), patch(
                "node_probe.small_probe", side_effect=[TimeoutError(), TimeoutError(), *retry],
            ) as probe:
                self.assertEqual(health_probe(targets, 3000, 3), result)
                self.assertEqual([call.args[0] for call in probe.call_args_list[:4]], [p, b, p, b])
                self.assertEqual(probe.call_count, 2 + len(retry))
        with patch("node_probe.small_probe", side_effect=TimeoutError) as probe:
            self.assertEqual(health_probe([p], 3000, 3), ("failed", None, {p: "failed"}))
            probe.assert_called_once_with(p, 3000, 3)

    def test_latency_uses_primary_median_and_records_backup_separately(self):
        targets = ["https://primary.test", "https://backup.test"]
        with patch("node_probe.small_probe", side_effect=[(204, 0.9), (204, 0.01), (204, 0.2), (204, 0.3)]) as run:
            self.assertEqual(health_probe(targets, 3000, 3),
                             ("success", (targets[0], 0.3), dict.fromkeys(targets, "success")))
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             [targets[0], targets[1], targets[0], targets[0]])
        with patch("node_probe.small_probe", side_effect=[TimeoutError(), (204, 0.01), (204, 0.2), (204, 0.3)]):
            self.assertEqual(health_probe(targets, 3000, 3),
                             ("success", (targets[1], 0.2), {targets[0]: "failed", targets[1]: "success"}))

    def test_range_download_requires_the_pinned_total_size(self):
        payload = b"example"
        digest = hashlib.sha256(payload).hexdigest()

        class RangeDownload(Download):
            status = 206

            def getheader(self, name, default=None):
                return "bytes 0-6/40" if name == "Content-Range" else default

        @contextmanager
        def fake(url, port, timeout, tls, headers):
            self.assertEqual(headers, {"Range": "bytes=0-6"})
            yield RangeDownload(payload)

        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 3]):
            self.assertTrue(measure_download("https://fixture.test", 3000, 4, 7, digest, 1, file_size=40).valid)
            self.assertEqual(measure_download("https://fixture.test", 3000, 4, 7, digest, 1, file_size=41).reason,
                             "unexpected_response")

    def test_timed_download_ignores_data_read_after_deadline(self):
        sample = b"X" * DOWNLOAD_BLOCK
        digest = hashlib.sha256(sample).hexdigest()
        with (patch("node_probe.response", return_value=nullcontext(Download(sample * 3))),
              patch("node_probe.monotonic", side_effect=[10, 10.9, 11.1])):
            result = measure_download("https://fixture.test", 3000, 4, 3 * DOWNLOAD_BLOCK,
                                      window_seconds=1, minimum_bytes=DOWNLOAD_BLOCK, block_sha256=[digest] * 3)
        self.assertEqual(result, Throughput(DOWNLOAD_BLOCK, 1, True, "window_completed"))

    def test_round_with_failed_control_retains_success_but_not_false_node_failure(self):
        expected = lambda name, path, identity, settings, started: (
            [Observation(identity, "health", started, started, "success")], ("a", 0.1),
            {"a": "success", "b": "failed"}, ["a"],
        )
        with (patch("node_probe.controlled_targets", side_effect=[["a", "b"], ["a"]]),
              patch("node_probe.client_health_passes", side_effect=[True, True, False]),
              patch("node_probe.collect_node", side_effect=expected)):
            result = collect_round([NODE], {"concurrency": 1, "health": ["a", "b"], "timeout": 3}, {})
        self.assertTrue(result["outage"])
        self.assertEqual(result["records"][0]["result"], "success")
        self.assertEqual(result["health_controls"], ["a"])
        self.assertEqual(result["client_health_controls"], [])
        self.assertEqual(next(iter(result["health_endpoints"].values())),
                         {"observed_at": result["round"], "states": {"a": "success", "b": "unknown"},
                          "client_ready": ["a"]})
        self.assertEqual(verified_ipv4_proxies([NODE], result["ipv4_verified"], result["census_completed"]), [NODE])

    def test_health_only_warmup_keeps_head_checks_without_exit_or_throughput(self):
        def collect(name, path, identity, settings, started):
            self.assertNotIn("exit", settings)
            self.assertNotIn("speed", settings)
            self.assertEqual(settings["client_health"], ["a", "b"])
            return ([Observation(identity, "health", started, started, "success")],
                    ("a", 0.1), {"a": "success", "b": "success"}, ["a", "b"])
        settings = {"concurrency": 1, "health": ["a", "b"], "timeout": 3,
                    "exit": {"trace": "fixture"}, "speed": {"size": 65536}}
        with (patch("node_probe.controlled_targets", return_value=["a", "b"]),
              patch("node_probe.client_health_passes", return_value=True),
              patch("node_probe.collect_node", side_effect=collect),
              patch("node_probe.sample_speed") as speed):
            record = collect_round([NODE], settings, {}, health_only=True)
        self.assertFalse(record["outage"])
        speed.assert_not_called()
        self.assertIn("exit", settings)
        self.assertIn("speed", settings)

    def test_download_attempts_with_invalid_results_still_rotate(self):
        paths = {"A": ([NODE], "a"), "B": ([NODE], "b")}
        settings = {"url": "https://speed.test", "count": 2, "size": 1024, "budget": 1024,
                    "timeout": 5, "sha256": "a" * 64, "minimum_seconds": 1}
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", return_value=Throughput(0, 0, False)) as measure,
              patch("node_probe.epoch_ms", side_effect=[100, 200])):
            sample_speed(paths, {"a", "b"}, settings, state)
            self.assertEqual(set(state), {"a"})
            sample_speed(paths, {"a", "b"}, settings, state)
        self.assertEqual(measure.call_count, 2)
        self.assertEqual(set(state), {"a", "b"})
        self.assertFalse(any(row["valid"] for row in state.values()))

    def test_backup_download_uses_spare_budget_after_primary_coverage(self):
        paths = {"A": ([NODE], "a"), "B": ([NODE], "b")}
        settings = {"url": "https://main.test", "count": 2, "size": 1024, "budget": 3072,
                    "timeout": 5, "sha256": "a" * 64, "minimum_seconds": 1,
                    "backups": [{"url": "https://backup.test", "sha256": "b" * 64}]}
        good = Throughput(1024, 2, True)
        broken = Throughput(0, 0, False, "transport_failure")
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", side_effect=[broken, good, good]) as measure):
            sample_speed(paths, {"a", "b"}, settings, state)
        self.assertEqual([c.args[0] for c in measure.call_args_list],
                         ["https://main.test", "https://main.test", "https://backup.test"])
        self.assertEqual([state[key]["target"] for key in ("a", "b")], [1, 0])
        self.assertEqual(state["a"]["attempts"], ["transport_failure", ""])

    def test_capped_speed_retests_same_window_without_spending_backup_reserve(self):
        size = 2 * DOWNLOAD_BLOCK
        narrow = ["a" * 64] * 2
        wide = ["a" * 64] * 4
        paths = {"A": ([NODE], "a"), "B": ([NODE], "b")}
        settings = {"url": "https://main.test", "count": 2, "size": size, "budget": size * 5,
                    "timeout": 5, "window_seconds": 2, "minimum_bytes": DOWNLOAD_BLOCK,
                    "block_sha256": narrow, "retest_block_sha256": wide,
                    "backups": [{"url": "https://backup.test", "block_sha256": narrow}]}
        good = Throughput(DOWNLOAD_BLOCK, 2, True)
        cap = Throughput(size, 1, False, "byte_cap_reached")
        bigger_cap = Throughput(2 * size, 1.8, False, "byte_cap_reached")
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", side_effect=[cap, good, bigger_cap, good]) as measure):
            sample_speed(paths, {"a", "b"}, settings, state)
        self.assertEqual([c.args[3] for c in measure.call_args_list], [size, size, 2 * size, size])
        self.assertEqual([c.kwargs["window_seconds"] for c in measure.call_args_list], [2] * 4)
        self.assertEqual(state["a"]["lower_rate"], size)
        self.assertFalse(state["a"]["valid"])
        self.assertEqual(state["b"]["target"], 1)

    def test_one_speed_spike_does_not_raise_existing_band(self):
        paths = {"A": ([NODE], "a")}
        settings = {"url": "https://speed.test", "count": 1, "size": 1024, "budget": 1024,
                    "timeout": 5, "sha256": "a" * 64, "minimum_seconds": 1}
        slow = Throughput(1024, 4, True)
        fast = Throughput(1024, 1, True)
        failure = Throughput(0, 0, False, "response_timeout")
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", side_effect=[slow, failure, fast, fast, slow])):
            for expected in (9, 9, 9, 11, 9):
                sample_speed(paths, {"a"}, settings, state)
                self.assertEqual(state["a"]["band"], expected)
        self.assertEqual(state["a"]["valid_rate"], 256)

    def test_speed_response_failure_preserves_original_expiry_but_bad_payload_does_not(self):
        sample = {"observed_at": 47 * HOUR, "valid": False, "duration": 0,
                  "target": 1, "reason": "response_timeout", "valid_at": HOUR, "valid_rate": 500, "band": 9}
        self.assertEqual(speed_evidence(sample, 48 * HOUR), (1, 9, 500, HOUR))
        self.assertIsNone(speed_evidence(sample, 49 * HOUR))
        self.assertIsNone(speed_evidence(sample | {"reason": "wrong_payload"}, 48 * HOUR))
        self.assertIsNone(speed_evidence(sample | {"transient_streak": 2}, 48 * HOUR))
        valid = sample | {"valid": True, "duration": 2, "payload_bytes": 50, "band": 5}
        self.assertEqual(speed_evidence(valid, 48 * HOUR), (1, 5, 25, 47 * HOUR))

    def test_probe_configuration_demands_independent_health_hosts(self):
        with self.assertRaisesRegex(ValueError, "independent"):
            validate_settings({"health": ["https://fixture.test/a", "https://fixture.test/b"],
                               "timeout": 3, "concurrency": 2})

    def test_timed_configuration_pins_every_block_of_each_source(self):
        speed = {"url": "https://speed.test", "count": 2, "size": 4 * DOWNLOAD_BLOCK,
                 "budget": 8 * DOWNLOAD_BLOCK, "timeout": 5, "window_seconds": 2,
                 "minimum_bytes": DOWNLOAD_BLOCK, "block_sha256": ["a" * 64] * 4}
        settings = {"health": ["https://first.test", "https://second.test"], "timeout": 3, "concurrency": 2}
        self.assertEqual(validate_settings(settings | {"speed": speed})["speed"], speed)
        with self.assertRaisesRegex(ValueError, "sample contract"):
            validate_settings(settings | {"speed": speed | {
                "backups": [{"url": "https://backup.test", "block_sha256": ["b" * 64] * 3}],
            }})

    def test_download_band_is_stable_near_threshold(self):
        self.assertEqual(speed_band(1000), 10)
        self.assertEqual(speed_band(1040, 10), 10)
        self.assertEqual(speed_band(1300, 10), 11)
        self.assertEqual(speed_band(1000, 11), 11)
