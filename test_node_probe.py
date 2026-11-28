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
    exit_probe,
    explicit_paths,
    health_probe,
    measure_download,
    sample_speed,
    speed_band,
    validate_settings,
)
from qualification import Observation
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
    def test_exit_reflectors_must_agree_on_public_ip_and_country(self):
        targets = {"trace": "https://trace.test", "json": "https://geo.test"}
        trace = b"ip=8.8.8.8\nloc=US\ncolo=SIN\n"
        for geo, expected in (
            (b'{"ip":"8.8.8.8","country_code":"US","success":true}', ("8.8.8.8", "US")),
            (b'{"ip":"8.8.8.8","country_code":"SG","success":true}', None),
            (b'{"ip":"8.8.4.4","country_code":"US","success":true}', None),
            (b'{"ip":"8.8.8.8","country_code":"US","success":false}', None),
        ):
            with (self.subTest(geo=geo),
                  patch("node_probe.response", side_effect=[Download(trace), Download(geo)]) as request):
                self.assertEqual(exit_probe(targets, 3000, 4), expected)
                self.assertEqual([call.args[1] for call in request.call_args_list], [3000, 3000])
        with patch("node_probe.response", return_value=Download(b"ip=192.0.2.5\nloc=US\n")):
            self.assertIsNone(exit_probe(targets, 3000, 4))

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
            self.assertEqual(health_probe(["https://health.test"], 3000, 3), ("unknown", None))

    def test_latency_uses_primary_median_and_never_mixes_backup(self):
        targets = ["https://primary.test", "https://backup.test"]
        with patch("node_probe.small_probe", side_effect=[(204, 0.9), (204, 0.01), (204, 0.2), (204, 0.3)]) as run:
            self.assertEqual(health_probe(targets, 3000, 3), ("success", 0.3))
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             [targets[0], targets[1], targets[0], targets[0]])
        with patch("node_probe.small_probe", side_effect=[TimeoutError(), (204, 0.01)]):
            self.assertEqual(health_probe(targets, 3000, 3), ("success", None))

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
            [Observation(identity, "health", started, started, "success")], 0.1,
        )
        with (patch("node_probe.controlled_targets", side_effect=[["a", "b"], ["a"]]),
              patch("node_probe.collect_node", side_effect=expected)):
            result = collect_round([NODE], {"concurrency": 1, "health": ["a", "b"]}, {})
        self.assertTrue(result["outage"])
        self.assertEqual(result["records"][0]["result"], "success")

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
