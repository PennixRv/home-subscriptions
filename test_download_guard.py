import fcntl
import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import download_guard as guard
import publisher
from node_probe import explicit_paths
from qualification import STABILITY_GAP
from state import write_state


class DownloadGuardTest(unittest.TestCase):
    tokens = {kind: digit * 32 for kind, digit in zip(publisher.DOWNLOAD_PROFILES, "abc")}
    identities = frozenset(publisher.digest_text(token) for token in tokens.values())
    uri = f"/c/?client=mihomo&token={tokens['openclash']}"
    now = 1_000
    deadline = 1_000 + 180 * 60_000

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.pending = self.home / "pending-release.json"
        self.receipt = self.home / publisher.DOWNLOAD_ADMISSION
        self.release = self.home / "guarded-release.json"
        self.fence = self.home / publisher.DOWNLOAD_FENCE
        self.fence.touch()
        self.shares = {kind: {"url": f"/c/?token={token}&client=mihomo"}
                       for kind, token in self.tokens.items()}
        self.candidate = {"templates": {}, "snapshots": {}, "round": 5, "batch": "fixture"}
        for kind in self.tokens:
            proxy = {"name": "fixture", "type": "ss", "server": "proxy.invalid", "port": 443,
                     "cipher": "aes-128-gcm", "password": "not-a-real-credential"}
            profile = {"proxies": [proxy], "proxy-groups": [
                {"name": "MAIN", "type": "select", "proxies": ["fixture"]}],
                "mode": "rule", "rules": ["MATCH,MAIN"]}
            raw, wire = publisher.guarded_template(profile, {"fixture": self.deadline}, {})
            self.candidate["templates"][kind] = raw
            self.candidate["snapshots"][raw["x-home-snapshot"]] = wire
        with patch.object(publisher, "epoch_ms", return_value=self.now):
            self.admission = publisher.download_admission(self.candidate, self.shares)
        write_state(self.receipt, self.admission)
        write_state(self.release, {"round": 5, "batch": "fixture"})
        raw = self.candidate["templates"]["openclash"]
        self.good = publisher.guarded_at(raw, self.candidate["snapshots"][raw["x-home-snapshot"]], self.now)
        self.response = (200, {"Content-Type": "text/plain"}, publisher.dump_profile(self.good).encode())

    def download(self, reply=None, clock=None, method="GET", uri=None):
        with (patch.object(guard, "fetch", return_value=reply or self.response),
              patch.object(guard, "epoch_ms", side_effect=clock, return_value=self.now)):
            return guard.download(self.home, self.identities, method, uri or self.uri, {})

    def test_normal_response_keeps_original_native_document_and_head_metadata(self):
        self.assertEqual(self.download(), self.response)
        self.assertEqual(self.download(reply=(200, self.response[1], b""), method="HEAD")[0], 200)

    def test_empty_placeholder_duplicate_and_wrong_profiles_are_all_rejected(self):
        wrong = deepcopy(self.good)
        wrong["proxies"][0]["server"] = "placeholder.invalid"
        for payload in (b"", b"proxies: []\n", publisher.dump_profile(wrong).encode(),
                        self.response[2] + b"mode: rule\n",
                        b"x: &a [proxy]\ny: [*a]\n", b"\0", b"[" * 3000):
            with self.subTest(payload=payload[:20]), self.assertRaises(guard.NON_DELIVERY):
                self.download(reply=(200, {}, payload))

    def test_large_native_body_uses_compact_static_digest_without_accepting_rule_drift(self):
        expected = {k: self.good[k] for k in publisher.DOWNLOAD_DYNAMIC}
        static = {k: v for k, v in self.good.items() if k not in publisher.DOWNLOAD_DYNAMIC}
        static["rules"] = [f"DOMAIN,{n:07d}.fixture.invalid,MAIN" for n in range(170_000)]
        data = publisher.dump_profile(expected | static).encode()
        self.assertGreater(len(data), 6 * 1024 * 1024)
        digest = publisher.snapshot_stamp(static)
        guard.verify_payload(data, expected, digest)
        with self.assertRaises(guard.Unavailable):
            guard.verify_payload(data.replace(b"0000001.fixture.invalid", b"0000001.changed.invalid", 1),
                                 expected, digest)

    def test_expiry_during_download_and_after_parse_are_rejected(self):
        for clock in ([self.now, self.deadline], [self.now, self.now, self.deadline]):
            with self.assertRaises(guard.Unavailable):
                self.download(clock=clock)
        with self.assertRaises(guard.Unavailable):
            self.download(clock=[self.deadline])

    def test_generation_replacement_during_request_is_rejected(self):
        def swap(*args):
            write_state(self.receipt, self.admission)
            return self.response

        with (patch.object(guard, "fetch", side_effect=swap),
              patch.object(guard, "epoch_ms", return_value=self.now),
              self.assertRaises(guard.Unavailable)):
            guard.download(self.home, self.identities, "GET", self.uri, {})

    def test_provisional_recovery_requires_the_dedicated_live_publication_fence(self):
        write_state(self.release, {"round": 4, "batch": "past"})
        write_state(self.pending, {"admission_round": 5})
        with ((self.home / ".publish.lock").open("a") as unrelated,
              self.assertRaises(guard.Unavailable)):
            fcntl.flock(unrelated, fcntl.LOCK_EX)
            self.download()
        with self.fence.open("rb") as live:
            fcntl.flock(live, fcntl.LOCK_EX)
            self.assertEqual(self.download()[0], 200)
            with self.assertRaises(guard.Unavailable):
                guard.admission(self.home, self.identities, require_confirmed=True)
            write_state(self.pending, {"admission_round": 5, "in_flight": "script"})
            with self.assertRaises(guard.Unavailable):
                self.download()
            write_state(self.pending, {"admission_round": 5})
        with self.assertRaises(guard.Unavailable):
            self.download()
        write_state(self.release, {"round": 5, "batch": "fixture"})
        self.assertEqual(self.download()[0], 200)

    def test_unregistered_share_redirects_only_after_unambiguous_parsing(self):
        unmanaged = "d" * 32
        self.assertEqual(self.download(uri=f"/c/?client=Mihomo&token={unmanaged.upper()}"),
                         (307, {"Location": f"/c/?token={unmanaged}&client=mihomo"}, b""))
        self.assertEqual(self.download(uri=self.uri.replace("token=", "%74oken=%61", 1)
                                       .replace("a" * 32, "a" * 31))[0], 200)
        for uri in (self.uri + "&token=" + unmanaged, self.uri + "&x=y",
                    "/api/v1/users", self.uri.replace("/c/", "//example.invalid/c/")):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                self.download(uri=uri)
        self.assertEqual(self.download(uri=self.uri.replace("mihomo", "uri"))[0], 400)

    def test_upstream_denial_not_converted_to_success_and_never_leaks_its_body(self):
        self.assertEqual(self.download(reply=(403, {}, b"private data")), (403, {}, b""))
        self.assertEqual(self.download(reply=(302, {}, b"private data")), (503, {}, b""))

    def test_minimum_three_profile_window_and_pause_gate(self):
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.now, 120), ("ready", 180))
        write_state(self.pending, {"in_flight": "script"})
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.now, 120), ("pending", 180))
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.now + 60 * 60000, 120),
                         ("waiting_on_transaction", 120))
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.deadline, 120), ("expired", 0))

    def test_no_admission_for_empty_or_duplicate_identity(self):
        with patch.object(publisher, "epoch_ms", return_value=self.deadline), \
                self.assertRaisesRegex(RuntimeError, "no currently qualified path"):
            publisher.download_admission(self.candidate, self.shares)
        self.shares["openclash"] = self.shares["flclash"]
        with patch.object(publisher, "epoch_ms", return_value=self.now), \
                self.assertRaisesRegex(RuntimeError, "Duplicate native share"):
            publisher.download_admission(self.candidate, self.shares)
        self.assertNotIn(self.tokens["openclash"], json.dumps(self.admission))

    def test_failed_public_readback_does_not_leave_an_admitted_round_after_writer_exit(self):
        self.now = 2 * STABILITY_GAP + 10
        templates = self.home / "templates"
        templates.mkdir()
        rules = self.home / "rules"
        (rules / "fixture").mkdir(parents=True)
        (rules / "current").symlink_to(rules / "fixture")
        records = {kind: templates / f"{kind}.yaml" for kind in self.shares}
        for path in records.values():
            path.write_text("mode: direct\n")
        before = "old managed script"
        script = before
        events = []
        write_state(self.release, {"round": 4, "batch": "past", "script": publisher.digest_text(before)})
        write_state(self.home / "shares.json", self.shares)
        sources = {name: {"input": name} for name in publisher.SOURCES}
        probes = {"health": ["https://health.fixture.invalid/check"]}
        candidate = self.candidate | {"round": self.now, "inventory": publisher.snapshot_stamp([]), "entry_ipv4_policy": 1,
                                      "source_revision": "unchanged", "sources": sources, "degraded_sources": [],
                                      "source_fields": {}, "verified_sources": {}, "registry": {}}
        paths = {name: value[1] for name, value in explicit_paths(
            next(iter(candidate["snapshots"].values()))[0]).items()}
        candidate["stability"] = {
            "version": 1, "input": publisher.stability_binding(paths, sources, probes), "paths": paths,
            "rounds": [{"round": stamp, "finished": stamp, "outage": False,
                        "health_urls": probes["health"], "health_controls": probes["health"],
                        "records": [{"identity": identity, "metric": "health", "round_started": stamp,
                                     "observed_at": stamp, "result": "success"} for identity in paths.values()]}
                       for stamp in (10, STABILITY_GAP + 10, self.now)],
            "snapshots": publisher.snapshot_stamp(candidate["snapshots"]),
        }
        write_state(self.home / "guarded-preview.json", candidate)

        def template(_key, name, text, *, exists):
            events.append("template")
            (templates / name).write_text(text)

        def api(_key, _endpoint, *, body):
            nonlocal script
            events.append("script")
            script = body["content"]

        def readback(origin, uri, raw, wire, *, direct):
            self.assertTrue(direct)
            if origin == "http://sublinkpro:8000":
                events.append("private")
                self.assertFalse(guard.publisher_holds_lock(self.home))
            else:
                events.append("public")
                self.assertTrue(guard.publisher_holds_lock(self.home))
                guard.admission(self.home, self.identities)
                raise RuntimeError("Public fixture failure")
            return b"fixture"

        args = SimpleNamespace(guard_downloads=True, verify_origin="https://fixture.invalid",
                               geo_origin="https://geo.fixture.invalid", native_unlock_job="job", probes=probes)
        with (patch.multiple(publisher, HOME=self.home, SPOOL=self.home, RULES=rules, PREFIX="",
                            ROOT_DNS={kind: {} for kind in self.shares}, PC_TUN_MTU=None,
                            epoch_ms=lambda: self.now, enabled_airports=lambda: (),
                            managed_script=lambda _key: (1, script),
                            template_path=lambda name: templates / name,
                            read_subscription=lambda name, *a, **kw: self.shares[name],
                            guarded_inputs=lambda *a: ({}, (), sources, (), "unchanged"),
                            rule_snapshot=lambda _stage: ({}, "fixture"), check_core=lambda *a: None,
                            template=template, api=api, guarded_readback=readback),
              self.assertRaisesRegex(RuntimeError, "Public fixture failure")):
            publisher.run_guarded(args, "key")
        self.assertEqual(events, ["template"] * 3 + ["script"] + ["private"] * 3 + ["public"])
        self.assertEqual(json.loads(self.release.read_bytes())["round"], 4)
        self.assertEqual(json.loads(self.pending.read_bytes())["admission_round"], self.now)
        self.assertFalse(guard.publisher_holds_lock(self.home))
        with self.assertRaises(guard.Unavailable):
            self.download()


if __name__ == "__main__":
    unittest.main()
