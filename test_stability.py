import json
import unittest
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import publisher
from node_probe import explicit_paths
from qualification import HOUR, STABILITY_GAP, Observation, stability_deadlines


class StabilityTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.nodes = [{"name": f"{source}|1", "type": "ss", "server": f"192.0.2.{index}",
                       "port": 443, "cipher": "aes-128-gcm", "password": "fixture"}
                      for index, source in enumerate(("D", "L"), 1)]
        self.paths = {name: row[1] for name, row in explicit_paths(self.nodes).items()}
        self.urls = ["https://health-a.fixture.test/check", "https://health-b.fixture.test/check"]
        self.clock = 4 * HOUR
        self.args = SimpleNamespace(probes={"health": self.urls}, native_unlock_job="job",
                                    domain="home.test", geo_origin="https://geo.home.test")
        self.sources = {name: {"input": name, "at": "fixture"} for name in publisher.SOURCES}
        self.members = {"sample": {"id": 42, "link": "fixture", "content_hash": "fresh"}}
        bundle = {
            "rule-providers": {},
            "rules": [f"DOMAIN,ai-{i}.test,{name}" for i, name in enumerate(sorted(publisher.AI))]
                     + [f"DOMAIN,apple.test,{publisher.APPLE_GROUP}",
                        f"DOMAIN,telegram.test,{publisher.TELEGRAM_GROUP}",
                        f"DOMAIN,download.test,{publisher.DOWNLOAD_GROUP}", f"MATCH,{publisher.DEFAULT}"],
        }
        self.enterContext(patch.multiple(
            publisher, HOME=self.home, SPOOL=self.home,
            ROOT_DNS={kind: {} for kind in publisher.DOWNLOAD_PROFILES}, PC_TUN_MTU=None,
            enabled_airports=lambda: (), epoch_ms=lambda: self.clock,
            guarded_inputs=lambda *a, **kw: (
                self.members, ("task",), self.sources, [], "same-invocation-revision"),
            prepare_inventory=lambda *a, **kw: (
                (self.nodes, {}, (), {}), {}, publisher.native_inventory(self.members)),
            native_ai_observations=lambda *a, **kw: (),
            rule_snapshot=lambda _: (bundle, "rules"), check_core=lambda *a: None,
        ))
        self.collect = self.enterContext(patch.object(publisher, "collect_round", side_effect=self.collect_round))

    def collect_round(self, nodes, settings, prior, *, health_only=False):
        return {"round": self.clock, "outage": False, "entry_counts": {},
                "health_urls": self.urls, "health_controls": self.urls,
                "records": [asdict(Observation(identity, "health", self.clock, self.clock, "success"))
                            for identity in self.paths.values()],
                "ipv4_verified": dict.fromkeys(self.paths.values(), self.clock), "speed": {}}

    def prepare(self, **kwargs):
        for _ in range(2):
            with self.assertRaises(publisher.StabilityPending):
                publisher.build_preview(self.args, **kwargs)
            self.clock += STABILITY_GAP
        return publisher.build_preview(self.args, **kwargs)

    def test_separated_rounds_resume_without_sleep_or_repeating_complete_round(self):
        with self.assertRaises(publisher.StabilityPending) as pending:
            publisher.build_preview(self.args)
        self.assertEqual(pending.exception.retry_after, self.clock + STABILITY_GAP)
        self.assertFalse((self.home / "guarded-preview.json").exists())
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args)
        self.assertEqual(self.collect.call_count, 1)
        # A restart uses the atomic preparation, not a possibly stale auxiliary record.
        (self.home / "guarded-observations.json").unlink()
        self.clock += STABILITY_GAP
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args)
        self.clock += STABILITY_GAP
        candidate = publisher.build_preview(self.args)
        self.assertEqual([call.kwargs["health_only"] for call in self.collect.call_args_list], [True, True, False])
        self.assertEqual(publisher.build_preview(self.args), candidate)
        self.assertEqual(self.collect.call_count, 3)
        self.assertEqual(len(candidate["stability"]["rounds"]), 3)
        for kind, raw in candidate["templates"].items():
            wire = candidate["snapshots"][raw["x-home-snapshot"]]
            config = publisher.guarded_at(raw, wire, self.clock)
            groups = {row["name"]: row for row in config["proxy-groups"]}
            expected = 120 if kind == publisher.PHONE else 60
            for root in (publisher.DEFAULT, publisher.APPLE_GROUP, publisher.TELEGRAM_GROUP, *publisher.AI):
                self.assertEqual(groups[root]["type"], "fallback")
                self.assertEqual(groups[root]["interval"], expected)
                self.assertEqual(groups[root + " · D"]["max-failed-times"], 2)
                self.assertEqual(groups[root + " · D"]["interval"], expected)
                self.assertEqual(groups[root + " · L"]["interval"], 600 if kind == publisher.PHONE else 300)
            self.assertNotIn("max-failed-times", groups[publisher.DOWNLOAD_GROUP])
            self.assertTrue(all(until == 16 * HOUR for until in wire[2].values()))
        publisher.verify_stability(candidate, self.args)
        with self.assertRaisesRegex(RuntimeError, "bound stability"):
            publisher.verify_stability({k: v for k, v in candidate.items() if k != "stability"}, self.args)
        changed = deepcopy(candidate)
        next(iter(changed["snapshots"].values()))[2].clear()
        with self.assertRaisesRegex(RuntimeError, "bound stability"):
            publisher.verify_stability(changed, self.args)
        latest = {"records": [asdict(Observation(next(iter(self.paths.values())), "health",
                                               self.clock, self.clock, "failed"))]}
        (self.home / "guarded-observations.json").write_text(json.dumps(latest))
        with self.assertRaisesRegex(RuntimeError, "newer failed"):
            publisher.verify_stability(candidate, self.args)

    def test_source_refresh_metadata_does_not_reset_but_input_path_probe_and_slot_do(self):
        slot = datetime(2026, 12, 5, 12, tzinfo=UTC)
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args, native_after=slot)
        self.sources = {name: row | {"at": "refreshed"} for name, row in self.sources.items()}
        self.clock += STABILITY_GAP
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args, native_after=slot)
        path = self.home / "guarded-stability.json"
        self.assertEqual(len(json.loads(path.read_bytes())["rounds"]), 2)
        for change in ("source", "path", "probe", "slot"):
            with self.subTest(change=change):
                self.clock += STABILITY_GAP
                if change == "source":
                    self.sources[publisher.SOURCES[0]]["input"] = "changed"
                elif change == "path":
                    self.nodes[0]["password"] = "changed"
                    self.paths = {name: row[1] for name, row in explicit_paths(self.nodes).items()}
                elif change == "probe":
                    self.args.probes["timeout"] = 12
                else:
                    slot = slot.replace(hour=18)
                with self.assertRaises(publisher.StabilityPending):
                    publisher.build_preview(self.args, native_after=slot)
                self.assertEqual(len(json.loads(path.read_bytes())["rounds"]), 1)

    def test_three_successes_are_intersection_with_controls_and_earliest_expiry(self):
        candidate = self.prepare()
        rounds = candidate["stability"]["rounds"]
        expected = dict.fromkeys(self.paths.values(), 16 * HOUR)
        self.assertEqual(stability_deadlines(rounds, self.clock, self.urls), expected)
        identity = rounds[1]["records"][0]["identity"]
        for result in ("unknown", "failed"):
            changed = deepcopy(rounds)
            changed[1]["records"][0]["result"] = result
            self.assertEqual(stability_deadlines(changed, self.clock, self.urls),
                             {key: until for key, until in expected.items() if key != identity})
        for field, value in (("outage", True), ("health_controls", self.urls[:1])):
            changed = deepcopy(rounds)
            changed[0][field] = value
            self.assertEqual(stability_deadlines(changed, self.clock, self.urls), {})
        self.assertEqual(stability_deadlines(rounds, 16 * HOUR, self.urls), {})
        changed = deepcopy(rounds)
        changed[1]["round"] -= 1
        with self.assertRaisesRegex(ValueError, "timing"):
            stability_deadlines(changed, self.clock, self.urls)
        changed = deepcopy(rounds)
        changed[0]["records"].append(deepcopy(changed[0]["records"][0]))
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            stability_deadlines(changed, self.clock, self.urls)
