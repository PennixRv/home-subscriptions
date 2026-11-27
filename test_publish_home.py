import json
import sqlite3
import subprocess
import unittest
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import yaml

import publisher

HERE = Path(__file__).resolve().parent
NODE = {"name": "D|US|1", "type": "ss", "server": "192.0.2.10", "port": 443,
        "cipher": "aes-128-gcm", "password": "fixture"}
OTHER = NODE | {"name": "L|ZZ|1", "server": "192.0.2.11"}


def rule_bundle():
    return {
        "rule-providers": {"fixture": {"type": "inline", "behavior": "domain",
                                      "payload": ["+.local.test"]}},
        "rules": [f"DOMAIN,fixture-{i}.test,{group}" for i, group in enumerate(sorted(publisher.AI))]
        + [f"DOMAIN,telegram.test,{publisher.TELEGRAM_GROUP}", "RULE-SET,fixture,DIRECT",
           f"MATCH,{publisher.DEFAULT}"],
    }


def candidate(preferred=None, telegram=()):
    return publisher.candidate(rule_bundle(), [NODE, OTHER], preferred or {}, telegram,
                               "home.test", "https://geo.home.test")


def group(profile, name):
    return next(group for group in profile["proxy-groups"] if group["name"] == name)


def js_render(config, now):
    return subprocess.check_output(
        ["node", "-e",
         """const fs = require("fs"), vm = require("vm");
const s = {Date:{now:() => Number(process.argv[2])}};
vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), s);
process.stdout.write(s.subMod(fs.readFileSync(0, "utf8"), "clash"));""",
         str(HERE / "home-managed.js"), str(now)],
        input=publisher.dump_profile(config).encode(),
    )


class ProfileTest(unittest.TestCase):
    def test_missing_source_cannot_replace_live_pair(self):
        with TemporaryDirectory() as temporary:
            database = Path(temporary) / "fixture.db"
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.executescript("""
                    CREATE TABLE nodes (id, link, link_name, link_country, delay_status, latency_check_at,
                        speed, speed_status, speed_check_at, unlock_summary, unlock_check_at,
                        content_hash, source_id);
                    CREATE TABLE airports (id, name);
                    CREATE TABLE subcription_airports (subcription_id, airport_id);
                    CREATE TABLE subcriptions (id, name, deleted_at);
                    INSERT INTO airports VALUES (1, 'source-a'), (2, 'source-b');
                    INSERT INTO subcriptions VALUES (1, 'inventory', NULL);
                    INSERT INTO subcription_airports VALUES (1, 1), (1, 2);
                    INSERT INTO nodes (id, link_name, source_id) VALUES (1, 'fixture-source-a', 1);
                """)
            with patch.object(publisher, "DB", database), self.assertRaisesRegex(RuntimeError, "missing nodes"):
                publisher.snapshot()

    def test_independent_variants_inherit_protected_fields(self):
        common = candidate()
        base = common["dns"]["fake-ip-filter"]
        variants = publisher.derive_profiles(common, {
            "openclash": {"fake-ip-filter": base + ["+.router.test"]}, "flclash": {},
        })
        self.assertEqual(variants["flclash"], common)
        self.assertEqual(variants["openclash"]["dns"]["fake-ip-filter"], base + ["+.router.test"])
        for field in ("rules", "rule-providers", "geox-url", "proxies", "proxy-groups"):
            self.assertEqual(variants["openclash"][field], variants["flclash"][field])
        self.assertIsNot(variants["openclash"]["rules"], variants["flclash"]["rules"])
        for override in ({"enable": False}, {"fake-ip-filter": ["+.router.test"]}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                publisher.derive_profiles(common, {"openclash": override, "flclash": {}})

    def test_native_render_fresh_expired_and_recovered(self):
        name, other = NODE["name"], OTHER["name"]
        for stamp, preferred, telegram in (
            (200, [name, other], [other, name]), (220, [other], [other]), (240, [], []),
        ):
            with self.subTest(stamp=stamp):
                config = candidate({name: 210, other: 230}, [(other, 230), (name, 210)])
                raw = js_render(config, stamp)
                publisher.verify_profile(raw, config, stamp, stamp)
                self.assertEqual(yaml.safe_load(raw), publisher.rendered_profile(config, preferred, telegram))
        config = candidate({name: 300}, [(name, 300)])
        publisher.verify_profile(js_render(config, 240), config, 240, 240)

    def test_output_drifts_are_rejected(self):
        template = candidate({NODE["name"]: 300}, [(NODE["name"], 300)])
        good = yaml.safe_load(js_render(template, 200))
        cases = {
            "dns": lambda c: c["dns"].update(enable=False),
            "mode": lambda c: c.update(mode="global"),
            "direct preferred": lambda c: group(c, publisher.PREFERRED).update(proxies=["DIRECT"]),
            "foreign provider": lambda c: c.update({"proxy-providers": {"foreign": {"type": "http"}}}),
            "strict AI": lambda c: group(c, next(iter(publisher.AI))).update(proxies=[publisher.DEFAULT]),
            "telegram": lambda c: group(c, publisher.TELEGRAM_GROUP).update(proxies=[publisher.DEFAULT]),
            "wrong fallback": lambda c: group(c, publisher.DEFAULT).update(proxies=[publisher.BASE]),
            "duplicate group": lambda c: c["proxy-groups"].append(c["proxy-groups"][-1]),
        }
        for label, alter in cases.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                bad = deepcopy(good)
                alter(bad)
                publisher.verify_profile(publisher.dump_profile(bad), template, 200, 200)

    def test_expiry_must_match_a_single_render_time(self):
        expires = {"earlier": 200, "later": 201, "same": 201}
        self.assertTrue(publisher.verify_active(["later", "same"], expires, 199, 202))
        self.assertFalse(publisher.verify_active(["earlier"], expires, 199, 202))
        self.assertFalse(publisher.verify_active(["later"], expires, 199, 202))

    def test_numbering_and_conservative_telegram_qualification(self):
        now = datetime(2026, 11, 27, tzinfo=UTC)
        fresh = {"source": "source-a", "link_country": "US", "delay_status": "success",
                 "latency_check_at": now.isoformat(), "speed_status": "success", "speed": 4.1,
                 "speed_check_at": now.isoformat(), "unlock_check_at": None, "unlock_summary": ""}
        to_render = [NODE | {"name": "one"}, OTHER | {"name": "two"}]
        originals = {node["name"]: node for node in to_render}
        another = fresh | {"source": "source-b", "link_country": None, "speed": 4.8}
        registry = {"D": {}, "L": {}}
        for changes in ({"speed": 0}, {"speed": float("inf")}, {"speed_status": "timeout"},
                        {"speed_check_at": (now - timedelta(hours=13)).isoformat()},
                        {"latency_check_at": None}, {"delay_status": "timeout"}):
            with self.subTest(changes=changes):
                _, _, telegram, _ = publisher.managed_proxies(
                    to_render, {"one": fresh, "two": another | changes}, originals, registry, now,
                )
                self.assertEqual([name for name, _ in telegram], [NODE["name"]])
        renamed = to_render[0] | {"name": "renamed"}
        proxies, _, telegram, _ = publisher.managed_proxies(
            [renamed, to_render[1]], {"renamed": fresh, "two": another},
            {"renamed": renamed, "two": to_render[1]}, registry, now,
        )
        self.assertEqual(proxies, [NODE, OTHER])
        self.assertEqual([name for name, _ in telegram], [OTHER["name"], NODE["name"]])
        with self.assertRaisesRegex(RuntimeError, "differs"):
            publisher.managed_proxies([renamed], {"renamed": fresh, "two": another},
                                      {"renamed": renamed}, registry, now)


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.home = root / "home"
        self.home.mkdir()
        self.stage = root / "stage"
        (root / "template").mkdir()
        self.journal = self.home / "pending-release.json"
        self.targets = {kind: f"{kind}.yaml" for kind in publisher.ROOTS}
        self.shares = {kind: {"url": f"/{kind}", "subscription_id": i, "share_id": i + 5, "script_id": 1}
                       for i, kind in enumerate(publisher.ROOTS, 1)}
        self.before = {kind: candidate() for kind in publisher.ROOTS}
        self.configs = {kind: deepcopy(config) for kind, config in self.before.items()}
        for kind, config in self.configs.items():
            config["dns"]["fake-ip-filter"].append(f"+.{kind}.test")
        self.writes, self.reads = [], []
        self.enterContext(patch.multiple(publisher, HOME=self.home, DB=root / "db" / "fake.db"))
        self.enterContext(patch.object(publisher, "check_core"))
        for kind, name in self.targets.items():
            publisher.template_path(name).write_text(publisher.dump_profile(self.before[kind]))

    def write(self, key, name, content, exists=False):
        self.writes.append(name)
        publisher.template_path(name).write_text(content)

    def readback(self, origin, share, expected):
        kind = share.removeprefix("/")
        self.reads.append(kind)
        contents = publisher.template_path(self.targets[kind]).read_bytes()
        self.assertEqual(yaml.safe_load(contents), expected)
        return contents

    def publish(self, write=None, readback=None):
        with patch.multiple(publisher, template=write or self.write, native_readback=readback or self.readback):
            publisher.publish_profiles("https://fixture.test", "test", self.shares,
                                       lambda: self.shares, self.targets, self.configs, self.stage, self.journal)

    def restore(self, readback=None, settled=None, write=None):
        with patch.multiple(publisher, template=write or self.write, native_readback=readback or self.readback):
            publisher.restore_pending("test", self.journal, self.targets, lambda: self.shares, "origin", settled)

    def pending_digest(self):
        return sha256(self.journal.read_bytes()).hexdigest()

    def test_each_target_is_written_and_read_back(self):
        # Older state used only native download paths; preserve them while adding IDs.
        (self.home / "shares.json").write_text(json.dumps({k: v["url"] for k, v in self.shares.items()}))
        self.publish()
        self.assertEqual(self.writes, ["openclash.yaml", "flclash.yaml"])
        self.assertEqual(self.reads, ["openclash", "flclash"] * 2)
        self.assertEqual(json.loads((self.home / "shares.json").read_bytes()), self.shares)
        self.assertFalse(self.journal.exists())

    def test_second_write_timeout_after_it_was_applied(self):
        def times_out(key, name, content, exists=False):
            self.write(key, name, content, exists)
            if name == "flclash.yaml" and yaml.safe_load(content) == self.configs["flclash"]:
                raise TimeoutError("Unknown response")

        with self.assertRaises(TimeoutError):
            self.publish(write=times_out)
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()
        self.restore(settled=self.pending_digest())
        self.assertEqual(self.reads, ["openclash", "flclash"] * 2)
        self.assertEqual(self.writes, ["openclash.yaml", "flclash.yaml"] * 2)
        self.assertFalse(self.journal.exists())
        self.assertFalse((self.home / "shares.json").exists())

    def test_unconfirmed_late_write_retains_journal(self):
        def times_out(key, name, content, exists=False):
            if name == "flclash.yaml":
                raise TimeoutError("Unknown response before server write")
            self.write(key, name, content, exists)

        with self.assertRaises(TimeoutError):
            self.publish(write=times_out)
        self.assertTrue(self.journal.exists())
        self.assertEqual(self.writes, ["openclash.yaml"])
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()
        self.write("test", "flclash.yaml", publisher.dump_profile(self.configs["flclash"]), exists=True)
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore(settled="stale")
        self.restore(settled=self.pending_digest())
        self.assertFalse(self.journal.exists())

    def interrupt_release(self):
        def interrupt(key, name, content, exists=False):
            if name == "flclash.yaml":
                self.assertEqual(json.loads(self.journal.read_bytes())["in_flight"], {
                    "target": "flclash", "direction": "candidate",
                })
                raise KeyboardInterrupt()
            self.write(key, name, content, exists)

        with self.assertRaises(KeyboardInterrupt):
            self.publish(write=interrupt)
        self.assertTrue(self.journal.is_file())

    def test_restart_and_failed_recovery_readback_keep_journal(self):
        self.interrupt_release()
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()

        def bad_readback(origin, share, expected):
            self.readback(origin, share, expected)
            if share == "/flclash":
                raise ValueError("Unconfirmed native response")

        with self.assertRaises(ValueError):
            self.restore(readback=bad_readback, settled=self.pending_digest())
        self.assertTrue(self.journal.is_file())
        self.restore()
        self.assertFalse(self.journal.exists())

    def test_external_edit_on_second_target_prevents_any_rollback_write(self):
        self.interrupt_release()
        publisher.template_path("flclash.yaml").write_text("mode: global\n")
        with self.assertRaisesRegex(RuntimeError, "external edit"):
            self.restore(settled=self.pending_digest())
        self.assertEqual(self.writes, ["openclash.yaml"])
        self.assertTrue(self.journal.is_file())

    def test_restore_write_is_journaled_before_dispatch(self):
        self.interrupt_release()

        def interrupt(key, name, content, exists=False):
            self.assertEqual(json.loads(self.journal.read_bytes())["in_flight"], {
                "target": "openclash", "direction": "before",
            })
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            self.restore(settled=self.pending_digest(), write=interrupt)
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()

    def test_missing_share_never_bootstraps_formal_objects(self):
        self.shares["openclash"] = None
        with self.assertRaisesRegex(RuntimeError, "Existing root subscriptions"):
            self.publish()
        self.assertEqual(self.writes, [])
        self.assertFalse(self.journal.exists())

    def test_same_link_on_a_different_object_is_not_the_same_share(self):
        self.publish()
        self.shares["openclash"]["subscription_id"] += 20
        with self.assertRaisesRegex(RuntimeError, "Unexpected change to the published share"):
            self.publish()
        self.assertEqual(self.writes, ["openclash.yaml", "flclash.yaml"])

    def test_legacy_journal_is_not_consumed(self):
        self.journal.write_text('{"candidate":"old one", "before":{}}')
        with self.assertRaisesRegex(RuntimeError, "previous publisher"):
            self.restore()
        self.assertTrue(self.journal.is_file())
        self.assertFalse(self.writes)


if __name__ == "__main__":
    unittest.main()
