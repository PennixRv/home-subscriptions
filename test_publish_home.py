import json
import sqlite3
import subprocess
import unittest
from contextlib import closing, nullcontext
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import yaml

import publisher
import source_fetch
from node_probe import explicit_paths
from qualification import HOUR, STABILITY_GAP, Observation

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


def guarded_pair(bundle, nodes, state, *args, **kwargs):
    proof = {row["identity"]: row["observed_at"] for row in state["records"]
             if row["metric"] == "health" and row["result"] == "success"}
    return publisher.guarded_pair(bundle, nodes, {"ipv4_verified": proof, **state}, *args, **kwargs)


def js_render(config, now, script=None):
    return subprocess.check_output(
        ["node", "-e",
         """const fs = require("fs"), vm = require("vm");
const [script, input] = JSON.parse(fs.readFileSync(0, "utf8"));
const s = {Date:{now:() => Number(process.argv[2])}};
vm.runInNewContext(script, s);
process.stdout.write(s.subMod(input, "clash"));""",
         "fixture", str(now)],
        input=json.dumps([script or (HERE / "home-managed.js").read_text(),
                          publisher.dump_profile(config)]).encode(),
    )


class ProfileTest(unittest.TestCase):
    def test_source_operator_hints_are_positive_explicit_and_canonical(self):
        for original, hint in {
            "香港 [移动]": "移动",
            "台湾（中國聯通）": "联通",
            "日本｜电信": "电信",
            "美国 01 · 联通／移动推荐": "移动联通",
            "香港06电信移动联通推荐": "三网",
            "香港 02 电信联通移动推荐": "三网",
            "新加坡 [三网推荐]": "三网",
            "东京 三网通": "三网",
            "美国 [CUCC+CTCC]": "联通电信",
            "日本 [中国移动＋中国电信]": "移动电信",
            "适配移动端": "",
            "美国 不适用电信": "",
            "美国 联通推荐，不支持电信": "",
            "美国 3XCTCC": "",
            "美国 家宽": "",
        }.items():
            with self.subTest(original=original):
                self.assertEqual(publisher.operator_hint(original), hint)
        self.assertEqual(publisher.source_operators({
            "节点 [移动]": "D|US|1", "节点 [联通]": "D|US|1",
            "节点 [电信联通推荐]": "D|SG|2", "别名 [联通+电信]": "D|SG|2",
            "不含标注的节点": "L|JP|1",
        }), {"D|SG|2": "联通电信"})

    def test_source_regions_require_unambiguous_clues_across_aliases(self):
        self.assertEqual(publisher.source_regions({
            "🇺🇸美国圣何塞02｜三网": "D|1", "US04｜三网": "D|1",
            "🇸🇬新加坡高速03|BGP|CTCUCM": "L|2",
            "英国伦敦01": "L|3", "London 02": "L|3",
            "🇺🇸日本01": "D|4", "USA": "D|4",
            "美国02": "D|5", "Singapore 03": "D|5",
            "asus 03": "D|6",
        }), {"D|1": "US", "L|2": "SG", "L|3": "GB"})

    def test_star_is_not_a_rank_penalty_and_uses_native_unlock_in_all_three_profiles(self):
        now = 6 * HOUR
        nodes = [NODE | {"name": f"D|US|{i}", "port": 410 + i} for i in range(1, 6)]
        identities = {n: row[1] for n, row in explicit_paths(nodes).items()}
        hints = {name: "US" for name in identities}
        state = {"outage": False, "round": now, "records": [], "speed": {}, "latencies": {}}
        exits = [("unknown", None, None, {}),
                 ("success", "US", "1.1.1.1", {"trace": "US", "json": "US"}),
                 ("unknown", "SG", None, {"trace": "SG", "json": "http_429"}),
                 ("failed", None, None, {"trace": "GB", "json": "US"}),
                 ("success", "US", None, {"trace": "US", "json": "US"})]
        for i, (identity, exit_case) in enumerate(zip(identities.values(), exits, strict=True)):
            state["latencies"][identity] = (i + 1) / 10
            state["records"] += [asdict(Observation(identity, "health", now, now, "success")),
                                 asdict(Observation(identity, "exit", now, now, *exit_case)),
                                 asdict(Observation(identity, "openai", now, now, "success")),
                                 asdict(Observation(identity, "gemini", now, now, "failed"))]
        with patch.object(publisher, "ROOT_DNS", {n: {} for n in (*publisher.ROOTS, publisher.PHONE)}):
            profiles = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test",
                                              now, region_hints=hints, operators={"D|US|1": "三网"})
        self.assertEqual(set(profiles), {*publisher.ROOTS, publisher.PHONE})
        for raw, wire in profiles.values():
            config = publisher.guarded_at(raw, wire, now)
            self.assertEqual([node["name"] for node in config["proxies"]],
                             ["D|US*|三网|1", "D|US|2", "D|SG*|3", "D|ZZ|4", "D|US|5"])
            self.assertEqual(group(config, "🤖 ChatGPT · D")["proxies"], ["D|US*|三网|1", "D|US|2", "D|US|5"])
            self.assertEqual(group(config, "🤖 Gemini")["proxies"], ["REJECT"])
            self.assertEqual(yaml.safe_load(js_render(raw, now, publisher.guarded_script(
                {raw["x-home-snapshot"]: wire}))), config)

    def test_source_pools_keep_all_qualified_nodes_without_latency_ranking(self):
        now = 6 * HOUR
        nodes = [NODE | {"name": f"{'D' if i < 12 else 'L'}|US|{i}", "port": 410 + i} for i in range(21)]
        identities = {n: row[1] for n, row in explicit_paths(nodes).items()}
        state = {"outage": False, "records": [], "speed": {}, "latencies": {}, "backup_latencies": {},
                 "health_urls": ["https://primary.test/check", "https://backup.test/check"]}
        for i, identity in enumerate(identities.values()):
            state["records"].append(asdict(Observation(identity, "health", now, now, "success")))
            state["speed"][identity] = {"observed_at": now, "payload_bytes": 4_000_000,
                                        "duration": 1.0, "valid": True}
            state["latencies" if i < 20 else "backup_latencies"][identity] = float(i + 1)
        raw, wire = guarded_pair(rule_bundle(), nodes, state, "home.test",
                                            "https://geo.home.test", now)["openclash"]
        config = publisher.guarded_at(raw, wire, now)
        self.assertEqual(group(config, publisher.DEFAULT)["proxies"],
                         [f"{publisher.DEFAULT} · D", f"{publisher.DEFAULT} · L"])
        for source in ("D", "L"):
            names = [node["name"] for node in nodes if node["name"].startswith(source + "|")]
            for root in (publisher.DEFAULT, publisher.TELEGRAM_GROUP):
                pool = group(config, f"{root} · {source}")
                self.assertEqual(pool["type"], "url-test")
                self.assertEqual(pool["proxies"], names)
                self.assertEqual(pool["url"], publisher.CLIENT_HEALTH_URL)
        self.assertFalse({publisher.PREFERRED, publisher.BASE, publisher.MANUAL}
                         & {g["name"] for g in config["proxy-groups"]})

    def test_client_health_uses_selected_endpoint_independent_of_nas_dual_site_evidence(self):
        now = 6 * HOUR
        primary, backup = "https://primary.test/check", "https://backup.test/check"
        nodes = [NODE | {"name": f"{'D' if i < 12 else 'L'}|US|{i}", "port": 410 + i} for i in range(21)]
        identities = [row[1] for row in explicit_paths(nodes).values()]
        state = {"outage": False, "round": now, "speed": {}, "health_urls": [primary, backup],
                 "client_health_controls": [primary, backup],
                 "records": [asdict(Observation(i, "health", now, now, "success")) for i in identities],
                 "latencies": {identity: 0.1 * (i + 1) for i, identity in enumerate(identities[:-1])},
                 "backup_latencies": {identities[-1]: 0.2},
                 "health_endpoints": {i: {"observed_at": now,
                                           "states": {primary: "success", backup: "success"},
                                           "client_ready": [backup]}
                                      for i in identities}}
        state["health_endpoints"][identities[-1]]["states"][primary] = "failed"
        for control, state_changes in (
            ([primary, backup], ("success", now)),
            ([primary, backup], ("failed", now)),
            ([primary, backup], ("unknown", now)),
            ([primary, backup], ("success", now - 1)),
            ([primary], ("success", now)),
        ):
            with self.subTest(control=control, state_changes=state_changes):
                state["client_health_controls"] = control
                state["health_endpoints"][identities[0]]["client_ready"] = (
                    [backup] if state_changes[0] == "success" else [])
                state["health_endpoints"][identities[0]]["observed_at"] = state_changes[1]
                profiles = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now)
                for raw, wire in profiles.values():
                    config = publisher.guarded_at(raw, wire, now)
                    self.assertEqual(len(config["proxies"]), 21)
                    for automatic in config["proxy-groups"]:
                        if automatic["type"] in {"fallback", "url-test"}:
                            self.assertEqual(automatic["url"], publisher.CLIENT_HEALTH_URL)
                            self.assertEqual(automatic["expected-status"], 204)
                    self.assertEqual(len(group(config, f"{publisher.DEFAULT} · D")["proxies"]), 12)
                    self.assertEqual(len(group(config, f"{publisher.DEFAULT} · L")["proxies"]), 9)
                    self.assertFalse(any(g.get("hidden") for g in config["proxy-groups"]))

    def test_three_profiles_prune_expired_performance_pools_recursively(self):
        now, speed_at = 68 * HOUR, 20 * HOUR + 1
        p, b = "https://primary.test/check", "https://backup.test/check"
        nodes = [NODE, OTHER, OTHER | {"name": "L|ZZ|2", "port": 444}]
        a, alt, c = [row[1] for row in explicit_paths(nodes).values()]
        bundle = rule_bundle()
        bundle["rules"].insert(-1, f"DOMAIN,download.test,{publisher.DOWNLOAD_GROUP}")
        state = {"outage": False, "round": now, "health_urls": [p, b], "client_health_controls": [p, b],
                 "records": [asdict(Observation(i, "health", now, now, "success")) for i in (a, alt, c)],
                 "health_endpoints": {i: {"observed_at": now, "client_ready": [url]}
                                      for i, url in [(a, p), (alt, b), (c, b)]},
                 "latencies": {a: 0.1}, "backup_latencies": {alt: 0.2},
                 "speed": {a: {"observed_at": speed_at, "payload_bytes": 4_000_000,
                               "duration": 1.0, "valid": True}}}
        with patch.object(publisher, "ROOT_DNS", dict.fromkeys(publisher.DOWNLOAD_PROFILES, {})):
            profiles = guarded_pair(bundle, nodes, state, "home.test", "https://geo.home.test", now)
        self.assertEqual(set(profiles), set(publisher.DOWNLOAD_PROFILES))
        for kind, (raw, wire) in profiles.items():
            script = publisher.guarded_script({raw["x-home-snapshot"]: wire})
            for stamp in (now, now + 1, now + 12 * HOUR):
                config = publisher.guarded_at(raw, wire, stamp)
                self.assertEqual(yaml.safe_load(js_render(raw, stamp, script)), config)
                self.assertEqual(group(config, "🤖 Gemini")["proxies"], ["REJECT"])
                home = group(config, publisher.DEFAULT)
                self.assertEqual(home["interval"], 120 if kind == publisher.PHONE else 60)
                if stamp == now + 12 * HOUR:
                    self.assertEqual(config["proxies"], [])
                    self.assertEqual(home["proxies"], ["REJECT"])
                    continue
                self.assertEqual(home["proxies"], [f"{publisher.DEFAULT} · D", f"{publisher.DEFAULT} · L"])
                self.assertEqual(group(config, home["proxies"][0])["proxies"], ["D|ZZ|1"])
                self.assertEqual(group(config, home["proxies"][1])["proxies"], ["L|ZZ|1", "L|ZZ|2"])
                for name in (publisher.TELEGRAM_GROUP, publisher.DOWNLOAD_GROUP):
                    special = group(config, name)
                    self.assertEqual(special["proxies"][-1], publisher.DEFAULT)
                    self.assertEqual(len(special["proxies"]), 2 if stamp == now else 1)
                    if stamp == now:
                        pool = group(config, special["proxies"][0])
                        if name == publisher.DOWNLOAD_GROUP:
                            pool = group(config, pool["proxies"][0])
                        self.assertEqual(pool["proxies"], ["D|ZZ|1"])

    def test_all_strict_candidates_remain_independent_of_client_endpoint_proof(self):
        now = 6 * HOUR
        target = "https://primary.test/check"
        nodes = [NODE | {"name": f"D|US|{i}", "port": 410 + i} for i in range(6)]
        identities = [row[1] for row in explicit_paths(nodes).values()]
        state = {"outage": False, "round": now, "speed": {},
                 "health_urls": [target, "https://backup.test/check"], "client_health_controls": [target],
                 "records": [asdict(Observation(i, m, now, now, "success"))
                             for i in identities for m in ("health", "claude")],
                 "latencies": dict(zip(identities, [0.1, 0.2, 0.3, 0.4, 0.5, 0.6])),
                 "health_endpoints": {i: {"observed_at": now, "client_ready": [target]} for i in identities}}
        for covered in (False, True):
            state["health_endpoints"][identities[-1]]["client_ready"] = [target] if covered else []
            for raw, wire in guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now).values():
                config = publisher.guarded_at(raw, wire, now)
                group_ai = group(config, "🤖 Claude")
                automatic = group(config, "🤖 Claude · D")
                self.assertEqual(group_ai["type"], "fallback")
                self.assertEqual(group_ai["proxies"], ["🤖 Claude · D"])
                self.assertEqual(automatic["type"], "url-test")
                self.assertEqual(automatic["proxies"], [f"D|ZZ|{i}" for i in range(6)])
                expired = publisher.guarded_at(raw, wire, now + 12 * HOUR)
                self.assertEqual(group(expired, "🤖 Claude")["proxies"], ["REJECT"])

    def test_all_profiles_enforce_ipv4_before_groups_and_bound_outage_grace(self):
        now = 20 * HOUR
        denied = OTHER | {"server": "2001:db8::1"}
        nodes = [NODE, denied]
        stamp = now - 2 * HOUR
        evidence = {k: (path[1]) for k, path in explicit_paths(nodes).items()}
        state = {"outage": True, "round": now, "records": [], "speed": {},
                 "ipv4_verified": {evidence[NODE["name"]]: stamp}}
        for identity in evidence.values():
            state["records"].append(asdict(Observation(identity, "health", stamp, stamp, "success")))
        with patch.object(publisher, "ROOT_DNS", {key: {} for key in (*publisher.ROOTS, publisher.PHONE)}):
            configs = publisher.guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now)
        self.assertEqual(set(configs), {*publisher.ROOTS, publisher.PHONE})
        for raw, wire in configs.values():
            config = publisher.guarded_at(raw, wire, now)
            self.assertEqual([p["server"] for p in config["proxies"]], [NODE["server"]])
            self.assertFalse(any(p["name"].startswith("L|") for p in config["proxies"]))
            self.assertNotIn(denied["name"], {member for g in config["proxy-groups"] for member in g["proxies"]})
            self.assertEqual(list(wire[2].values()), [stamp + 12 * HOUR])
            self.assertFalse(publisher.guarded_at(raw, wire, stamp + 12 * HOUR)["proxies"])

    def test_native_receipt_waits_for_current_completed_unlock_after_refresh(self):
        now = datetime(2026, 1, 1, 13, tzinfo=UTC)
        start = now - timedelta(minutes=10)
        end = now - timedelta(minutes=1)
        with (TemporaryDirectory() as temporary, patch.object(publisher, "DB", Path(temporary) / "test.db"),
              closing(sqlite3.connect(publisher.DB)) as db):
            db.executescript("""
                CREATE TABLE tasks(id, name, type, trigger, status, started_at, completed_at, created_at, result);
            """)
            result = json.dumps({"unlockEnabled": True, "unlockProviders": list(publisher.AI_SERVICE.values())})
            for trigger in ("scheduled", "manual"):
                with self.subTest(trigger=trigger):
                    db.execute("DELETE FROM tasks")
                    db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?)",
                               ("r1", "job", "speed_test", trigger, "completed", start.isoformat(),
                                end.isoformat(), start.isoformat(), result))
                    db.commit()
                    self.assertEqual(publisher.native_unlock_batch(db, "job", now, start), ("r1", start, end))
                    with self.assertRaises(publisher.NativeUnlockPending):
                        publisher.native_unlock_batch(db, "job", now, end)
                    db.execute("UPDATE tasks SET status='running'")
                    db.commit()
                    with self.assertRaises(publisher.NativeUnlockPending):
                        publisher.native_unlock_batch(db, "job", now)

    def test_new_manual_census_cannot_reuse_an_older_scheduled_success(self):
        now = datetime(2026, 1, 1, 13, tzinfo=UTC)
        start = now - timedelta(minutes=10)
        end = now - timedelta(minutes=1)
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                CREATE TABLE tasks(id, name, type, trigger, status, started_at, completed_at, created_at, result);
            """)
            complete = json.dumps({"unlockEnabled": True, "unlockProviders": list(publisher.AI_SERVICE.values())})
            db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?)",
                       ("old", "job", "speed_test", "scheduled", "completed",
                        (start - timedelta(hours=1)).isoformat(), start.isoformat(),
                        (start - timedelta(hours=1)).isoformat(), complete))
            db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?)",
                       ("new", "job", "speed_test", "manual", "running",
                        start.isoformat(), None, start.isoformat(), "{}"))
            with self.assertRaises(publisher.NativeUnlockPending):
                publisher.native_unlock_batch(db, "job", now)
            partial = json.dumps({"unlockEnabled": True, "unlockProviders": ["openai", "claude"]})
            db.execute("UPDATE tasks SET status='completed',completed_at=?,result=? WHERE id='new'",
                       (end.isoformat(), partial))
            with self.assertRaises(publisher.NativeUnlockPending):
                publisher.native_unlock_batch(db, "job", now)
            db.execute("UPDATE tasks SET result=? WHERE id='new'", (complete,))
            self.assertEqual(publisher.native_unlock_batch(db, "job", now), ("new", start, end))
            db.execute("UPDATE tasks SET trigger='airport_update' WHERE id='new'")
            self.assertEqual(publisher.native_unlock_batch(db, "job", now)[0], "old")
            db.execute("UPDATE tasks SET name='another-job' WHERE id='old'")
            with self.assertRaises(publisher.NativeUnlockPending):
                publisher.native_unlock_batch(db, "job", now)

    def test_source_receipts_distinguish_withdrawal_shrinkage_and_unchanged_fallback(self):
        now = datetime(2026, 1, 1, 5, 10, tzinfo=UTC)
        source_at, unlock_at = now - timedelta(minutes=55), now - timedelta(minutes=15)
        complete = "订阅更新完成 (新增: 0, 更新: 0, 已存在或跳过: 1, 删除: 0)"
        sources = ("dasho", "liangxin")

        class FixedTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return now.astimezone(tz)

        with TemporaryDirectory() as temporary, patch.multiple(
            publisher, DB=Path(temporary) / "test.db", HOME=Path(temporary), SOURCES=sources, datetime=FixedTime,
        ), closing(sqlite3.connect(publisher.DB)) as db:
            db.executescript(f"""
                CREATE TABLE tasks(id, name, type, trigger, status, started_at, completed_at, created_at,
                                   result, message);
                CREATE TABLE airports(id, name, enabled, success_count, last_run_time, {publisher.SOURCE_SETTINGS});
                CREATE TABLE nodes(id,source_id,link,link_name,link_country,delay_status,latency_check_at,
                       speed,speed_status,speed_check_at,unlock_summary,unlock_check_at,landing_ip,content_hash);
                CREATE TABLE subcription_airports(airport_id,subcription_id);
                CREATE TABLE subcriptions(id,name,deleted_at);
                CREATE TABLE system_settings(key,value);
                INSERT INTO subcriptions VALUES(1,'inventory',NULL);
                INSERT INTO subcription_airports VALUES(1,1),(2,1);
                INSERT INTO nodes(id,source_id,link,link_name,content_hash) VALUES
                    (1,1,'a','one','ha'),(2,1,'b','two','hb'),(3,2,'c','three','hc');
            """)

            def task(key, name, kind, status, at, *, result=None, message=None):
                db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (key, name, kind, "scheduled", status, (at - timedelta(seconds=1)).isoformat(),
                            (at + timedelta(seconds=1)).isoformat(), at.isoformat(), result, message))

            result = json.dumps({"unlockEnabled": True, "unlockProviders": list(publisher.AI_SERVICE.values())})
            task("r1", "job", "speed_test", "completed", unlock_at, result=result)
            for index, name in enumerate(sources, 1):
                db.execute("INSERT INTO airports(id,name,enabled,success_count,last_run_time) VALUES(?,?,1,?,?)",
                           (index, name, 2 if index == 1 else 1,
                            (source_at + timedelta(seconds=3)).isoformat()))
                task(f"source-{index}", name, "sub_update", "completed", source_at, message=complete)
            db.commit()

            def inputs():
                return publisher.guarded_inputs("job", "fixture")

            initial, _, proof, degraded, revision = inputs()
            self.assertEqual(set(initial), {"one", "two", "three"})
            self.assertEqual(degraded, [])
            self.assertEqual(proof[sources[0]]["at"], (source_at + timedelta(seconds=1)).isoformat())
            release = publisher.HOME / "guarded-release.json"
            release.write_text(json.dumps({"sources": proof}))
            db.execute("DELETE FROM nodes WHERE id=2")
            db.commit()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "count and inventory disagree"):
                inputs()
            withdrew_at = source_at + timedelta(minutes=2)
            task("withdrawal", sources[0], "sub_update", "completed", withdrew_at, message=complete)
            db.execute("UPDATE airports SET success_count=1,last_run_time=? WHERE id=1", (withdrew_at.isoformat(),))
            db.commit()
            shrunk, _, settled, degraded, _ = inputs()
            self.assertEqual(set(shrunk), {"one", "three"})
            self.assertEqual(degraded, [])
            self.assertNotEqual(settled[sources[0]]["input"], proof[sources[0]]["input"])
            release.write_text(json.dumps({"sources": settled}))
            failure_at = source_at + timedelta(minutes=5)
            task("failure", sources[0], "sub_update", "error", failure_at, message="fixture")
            db.execute("UPDATE airports SET last_run_time=? WHERE id=1",
                       ((failure_at + timedelta(seconds=3)).isoformat(),))
            db.commit()
            _, _, retained, degraded, changed = inputs()
            self.assertEqual(degraded, [sources[0]])
            self.assertEqual(retained, settled)
            self.assertNotEqual(changed, revision)
            db.execute("UPDATE airports SET last_run_time=NULL WHERE id=1")
            db.commit()
            self.assertEqual(inputs()[2:4], (settled, [sources[0]]))
            db.execute("UPDATE airports SET url='changed' WHERE id=1")
            db.commit()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "completeness is not verified"):
                inputs()
            db.execute("UPDATE airports SET url=NULL,last_run_time=? WHERE id=1", (failure_at.isoformat(),))
            db.execute("UPDATE tasks SET status='completed',message=? WHERE id='failure'",
                       (complete[:-1] + publisher.SOURCE_INCOMPLETE,))
            db.commit()
            self.assertEqual(inputs()[3], [sources[0]])
            release.unlink()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "completeness is not verified"):
                inputs()

    def test_native_batch_cannot_qualify_an_old_result_or_a_different_exit(self):
        now = datetime(2026, 1, 1, 13, tzinfo=UTC)
        stamp = now - timedelta(minutes=5)
        receipt = ("r1", now - timedelta(minutes=10), now - timedelta(minutes=1))
        identity = explicit_paths([NODE])[NODE["name"]][1]
        row = {"unlock_check_at": stamp.isoformat(), "landing_ip": "8.8.8.8",
               "unlock_summary": json.dumps({"providers": [{"provider": "openai", "status": "available"}]})}

        def read(nodes, exit_ip):
            return publisher.native_ai_observations(nodes, {"node": NODE["name"]}, {"node": row}, now,
                                                     batch=receipt, exits={identity: exit_ip})

        self.assertEqual(len(read([NODE], "8.8.8.8")), 1)
        self.assertFalse(read([NODE], "1.1.1.1"))
        parent = OTHER | {"name": "other"}
        self.assertFalse(read([parent, NODE | {"dialer-proxy": "other"}], "8.8.8.8"))
        row["unlock_check_at"] = (now - timedelta(hours=1)).isoformat()
        self.assertFalse(read([NODE], "8.8.8.8"))

    def test_strict_source_graph_rejects_cross_source_and_default_escapes(self):
        now = 6 * HOUR
        identity = explicit_paths([NODE])[NODE["name"]][1]
        state = {"outage": False, "records": [
            asdict(Observation(identity, metric, now, now, "success"))
            for metric in ("health", "claude")], "speed": {}}
        _, wire = guarded_pair(rule_bundle(), [NODE], state, "home.test", "https://geo.home.test", now)["openclash"]
        original = {"proxies": wire[0], "proxy-groups": wire[1]}
        for target, members in (
            ("🤖 Claude", [publisher.DEFAULT]),
            ("🤖 Claude · D", [publisher.DEFAULT]),
            ("🤖 Claude · L", [NODE["name"]]),
        ):
            with self.subTest(target=target):
                profile, expiries = deepcopy(original), deepcopy(wire[3])
                group(profile, target)["proxies"] = members
                if target == "🤖 Claude · L":
                    expiries[target] = {NODE["name"]: now + HOUR}
                with self.assertRaises(ValueError):
                    publisher.guarded_template(profile, wire[2], expiries)

    def test_strict_source_expiry_and_six_independent_manual_groups(self):
        now = 6 * HOUR
        paths = explicit_paths([NODE, OTHER])
        a, b = (paths[node["name"]][1] for node in (NODE, OTHER))
        records = [Observation(i, "health", now, now, "success") for i in (a, b)]
        records += [Observation(a, "claude", now - HOUR, now - HOUR, "success"),
                    Observation(b, "claude", now, now, "success")]
        manual = ("💳 支付", "🎬 媒体", "🎮 游戏", "🐟 漏网之鱼", "💬 即时通讯", "🤖 其他 AI")
        bundle = rule_bundle()
        bundle["rules"][-1:-1] = [f"DOMAIN,business-{i}.test,{name}" for i, name in enumerate(manual)]
        state = {"outage": False, "records": [asdict(o) for o in records], "speed": {}}
        for raw, wire in guarded_pair(bundle, [NODE, OTHER], state, "home.test",
                                      "https://geo.home.test", now).values():
            script = publisher.guarded_script({raw["x-home-snapshot"]: wire})
            for stamp, expected in (
                (now, ["🤖 Claude · D", "🤖 Claude · L"]),
                (now + 11 * HOUR, ["🤖 Claude · L"]),
                (now + 12 * HOUR, ["REJECT"]),
            ):
                actual = publisher.guarded_at(raw, wire, stamp)
                self.assertEqual(yaml.safe_load(js_render(raw, stamp, script)), actual)
                self.assertEqual(group(actual, "🤖 Claude")["proxies"], expected)
                for name in manual:
                    selected = group(actual, name)
                    self.assertEqual(selected["type"], "select")
                    self.assertEqual(selected["proxies"],
                                     [publisher.DEFAULT, NODE["name"], OTHER["name"]]
                                     if stamp < now + 12 * HOUR else ["REJECT"])
                self.assertEqual(group(actual, "🤖 ChatGPT")["proxies"], ["REJECT"])

    def test_both_profiles_use_native_unlock_with_independent_country_and_health(self):
        now = datetime(2026, 11, 27, 8, tzinfo=UTC)
        stamp = int(now.timestamp() * 1000)
        nodes = [NODE, OTHER, OTHER | {"name": "D|US|3", "port": 4003}]
        def node_row(hours, **provides):
            return {"unlock_check_at": (now - timedelta(hours=hours)).isoformat(),
                    "unlock_summary": json.dumps({"providers": [
                        {"provider": provider, "status": status, "region": region}
                        for provider, (status, region) in provides.items()]})}

        aliases = {f"raw-{i}": node["name"] for i, node in enumerate(nodes)}
        members = {
            "raw-0": node_row(1, openai=("partial", "US"), claude=("available", "JP"),
                              gemini=("available", "US")),
            "raw-1": node_row(1, openai=("available", "US"), claude=("available", "US")),
            "raw-2": node_row(13, openai=("available", "US")),
        }
        events = publisher.native_ai_observations(nodes, aliases, members, now)
        paths = explicit_paths(nodes)
        for index, node in enumerate(nodes):
            events.append(Observation(paths[node["name"]][1], "health", stamp, stamp,
                                      "failed" if index == 1 else "success"))
            events.append(Observation(paths[node["name"]][1], "exit", stamp, stamp,
                                      "success", "US", "8.8.8.8"))
        state = {"outage": False, "speed": {}, "records": [asdict(event) for event in events]}
        for raw, wire in guarded_pair(rule_bundle(), nodes, state, "home.test",
                                                 "https://geo.home.test", stamp).values():
            actual = publisher.guarded_at(raw, wire, stamp)
            self.assertEqual(group(actual, "🤖 ChatGPT")["proxies"], ["REJECT"])
            for name in ("🤖 Gemini", "🤖 Claude"):
                self.assertEqual(group(actual, name)["proxies"], [f"{name} · D"])
                self.assertEqual(group(actual, f"{name} · D")["proxies"], [NODE["name"]])
        members["raw-0"] = node_row(0, openai=("available", "us"), gemini=("available", "JP"))
        actual = publisher.native_ai_observations(nodes, aliases, members, now)
        self.assertTrue(any(o.metric == "openai" and o.exit_country == "US" and o.result == "success"
                            for o in actual))

    def test_guarded_pair_requires_independent_round_evidence(self):
        now = 6 * HOUR
        paths = explicit_paths([NODE, OTHER])
        a, b = (paths[node["name"]][1] for node in (NODE, OTHER))
        events = [Observation(a, "health", now, now, "success"),
                  Observation(b, "health", now, now, "failed"),
                  Observation(a, "exit", now, now, "success", "US", "8.8.8.8"),
                  Observation(a, "openai", now, now, "success", "US"),
                  Observation(a, "gemini", now, now, "failed", "SG")]
        state = {"records": [asdict(event) for event in events], "outage": False,
                 "speed": {a: {"observed_at": now, "payload_bytes": 1024, "duration": 1.0, "valid": True}}}
        bundle = rule_bundle()
        download_rule = f"DOMAIN,release-assets.githubusercontent.com,{publisher.DOWNLOAD_GROUP}"
        bundle["rules"].insert(-1, download_rule)
        config = guarded_pair(bundle, [NODE, OTHER], state, "home.test",
                                        "https://geo.home.test", now)
        for raw, wire in config.values():
            script = publisher.guarded_script({raw["x-home-snapshot"]: wire})
            good = yaml.safe_load(js_render(raw, now, script))
            self.assertEqual(good["proxies"], [NODE])
            self.assertEqual(group(good, f"{publisher.DEFAULT} · D")["proxies"], [NODE["name"]])
            self.assertEqual(group(good, "🤖 ChatGPT")["proxies"], ["🤖 ChatGPT · D"])
            self.assertEqual(group(good, "🤖 ChatGPT · D")["proxies"], [NODE["name"]])
            self.assertEqual(group(good, "🤖 Gemini")["proxies"], ["REJECT"])
            self.assertEqual(group(good, publisher.TELEGRAM_GROUP)["proxies"], [publisher.DEFAULT])
            self.assertEqual(group(good, publisher.DOWNLOAD_GROUP)["proxies"],
                             [f"{publisher.DOWNLOAD_GROUP} · 目标0", publisher.DEFAULT])
            target = group(good, f"{publisher.DOWNLOAD_GROUP} · 目标0")
            self.assertEqual(group(good, target["proxies"][0])["proxies"], [NODE["name"]])
            self.assertIn(download_rule, good["rules"])
            expired = yaml.safe_load(js_render(raw, now + 12 * HOUR, script))
            self.assertEqual(expired["proxies"], [])
            self.assertEqual(group(expired, publisher.DEFAULT)["proxies"], ["REJECT"])
            self.assertEqual(group(expired, "🤖 ChatGPT")["proxies"], ["REJECT"])

    def test_download_preserves_target_band_priority_without_truncating_members(self):
        now = 6 * HOUR
        nodes = [NODE | {"name": f"D|US|{i}", "port": 410 + i} for i in range(1, 9)]
        paths = explicit_paths(nodes)
        state = {"outage": False, "records": [], "speed": {}, "latencies": {}}
        for index, node in enumerate(nodes):
            identity = paths[node["name"]][1]
            state["records"].append(asdict(Observation(identity, "health", now, now, "success")))
            state["latencies"][identity] = (8 - index) / 10
            state["speed"][identity] = {"observed_at": now, "payload_bytes": 4_000_000 if index < 6 else 100,
                                        "duration": 1.0, "valid": True}
        state["speed"][paths[nodes[-1]["name"]][1]].update(payload_bytes=100_000, target=1)
        state["speed"][paths[nodes[-2]["name"]][1]].update(payload_bytes=100_000, band=7)
        bundle = rule_bundle()
        bundle["rules"].insert(-1, f"DOMAIN,downloads.test,{publisher.DOWNLOAD_GROUP}")
        raw, wire = guarded_pair(bundle, nodes, state, "home.test",
                                            "https://geo.home.test", now)["openclash"]
        config = publisher.guarded_at(raw, wire, now)
        self.assertEqual(group(config, publisher.TELEGRAM_GROUP)["proxies"],
                         [f"{publisher.TELEGRAM_GROUP} · D", publisher.DEFAULT])
        self.assertEqual(group(config, f"{publisher.TELEGRAM_GROUP} · D")["proxies"],
                         [node["name"] for node in nodes[:6]])
        self.assertEqual(group(config, publisher.DOWNLOAD_GROUP)["proxies"],
                         [f"{publisher.DOWNLOAD_GROUP} · 目标0",
                          f"{publisher.DOWNLOAD_GROUP} · 目标1", publisher.DEFAULT])
        main = group(config, f"{publisher.DOWNLOAD_GROUP} · 目标0")
        self.assertEqual(group(config, main["proxies"][0])["proxies"], [node["name"] for node in nodes[:6]])
        self.assertEqual(group(config, main["proxies"][1])["proxies"], [nodes[-2]["name"]])
        backup = group(config, f"{publisher.DOWNLOAD_GROUP} · 目标1")
        self.assertEqual(group(config, backup["proxies"][0])["proxies"], [nodes[-1]["name"]])

    def test_observed_region_and_source_carrier_replace_all_refs_without_changing_path(self):
        now = 6 * HOUR
        nodes = [NODE, OTHER | {"dialer-proxy": NODE["name"]}]
        identities = {name: path[1] for name, path in explicit_paths(nodes).items()}
        records = [Observation(i, "health", now, now, "success") for i in identities.values()]
        records += [Observation(identities[NODE["name"]], "exit", now, now, "success", "SG", "8.8.8.8"),
                    Observation(identities[NODE["name"]], "openai", now, now, "success", "US"),
                    Observation(identities[NODE["name"]], "claude", now, now, "success")]
        state = {"records": [asdict(item) for item in records], "outage": False, "round": now,
                 "speed": {}, "latencies": {identities[NODE["name"]]: 0.1}}
        raw, wire = guarded_pair(rule_bundle(), nodes, state, "home.test",
                                            "https://geo.home.test", now,
                                            operators={NODE["name"]: "移动联通"})["openclash"]
        config = publisher.guarded_at(raw, wire, now)
        parent, child = config["proxies"]
        self.assertEqual(parent["name"], "D|SG|移动联通|1")
        self.assertEqual(child["name"], "L|ZZ|1")
        self.assertEqual(child["dialer-proxy"], parent["name"])
        self.assertEqual(set(identities.values()), {path[1] for path in explicit_paths(config["proxies"]).values()})
        self.assertEqual(group(config, f"{publisher.DEFAULT} · D")["proxies"], [parent["name"]])
        self.assertEqual(group(config, f"{publisher.DEFAULT} · L")["proxies"], [child["name"]])
        self.assertEqual(group(config, "🤖 ChatGPT")["proxies"], ["REJECT"])
        self.assertEqual(group(config, "🤖 Claude · D")["proxies"], [parent["name"]])
        self.assertEqual(yaml.safe_load(js_render(raw, now, publisher.guarded_script(
            {raw["x-home-snapshot"]: wire}))), config)

    def test_guarded_native_template_does_not_export_unrendered_or_expired_nodes(self):
        direct = publisher.DIRECT_GROUP
        strict = min(publisher.AI)
        child = OTHER | {"dialer-proxy": NODE["name"]}
        profile = {
            "mode": "rule", "proxies": [NODE, child],
            "proxy-groups": [
                {"name": direct, "type": "select", "proxies": ["DIRECT"]},
                {"name": "manual", "type": "select", "proxies": [child["name"], NODE["name"]]},
                {"name": strict, "type": "select", "proxies": [child["name"]]},
            ],
            "rules": [f"DOMAIN,home.test,{direct}", f"DOMAIN,ai.test,{strict}", "MATCH,manual"],
        }
        raw, wire = publisher.guarded_template(profile, {NODE["name"]: 300, child["name"]: 400},
                                               {strict: {child["name"]: 250}})
        self.assertEqual(raw["proxies"], [])
        self.assertEqual(group(raw, strict)["proxies"], ["REJECT"])
        self.assertNotIn("fixture", publisher.dump_profile(raw))
        with self.assertRaisesRegex(ValueError, "marker does not match"):
            publisher.guarded_script({raw["x-home-snapshot"]: [[], [], {}, {}]})
        script = publisher.guarded_script({raw["x-home-snapshot"]: wire})

        for now, active, ai in (
            (249, [NODE, child], [child["name"]]),
            (250, [NODE, child], ["REJECT"]),
            (300, [], ["REJECT"]),
        ):
            with self.subTest(now=now):
                code = """
const fs = require("fs"), vm = require("vm");
const [script, input] = JSON.parse(fs.readFileSync(0, "utf8"));
const s = {Date:{now:() => Number(process.argv[1])}};
vm.runInNewContext(script, s);
process.stdout.write(s.subMod(input, "clash"));
"""
                rendered = yaml.safe_load(subprocess.check_output(
                    ["node", "-e", code, str(now)], text=True,
                    input=json.dumps([script, publisher.dump_profile(raw)]),
                ))
                self.assertEqual(rendered["proxies"], active)
                self.assertEqual(group(rendered, strict)["proxies"], ai)
                self.assertEqual(group(rendered, direct)["proxies"], ["DIRECT"])
                self.assertEqual(group(rendered, "manual")["proxies"],
                                 [child["name"], NODE["name"]] if active else ["REJECT"])
                self.assertNotIn("x-home-snapshot", rendered)
                self.assertEqual(rendered["rules"], profile["rules"])

        group(profile, strict)["proxies"] = ["manual"]
        with self.assertRaisesRegex(ValueError, "Strict groups"):
            publisher.guarded_template(profile, {NODE["name"]: 300, child["name"]: 400}, {})

    def test_original_fields_use_configured_proxy_and_refresh_on_native_pull(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            db = home / "fixture.db"
            url = "https://source.example.test/profile"
            link = "vless://fixture@proxy.example.test"
            headers = '[{"key":"X-Example","value":"test"}]'
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute("""CREATE TABLE airports (
                    name, url, user_agent, request_headers, download_with_proxy,
                    proxy_link, skip_tls_verify, last_run_time)""")
                conn.execute("INSERT INTO airports VALUES (?, ?, ?, ?, 1, ?, 0, ?)",
                             ("source-a", url, "clash.meta", headers, link, "first"))
            fixture = b"proxies: [{name: example, udp: true}]"
            members = {"example": {"source": "source-a", "id": 1, "link": "fixture", "content_hash": "test"}}
            with (
                patch.multiple(publisher, DB=db, HOME=home),
                patch.object(publisher, "source_tunnel", side_effect=lambda _: nullcontext(10000)) as tunnel,
                patch.object(publisher, "download_source", return_value=fixture) as download,
            ):
                self.assertEqual(publisher.original_proxies(members)["example"]["udp"], True)
                tunnel.assert_called_once_with(link)
                download.assert_called_once_with(url, "clash.meta", headers, 10000)
                publisher.original_proxies(members)
                self.assertEqual(download.call_count, 1)
                cache = home / "source-fields-source-a.json"
                prior_cache = cache.read_bytes()
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE airports SET last_run_time='second'")
                download.side_effect = OSError("private failure")
                with self.assertLogs(level="WARNING") as log:
                    self.assertTrue(publisher.original_proxies(members)["example"]["udp"])
                self.assertIn("verified unchanged cached fields: source-a", log.output[0])
                self.assertNotIn("private failure", log.output[0])
                self.assertEqual(download.call_count, 2)
                self.assertEqual(cache.read_bytes(), prior_cache)
                changed = {"example": members["example"] | {"content_hash": "new"}}
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(changed)
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE airports SET user_agent='changed'")
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(members)
                self.assertEqual(download.call_count, 4)
                legacy = {"revision": publisher.hashlib.sha256(
                    json.dumps(sorted(publisher.native_inventory(members)), ensure_ascii=False).encode()
                ).hexdigest(), "proxies": {"example": {"name": "example", "udp": True}}}
                cache.write_text(json.dumps(legacy))
                with self.assertLogs(level="WARNING"):
                    self.assertTrue(publisher.original_proxies(members)["example"]["udp"])
                self.assertEqual(json.loads(cache.read_text()), legacy)
                download.side_effect = ValueError("invalid source response")
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(members)
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE airports SET proxy_link=''")
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(members)
                self.assertEqual(download.call_count, 6)

    def test_source_request_keeps_native_headers_and_never_follows_redirect(self):
        with patch.object(source_fetch.http.client, "HTTPSConnection") as https:
            connection = https.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 302
            with self.assertRaisesRegex(ValueError, "Unexpected source status"):
                source_fetch.download_source(
                    "https://source.example.test/path?q=fixture", " native ",
                    '[{"key":"X-Foo","value":"one"},{"key":"X-Foo","value":"two"},'
                    '{"key":"user-agent","value":"must-not-win"}]', 10000,
                )
            https.assert_called_once_with("127.0.0.1", 10000, timeout=20)
            connection.set_tunnel.assert_called_once_with("source.example.test", 443)
            connection.putrequest.assert_called_once_with("GET", "/path?q=fixture", skip_host=True)
            self.assertEqual([tuple(c.args) for c in connection.putheader.call_args_list], [
                ("Host", "source.example.test"), ("User-Agent", "native"),
                ("X-Foo", "one"), ("X-Foo", "two"),
            ])
            response.read.assert_not_called()
            connection.close.assert_called_once_with()

    def test_missing_source_cannot_replace_live_pair(self):
        with TemporaryDirectory() as temporary:
            database = Path(temporary) / "fixture.db"
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.executescript("""
                    CREATE TABLE nodes (id, link, link_name, link_country, delay_status, latency_check_at, landing_ip,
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

    def test_three_variants_keep_desktop_tun_off_other_targets(self):
        common = candidate()
        dns = {"openclash": {}, "flclash": {}, "flclash-phone": {}}
        variants = publisher.derive_profiles(common, dns, 1500)
        self.assertEqual(variants, {
            "openclash": common, "flclash": {**common, "tun": {"mtu": 1500}}, "flclash-phone": common,
        })
        for bad in (True, "1500", 1279, 9001):
            with self.subTest(mtu=bad), self.assertRaisesRegex(ValueError, "PC TUN MTU"):
                publisher.derive_profiles(common, dns, bad)
        del dns["flclash-phone"]
        with self.assertRaisesRegex(ValueError, "separate phone"):
            publisher.derive_profiles(common, dns, 1500)

    def test_phone_admission_preserves_both_native_bindings_and_rejects_aliases(self):
        original = {kind: {"url": f"/{kind}", "subscription_id": i, "share_id": i + 10}
                    for i, kind in enumerate(publisher.ROOTS, 1)}
        phone = {"url": "/phone", "subscription_id": 3, "share_id": 13}
        shares = {**original, publisher.PHONE: phone}
        self.assertTrue(publisher.phone_admission(original, shares))
        self.assertFalse(publisher.phone_admission(shares, shares))
        for field in phone:
            with self.subTest(field=field):
                bad = {**shares, publisher.PHONE: {**phone, field: shares["flclash"][field]}}
                self.assertFalse(publisher.phone_admission(original, bad))
        self.assertFalse(publisher.phone_admission(original, {**shares, "flclash": phone}))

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

    def test_drift_during_recovery_readback_keeps_journal(self):
        for drift in ("template", "share"):
            with self.subTest(drift=drift):
                self.interrupt_release()
                original = self.shares
                path = publisher.template_path("openclash.yaml")

                def drift_during_readback(origin, share, expected, drift=drift, path=path, original=original):
                    raw = self.readback(origin, share, expected)
                    if share == "/flclash":
                        if drift == "template":
                            path.write_text("mode: global\n")
                        else:
                            self.shares = deepcopy(original)
                            self.shares["openclash"]["share_id"] += 1
                    return raw

                with self.assertRaisesRegex(RuntimeError, "Native subscriptions changed during rollback"):
                    self.restore(readback=drift_during_readback, settled=self.pending_digest())
                self.assertTrue(self.journal.is_file())
                if drift == "template":
                    self.assertEqual(path.read_text(), "mode: global\n")
                    path.write_text(publisher.dump_profile(self.before["openclash"]))
                self.shares = original
                self.restore()
                self.assertFalse(self.journal.exists())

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

    def test_capture_native_ids_without_replacing_the_legacy_registry(self):
        registry = self.home / "shares.json"
        registry.write_text(json.dumps({kind: share["url"] for kind, share in self.shares.items()}))
        before = registry.read_bytes()
        script = (HERE / "home-managed.js").read_text()
        with patch.multiple(publisher, managed_script=lambda key: (1, script), enabled_airports=lambda: [1, 2],
                            read_subscription=lambda name, *args: self.shares[name], native_readback=self.readback):
            publisher.register_guarded_bindings("https://fixture.test", "key")
        self.assertEqual(self.reads, list(self.targets))
        self.assertEqual(registry.read_bytes(), before)
        self.assertEqual(json.loads((self.home / "guarded-bindings.json").read_bytes()), self.shares)

    def test_binding_capture_rejects_unrecognized_native_script(self):
        with (patch.object(publisher, "managed_script", return_value=(1, "unknown")),
              self.assertRaisesRegex(RuntimeError, "not a known legacy renderer")):
            publisher.register_guarded_bindings("https://fixture.test", "key")
        self.assertFalse((self.home / "guarded-bindings.json").exists())

    def test_recovery_after_inventory_change_rebuilds_without_replaying_old_candidate(self):
        members = {"sample": {"id": 42, "link": "fixture", "content_hash": "fresh"}}
        fresh_input = publisher.snapshot_stamp(sorted(publisher.native_inventory(members)))
        state = {"records": [], "speed": {}, "latencies": {}, "outage": False}
        guarded = guarded_pair(rule_bundle(), [NODE, OTHER], state,
                                         "home.test", "https://geo.home.test", 1000)
        clock = 2 * STABILITY_GAP + 3
        sources = {name: {"input": name} for name in publisher.SOURCES}
        probes = {"health": ["https://health.fixture.test/check"]}
        fresh = {"batch": "rules", "round": clock, "inventory": fresh_input, "registry": {}, "entry_ipv4_policy": 1,
                 "source_revision": "receipt", "sources": sources, "verified_sources": {},
                 "degraded_sources": [], "source_fields": {},
                 "templates": {kind: raw for kind, (raw, _) in guarded.items()},
                 "snapshots": {raw["x-home-snapshot"]: wire for raw, wire in guarded.values()}}
        fresh["stability"] = {
            "version": 1, "input": publisher.stability_binding({}, sources, probes), "paths": {},
            "rounds": [{"round": stamp, "finished": stamp, "records": [], "outage": False,
                        "health_urls": probes["health"], "health_controls": probes["health"]}
                       for stamp in (1, STABILITY_GAP + 2, clock)],
            "snapshots": publisher.snapshot_stamp(fresh["snapshots"]),
        }
        old = deepcopy(fresh)
        old["inventory"] = "outdated"
        old["templates"]["openclash"]["dns"]["fake-ip-filter"].append("+.old.test")
        script_before = "fixture legacy script"
        pending = {"version": 4, "candidate": old, "shares": self.shares, "in_flight": "openclash",
                   "script_before": publisher.digest_text(script_before),
                   "before": {kind: publisher.digest_text(publisher.template_path(name).read_text())
                              for kind, name in self.targets.items()}}
        self.journal.write_text(json.dumps(pending))
        self.write("key", "openclash.yaml", publisher.dump_profile(old["templates"]["openclash"]), exists=True)
        self.writes.clear()
        script = script_before

        def update(key, endpoint, body):
            nonlocal script
            self.assertEqual(endpoint, "script/update")
            script = body["content"]

        locked = 2
        attempts = []
        database = self.home / "lock-fixture.db"
        database.touch()

        def inputs(job, phase):
            def read(db):
                nonlocal locked
                attempts.append(phase)
                if phase == "confirm-sources" and locked:
                    locked -= 1
                    failure = sqlite3.OperationalError("fixture secret")
                    failure.sqlite_errorcode = sqlite3.SQLITE_BUSY
                    failure.sqlite_errorname = "SQLITE_BUSY"
                    raise failure
                return members, None, sources, [], "receipt"
            return publisher.read_native(phase, read)

        with patch.multiple(publisher, SPOOL=self.stage.parent, DB=database, enabled_airports=lambda: [1, 2],
                            read_subscription=lambda name, target, *a, **kw: self.shares[name],
                            managed_script=lambda key: (1, script), api=update, template=self.write,
                            guarded_readback=lambda *args: b"fixture", rule_snapshot=lambda staging: ({}, "rules"),
                            guarded_inputs=inputs, epoch_ms=lambda: clock), patch.object(
                                publisher, "build_preview", return_value=fresh) as build:
            opts = SimpleNamespace(verify_origin="https://fixture.test", native_unlock_job="job", probes=probes)
            with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
                publisher.run_guarded(opts, "key", recover=True, refresh=True)
            build.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "inventory changed"):
                publisher.run_guarded(opts, "key", recover=True, settled_digest=self.pending_digest())
            self.assertEqual(self.writes, [])
            with (self.assertLogs("publisher", level="INFO") as events,
                  self.assertRaisesRegex(RuntimeError, "stopped at confirm-sources")):
                publisher.run_guarded(opts, "key", recover=True, settled_digest=self.pending_digest(), refresh=True)
            build.assert_called_once_with(opts)
            self.assertIn("code=5 type=SQLITE_BUSY result=stopped", events.output[-1])
            self.assertNotIn("fixture secret", "\n".join(events.output))
            self.assertEqual(attempts.count("confirm-sources"), 2)
            self.assertEqual(json.loads(self.journal.read_bytes())["candidate"]["round"], clock)
            self.assertNotIn("in_flight", json.loads(self.journal.read_bytes()))
            self.assertFalse((self.home / "guarded-release.json").exists())
            locked = 1
            attempts.clear()
            with self.assertLogs("publisher", level="INFO") as events:
                publisher.run_guarded(opts, "key", recover=True)
            self.assertEqual(attempts.count("confirm-sources"), 2)
            self.assertIn("result=recovered", events.output[-1])
        self.assertEqual(self.writes, list(self.targets.values()))
        self.assertEqual(script, publisher.guarded_script(fresh["snapshots"]))
        self.assertEqual(json.loads((self.home / "guarded-release.json").read_bytes())["round"], clock)
        self.assertFalse(self.journal.exists())


if __name__ == "__main__":
    unittest.main()
