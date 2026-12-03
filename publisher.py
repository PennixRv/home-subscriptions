import argparse
import fcntl
import hashlib
import http.client
import json
import logging
import os
import re
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager, nullcontext
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta, timezone
from functools import partial
from ipaddress import ip_network
from math import isfinite
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time_ns
from unicodedata import normalize
from urllib.parse import urlencode, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
    urlopen,
)

import yaml

from node_probe import (
    ENTRY_IPV4_HOURS,
    collect_round,
    explicit_paths,
    speed_evidence,
    validate_settings,
    verified_ipv4_proxies,
)
from qualification import HOUR, Observation, exit_region, qualified_deadlines
from source_fetch import download_source, source_tunnel
from state import sync_directory, write_state
from validation import GEO, check_core

API = "http://sublinkpro:8000"
DB = Path("/app-data/db/sublink.db")
RULES = Path("/rule-state")
HOME = Path("/publisher-state")
SPOOL = Path("/validation")
PREFIX = ""
ROOTS = ("openclash", "flclash")
PHONE = "flclash-phone"
DOWNLOAD_PROFILES = (*ROOTS, PHONE)
DOWNLOAD_ADMISSION = "guarded-download.json"
DOWNLOAD_FENCE = ".guarded-download.lock"
DOWNLOAD_DYNAMIC = ("proxies", "proxy-groups")
DOWNLOAD_MAX_BODY = 16 * 1024 * 1024
DOWNLOAD_MAX_ADMISSION = 2 * 1024 * 1024
PHONE_DRAFT = {"mode": "rule", "proxies": [], "proxy-groups": [], "rules": ["MATCH,REJECT"]}
ROOT_DNS = {kind: {} for kind in ROOTS}
PC_TUN_MTU = None
SOURCES = ("source-a", "source-b")
INVENTORY_CIDR = ""
UPDATE_HOURS = 6
GUARDED_PROTOCOL = "__managed_snapshot_only__"
# Known original home-network renderer, before the Telegram placeholder was added.
ORIGINAL_SCRIPT_DIGEST = "aedc1dbc77b7c1f37cfb1eb5a934b158f31c0860abeab780cc4f89a4773f5cd5"
DEFAULT = "🛡️ 默认代理"
BASE = "家庭基础"
PREFERRED = "家庭优选"
MANUAL = "手动选择"
DIRECT_GROUP = "🎯 全球直连"
TELEGRAM_GROUP = "💬 Telegram"
DOWNLOAD_GROUP = "📥 代理下载"
AI = {"🤖 ChatGPT", "🤖 Claude", "🤖 Gemini"}
AI_SERVICE = {"🤖 ChatGPT": "openai", "🤖 Claude": "claude", "🤖 Gemini": "gemini"}
FIXED_EXIT_GROUPS = {"💳 支付", "🎬 媒体"}
UNMANAGED_FILTERS = ["ip_blacklist", "delay_time", "min_speed", "country_whitelist", "country_blacklist", "node_name_rule", "node_name_preprocess", "node_name_whitelist", "node_name_blacklist", "tag_whitelist", "tag_blacklist", "protocol_whitelist", "protocol_blacklist", "deduplication_rule", "max_fraud_score", "only_residential", "only_native", "residential_type", "ip_type", "quality_status", "unlock_provider", "unlock_status", "unlock_keyword", "unlock_rules"]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


MANAGEMENT_HTTP = build_opener(ProxyHandler({}), NoRedirect())
LOGGER = logging.getLogger(__name__)
SOURCE_SETTINGS = (
    'url, user_agent, request_headers, download_with_proxy, proxy_link, skip_tls_verify, '
    '"group", node_name_whitelist, node_name_blacklist, protocol_whitelist, protocol_blacklist, '
    'node_name_preprocess, deduplication_rule, node_name_uniquify, node_name_prefix, '
    'node_name_intra_uniquify, auto_fill_country, backfill_existing_country'
)
SOURCE_COMPLETE = re.compile(r"订阅更新完成 \(新增: \d+, 更新: \d+, 已存在或跳过: \d+, 删除: \d+\)")
SOURCE_INCOMPLETE = "。本次获取或转换不完整，已保留未匹配的旧节点)"
NATIVE_MAX_AGE = timedelta(hours=7)


def load_configuration(path):
    global API, PREFIX, ROOT_DNS, PC_TUN_MTU, SOURCES, INVENTORY_CIDR
    config = json.loads(path.read_bytes())
    fields = {"api", "verify_origin", "geo_origin", "domain", "prefix", "sources",
              "inventory_cidr", "dns_overrides"}
    if not isinstance(config, dict) or set(config) - {"probes", "pc_tun_mtu", "native_unlock_job",
                                                       "guard_downloads"} != fields:
        raise ValueError("Invalid publisher configuration keys")

    for key in ("api", "verify_origin", "geo_origin"):
        url = urlsplit(config[key])
        if (url.scheme not in ({"http", "https"} if key == "api" else {"https"})
                or not url.hostname or url.username is not None or url.password is not None
                or url.query or url.fragment or (key != "geo_origin" and url.path not in {"", "/"})):
            raise ValueError(f"Invalid {key}")
        config[key] = config[key].rstrip("/")

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*-", config["prefix"]):
        raise ValueError("Invalid subscription prefix")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", config["domain"]):
        raise ValueError("Invalid home DNS suffix")
    names = config["sources"]
    if (not isinstance(names, dict) or set(names) != {"D", "L"}
            or any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name)
                   for name in names.values()) or names["D"] == names["L"]):
        raise ValueError("Invalid D/L source mapping")
    INVENTORY_CIDR = str(ip_network(config["inventory_cidr"]))
    if not config["inventory_cidr"] == INVENTORY_CIDR or ip_network(INVENTORY_CIDR).num_addresses != 1:
        raise ValueError("Inventory whitelist must identify one host")
    API = config["api"]
    PREFIX = config["prefix"]
    SOURCES = (names["D"], names["L"])
    ROOT_DNS = config["dns_overrides"]
    PC_TUN_MTU = config.get("pc_tun_mtu")
    derive_profiles({"dns": {"fake-ip-filter": ["+.lan", "+.local", f'+.{config["domain"]}']}},
                    ROOT_DNS, PC_TUN_MTU)
    job = config.get("native_unlock_job")
    if job is not None and (not isinstance(job, str) or not job.strip() or len(job) > 128):
        raise ValueError("Invalid native unlock job name")
    guard_downloads = config.get("guard_downloads", False)
    if type(guard_downloads) is not bool or (guard_downloads and (
            API != "http://sublinkpro:8000" or set(ROOT_DNS) != set(DOWNLOAD_PROFILES))):
        raise ValueError("Download admission requires the private Compose origin and all three shares")
    return argparse.Namespace(domain=config["domain"], geo_origin=config["geo_origin"], native_unlock_job=job,
                              verify_origin=config["verify_origin"], guard_downloads=guard_downloads,
                              probes=validate_settings(config["probes"]) if "probes" in config else None)


def request(url, key=None, form=None, body=None, update_hours=None, *, direct=False, limit=None):
    headers = {"X-API-Key": key} if key else {}
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    opener = MANAGEMENT_HTTP.open if key or direct else urlopen
    with opener(Request(url, data, headers), timeout=30) as response:
        if update_hours is not None and (
            response.headers.get("profile-update-interval") != str(update_hours)
            or "subscription-userinfo" not in response.headers
        ):
            raise ValueError("Unexpected native subscription response headers")
        payload = response.read() if limit is None else response.read(limit + 1)
        if limit is not None and len(payload) > limit:
            raise RuntimeError("Native subscription exceeds the approved download size")
        return payload


def api(key, endpoint, form=None, body=None):
    response = json.loads(request(f"{API}/api/v1/{endpoint}", key, form, body))
    if response["code"] != 200:
        raise RuntimeError(f"SublinkPro rejected {endpoint}: {response['code']}")
    return response.get("data")


def read_native(phase, read):
    """Retry only a fenced read transaction, never the native write around it."""
    for attempt in range(2):
        try:
            with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=4.9)) as db:
                db.row_factory = sqlite3.Row
                db.execute("BEGIN")
                result = read(db)
        except sqlite3.Error as error:
            code = getattr(error, "sqlite_errorcode", None)
            symbol = getattr(error, "sqlite_errorname", "")
            retry = (attempt == 0 and type(code) is int
                     and (code & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED))
            LOGGER.warning("Native SQLite read phase=%s code=%s type=%s result=%s", phase,
                           code if type(code) is int else "unknown",
                           symbol if isinstance(symbol, str)
                           and re.fullmatch(r"SQLITE_[A-Z0-9_]+", symbol) else "unknown",
                           "retry" if retry else "stopped")
            if not retry:
                raise RuntimeError(f"Native SQLite read stopped at {phase}") from None
            sleep(0.05)
        else:
            if attempt:
                LOGGER.warning("Native SQLite read phase=%s result=recovered", phase)
            return result


def inventory_rows(db, *, allow_empty_source=False):
    records = db.execute(
        """SELECT n.id, n.link, n.link_name, n.link_country, n.delay_status, n.latency_check_at,
                  n.speed, n.speed_status, n.speed_check_at,
                  n.unlock_summary, n.unlock_check_at, n.landing_ip, n.content_hash, a.name AS source
           FROM nodes n JOIN airports a ON n.source_id=a.id
           JOIN subcription_airports sa ON sa.airport_id=a.id
           JOIN subcriptions s ON s.id=sa.subcription_id
           WHERE a.name IN (?, ?) AND s.name=?
             AND s.deleted_at IS NULL ORDER BY n.id""",
        (*SOURCES, PREFIX + "inventory"),
    ).fetchall()
    result = {row["link_name"]: dict(row) for row in records}
    if len(result) != len(records):
        raise RuntimeError("Native inventory contains colliding original names")
    if not allow_empty_source and {row["source"] for row in records} != set(SOURCES):
        raise RuntimeError("Native inventory is missing nodes from an enabled source")
    return result


def snapshot(*, allow_empty_source=False):
    return read_native("inventory", partial(inventory_rows, allow_empty_source=allow_empty_source))


def native_inventory(members):
    return {(name, row["id"], row["link"], row["content_hash"]) for name, row in members.items()}


def original_proxies(members, *, degraded=None, retain=()):
    originals = {}
    for source in sorted({node["source"] for node in members.values()}):
        source_members = {name: node for name, node in members.items() if node["source"] == source}
        settings = read_native("source-settings", lambda db: db.execute(
            """SELECT url, user_agent, request_headers, download_with_proxy, proxy_link,
                      skip_tls_verify, last_run_time FROM airports WHERE name=?""",
            (source,),
        ).fetchone())
        if settings is None:
            raise RuntimeError(f"Cannot verify original proxy fields for {source}")
        settings = tuple(settings)
        nodes = sorted(native_inventory(source_members))

        def revision(value):
            return hashlib.sha256(json.dumps(value, ensure_ascii=False).encode()).hexdigest()

        cache_id = revision([settings, nodes])
        input_id = revision([settings[:-1], nodes])
        path = HOME / f"source-fields-{source}.json"
        cache = json.loads(path.read_bytes()) if path.exists() else {}
        cached = cache.get("proxies")
        matches = isinstance(cached, dict) and cached.keys() == source_members.keys()
        url, user_agent, custom_headers, via_proxy, proxy_link, skip_tls_verify, _ = settings
        if skip_tls_verify or (via_proxy and not proxy_link):
            raise RuntimeError(f"Cannot verify original proxy fields for {source}")
        if source in retain:
            if not matches or cache.get("input_revision") != input_id:
                raise NativeUnlockPending("Missing matching original fields for retained source")
            originals.update(cached)
            continue
        if not matches or cache.get("revision") != cache_id:
            try:
                with (source_tunnel(proxy_link) if via_proxy else nullcontext()) as port:
                    data = download_source(url, user_agent, custom_headers, port)
            except (OSError, http.client.HTTPException):
                # The old publisher attested the same complete native node identity, without source settings.
                legacy = (degraded is None and "input_revision" not in cache
                          and cache.get("revision") == revision(nodes))
                if matches and (cache.get("input_revision") == input_id or legacy):
                    LOGGER.warning("Original source unavailable; using verified unchanged cached fields: %s", source)
                    if degraded is not None:
                        degraded.append(source)
                    originals.update(cached)
                    continue
                raise RuntimeError(f"Cannot verify original proxy fields for {source}") from None
            except (RuntimeError, KeyError, TypeError, ValueError):
                raise RuntimeError(f"Cannot verify original proxy fields for {source}") from None
            try:
                proxies = yaml.safe_load(data)["proxies"]
                source_proxies = {
                    node["name"]: node for node in proxies if node["name"] in source_members
                }
            except (KeyError, TypeError, ValueError, yaml.YAMLError):
                raise RuntimeError(f"Cannot verify original proxy fields for {source}") from None
            if set(source_proxies) != set(source_members):
                raise RuntimeError(f"Original and native proxy inventories differ for {source}")
            cache = {"revision": cache_id, "input_revision": input_id, "proxies": source_proxies}
            write_state(path, cache)
        originals.update(cache["proxies"])
    return originals


def read_subscription(name, template_name, airports, script_id=None, private=False, guarded=False, *,
                      phase="binding"):
    def require(condition, field):
        if not condition:
            raise RuntimeError(f"Unexpected native {field} for {name}")

    def read(db):
        rows = db.execute(
            "SELECT * FROM subcriptions WHERE name=? AND deleted_at IS NULL", (name,)
        ).fetchall()
        if not rows:
            return None
        require(len(rows) == 1, "subscription identity")
        row = rows[0]
        params = (row["id"],)
        require(json.loads(row["config"]) == {"clash": f"./template/{template_name}"}, "template config")
        metadata = db.execute(
            """SELECT category, COALESCE(rule_source,''), use_proxy, COALESCE(proxy_link,''),
                      enable_include_all FROM templates WHERE name=?""", (template_name,)
        ).fetchall()
        require([tuple(item) for item in metadata] == [("clash", "", 0, "", 0)], "template metadata")
        require((row["ip_whitelist"] or "") == (INVENTORY_CIDR if private else ""), "access whitelist")
        require(row["refresh_usage_on_request"] == 1 and row["update_interval"] == UPDATE_HOURS,
                "refresh settings")
        for field in UNMANAGED_FILTERS:
            if guarded and field == "protocol_whitelist":
                require(row[field] == GUARDED_PROTOCOL, field)
            else:
                require(not row[field], field)
        sources = db.execute(
            """SELECT a.id, a.enabled FROM subcription_airports sa
               JOIN airports a ON a.id=sa.airport_id WHERE sa.subcription_id=?
               ORDER BY sa.sort, a.id""", params
        ).fetchall()
        require([tuple(source) for source in sources] == [(source, 1) for source in airports],
                "ordered sources")
        scripts = db.execute(
            "SELECT script_id FROM subcription_scripts WHERE subcription_id=? ORDER BY sort, script_id", params
        ).fetchall()
        require([item[0] for item in scripts] == ([] if script_id is None else [script_id]), "scripts")
        for table in ("subcription_nodes", "subcription_groups"):
            require(not db.execute(f"SELECT 1 FROM {table} WHERE subcription_id=?", params).fetchone(), table)
        require(not db.execute(
            "SELECT 1 FROM subscription_chain_rules WHERE subscription_id=? AND enabled=1", params
        ).fetchone(), "enabled chain rules")
        shares = db.execute(
            "SELECT id, token, expire_type, expire_at FROM subscription_shares WHERE subscription_id=? AND enabled=1",
            params,
        ).fetchall()
        require(len(shares) == 1 and shares[0]["token"] and shares[0]["expire_type"] == 0
                and shares[0]["expire_at"] is None, "enabled long-term share")
        return {"subscription_id": row["id"], "share_id": shares[0]["id"], "script_id": script_id,
                "url": f"/c/?{urlencode({'token': shares[0]['token'], 'client': 'mihomo'})}"}
    return read_native(phase, read)


def template(key, name, content, exists=False):
    if not exists:
        raise RuntimeError("Refusing to create a template during publication")
    api(key, "template/update", form={
        "filename": name, "oldname": name, "text": content,
        "category": "clash", "enableIncludeAll": "false",
    })


def managed_script(key):
    name = PREFIX + "managed"
    records = [row for row in api(key, "script/list") if row.get("name", row.get("Name")) == name]
    if len(records) != 1:
        raise RuntimeError("Existing native managed script is missing or ambiguous")
    row = records[0]
    return (row.get("id", row.get("ID")), row.get("content", row.get("Content")))


def ensure_script(key):
    source = Path(__file__).with_name("home-managed.js").read_text()
    script_id, content = managed_script(key)
    if content != source:
        raise RuntimeError("Existing native managed script is missing, ambiguous or differs")
    return script_id


def native_time(stamp):
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        time = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return time if time.tzinfo else time.replace(tzinfo=timezone(timedelta(hours=8)))


def age_window(stamp, now):
    time = native_time(stamp)
    if time is None:
        return None
    seconds = (now - time).total_seconds()
    if 0 <= seconds <= 43200:
        return int((time + timedelta(hours=12)).timestamp() * 1000)
    return None


def proxy_identity(entry):
    identity = {k: v for k, v in entry.items() if k not in {"name", "client-fingerprint"}}
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def managed_proxies(proxies, members, originals, registry, now=None):
    if len(proxies) != len(members) or {node["name"] for node in proxies} != set(members):
        raise RuntimeError("Native inventory differs from the two registered sources")
    now = now if now is not None else datetime.now(UTC)
    rename = {}
    preferred = {}
    telegram = []
    retained = []
    seen = {}
    previous_schema = registry.get("version", 1)
    for entry in proxies:
        old_name = entry["name"]
        node = members[old_name]
        source = ("D", "L")[SOURCES.index(node["source"])]
        original = originals[old_name]
        if any(key in entry and entry[key] != value for key, value in original.items()):
            raise RuntimeError(f"Native rendering disagrees with the original {source} proxy")
        enriched = original | entry
        digest = proxy_identity(enriched)
        numbered = registry[source]
        if digest not in numbered:
            region = (node["link_country"] or "").upper()
            region = region if re.fullmatch("[A-Z]{2}", region) else "ZZ"
            old_digest = proxy_identity(entry)
            if previous_schema == 1 and old_digest in numbered:
                numbered[digest] = numbered.pop(old_digest)
            else:
                next_id = 1 + max((int(name.rsplit("|", 1)[1]) for name in numbered.values()), default=0)
                numbered[digest] = f"{source}|{region}|{next_id}"
        name = numbered[digest]
        rename[old_name] = name
        renamed = enriched | {"name": name}
        if name in seen:
            if seen[name] != renamed:
                raise RuntimeError("Concurrent node variants share one numbering identity")
            continue
        seen[name] = renamed
        retained.append(renamed)
        expiry = age_window(node["latency_check_at"], now)
        if expiry is not None and node["delay_status"] == "success":
            preferred[name] = expiry
            speed_expiry = age_window(node["speed_check_at"], now)
            speed = node["speed"]
            if (node["speed_status"] == "success" and speed_expiry is not None
                    and speed is not None and isfinite(speed) and speed > 0):
                telegram.append((-speed, name, min(expiry, speed_expiry)))
    for node in retained:
        if node.get("dialer-proxy") in rename:
            node["dialer-proxy"] = rename[node["dialer-proxy"]]
    registry["version"] = 2
    return retained, preferred, [(name, until) for _, name, until in sorted(telegram)], rename


class NativeUnlockPending(RuntimeError):
    pass


def native_unlock_batch(db, job, now, after=None):
    """Read the upstream's completed scheduled task, not a wall-clock guess."""
    if not job:
        raise RuntimeError("Guarded publication requires native_unlock_job")
    row = db.execute(
        """SELECT id,status,started_at,completed_at,result FROM tasks
           WHERE type='speed_test' AND trigger='scheduled' AND name=?
           ORDER BY created_at DESC,id DESC LIMIT 1""", (job,),
    ).fetchone()
    if row is None or row[1] != "completed":
        raise NativeUnlockPending("Waiting for completed native unlock census")
    task, _, start, end, result = row
    start, end = native_time(start), native_time(end)
    try:
        summary = json.loads(result or "{}")
    except json.JSONDecodeError:
        summary = {}
    if (not start or not end or not now - NATIVE_MAX_AGE <= start <= end <= now
            or (after is not None and start < after)
            or not isinstance(summary, dict) or summary.get("unlockEnabled") is not True
            or not isinstance(summary.get("unlockProviders"), list)
            or not all(service in summary["unlockProviders"] for service in AI_SERVICE.values())):
        raise NativeUnlockPending("Waiting for a current full unlock census")
    return task, start, end


def guarded_inputs(job, phase, *, after=None):
    now = datetime.now(UTC)
    path = HOME / "guarded-release.json"
    previous = json.loads(path.read_bytes()).get("sources", {}) if path.is_file() else {}

    def read(db):
        members = inventory_rows(db, allow_empty_source=True)
        batch = native_unlock_batch(db, job, now, after)
        _, start, _ = batch
        local = start.astimezone(timezone(timedelta(hours=8)))
        cycle = local.replace(hour=local.hour // 6 * 6, minute=0, second=0, microsecond=0)
        global_settings = [tuple(row) for row in db.execute(
            """SELECT key,value FROM system_settings WHERE key IN (
                   'global_node_name_whitelist','global_node_name_blacklist',
                   'global_protocol_whitelist','global_protocol_blacklist',
                   'global_node_name_preprocess','cross_airport_dedup_enabled') ORDER BY key"""
        )]
        sources, degraded, attempts = {}, [], []
        for source in SOURCES:
            airports = db.execute(
                f"SELECT id, success_count, last_run_time, {SOURCE_SETTINGS} "
                "FROM airports WHERE name=? AND enabled=1", (source,)
            ).fetchall()
            if len(airports) != 1:
                raise RuntimeError("Expected exactly one enabled native source")
            airport, expected, stamp, *settings = airports[0]
            current = {name: row for name, row in members.items() if row["source"] == source}
            actual = {row[0] for row in db.execute("SELECT id FROM nodes WHERE source_id=?", (airport,))}
            if len(actual) != expected or actual != {row["id"] for row in current.values()}:
                raise NativeUnlockPending("Native source committed count and inventory disagree")

            latest = db.execute(
                """SELECT id,status,started_at,completed_at,message,trigger FROM tasks
                   WHERE type='sub_update' AND name=? ORDER BY created_at DESC,id DESC LIMIT 1""",
                (source,),
            ).fetchone()
            if latest is None or latest["status"] not in ("completed", "error", "failed", "cancelled"):
                raise NativeUnlockPending("Waiting for source update terminal evidence")
            message = latest["message"] if isinstance(latest["message"], str) else ""
            began, ended = native_time(latest["started_at"]), native_time(latest["completed_at"])
            if began is None or ended is None or not began <= ended <= start:
                raise NativeUnlockPending("Waiting for source update completed before the unlock census")
            complete = latest["status"] == "completed" and SOURCE_COMPLETE.fullmatch(message)
            incomplete = (latest["status"] == "completed" and message.endswith(SOURCE_INCOMPLETE)
                          and SOURCE_COMPLETE.fullmatch(message.removesuffix(SOURCE_INCOMPLETE) + ")"))
            failed = latest["status"] in ("error", "failed", "cancelled")
            # The scheduler records its own run time after either success or failure and resets it
            # on re-registration. Only the exact successful task can establish freshness.
            stamp_time = native_time(stamp)
            observed = (stamp_time is not None and began <= stamp_time <= start
                        and (latest["trigger"] == "scheduled" or stamp_time <= ended))
            fingerprint = snapshot_stamp([airport, settings, global_settings, sorted(native_inventory(current))])
            if complete and observed and max(cycle, now - NATIVE_MAX_AGE) <= ended:
                sources[source] = {"input": fingerprint, "at": ended.isoformat(), "task": latest["id"]}
            else:
                receipt = previous.get(source) or {}
                verified = native_time(receipt.get("at"))
                if (not (complete or incomplete or failed) or receipt.get("input") != fingerprint
                        or verified is None or not now - NATIVE_MAX_AGE <= verified <= ended
                        or (complete and latest["id"] != receipt.get("task"))
                        or (not complete and verified > began)):
                    raise NativeUnlockPending("Native source completeness is not verified")
                sources[source] = receipt
                degraded.append(source)
            attempts.append([source, fingerprint, stamp, tuple(latest)])
        # Include the latest attempts/commits, even if using previously verified input.
        revision = snapshot_stamp([attempts, sources, degraded, [str(item) for item in batch]])
        return members, (batch[0], start.replace(microsecond=0), batch[2]), sources, degraded, revision

    return read_native(phase, read)


def native_ai_observations(proxies, aliases, members, now, *, batch=None, exits=None):
    paths = explicit_paths(proxies)
    exits = exits or {}
    latest = {}
    for source, name in aliases.items():
        row = members[source]
        expiry = age_window(row["unlock_check_at"], now)
        if name not in paths or expiry is None:
            continue
        path, identity = paths[name]
        if batch is not None:
            stamp_time = native_time(row["unlock_check_at"])
            if not batch[1] <= stamp_time <= batch[2] or len(path) != 1:
                # The native job tests a node link, not a publisher-defined multi-hop path.
                continue
            observed = exits.get(identity)
            if observed and row["landing_ip"] and observed != row["landing_ip"]:
                continue
        stamp = expiry - 12 * HOUR
        try:
            payload = json.loads(row["unlock_summary"] or "{}")
        except json.JSONDecodeError:
            continue
        results = payload.get("providers") if isinstance(payload, dict) else None
        for result in results if isinstance(results, list) else ():
            if not isinstance(result, dict):
                continue
            provider = result.get("provider")
            if provider not in AI_SERVICE.values():
                continue
            region = result.get("region")
            region = region.strip().upper() if isinstance(region, str) else None
            status = "success" if result.get("status") == "available" else "failed"
            key = identity, provider
            item = Observation(identity, provider, stamp, stamp, status, region)
            prior = latest.get(key)
            if prior is None or stamp > prior.observed_at:
                latest[key] = item
            elif stamp == prior.observed_at and item != prior:
                latest[key] = Observation(identity, provider, stamp, stamp, "failed")
    return list(latest.values())


def groups(targets, proxies):
    names = [node["name"] for node in proxies]
    health = {"url": "https://www.gstatic.com/generate_204", "interval": 300, "lazy": False}
    options = [DEFAULT, MANUAL]
    result = [
        {"name": DEFAULT, "type": "fallback", "proxies": ["__HOME_PREFERRED_GROUP__", BASE], **health},
        {"name": PREFERRED, "type": "url-test", "proxies": ["__HOME_PREFERRED__"], **health},
        {"name": BASE, "type": "url-test", "proxies": names or ["REJECT"], **health},
        {"name": MANUAL, "type": "select", "proxies": names or ["REJECT"]},
    ]
    for name in sorted(targets - {DEFAULT, "DIRECT", "REJECT", "REJECT-DROP", "PASS"}):
        members = options
        if name in AI:
            members = ["REJECT"]
        elif name == DIRECT_GROUP:
            members = ["DIRECT"]
        elif name == TELEGRAM_GROUP:
            result.append({"name": name, "type": "fallback", "proxies": ["__HOME_TELEGRAM__", DEFAULT],
                           **health})
            continue
        result.append({"name": name, "type": "select", "proxies": members})
    return result


def candidate(bundle, proxies, preferred, telegram, domain, geo_origin):
    rules = bundle["rules"]
    targets = set()
    for rule in rules:
        fields = rule.split(",")
        targets.add(fields[-2] if fields[-1] in {"no-resolve", "src"} else fields[-1])
    if not (AI | {TELEGRAM_GROUP}) <= targets:
        raise ValueError("Missing protected subscription rule targets")
    return {
        "mode": "rule",
        "ipv6": False,
        "dns": {
            "enable": True, "enhanced-mode": "fake-ip",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "fake-ip-filter": ["+.lan", "+.local", f"+.{domain}"],
        },
        "profile": {"store-selected": True, "store-fake-ip": True},
        "geox-url": {kind: f"{geo_origin}/{filename}" for kind, filename in GEO.items()},
        "geodata-mode": False,
        "proxies": proxies,
        "proxy-groups": groups(targets, proxies),
        "rule-providers": bundle["rule-providers"],
        "rules": rules,
        "x-home-preferred": preferred,
        "x-home-telegram": ",".join(f"{name}|{until}" for name, until in telegram),
    }


def derive_profiles(common, dns_overrides, pc_tun_mtu=None):
    if not isinstance(dns_overrides, dict):
        raise TypeError("Expected OpenClash and FlClash target settings")
    roots = (*ROOTS, PHONE) if PHONE in dns_overrides else ROOTS
    if set(dns_overrides) != set(roots):
        raise ValueError("Expected OpenClash and FlClash target settings")
    if pc_tun_mtu is not None and (PHONE not in roots or type(pc_tun_mtu) is not int
                                  or not 1280 <= pc_tun_mtu <= 9000):
        raise ValueError("PC TUN MTU requires a separate phone target and an integer in 1280..9000")
    result = {}
    for kind in roots:
        profile = deepcopy(common)
        overrides = dns_overrides[kind]
        if not isinstance(overrides, dict) or set(overrides) - {"fake-ip-filter"}:
            raise ValueError(f"Unsupported DNS override for {kind}")
        if "fake-ip-filter" in overrides:
            exemptions = overrides["fake-ip-filter"]
            if (not isinstance(exemptions, list)
                    or not all(isinstance(item, str) and item for item in exemptions)
                    or not set(common["dns"]["fake-ip-filter"]) <= set(exemptions)):
                raise ValueError(f"Invalid or incomplete fake-IP exemptions for {kind}")
            profile["dns"]["fake-ip-filter"] = list(exemptions)
        if kind == "flclash" and pc_tun_mtu is not None:
            profile.setdefault("tun", {})["mtu"] = pc_tun_mtu
        result[kind] = profile
    return result


def rendered_profile(template, preferred, telegram=()):
    config = deepcopy(template)
    del config["x-home-preferred"]
    managed_telegram = "x-home-telegram" in config
    config.pop("x-home-telegram", None)
    for group in config["proxy-groups"]:
        if group["name"] == PREFERRED:
            group["proxies"] = preferred or ["REJECT"]
        elif group["name"] == DEFAULT:
            group["proxies"] = [PREFERRED, BASE] if preferred else [BASE]
        elif group["name"] == TELEGRAM_GROUP and managed_telegram:
            group["proxies"] = [*telegram, DEFAULT]
    return config


def snapshot_stamp(wire):
    return "h" + hashlib.sha256(json.dumps(
        wire, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False,
    ).encode("ascii")).hexdigest()


def guarded_template(profile, node_until, group_until):
    """Keep the unprocessed native YAML safe even when both scripts fail."""
    if any(key in profile for key in ("proxy-providers", "x-home-snapshot",
                                      "x-home-preferred", "x-home-telegram")):
        raise ValueError("Guarded profiles require explicit, resolved node and group lists")
    nodes = {node["name"] for node in profile["proxies"]}
    if len(nodes) != len(profile["proxies"]) or nodes != set(node_until):
        raise ValueError("Guarded profile requires one expiry per explicit node")
    groups_by_name = {group["name"]: group for group in profile["proxy-groups"]}
    if len(groups_by_name) != len(profile["proxy-groups"]) or nodes & set(groups_by_name):
        raise ValueError("Conflicting proxy and group names")
    if (nodes | set(groups_by_name)) & {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}:
        raise ValueError("Reserved proxy name")
    if any(name not in groups_by_name or set(expiries) - nodes or
           not set(expiries) <= set(groups_by_name[name]["proxies"])
           for name, expiries in group_until.items()):
        raise ValueError("Unexpected group eligibility entry")
    for name in AI & set(groups_by_name):
        root = groups_by_name[name]
        members = root["proxies"]
        expiry = group_until.get(name, {})
        auto_name = f"{name} 自动"
        if auto_name in groups_by_name:
            auto = groups_by_name[auto_name]
            leaves = members[1:]
            if (root["type"] != "select" or members[:1] != [auto_name] or not leaves
                    or auto["type"] != "fallback" or not auto["proxies"]
                    or len(set(auto["proxies"])) != len(auto["proxies"])
                    or not set(auto["proxies"]) <= set(leaves) or set(leaves) != set(expiry)
                    or group_until.get(auto_name) != {node: expiry[node] for node in auto["proxies"]}):
                raise ValueError("Strict automatic candidates must be a subset of manual eligibility")
        elif members != ["REJECT"] and (not members or set(members) != set(expiry)):
            raise ValueError("Strict groups require individual eligible node members")
    for group in groups_by_name.values():
        if not group["proxies"] or any(group.get(k) for k in ("use", "include-all", "include-all-proxies",
                                                             "include-all-providers")):
            raise ValueError("Guarded groups cannot use automatic membership")
    dependencies = {
        node["name"]: [node["dialer-proxy"]] if node.get("dialer-proxy") else []
        for node in profile["proxies"]
    }
    if any(set(members) - nodes for members in dependencies.values()):
        raise ValueError("Guarded dialers must reference explicit nodes")
    dependencies.update({name: group["proxies"] for name, group in groups_by_name.items()})
    settled = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
    while dependencies:
        ready = {name for name, members in dependencies.items() if set(members) <= settled}
        if not ready:
            raise ValueError("Guarded profile has unresolved proxy references")
        settled.update(ready)
        dependencies = {name: members for name, members in dependencies.items() if name not in ready}
    for expiry in (*node_until.values(), *(v for row in group_until.values() for v in row.values())):
        if type(expiry) is not int or not 0 < expiry < 2**53:
            raise ValueError("Invalid observed expiry")

    raw = {**profile, "proxies": [], "proxy-groups": [
        {"name": group["name"], "type": "select",
         "proxies": ["DIRECT"] if group["name"] == DIRECT_GROUP else ["REJECT"]}
        for group in profile["proxy-groups"]
    ]}
    wire = [profile["proxies"], profile["proxy-groups"], node_until, group_until]
    raw["x-home-snapshot"] = snapshot_stamp(wire)
    return raw, wire


def guarded_script(snapshots):
    """Only the native script stores proxy credentials, never its fallback YAML."""
    if any(stamp != snapshot_stamp(wire) for stamp, wire in snapshots.items()):
        raise ValueError("Native snapshot marker does not match the payload")
    script = "\n".join(Path(__file__).with_name(name).read_text()
                       for name in ("home-managed.js", "guarded-profile.js"))
    return script + "\nguardedSnapshots = " + json.dumps(
        snapshots, ensure_ascii=True, separators=(",", ":"), allow_nan=False,
    ) + ";\n"


OPERATORS = {"移动": "移动", "联通": "联通", "电信": "电信",
             "CMCC": "移动", "CUCC": "联通", "CTCC": "电信"}
OPERATOR_TOKEN = re.compile(r"(?:中国)?(?:移动|联通|电信)|(?<![A-Z0-9])(?:CMCC|CUCC|CTCC)(?![A-Z0-9])")
OPERATOR_MARK = re.compile(rf"三网(?:通用|通)?|(?:{OPERATOR_TOKEN.pattern})(?:[\s+&/、,·_-]*(?:{OPERATOR_TOKEN.pattern}))*")
OPERATOR_SUFFIX = ("推荐", "适用", "通用", "优选", "优化", "专线", "直连", "线路", "可用", "友好", "家宽")
OPERATOR_NEGATIVE = ("不支持", "不适用", "不推荐", "不适合", "不可用", "不走", "禁止", "排除", "非")


def operator_hint(original_name):
    """Interpret only unambiguous positive annotations in the original name."""
    text = normalize("NFKC", original_name).upper().translate(str.maketrans("國動聯電網", "国动联电网"))
    hints = set()
    for mark in OPERATOR_MARK.finditer(text):
        prefix, suffix = text[:mark.start()], text[mark.end():]
        before, after = prefix.rstrip(), suffix.lstrip()
        if before.endswith(OPERATOR_NEGATIVE) or after.startswith(OPERATOR_NEGATIVE):
            return ""
        # An unqualified substring in prose (e.g. “适配移动端”) is not an operator annotation.
        if re.match(r"[\u3400-\u9fff]", suffix) and not after.startswith(OPERATOR_SUFFIX):
            continue
        if (re.search(r"[\u3400-\u9fff]$", prefix) and not after.startswith(OPERATOR_SUFFIX)
                and not before.endswith(("适用", "适合", "推荐", "支持", "仅", "仅限"))):
            continue
        carriers = {"移动", "联通", "电信"} if mark[0].startswith("三网") else {
            OPERATORS[token.removeprefix("中国")] for token in OPERATOR_TOKEN.findall(mark[0])}
        hints.add("三网" if len(carriers) == 3 else "".join(c for c in ("移动", "联通", "电信") if c in carriers))
    return next(iter(hints)) if len(hints) == 1 else ""


def source_operators(aliases):
    by_name = {}
    for original, name in aliases.items():
        if hint := operator_hint(original):
            by_name.setdefault(name, set()).add(hint)
    return {name: next(iter(hints)) for name, hints in by_name.items() if len(hints) == 1}


REGION_TERMS = {
    "US": r"美国|美國|圣何塞|聖何塞|洛杉矶|洛杉磯|西雅图|西雅圖|纽约|紐約|United States|San Jose|Los Angeles|Seattle|New York|USA",
    "SG": r"新加坡|狮城|獅城|Singapore",
    "GB": r"英国|英國|伦敦|倫敦|United Kingdom|London|UK",
    "HK": r"香港|Hong Kong",
    "TW": r"台湾|台灣|臺灣|台北|臺北|Taiwan|Taipei",
    "JP": r"日本|东京|東京|大阪|Japan|Tokyo|Osaka",
    "KR": r"韩国|韓國|首尔|首爾|South Korea|Seoul",
    "DE": r"德国|德國|法兰克福|法蘭克福|Germany|Frankfurt",
    "FR": r"法国|法國|巴黎|France|Paris",
    "NL": r"荷兰|荷蘭|阿姆斯特丹|Netherlands|Amsterdam",
    "CA": r"加拿大|多伦多|多倫多|Canada|Toronto",
    "AU": r"澳大利亚|澳大利亞|澳洲|悉尼|Australia|Sydney",
    "MY": r"马来西亚|馬來西亞|Malaysia", "TH": r"泰国|泰國|Thailand",
    "VN": r"越南|Vietnam", "ID": r"印尼|印度尼西亚|印度尼西亞|Indonesia",
    "PH": r"菲律宾|菲律賓|Philippines", "IN": r"印度(?!尼)|India",
    "RU": r"俄罗斯|俄羅斯|Russia", "TR": r"土耳其|Turkey",
    "BR": r"巴西|Brazil", "MO": r"澳门|澳門|Macau|Macao", "CN": r"大陆|大陸|China",
}
REGION_PATTERN = {
    code: re.compile(rf"(?<![A-Za-z])(?:(?i:{terms})|{code})(?![A-Za-z])")
    for code, terms in REGION_TERMS.items()
}
REGION_FLAG = {''.join(chr(ord(letter) - ord('A') + 0x1F1E6) for letter in code): code
               for code in REGION_TERMS}


def source_regions(aliases):
    by_name = {}
    for original, name in aliases.items():
        text = normalize("NFKC", original)
        clues = {code for code, pattern in REGION_PATTERN.items() if pattern.search(text)}
        clues.update(REGION_FLAG[flag] for flag in re.findall(r"[\U0001f1e6-\U0001f1ff]{2}", text)
                     if flag in REGION_FLAG)
        by_name.setdefault(name, set()).update(clues)
    return {name: next(iter(clues)) for name, clues in by_name.items() if len(clues) == 1}


def display_labels(config, ordinary, deadlines, regions, operators):
    labels = {}
    for name in ordinary:
        match = re.fullmatch(r"([DL])\|(?:[A-Z]{2}\|)?([0-9]+)", name)
        if match:
            country, approximate = regions[name]
            region = country + ("*" if approximate else "") if country else "ZZ"
            hint = operators.get(name)
            labels[name] = "|".join(part for part in (match[1], region, hint, match[2]) if part)
    if len({labels.get(name, name) for name in ordinary}) != len(ordinary):
        raise ValueError("Exit labels collide with an existing stable number")
    for node in config["proxies"]:
        for key in ("name", "dialer-proxy"):
            if node.get(key) in labels:
                node[key] = labels[node[key]]
    for group in config["proxy-groups"]:
        group["proxies"] = [labels.get(member, member) for member in group["proxies"]]
    return ({labels.get(name, name): until for name, until in ordinary.items()},
            {group: {labels.get(name, name): until for name, until in members.items()}
             for group, members in deadlines.items()})


def ai_shortlist(members, identities, exits, latencies, history, incumbent, backup_latencies=None):
    """Prefer an incumbent that still has evidence, then distinct healthy exits."""
    left = set(members)
    ordered, ips, sources = [], set(), set()
    while left and len(ordered) < 5:
        def rank(name):
            identity = identities[name]
            seen = history[identity]
            if len(seen) > 1:
                failures = sum(state == "failed" for state in seen.values())
            else:
                failures = 0
            ip = exits.get(identity, {}).get("exit_ip")
            delay = latencies.get(identity)
            cohort = 0 if delay is not None else 1
            if delay is None:
                delay = (backup_latencies or {}).get(identity)
            return (bool(ordered) or identity != incumbent or failures > 0,
                    ip in ips, name.partition("|")[0] in sources,
                    failures, -sum(state == "success" for state in seen.values()),
                    cohort, int(delay * 10) if delay is not None else float("inf"), name)

        name = min(left, key=rank)
        ip = exits.get(identities[name], {}).get("exit_ip")
        if ip is not None and ip in ips:
            break
        if ip is not None:
            ips.add(ip)
        sources.add(name.partition("|")[0])
        ordered.append(name)
        left.remove(name)
    return ordered


def guarded_pair(bundle, proxies, observations, domain, geo_origin, now, *, incumbents=None, operators=None,
                 region_hints=None):
    ipv4 = observations["ipv4_verified"]
    proxies = verified_ipv4_proxies(proxies, ipv4, now)
    paths = explicit_paths(proxies)
    identities = {name: value[1] for name, value in paths.items()}
    records = [Observation(**item) for item in observations["records"]]
    current_round = observations.get("round")
    ordinary, fresh, businesses = qualified_deadlines(identities, records, now,
        census_outage=observations["outage"], current_round=current_round, region_hints=region_hints)
    ordinary = {name: min(expiry, ipv4[identities[name]] + ENTRY_IPV4_HOURS * HOUR)
                for name, expiry in ordinary.items()}
    ordinary = {name: expiry for name, expiry in ordinary.items()
                if all(hop["name"] in ordinary for hop in paths[name][0])}
    nodes = [node for node in proxies if node["name"] in ordinary]
    fresh_nodes = set(ordinary) & set(fresh)
    latency = observations.get("latencies", {})
    backup_latency = observations.get("backup_latencies", {})
    exit_round = {}
    for item in records:
        if item.metric == "exit" and item.round_started == current_round:
            previous = exit_round.get(item.identity)
            if previous is None or item.observed_at > previous.observed_at:
                exit_round[item.identity] = item
    exits = {identity: {"exit_ip": item.exit_ip} for identity, item in exit_round.items() if item.exit_ip}
    regions = {name: exit_region(exit_round.get(identities[name]), (region_hints or {}).get(name))
               for name in ordinary}
    history = {identity: {} for identity in identities.values()}
    for item in observations["records"]:
        if (item["metric"] == "health" and item["identity"] in history
                and item["result"] != "unknown" and now - item["observed_at"] < 24 * HOUR):
            history[item["identity"]][item["round_started"]] = item["result"]
    preferred = []
    used_ips = set()
    source_counts = Counter()
    remainder = []
    def latency_order(samples):
        eligible = sorted((name for name in fresh_nodes if identities[name] in samples),
                          key=lambda name: (samples[identities[name]], name))
        if not eligible:
            return []
        representatives = {}
        ceiling = samples[identities[eligible[0]]] + 0.15
        for name in eligible:
            country, _ = regions[name]
            if country and samples[identities[name]] <= ceiling:
                representatives.setdefault((name.partition("|")[0], country), name)
        return list(dict.fromkeys([*list(representatives.values())[:8], *eligible]))

    primary_order, backup_order = latency_order(latency), latency_order(backup_latency)
    reserved = min(4, len(backup_order))
    for order, limit in ((primary_order, 20 - reserved), (backup_order, 20), (primary_order, 20)):
        for name in order:
            if len(preferred) >= limit:
                break
            ip = exits.get(identities[name], {}).get("exit_ip")
            source = name.partition("|")[0]
            if name in preferred or (ip and ip in used_ips):
                continue
            if source_counts[source] >= 12:
                remainder.append(name)
                continue
            preferred.append(name)
            source_counts[source] += 1
            used_ips.add(ip)
    for name in dict.fromkeys(remainder):
        if len(preferred) >= 20:
            break
        ip = exits.get(identities[name], {}).get("exit_ip")
        if name not in preferred and (not ip or ip not in used_ips):
            preferred.append(name)
            used_ips.add(ip)
    speeds = observations["speed"]
    download = []
    for name in fresh_nodes:
        if evidence := speed_evidence(speeds.get(identities[name]), now):
            source, band, rate, observed = evidence
            download.append((source, band, name, min(fresh[name], observed + 48 * HOUR), rate))
    download.sort(key=lambda row: (row[0], -row[1], row[2]))
    primary = [row for row in download if row[0] == 0]
    backup = [row for row in download if row[0] != 0]
    # Samples from different targets are not directly comparable. Reserve a backup slot.
    selected_download = primary[:5 if backup else 6] + backup[:max(1, 6 - len(primary))]
    def telegram_order(samples):
        return sorted((row for row in download if row[4] >= 2 * 1024**2 and identities[row[2]] in samples),
                      key=lambda row: (sum(state == "failed" for state in history[identities[row[2]]].values()),
                                       samples[identities[row[2]]], row[2]))

    primary_telegram, backup_telegram = telegram_order(latency), telegram_order(backup_latency)
    telegram = primary_telegram[:5 if not backup_telegram else 4]
    telegram += backup_telegram[:5 - len(telegram)]
    config = rendered_profile(candidate(bundle, nodes, {}, (), domain, geo_origin), preferred)
    service_deadlines = {}
    health = next(group for group in config["proxy-groups"] if group["name"] == DEFAULT)
    test = {key: health[key] for key in ("url", "interval", "lazy")} | {"expected-status": 204}
    targets = observations.get("health_urls")
    if targets:
        test["url"] = targets[0]

    endpoint_evidence = observations.get("health_endpoints", {})
    controlled = set(observations.get("client_health_controls", ()))
    healthy_at = {url: set() for url in targets or () if url in controlled}
    for name in fresh_nodes:
        row = endpoint_evidence.get(identities[name], {})
        at = row.get("observed_at", 0)
        if current_round is None or not current_round <= at <= now < at + ENTRY_IPV4_HOURS * HOUR:
            continue
        for url, proven in healthy_at.items():
            if url in row.get("client_ready", ()):
                proven.add(name)

    def common_target(members):
        members = set(members)
        return next((url for url, proven in healthy_at.items() if members and members <= proven), None)

    family_target = common_target(ordinary)

    def health_check(members, target=None):
        if target is not None:
            return test | {"url": target}
        return test | {"url": targets[1]} if targets and any(
            identities[name] in backup_latency for name in members) else test

    auto_groups = []
    for group in config["proxy-groups"]:
        name = group["name"]
        if name in AI_SERVICE:
            members = {node: businesses[AI_SERVICE[name]][node]
                       for node in sorted(businesses[AI_SERVICE[name]],
                           key=lambda value: (value.split("|")[0], int(value.rsplit("|", 1)[-1])
                                              if value.rsplit("|", 1)[-1].isdigit() else 0, value))
                       if node in ordinary}
            service_deadlines[name] = members
            if members:
                auto_name = f"{name} 自动"
                auto = ai_shortlist(members, identities, exits, latency, history, (incumbents or {}).get(auto_name),
                                    backup_latency)
                ai_target = common_target(members)
                if ai_target:
                    auto.extend(node for node in members if node not in auto)
                auto_groups.append({"name": auto_name, "type": "fallback", "hidden": True,
                                    "proxies": auto, **health_check(auto, ai_target or common_target(auto)), "lazy": True})
                service_deadlines[auto_name] = {node: members[node] for node in auto}
                group["proxies"] = [auto_name, *members]
        elif name in {TELEGRAM_GROUP, DOWNLOAD_GROUP}:
            candidates = telegram if name == TELEGRAM_GROUP else selected_download
            service_deadlines[name] = {node: expiry for _, _, node, expiry, _ in candidates}
            group["type"] = "fallback"
            group.update(health_check(service_deadlines[name], family_target), lazy=True)
            group["proxies"] = [*service_deadlines[name], DEFAULT]
        elif name == PREFERRED:
            service_deadlines[name] = {node: fresh[node] for node in preferred}
            group.update(health_check(preferred, family_target), tolerance=50)
        elif name == BASE:
            base = [node["name"] for node in nodes if node["name"] not in preferred]
            group["proxies"] = base or ["REJECT"]
            group.update(health_check(base, family_target), tolerance=50, lazy=True)
        elif name == DEFAULT:
            group.update(health_check(ordinary, family_target))
        elif name in FIXED_EXIT_GROUPS:
            group["proxies"] = [DEFAULT, *ordinary]
    if targets and not family_target and ordinary:
        recovery_pools = {DEFAULT: list(dict.fromkeys([*preferred, *ordinary]))}
        recovery_pools.update({name: [*service_deadlines[name], DEFAULT]
                               for name in (TELEGRAM_GROUP, DOWNLOAD_GROUP) if service_deadlines.get(name)})
        for root in config["proxy-groups"]:
            name = root["name"]
            if name not in recovery_pools:
                continue
            original, recovery, primary_scan = (f"{name} · {label}" for label in ("常规", "备用复查", "主站复查"))
            pool = recovery_pools[name]
            auto_groups.extend([
                {**root, "name": original, "hidden": True},
                {**root, "name": recovery, "hidden": True, "url": targets[1], "proxies": [original, *pool]},
                {**root, "name": primary_scan, "hidden": True, "url": targets[0], "proxies": pool},
            ])
            # If primary health has no answer, the first branch can still
            # deliver via backup. Preserve original names for stored picks.
            root.update(url=targets[0], proxies=[recovery, primary_scan, *root["proxies"]])
            if name in service_deadlines:
                for branch in (original, recovery, primary_scan):
                    service_deadlines[branch] = service_deadlines[name]
    config["proxy-groups"].extend(auto_groups)
    if "round" in observations:
        ordinary, service_deadlines = display_labels(config, ordinary, service_deadlines, regions, operators or {})
    profiles = derive_profiles(config, ROOT_DNS, PC_TUN_MTU)
    if PHONE in profiles:
        for group in profiles[PHONE]["proxy-groups"]:
            if "interval" in group:
                group["interval"] = 600
    return {
        kind: guarded_template(profile, ordinary, service_deadlines)
        for kind, profile in profiles.items()
    }


def epoch_ms():
    return time_ns() // 1_000_000


def guarded_at(raw, wire, stamp):
    """Independent native readback oracle for one point in the request window."""
    proxies, groups, node_until, group_until = wire
    active = {node["name"] for node in proxies if node_until[node["name"]] > stamp}
    while True:
        new = active - {node["name"] for node in proxies
                        if node.get("dialer-proxy") and node["dialer-proxy"] not in active}
        if new == active:
            break
        active = new
    result = []
    for group in groups:
        expiry = group_until.get(group["name"], {})
        names = [name for name in group["proxies"] if (name not in node_until or name in active)
                 and (name not in expiry or expiry[name] > stamp)]
        result.append({**group, "proxies": names or ["REJECT"]})
    while True:
        rejected = {group["name"] for group in result if group["proxies"] == ["REJECT"]}
        changed = False
        for group in result:
            names = [name for name in group["proxies"] if name not in rejected] or ["REJECT"]
            changed |= names != group["proxies"]
            group["proxies"] = names
        if not changed:
            break
    return {**{key: value for key, value in raw.items() if key != "x-home-snapshot"},
            "proxies": [node for node in proxies if node["name"] in active], "proxy-groups": result}


class UniqueGuardedKeys(yaml.CSafeLoader):
    def construct_mapping(self, node, deep=False):
        if len(node.value) != len({self.construct_object(k, deep=deep) for k, _ in node.value}):
            raise ValueError("Duplicate YAML key")
        return super().construct_mapping(node, deep)


def parse_guarded_payload(payload):
    if not payload or len(payload) > DOWNLOAD_MAX_BODY:
        raise ValueError("Invalid guarded body size")
    # Native output contains no aliases. Reject them before any canonical expansion.
    if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(payload, Loader=yaml.CSafeLoader)):
        raise ValueError("Unexpected YAML alias")
    return yaml.load(payload, Loader=UniqueGuardedKeys)


def guarded_readback(origin, share, raw, wire, *, direct=False):
    started = epoch_ms()
    bounded = {"direct": True, "limit": DOWNLOAD_MAX_BODY} if direct else {}
    payload = request(origin + share, update_hours=UPDATE_HOURS, **bounded)
    finished = epoch_ms()
    deadlines = set(wire[2].values()) | {value for entries in wire[3].values() for value in entries.values()}
    stamps = {started, *(deadline for deadline in deadlines if started < deadline <= finished)}
    document = parse_guarded_payload(payload) if direct else yaml.safe_load(payload)
    normalize_content = snapshot_stamp if direct else lambda config: config
    observed = normalize_content(document)
    if finished < started or not any(observed == normalize_content(guarded_at(raw, wire, stamp)) for stamp in stamps):
        raise RuntimeError("Native guarded subscription differs from verified observations")
    return payload


def download_admission(candidate, shares):
    """Seal only the three native identities and the independently checked wire."""
    if set(shares) != set(DOWNLOAD_PROFILES) or set(candidate["templates"]) != set(shares):
        raise RuntimeError("Download admission requires exactly the three native shares")
    profiles = {}
    for kind, share in shares.items():
        match = re.fullmatch(r"/c/\?token=([A-Za-z0-9_-]{32})&client=mihomo", share["url"])
        if not match:
            raise RuntimeError("Unsupported native share identity for download admission")
        token = digest_text(match[1].lower())
        if token in profiles:
            raise RuntimeError("Duplicate native share identity for download admission")
        raw = candidate["templates"][kind]
        stamp = raw["x-home-snapshot"]
        wire = candidate["snapshots"][stamp]
        if not guarded_at(raw, wire, epoch_ms())["proxies"]:
            raise RuntimeError("Download admission has no currently qualified path")
        static = {k: v for k, v in raw.items() if k not in (*DOWNLOAD_DYNAMIC, "x-home-snapshot")}
        profiles[token] = {"kind": kind, "stamp": stamp, "static": snapshot_stamp(static), "wire": wire}
    admission = {"version": 1, "round": candidate["round"], "batch": candidate["batch"], "profiles": profiles}
    if len(json.dumps(admission, ensure_ascii=False, separators=(",", ":")).encode()) >= DOWNLOAD_MAX_ADMISSION:
        raise RuntimeError("Download admission exceeds the approved state size")
    return admission


@contextmanager
def readback_stage(phase, target):
    started = monotonic()
    try:
        yield
    except Exception as error:
        reason = getattr(error, "reason", error)
        # Exception messages can contain private sharing URLs or credentials.
        LOGGER.error(
            "guarded_readback phase=%s target=%s error=%s reason=%s errno=%s status=%s elapsed_ms=%d",
            phase, target, type(error).__name__, type(reason).__name__,
            getattr(reason, "errno", None), getattr(error, "code", None),
            (monotonic() - started) * 1000,
        )
        raise


def verify_public_geo(origin, staging):
    for name in GEO.values():
        expected = (staging / name).read_bytes()
        with readback_stage("formal-geodata", name), MANAGEMENT_HTTP.open(
            Request(f"{origin}/{name}", headers={"Accept-Encoding": "identity"}), timeout=30,
        ) as response:
            if (response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity"
                    or response.read(len(expected) + 1) != expected):
                raise RuntimeError("Public rule database differs from the staged batch")


def verify_active(members, expires, started, finished):
    required = {name for name, until in expires.items() if until >= finished}
    possible = {name for name, until in expires.items() if until >= started}
    actual = set(members)
    return (finished >= started and required <= actual <= possible and len(actual) == len(members)
            and max((expires[name] for name in possible - actual), default=started - 1)
            < min((expires[name] for name in actual), default=finished + 1))


def verify_profile(raw, expected, started, finished):
    config = yaml.safe_load(raw)
    if not isinstance(config, dict) or not isinstance(config.get("proxy-groups"), list):
        raise TypeError("Malformed native subscription document")
    groups = config["proxy-groups"]
    preferred_groups = [group for group in groups if group.get("name") == PREFERRED]
    if len(preferred_groups) != 1:
        raise ValueError("Missing or duplicate preferred group")
    members = preferred_groups[0].get("proxies")
    if not isinstance(members, list) or not members or not all(isinstance(name, str) for name in members):
        raise ValueError("Malformed native preferred group")
    active = [] if members == ["REJECT"] else members
    if not verify_active(active, expected["x-home-preferred"], started, finished):
        raise ValueError("Wrong members in native preferred group")
    telegram = []
    if "x-home-telegram" in expected:
        fields = [row.rsplit("|", 1) for row in expected["x-home-telegram"].split(",") if row]
        expiry = {name: int(until) for name, until in fields}
        members = next((group.get("proxies") for group in groups if group.get("name") == TELEGRAM_GROUP), None)
        if not isinstance(members, list) or not members or not all(isinstance(name, str) for name in members):
            raise ValueError("Malformed native Telegram group")
        telegram = members[:-1]
        if (not set(telegram) <= set(active) or not verify_active(telegram, expiry, started, finished)
                or telegram != [name for name in expiry if name in telegram]):
            raise ValueError("Wrong members in native Telegram group")
    target = rendered_profile(expected, active, telegram)
    for field in sorted(config.keys() | target.keys()):
        if field not in config or field not in target or config[field] != target[field]:
            raise ValueError(f"Native subscription differs in {field}")


def template_path(name):
    return DB.parent.parent / "template" / name


def native_readback(origin, share, expected):
    started = epoch_ms()
    raw = request(origin + share, update_hours=UPDATE_HOURS)
    verify_profile(raw, expected, started, epoch_ms())
    return raw


def template_matches(name, expected):
    path = template_path(name)
    if not path.is_file():
        return False
    current = path.read_text()
    return current == expected or yaml.safe_load(current) == yaml.safe_load(expected)


def replace_template(key, journal, pending, targets, get_shares, kind, direction):
    record = pending["targets"][kind]
    name = targets[kind]
    pending["in_flight"] = {"target": kind, "direction": direction}
    write_state(journal, pending)
    template(key, name, record[direction], exists=True)
    if get_shares() != {target: row["share"] for target, row in pending["targets"].items()}:
        raise RuntimeError("Native binding or metadata changed during update")
    if not template_matches(name, record[direction]):
        raise RuntimeError("Native template update could not be confirmed")
    del pending["in_flight"]
    write_state(journal, pending)


def restore_pending(key, journal, targets, get_shares, origin, settled_digest=None):
    raw = journal.read_bytes()
    pending = json.loads(raw)
    if pending.get("version") != 3:
        raise RuntimeError("Legacy pending release requires the previous publisher")
    records = pending["targets"]
    if set(records) != set(targets):
        raise RuntimeError("Unexpected targets in pending release")
    if "in_flight" in pending:
        if settled_digest != hashlib.sha256(raw).hexdigest():
            raise RuntimeError("Unconfirmed native write; pending release retained")
    elif settled_digest is not None:
        raise RuntimeError("No unconfirmed native write matches this recovery request")
    shares = get_shares()
    if shares != {kind: record["share"] for kind, record in records.items()}:
        raise RuntimeError("Native subscriptions changed during pending release")
    for kind, name in targets.items():
        record = records[kind]
        if not (template_matches(name, record["before"]) or template_matches(name, record["candidate"])):
            raise RuntimeError(f"Unexpected external edit during recovery: {name}")
    if "in_flight" in pending:
        # The operator must first rule out a delayed write by the previous server.
        del pending["in_flight"]
        write_state(journal, pending)
    for kind, name in targets.items():
        record = records[kind]
        if not template_matches(name, record["before"]):
            if not template_matches(name, record["candidate"]):
                raise RuntimeError(f"Unexpected concurrent edit during recovery: {name}")
            replace_template(key, journal, pending, targets, get_shares, kind, "before")
    if get_shares() != shares:
        raise RuntimeError("Native subscriptions changed during rollback")
    for kind, share in shares.items():
        native_readback(origin, share["url"], yaml.safe_load(records[kind]["before"]))
    if get_shares() != shares or any(
        not template_matches(name, records[kind]["before"]) for kind, name in targets.items()
    ):
        raise RuntimeError("Native subscriptions changed during rollback readback")
    journal.unlink()
    sync_directory(journal.parent)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", nargs="?", choices=("publish", "recover", "pending-digest", "guarded-preview",
                                                     "guarded-bindings", "guarded-prepare-phone", "guarded-publish",
                                                     "guarded-recover"),
                        default="publish")
    parser.add_argument("--config", type=Path, default=Path("/run/publisher/config.json"))
    parser.add_argument("--settled-digest")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--adopt-phone", action="store_true")
    options = parser.parse_args()
    os.umask(0o077)
    if options.settled_digest and options.action not in {"recover", "guarded-recover"}:
        parser.error("--settled-digest is only valid for recovery")
    if options.refresh and options.action != "guarded-recover":
        parser.error("--refresh is only valid for guarded recovery")
    if options.adopt_phone and options.action != "guarded-publish":
        parser.error("--adopt-phone is only valid for guarded publication")
    if options.action == "pending-digest":
        print(hashlib.sha256((HOME / "pending-release.json").read_bytes()).hexdigest())
        return
    args = load_configuration(options.config)
    if options.action == "guarded-preview":
        with (HOME / ".publish.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            preview(args)
        return
    key = Path("/run/publisher/maintenance.key").read_text().strip()
    if not key:
        raise RuntimeError("Maintenance key is empty")
    with (HOME / ".publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if options.action == "guarded-bindings":
            register_guarded_bindings(args.verify_origin, key)
        elif options.action == "guarded-prepare-phone":
            prepare_phone(args.verify_origin, key)
        elif options.action in {"guarded-publish", "guarded-recover"}:
            run_guarded(args, key, recover=options.action == "guarded-recover",
                        settled_digest=options.settled_digest, refresh=options.refresh,
                        adopt_phone=options.adopt_phone)
        else:
            run(args, key, recover_only=options.action == "recover", settled_digest=options.settled_digest)


def enabled_airports():
    def read(db):
        airports = []
        for source in SOURCES:
            rows = db.execute("SELECT id FROM airports WHERE name=? AND enabled=1", (source,)).fetchall()
            if len(rows) != 1:
                raise RuntimeError(f"Expected exactly one enabled source: {source}")
            airports.append(rows[0][0])
        return airports
    return read_native("enabled-sources", read)


def known_legacy_script(script):
    managed = Path(__file__).with_name("home-managed.js").read_text()
    return script == managed or digest_text(script) == ORIGINAL_SCRIPT_DIGEST


def register_guarded_bindings(origin, key):
    if any((HOME / name).exists() for name in ("pending-release.json", "guarded-release.json")):
        raise RuntimeError("Binding capture is only for settled legacy shares")
    script_id, script = managed_script(key)
    if not script_id or not known_legacy_script(script):
        raise RuntimeError("Native script is not a known legacy renderer")
    airports = enabled_airports()
    targets = {kind: PREFIX + kind + ".yaml" for kind in ROOTS}

    def read_roots():
        return {kind: read_subscription(PREFIX + kind, target, airports, script_id)
                for kind, target in targets.items()}

    roots = read_roots()
    registered = json.loads((HOME / "shares.json").read_bytes())
    if (set(registered) != set(targets) or any(
            not share or registered[kind] not in (share, share["url"]) for kind, share in roots.items())):
        raise RuntimeError("Legacy share URLs do not match the native roots")
    before = {kind: template_path(target).read_text() for kind, target in targets.items()}
    for kind, share in roots.items():
        native_readback(origin, share["url"], yaml.safe_load(before[kind]))
    if (read_roots() != roots or managed_script(key) != (script_id, script) or
            any(template_path(target).read_text() != before[kind] for kind, target in targets.items())):
        raise RuntimeError("Legacy native bindings changed during capture")
    write_state(HOME / "guarded-bindings.json", roots)


def prepare_inventory(airports, *, source_fields_degraded=None, retained_sources=(), field_digests=None):
    raw_name = PREFIX + "inventory"
    raw_template = raw_name + ".yaml"
    raw_share = read_subscription(raw_name, raw_template, airports, private=True)
    if not raw_share or not template_path(raw_template).is_file():
        raise RuntimeError("Existing restricted native inventory is required")
    def read_inventory():
        return snapshot() if source_fields_degraded is None else snapshot(allow_empty_source=True)

    members = read_inventory()
    inventory = yaml.safe_load(request(API + raw_share["url"]))["proxies"] or []
    refreshed = read_inventory()
    if native_inventory(members) != native_inventory(refreshed):
        raise RuntimeError("Source changed during native inventory read")
    registry_path = HOME / "numbering.json"
    registry = json.loads(registry_path.read_bytes()) if registry_path.exists() else {"D": {}, "L": {}}
    originals = original_proxies(refreshed, degraded=source_fields_degraded, retain=retained_sources)
    if field_digests is not None:
        for source in SOURCES:
            field_digests[source] = snapshot_stamp({name: originals[name] for name, row in refreshed.items()
                                                    if row["source"] == source})
    if native_inventory(refreshed) != native_inventory(read_inventory()):
        raise RuntimeError("Source changed during original proxy field verification")
    return managed_proxies(inventory, refreshed, originals, registry), registry, native_inventory(refreshed)


def rule_snapshot(staging):
    with (RULES / ".publish.lock").open("rb") as rule_lock:
        fcntl.flock(rule_lock, fcntl.LOCK_SH)
        rule_dir = (RULES / "current").resolve(strict=True)
        bundle = yaml.safe_load((rule_dir / "rules.yaml").read_bytes())
        manifest = json.loads((rule_dir / "manifest.json").read_bytes())
        if manifest["version"] != rule_dir.name or not set(GEO.values()) <= set(manifest["files"]):
            raise RuntimeError("Invalid current rule batch manifest")
        for filename in GEO.values():
            source = rule_dir / "public" / filename
            if not source.is_file() or source.is_symlink() or not source.stat().st_size:
                raise RuntimeError("Missing or empty Geo input")
            copyfile(source, staging / filename)
    return bundle, rule_dir.name


def preview(args, *, native_after=None):
    if (HOME / "pending-release.json").exists():
        raise RuntimeError("Settle the pending native release before guarded preview")
    return build_preview(args, native_after=native_after)


def build_preview(args, *, native_after=None):
    if args.probes is None:
        raise RuntimeError("Guarded preview requires private probe configuration")
    initial, batch_receipt, sources, degraded, source_revision = guarded_inputs(
        args.native_unlock_job, "preview-sources", after=native_after)
    field_fallbacks, field_digests = [], {}
    (proxies, _, _, aliases), registry, source_state = prepare_inventory(
        enabled_airports(), source_fields_degraded=field_fallbacks, retained_sources=degraded,
        field_digests=field_digests)
    if native_inventory(initial) != source_state:
        raise NativeUnlockPending("Native source inputs changed before observation")
    release = HOME / "guarded-release.json"
    previous_release = json.loads(release.read_bytes()) if release.exists() else {}
    verified_sources = dict(sources)
    fallbacks = sorted(set(degraded) | set(field_fallbacks))
    for source in fallbacks:
        prior = previous_release.get("sources", {}).get(source, {})
        at = native_time(prior.get("at"))
        now = datetime.now(UTC)
        if (at is None or not now - NATIVE_MAX_AGE <= at <= now
                or prior.get("input") != sources[source]["input"]
                or previous_release.get("source_fields", {}).get(source) != field_digests[source]):
            raise NativeUnlockPending("Cached source fields lack current matching verified input")
        verified_sources[source] = prior
    path = HOME / "guarded-observations.json"
    previous = json.loads(path.read_bytes()) if path.exists() else {}
    # Exit results never carry into a later round; adding reflectors does not reset throughput rotation.
    comparable = {key: value for key, value in args.probes.items() if key != "exit"}
    if "speed" in comparable:
        comparable["speed"] = {key: value for key, value in comparable["speed"].items()
                               if key != "retest_block_sha256"}
    stamp = snapshot_stamp(comparable)
    if previous.get("probe_settings") != stamp:
        previous = {}
    round_record = collect_round(proxies, args.probes, previous)
    members, _, _, _, refreshed = guarded_inputs(args.native_unlock_job, "observed-sources", after=native_after)
    if refreshed != source_revision:
        raise NativeUnlockPending("Native source or unlock evidence changed during observation")
    round_record["probe_settings"] = stamp
    incumbents = previous_release.get("ai_incumbents", {})
    with TemporaryDirectory(dir=SPOOL, prefix="run-") as temporary:
        staging = Path(temporary)
        bundle, batch = rule_snapshot(staging)
        exits = {item["identity"]: item["exit_ip"] for item in round_record["records"]
                 if item["metric"] == "exit" and item["result"] == "success"}
        native_ai = native_ai_observations(proxies, aliases, members, datetime.now(UTC),
                                           batch=batch_receipt, exits=exits)
        eligibility = {**round_record, "records": [*round_record["records"], *(asdict(o) for o in native_ai)]}
        configs = guarded_pair(bundle, proxies, eligibility, args.domain, args.geo_origin,
                               epoch_ms(), incumbents=incumbents, operators=source_operators(aliases),
                               region_hints=source_regions(aliases))
        snapshots = {}
        for kind, (raw, wire) in configs.items():
            snapshots[raw["x-home-snapshot"]] = wire
            check_core(staging, kind, "guarded-raw", dump_profile(raw).encode())
            rendered = guarded_at(raw, wire, epoch_ms())
            check_core(staging, kind, "guarded-candidate", dump_profile(rendered).encode())
    write_state(path, round_record)
    candidate = {
        "batch": batch, "round": round_record["round"], "outage": round_record["outage"],
        "entry_ipv4_policy": 1,
        "native_unlock_task": batch_receipt[0],
        "sources": sources, "source_revision": source_revision,
        "degraded_sources": fallbacks, "verified_sources": verified_sources, "source_fields": field_digests,
        "inventory": snapshot_stamp(sorted(source_state)), "registry": registry,
        "templates": {kind: raw for kind, (raw, _) in configs.items()},
        "snapshots": snapshots,
    }
    write_state(HOME / "guarded-preview.json", candidate)
    print("private guarded preview", batch, "outage", round_record["outage"],
          "healthy nodes", len(next(iter(configs.values()))[1][0]),
          "entry classes", round_record["entry_counts"],
          "formal download samples", sum(row["valid"] for row in round_record["speed"].values()))
    return candidate


def verify_guarded_baseline(pending, targets, current_script):
    candidate = pending["candidate"]
    if digest_text(current_script) not in {
            pending["script_before"], digest_text(guarded_script(candidate["snapshots"]))}:
        raise RuntimeError("Unexpected native script edit during guarded publication")
    before = {}
    for kind, target in targets.items():
        current = template_path(target).read_text()
        before[kind] = digest_text(current)
        desired = dump_profile(candidate["templates"][kind])
        if before[kind] != pending["before"][kind] and not template_matches(target, desired):
            raise RuntimeError("Unexpected native template edit during guarded publication")
    return before


def phone_admission(registered, shares):
    return (set(registered) == set(ROOTS) and set(shares) == {*ROOTS, PHONE}
            and all(registered[kind] == shares[kind] for kind in ROOTS)
            and all(len({share[field] for share in shares.values()}) == len(shares)
                    for field in ("subscription_id", "share_id", "url")))


def prepare_phone(origin, key):
    """Create only the additional fail-closed native binding, never edit either old root."""
    if PHONE not in ROOT_DNS or (HOME / "pending-release.json").exists():
        raise RuntimeError("Phone preparation requires configured targets and a settled publisher")
    registered = json.loads((HOME / "shares.json").read_bytes())
    release = json.loads((HOME / "guarded-release.json").read_bytes())
    airports = enabled_airports()
    script_id, script = managed_script(key)

    def binding(kind):
        name = PREFIX + kind
        return read_subscription(name, name + ".yaml", airports, script_id, guarded=True)

    def confirm_original():
        if (not script_id or release["script"] != digest_text(script)
                or managed_script(key) != (script_id, script)
                or registered != {kind: binding(kind) for kind in ROOTS}):
            raise RuntimeError("Phone preparation requires both unchanged guarded bindings")

    confirm_original()
    name = PREFIX + PHONE
    filename = name + ".yaml"
    draft = dump_profile(PHONE_DRAFT)
    phone = binding(PHONE)
    if not template_path(filename).is_file():
        if phone:
            raise RuntimeError("Phone binding has no template")
        api(key, "template/add", form={"filename": filename, "text": draft, "category": "clash",
                                       "enableIncludeAll": "false"})
    if not template_matches(filename, draft):
        raise RuntimeError("Existing phone template does not match the protected draft")
    if not phone:
        confirm_original()
        api(key, "subcription/add", form={"name": name, "config": json.dumps({"clash": f"./template/{filename}"}),
                "airports": ",".join(map(str, airports)), "scripts": str(script_id),
                "RefreshUsageOnRequest": "true", "UpdateInterval": str(UPDATE_HOURS),
                "ProtocolWhitelist": GUARDED_PROTOCOL})
        phone = binding(PHONE)
    confirm_original()
    if (not phone or not phone_admission(registered, {**registered, PHONE: phone})
            or yaml.safe_load(request(origin + phone["url"], update_hours=UPDATE_HOURS)) != PHONE_DRAFT):
        raise RuntimeError("Native phone draft was not confirmed")
    print("verified protected native phone draft")


def run_guarded(args, key, *, recover=False, settled_digest=None, refresh=False, adopt_phone=False):
    """Advance guarded native targets without replaying earlier eligibility."""
    journal = HOME / "pending-release.json"
    if journal.exists() != recover:
        raise RuntimeError("Guarded release must either start clean or explicitly recover its pending transaction")
    targets = {kind: PREFIX + kind + ".yaml" for kind in (*ROOTS, PHONE) if kind in ROOT_DNS}
    airports = enabled_airports()
    script_id, initial_script = managed_script(key)
    if not script_id:
        raise RuntimeError("Native managed script ID is missing")

    def roots(phase="release-bindings"):
        shares = {kind: read_subscription(PREFIX + kind, target, airports, script_id, guarded=True, phase=phase)
                  for kind, target in targets.items()}
        if not all(shares.values()):
            raise RuntimeError("Existing protected native shares are required")
        return shares

    shares = roots()
    if refresh and not recover:
        raise RuntimeError("Guarded refresh requires a pending recovery")
    if recover:
        data = journal.read_bytes()
        pending = json.loads(data)
        if pending.get("version") != 4 or pending["shares"] != shares:
            raise RuntimeError("Pending guarded transaction has a different native identity")
        if pending.get("in_flight") and hashlib.sha256(data).hexdigest() != settled_digest:
            raise RuntimeError("Unconfirmed native write; pending guarded release retained")
        if not pending.get("in_flight") and settled_digest:
            raise RuntimeError("No unconfirmed guarded write matches this recovery request")
        if refresh:
            before = verify_guarded_baseline(pending, targets, initial_script)
            candidate = build_preview(args)
            if (roots() != shares or managed_script(key) != (script_id, initial_script)
                    or before != verify_guarded_baseline(pending, targets, initial_script)):
                raise RuntimeError("Native changes occurred during guarded recovery observation")
            pending = {"version": 4, "shares": shares, "candidate": candidate, "before": before,
                       "script_before": digest_text(initial_script)}
    else:
        release = HOME / "guarded-release.json"
        if release.exists():
            if json.loads(release.read_bytes())["script"] != digest_text(initial_script):
                raise RuntimeError("Native script differs from the verified guarded release")
        elif not known_legacy_script(initial_script):
            raise RuntimeError("Native script is not a known legacy renderer")
        published = HOME / "shares.json"
        captured = HOME / "guarded-bindings.json"
        if not published.is_file():
            raise RuntimeError("Previously registered shares are required")
        registered = json.loads(published.read_bytes())
        legacy = (PHONE not in shares and registered == {kind: share["url"] for kind, share in shares.items()}
                  and captured.is_file() and json.loads(captured.read_bytes()) == shares)
        if adopt_phone and (not release.is_file() or not phone_admission(registered, shares)):
            raise RuntimeError("Phone adoption requires two unchanged guarded shares and a distinct native share")
        if adopt_phone and (
            not template_matches(targets[PHONE], dump_profile(PHONE_DRAFT))
            or yaml.safe_load(request(args.verify_origin + shares[PHONE]["url"],
                                      update_hours=UPDATE_HOURS)) != PHONE_DRAFT
        ):
            raise RuntimeError("Phone adoption requires the protected native draft")
        if registered != shares and not legacy and not adopt_phone:
            raise RuntimeError("Guarded native identities must match the previously registered shares")
        artifact = HOME / "guarded-preview.json"
        if not artifact.is_file():
            raise RuntimeError("No verified private guarded preview")
        candidate = json.loads(artifact.read_bytes())
        if candidate.get("entry_ipv4_policy") != 1:
            raise RuntimeError("Regenerate the guarded preview with IPv4 entry validation before publication")
        pending = {"version": 4, "shares": shares, "candidate": candidate,
                   "before": {kind: digest_text(template_path(target).read_text())
                              for kind, target in targets.items()},
                   "script_before": digest_text(initial_script)}
    candidate = pending["candidate"]
    if set(candidate["templates"]) != set(targets):
        raise RuntimeError("Guarded preview differs from the configured targets")
    snapshots = candidate["snapshots"]
    script = guarded_script(snapshots)
    script_digest = digest_text(script)
    if set(snapshots) != {raw["x-home-snapshot"] for raw in candidate["templates"].values()}:
        raise RuntimeError("Guarded preview has unrelated snapshot payloads")
    download_guard = getattr(args, "guard_downloads", False)
    if download_guard:
        download_admission(candidate, shares)

    def verify_inventory(phase):
        if not candidate.get("source_revision"):
            raise RuntimeError("Native inventory changed or lacks source evidence; refresh the guarded candidate")
        members, _, sources, _, source_revision = guarded_inputs(args.native_unlock_job, phase)
        if snapshot_stamp(sorted(native_inventory(members))) != candidate["inventory"]:
            raise RuntimeError("Native node inventory changed after guarded preview")
        if source_revision != candidate["source_revision"] or sources != candidate["sources"]:
            raise NativeUnlockPending("Native source or unlock evidence changed after guarded preview")
        if candidate["degraded_sources"]:
            previous = json.loads((HOME / "guarded-release.json").read_bytes())
            now = datetime.now(UTC)
            for source in candidate["degraded_sources"]:
                prior = previous.get("sources", {}).get(source, {})
                at = native_time(prior.get("at"))
                if (at is None or not now - NATIVE_MAX_AGE <= at <= now
                        or prior != candidate["verified_sources"][source]
                        or previous.get("source_fields", {}).get(source) != candidate["source_fields"][source]):
                    raise NativeUnlockPending("Cached source field evidence expired before publication")

    def preflight(staging):
        _, batch = rule_snapshot(staging)
        if batch != candidate["batch"]:
            raise RuntimeError("Rule batch changed after guarded preview")
        for kind, raw in candidate["templates"].items():
            if PHONE in targets:
                expected_tun = {"mtu": PC_TUN_MTU} if kind == "flclash" and PC_TUN_MTU is not None else None
                if raw.get("tun") != expected_tun:
                    raise RuntimeError("Guarded preview differs from the configured PC TUN setting")
            wire = snapshots[raw["x-home-snapshot"]]
            profile = guarded_at(raw, wire, epoch_ms())
            # Independently reconstruct and verify the safe base and the wire in state.
            original = {**profile, "proxies": wire[0], "proxy-groups": wire[1]}
            if guarded_template(original, wire[2], wire[3]) != (raw, wire):
                raise RuntimeError("Guarded template is not a verified safe base")
            check_core(staging, kind, "guarded-preflight", dump_profile(profile).encode())

    def apply_step(name, operation, confirmed):
        pending["in_flight"] = name
        write_state(journal, pending)
        operation()
        if roots() != shares or not confirmed():
            raise RuntimeError("Guarded native write could not be confirmed")
        pending.pop("in_flight")
        write_state(journal, pending)

    verify_inventory("preflight-sources")
    with (TemporaryDirectory(dir=SPOOL, prefix="run-") as temp,
          ((HOME / DOWNLOAD_FENCE).open("a") if download_guard else nullcontext()) as download_fence):
        staging = Path(temp)
        preflight(staging)
        if managed_script(key) != (script_id, initial_script) or roots() != shares:
            raise RuntimeError("Guarded native identity changed before publication")
        verify_guarded_baseline(pending, targets, initial_script)
        pending.pop("in_flight", None)
        pending.pop("admission_round", None)
        write_state(journal, pending)
        # Fallback templates are safe without the new script; apply the shared script last.
        for kind, target in targets.items():
            desired = dump_profile(candidate["templates"][kind])
            if not template_matches(target, desired):
                if digest_text(template_path(target).read_text()) != pending["before"][kind]:
                    raise RuntimeError("Concurrent native template edit during guarded publication")
                apply_step(kind, partial(template, key, target, desired, exists=True),
                           partial(template_matches, target, desired))
        verify_inventory("pre-script-sources")
        script_actual = managed_script(key)
        if script_actual != (script_id, script):
            if script_actual != (script_id, initial_script):
                raise RuntimeError("Concurrent native script edit during guarded publication")
            apply_step("script", lambda: api(key, "script/update", body={"id": script_id, "name": PREFIX + "managed",
                       "version": script_digest, "content": script}), lambda: managed_script(key) == (script_id, script))
        for kind, raw in candidate["templates"].items():
            origin = API if download_guard else args.verify_origin
            with readback_stage("native-subscription" if download_guard else "formal-subscription", kind):
                profile = guarded_readback(origin, shares[kind]["url"], raw,
                                           snapshots[raw["x-home-snapshot"]],
                                           **({"direct": True} if download_guard else {}))
            check_core(staging, kind, "guarded-native", profile)

        def confirm_native():
            verify_inventory("confirm-sources")
            if (roots("confirm-bindings") != shares or managed_script(key) != (script_id, script) or any(
                    not template_matches(target, dump_profile(candidate["templates"][kind]))
                    for kind, target in targets.items())):
                raise RuntimeError("Guarded native state drifted during readback")

        confirm_native()
        nodes, groups, _, _ = next(iter(snapshots.values()))
        paths = explicit_paths(nodes)
        incumbents = {group["name"]: paths[group["proxies"][0]][1] for group in groups
                      if group["name"] in {f"{name} 自动" for name in AI}
                      and group["proxies"][0] in paths}
        release_record = {"round": candidate["round"], "batch": candidate["batch"],
                          "native_unlock_task": candidate.get("native_unlock_task"),
                          "sources": candidate["verified_sources"], "source_fields": candidate["source_fields"],
                          "degraded_sources": candidate["degraded_sources"], "ai_incumbents": incumbents,
                          "script": script_digest}
        if download_guard:
            if (RULES / "current").resolve(strict=True).name != candidate["batch"]:
                raise RuntimeError("Rule batch changed before download admission")
            admission = download_admission(candidate, shares)
            fcntl.flock(download_fence, fcntl.LOCK_EX)
            pending["admission_round"] = admission["round"]
            write_state(journal, pending)
            write_state(HOME / DOWNLOAD_ADMISSION, admission)
            for kind, raw in candidate["templates"].items():
                with readback_stage("formal-subscription", kind):
                    guarded_readback(args.verify_origin, shares[kind]["url"], raw,
                                     snapshots[raw["x-home-snapshot"]], direct=True)
            verify_public_geo(args.geo_origin, staging)
            confirm_native()
            if (RULES / "current").resolve(strict=True).name != candidate["batch"]:
                raise RuntimeError("Rule batch changed during formal download readback")
        write_state(HOME / "numbering.json", candidate["registry"])
        write_state(HOME / "shares.json", shares)
        write_state(HOME / "guarded-release.json", release_record)
        (HOME / "guarded-bindings.json").unlink(missing_ok=True)
        journal.unlink()
        sync_directory(journal.parent)
    print("degraded" if candidate["degraded_sources"] or candidate.get("outage") else "verified",
          "guarded native publication", candidate["batch"])


def digest_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def run(args, key, recover_only=False, settled_digest=None):
    journal = HOME / "pending-release.json"
    if PHONE in ROOT_DNS:
        raise RuntimeError("Three targets require guarded publication")
    if (HOME / "guarded-release.json").exists():
        raise RuntimeError("The verified native release must use the guarded publisher")
    if journal.exists():
        pending = json.loads(journal.read_bytes())
        if pending.get("version") != 3:
            raise RuntimeError("Legacy pending release requires the previous publisher")
        if "in_flight" in pending and settled_digest is None:
            raise RuntimeError("Unconfirmed native write; pending release retained")
    elif recover_only:
        raise RuntimeError("No pending release to recover")
    targets = {kind: PREFIX + kind + ".yaml" for kind in ROOTS}
    airports = enabled_airports()
    script_id = ensure_script(key)
    if not script_id:
        raise RuntimeError("Native managed script ID is missing")

    def get_shares():
        if ensure_script(key) != script_id:
            raise RuntimeError("Native managed script identity changed")
        shares = {kind: read_subscription(PREFIX + kind, name, airports, script_id)
                  for kind, name in targets.items()}
        if not all(shares.values()):
            raise RuntimeError("Existing root subscriptions and shares are required")
        return shares

    if journal.exists():
        restore_pending(key, journal, targets, get_shares, args.verify_origin, settled_digest)
    if recover_only:
        return
    root_shares = get_shares()
    (proxies, preferred, telegram, _), registry, _ = prepare_inventory(airports)
    with TemporaryDirectory(dir=SPOOL, prefix="run-") as temporary:
        staging = Path(temporary)
        bundle, batch = rule_snapshot(staging)
        configs = derive_profiles(candidate(bundle, proxies, preferred, telegram, args.domain, args.geo_origin),
                                 ROOT_DNS)
        write_state(HOME / "numbering.json", registry)
        publish_profiles(args.verify_origin, key, root_shares, get_shares, targets, configs, staging, journal)
    print("verified", batch, "nodes", dict(Counter(p["name"][0] for p in proxies)),
          "preferred", len(preferred), "Telegram candidates", len(telegram))


def dump_profile(config):
    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False)


def publish_profiles(origin, key, shares, get_shares, targets, configs, staging, journal):
    if not all(shares.get(kind) for kind in targets):
        raise RuntimeError("Existing root subscriptions and shares are required")
    for kind, expected in configs.items():
        check_core(staging, kind, "preflight", dump_profile(rendered_profile(expected, [])).encode())
    if get_shares() != shares:
        raise RuntimeError("Native subscriptions changed before publication")
    records = {}
    old_shares = HOME / "shares.json"
    published = json.loads(old_shares.read_bytes()) if old_shares.exists() else {}
    for kind, name in targets.items():
        path = template_path(name)
        share = shares[kind]
        if kind in published and published[kind] not in (share, share["url"]):
            raise RuntimeError(f"Unexpected change to the published share for {kind}")
        if not path.is_file():
            raise RuntimeError(f"Missing native template for {kind}")
        previous = path.read_text()
        native_readback(origin, share["url"], yaml.safe_load(previous))
        records[kind] = {"share": share, "before": previous, "candidate": dump_profile(configs[kind])}
    shares = {kind: record["share"] for kind, record in records.items()}
    if get_shares() != shares:
        raise RuntimeError("Native subscriptions changed before template writes")
    pending = {"version": 3, "targets": records}
    write_state(journal, pending)
    try:
        for kind, name in targets.items():
            record = records[kind]
            if not template_matches(name, record["before"]):
                raise RuntimeError(f"Native template changed before write: {name}")
            if not template_matches(name, record["candidate"]):
                replace_template(key, journal, pending, targets, get_shares, kind, "candidate")
        for kind, share in shares.items():
            raw = native_readback(origin, share["url"], configs[kind])
            check_core(staging, kind, "native", raw)
        if get_shares() != shares or any(
            not template_matches(name, records[kind]["candidate"]) for kind, name in targets.items()
        ):
            raise RuntimeError("Native subscriptions changed during publication")
        write_state(old_shares, shares)
    except Exception:
        if "in_flight" not in json.loads(journal.read_bytes()):
            restore_pending(key, journal, targets, get_shares, origin)
        raise
    journal.unlink()
    sync_directory(journal.parent)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # noqa: BLE001 - sanitize all errors at the CLI boundary
        # Upstream HTTP errors and malformed input can embed private URLs or YAML.
        message = str(error) if type(error) is RuntimeError else type(error).__name__
        raise SystemExit(f"Publication stopped: {message}") from None
