import argparse
import fcntl
import hashlib
import json
import os
import re
import sqlite3
from collections import Counter
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone
from ipaddress import ip_network
from math import isfinite
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from time import time_ns
from urllib.parse import urlencode, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
    urlopen,
)

import yaml

from state import sync_directory, write_state
from validation import GEO, check_core

API = "http://sublinkpro:8000"
DB = Path("/app-data/db/sublink.db")
RULES = Path("/rule-state")
HOME = Path("/publisher-state")
SPOOL = Path("/validation")
PREFIX = ""
ROOTS = ("openclash", "flclash")
ROOT_DNS = {kind: {} for kind in ROOTS}
SOURCES = ("source-a", "source-b")
INVENTORY_CIDR = ""
UPDATE_HOURS = 6
DEFAULT = "🛡️ 默认代理"
BASE = "家庭基础"
PREFERRED = "家庭优选"
MANUAL = "手动选择"
DIRECT_GROUP = "🎯 全球直连"
TELEGRAM_GROUP = "💬 Telegram"
AI = {"🤖 ChatGPT", "🤖 Claude", "🤖 Gemini"}
UNMANAGED_FILTERS = ["ip_blacklist", "delay_time", "min_speed", "country_whitelist", "country_blacklist", "node_name_rule", "node_name_preprocess", "node_name_whitelist", "node_name_blacklist", "tag_whitelist", "tag_blacklist", "protocol_whitelist", "protocol_blacklist", "deduplication_rule", "max_fraud_score", "only_residential", "only_native", "residential_type", "ip_type", "quality_status", "unlock_provider", "unlock_status", "unlock_keyword", "unlock_rules"]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


MANAGEMENT_HTTP = build_opener(ProxyHandler({}), NoRedirect())


def load_configuration(path):
    global API, PREFIX, ROOT_DNS, SOURCES, INVENTORY_CIDR
    config = json.loads(path.read_bytes())
    fields = {"api", "verify_origin", "geo_origin", "domain", "prefix", "sources",
              "inventory_cidr", "dns_overrides"}
    if not isinstance(config, dict) or fields != set(config):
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
    derive_profiles({"dns": {"fake-ip-filter": ["+.lan", "+.local", f'+.{config["domain"]}']}}, ROOT_DNS)
    return argparse.Namespace(domain=config["domain"], geo_origin=config["geo_origin"],
                              verify_origin=config["verify_origin"])


def request(url, key=None, form=None, body=None, update_hours=None):
    headers = {"X-API-Key": key} if key else {}
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    opener = MANAGEMENT_HTTP.open if key else urlopen
    with opener(Request(url, data, headers), timeout=30) as response:
        if update_hours is not None and (
            response.headers.get("profile-update-interval") != str(update_hours)
            or "subscription-userinfo" not in response.headers
        ):
            raise ValueError("Unexpected native subscription response headers")
        return response.read()


def api(key, endpoint, form=None, body=None):
    response = json.loads(request(f"{API}/api/v1/{endpoint}", key, form, body))
    if response["code"] != 200:
        raise RuntimeError(f"SublinkPro rejected {endpoint}: {response['code']}")
    return response.get("data")


def snapshot():
    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        records = db.execute(
            """SELECT n.id, n.link, n.link_name, n.link_country, n.delay_status, n.latency_check_at,
                      n.speed, n.speed_status, n.speed_check_at,
                      n.unlock_summary, n.unlock_check_at, n.content_hash, a.name AS source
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
    if {row["source"] for row in records} != set(SOURCES):
        raise RuntimeError("Native inventory is missing nodes from an enabled source")
    return result


def native_inventory(members):
    return {(name, row["id"], row["link"], row["content_hash"]) for name, row in members.items()}


def original_proxies(members):
    originals = {}
    for source in sorted({node["source"] for node in members.values()}):
        source_members = {name: node for name, node in members.items() if node["source"] == source}
        identity = json.dumps(sorted(native_inventory(source_members)), ensure_ascii=False)
        cache_id = hashlib.sha256(identity.encode()).hexdigest()
        path = HOME / f"source-fields-{source}.json"
        cache = json.loads(path.read_bytes()) if path.exists() else {}
        if cache.get("revision") != cache_id:
            with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=10)) as db:
                url, user_agent, custom_headers = db.execute(
                    "SELECT url, user_agent, request_headers FROM airports WHERE name=?", (source,)
                ).fetchone()
            try:
                headers = {"User-Agent": user_agent or "clash.meta"}
                headers.update(json.loads(custom_headers or "{}") or {})
                with urlopen(Request(url, headers=headers), timeout=20) as response:
                    data = response.read(10 * 1024 * 1024 + 1)
                if len(data) > 10 * 1024 * 1024:
                    raise ValueError("Source payload exceeded limit")
                proxies = yaml.safe_load(data)["proxies"]
                source_proxies = {
                    node["name"]: node for node in proxies if node["name"] in source_members
                }
            except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError):
                raise RuntimeError(f"Cannot verify original proxy fields for {source}") from None
            if set(source_proxies) != set(source_members):
                raise RuntimeError(f"Original and native proxy inventories differ for {source}")
            cache = {"revision": cache_id, "proxies": source_proxies}
            write_state(path, cache)
        originals.update(cache["proxies"])
    return originals


def read_subscription(name, template_name, airports, script_id=None, private=False):
    def require(condition, field):
        if not condition:
            raise RuntimeError(f"Unexpected native {field} for {name}")

    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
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


def template(key, name, content, exists=False):
    if not exists:
        raise RuntimeError("Refusing to create a template during publication")
    api(key, "template/update", form={
        "filename": name, "oldname": name, "text": content,
        "category": "clash", "enableIncludeAll": "false",
    })


def ensure_script(key):
    name = PREFIX + "managed"
    source = Path(__file__).with_name("home-managed.js").read_text()
    records = [row for row in api(key, "script/list") if row.get("name", row.get("Name")) == name]
    if len(records) != 1 or records[0].get("content", records[0].get("Content")) != source:
        raise RuntimeError("Existing native managed script is missing, ambiguous or differs")
    return records[0].get("id", records[0].get("ID"))


def age_window(stamp, now):
    if not stamp:
        return None
    try:
        time = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if time.tzinfo is None:
        time = time.replace(tzinfo=timezone(timedelta(hours=8)))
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
    unlock_observations = {provider: set() for provider in ("openai", "claude", "gemini")}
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
        if age_window(node["unlock_check_at"], now) is not None:
            for result in json.loads(node["unlock_summary"] or "{}").get("providers", []):
                provider = result.get("provider")
                if provider in unlock_observations and result.get("status") == "available":
                    unlock_observations[provider].add(name)
    for node in retained:
        if node.get("dialer-proxy") in rename:
            node["dialer-proxy"] = rename[node["dialer-proxy"]]
    registry["version"] = 2
    return (retained, preferred, [(name, until) for _, name, until in sorted(telegram)],
            {provider: len(names) for provider, names in unlock_observations.items()})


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


def derive_profiles(common, dns_overrides):
    if set(dns_overrides) != set(ROOTS):
        raise ValueError("Expected OpenClash and FlClash DNS settings")
    result = {}
    for kind in ROOTS:
        profile = deepcopy(common)
        overrides = dns_overrides[kind]
        if set(overrides) - {"fake-ip-filter"}:
            raise ValueError(f"Unsupported DNS override for {kind}")
        if "fake-ip-filter" in overrides:
            exemptions = overrides["fake-ip-filter"]
            if (not isinstance(exemptions, list)
                    or not all(isinstance(item, str) and item for item in exemptions)
                    or not set(common["dns"]["fake-ip-filter"]) <= set(exemptions)):
                raise ValueError(f"Invalid or incomplete fake-IP exemptions for {kind}")
            profile["dns"]["fake-ip-filter"] = list(exemptions)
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


def epoch_ms():
    return time_ns() // 1_000_000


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
    journal.unlink()
    sync_directory(journal.parent)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", nargs="?", choices=("publish", "recover", "pending-digest"), default="publish")
    parser.add_argument("--config", type=Path, default=Path("/run/publisher/config.json"))
    parser.add_argument("--settled-digest")
    options = parser.parse_args()
    os.umask(0o077)
    if options.settled_digest and options.action != "recover":
        parser.error("--settled-digest is only valid for recover")
    if options.action == "pending-digest":
        print(hashlib.sha256((HOME / "pending-release.json").read_bytes()).hexdigest())
        return
    args = load_configuration(options.config)
    key = Path("/run/publisher/maintenance.key").read_text().strip()
    if not key:
        raise RuntimeError("Maintenance key is empty")
    with (HOME / ".publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        run(args, key, recover_only=options.action == "recover", settled_digest=options.settled_digest)


def run(args, key, recover_only=False, settled_digest=None):
    journal = HOME / "pending-release.json"
    if journal.exists():
        pending = json.loads(journal.read_bytes())
        if pending.get("version") != 3:
            raise RuntimeError("Legacy pending release requires the previous publisher")
        if "in_flight" in pending and settled_digest is None:
            raise RuntimeError("Unconfirmed native write; pending release retained")
    elif recover_only:
        raise RuntimeError("No pending release to recover")
    targets = {kind: PREFIX + kind + ".yaml" for kind in ROOTS}
    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=10)) as db:
        airports = []
        for source in SOURCES:
            rows = db.execute("SELECT id FROM airports WHERE name=? AND enabled=1", (source,)).fetchall()
            if len(rows) != 1:
                raise RuntimeError(f"Expected exactly one enabled source: {source}")
            airports.append(rows[0][0])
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
    raw_name = PREFIX + "inventory"
    raw_template = raw_name + ".yaml"
    raw_share = read_subscription(raw_name, raw_template, airports, private=True)
    if not raw_share or not template_path(raw_template).is_file():
        raise RuntimeError("Existing restricted native inventory is required")
    members = snapshot()
    inventory = yaml.safe_load(request(API + raw_share["url"]))["proxies"] or []
    refreshed = snapshot()
    if native_inventory(members) != native_inventory(refreshed):
        raise RuntimeError("Source changed during native inventory read")

    registry_path = HOME / "numbering.json"
    registry = json.loads(registry_path.read_bytes()) if registry_path.exists() else {"D": {}, "L": {}}
    originals = original_proxies(refreshed)
    if native_inventory(refreshed) != native_inventory(snapshot()):
        raise RuntimeError("Source changed during original proxy field verification")
    proxies, preferred, telegram, unlock_observations = managed_proxies(inventory, refreshed, originals, registry)
    with TemporaryDirectory(dir=SPOOL, prefix="run-") as temporary:
        staging = Path(temporary)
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
        configs = derive_profiles(candidate(bundle, proxies, preferred, telegram, args.domain, args.geo_origin),
                                 ROOT_DNS)
        write_state(registry_path, registry)
        publish_profiles(args.verify_origin, key, root_shares, get_shares, targets, configs, staging, journal)
    print("verified", rule_dir.name, "nodes", dict(Counter(p["name"][0] for p in proxies)),
          "preferred", len(preferred), "Telegram candidates", len(telegram),
          "recent unlock observations (not egress eligibility)", unlock_observations)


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
