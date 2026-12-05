"""Combine fresh path health, independently observed exits, and native AI unlock."""

from dataclasses import dataclass
from typing import Literal

HOUR = 3_600_000
BUSINESS = {"openai": "US", "gemini": "US", "claude": None}
STABILITY_GAP = 300_000


@dataclass(frozen=True)
class Observation:
    identity: str
    metric: str
    round_started: int
    observed_at: int
    result: Literal["success", "failed", "unknown"]
    exit_country: str | None = None
    exit_ip: str | None = None
    exit_checks: dict[str, str] | None = None


def stability_deadlines(rounds, now, health_urls):
    """Three complete, separated rounds; unknown or a failed round cannot be skipped."""
    if len(rounds) != 3:
        raise ValueError("Stability requires exactly three rounds")
    passed = []
    previous_end = None
    for row in rounds:
        start, end = row["round"], row["finished"]
        if (type(start) is not int or type(end) is not int or not 0 < start <= end <= now
                or (previous_end is not None and start < previous_end + STABILITY_GAP)):
            raise ValueError("Invalid stability round timing")
        previous_end = end
        own = {}
        for raw in row["records"]:
            item = Observation(**raw)
            if item.metric != "health" or item.round_started != start:
                raise ValueError("Unrelated stability observation")
            if (not start <= item.observed_at <= end or item.identity in own
                    or item.result not in {"success", "failed", "unknown"}):
                raise ValueError("Conflicting or invalid stability observation")
            own[item.identity] = item
        controls = (row.get("outage") is False and row.get("health_urls") == health_urls
                    and row.get("health_controls") == health_urls)
        passed.append({identity: item.observed_at + 12 * HOUR for identity, item in own.items()
                       if controls and item.result == "success" and now < item.observed_at + 12 * HOUR})
    return {identity: min(row[identity] for row in passed)
            for identity in passed[0].keys() & passed[1].keys() & passed[2].keys()}


def exit_region(evidence, hint=None):
    """Return eligibility country and whether its country label needs an asterisk."""
    if evidence and evidence.result == "failed":
        return None, False
    if evidence and evidence.exit_country and (evidence.exit_checks or evidence.exit_ip):
        return evidence.exit_country, evidence.result != "success"
    return hint, bool(hint)


def qualified_deadlines(identities, observations, now, *, census_outage=False, current_round=None,
                        region_hints=None):
    """Return ordinary, fresh and individual AI expiry sets for one input snapshot.

    Health and native unlock are independent: a recovered node may use an
    unexpired native unlock result, but cannot qualify while unreachable.
    """
    latest = {}
    hints = region_hints or {}
    for item in observations:
        if (item.metric not in (*BUSINESS, "health", "exit") or
                item.result not in {"success", "failed", "unknown"} or
                not 0 < item.round_started <= item.observed_at <= now):
            raise ValueError("Invalid verified observation")
        if item.result == "unknown" and item.metric != "exit":
            continue
        key = (item.identity, item.metric)
        previous = latest.get(key)
        order = (item.round_started, item.observed_at)
        if previous and order == (previous.round_started, previous.observed_at) and item != previous:
            raise ValueError("Conflicting observations of the same node and metric")
        if not previous or order > (previous.round_started, previous.observed_at):
            latest[key] = item

    ordinary, fresh = {}, {}
    ai = {business: {} for business in BUSINESS}
    for name, identity in identities.items():
        health = latest.get((identity, "health"))
        if not health or health.result != "success":
            continue
        normal = health.observed_at + 12 * HOUR
        extended = health.observed_at + 24 * HOUR if census_outage else normal
        if now < extended:
            ordinary[name] = extended
        if now >= normal or (current_round is not None and health.round_started != current_round):
            continue
        fresh[name] = normal
        exit_evidence = latest.get((identity, "exit"))
        if exit_evidence and exit_evidence.round_started != health.round_started:
            # Do not use an earlier observation as authoritative in the current cycle.
            exit_evidence = None
        effective_country, _ = exit_region(exit_evidence, hints.get(name))
        for business, country in BUSINESS.items():
            item = latest.get((identity, business))
            if not item or item.result != "success":
                continue
            expiry = min(normal, item.observed_at + 12 * HOUR)
            if country:
                if effective_country != country:
                    continue
                if exit_evidence and exit_evidence.exit_country:
                    expiry = min(expiry, exit_evidence.observed_at + 12 * HOUR)
            if now < expiry:
                ai[business][name] = expiry
    return ordinary, fresh, ai
