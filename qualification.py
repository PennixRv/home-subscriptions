"""Combine fresh path health with the current native AI unlock results."""

from dataclasses import dataclass
from typing import Literal

HOUR = 3_600_000
BUSINESS = {"openai": "US", "gemini": "US", "claude": None}


@dataclass(frozen=True)
class Observation:
    identity: str
    metric: str
    round_started: int
    observed_at: int
    result: Literal["success", "failed", "unknown"]
    exit_country: str | None = None


def qualified_deadlines(identities, observations, now, *, census_outage=False):
    """Return ordinary, fresh and individual AI expiry sets for one input snapshot.

    Health and native unlock are independent: a recovered node may use an
    unexpired native unlock result, but cannot qualify while unreachable.
    """
    latest = {}
    for item in observations:
        if (item.metric not in (*BUSINESS, "health") or
                item.result not in {"success", "failed", "unknown"} or
                not 0 < item.round_started <= item.observed_at <= now):
            raise ValueError("Invalid verified observation")
        if item.result == "unknown":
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
        if now >= normal:
            continue
        fresh[name] = normal
        for business, country in BUSINESS.items():
            item = latest.get((identity, business))
            if not item or item.result != "success" or (country and item.exit_country != country):
                continue
            expiry = min(normal, item.observed_at + 12 * HOUR)
            if now < expiry:
                ai[business][name] = expiry
    return ordinary, fresh, ai
