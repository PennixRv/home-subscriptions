import unittest

from qualification import HOUR, Observation, qualified_deadlines


def found(metric, hour, result="success", country=None, *, identity="effective-path", offset=0, ip=None):
    stamp = hour * HOUR
    return Observation(identity, metric, stamp, stamp + offset, result, country, ip)


class QualificationTest(unittest.TestCase):
    def test_late_results_and_path_change_cannot_revive_a_failed_node(self):
        passed = found("health", 1, offset=1)
        failed = found("health", 7, "failed", offset=1)
        unknown = found("health", 13, "unknown")
        nodes = {"original": "effective-path", "changed": "changed-dialer"}
        ordinary, fresh, ai = qualified_deadlines(
            nodes, [failed, unknown, passed], 14 * HOUR, census_outage=True,
        )
        self.assertEqual((ordinary, fresh), ({}, {}))
        self.assertTrue(all(not pool for pool in ai.values()))
        ordinary, _, _ = qualified_deadlines(
            nodes, [failed, unknown, passed, found("health", 14)], 14 * HOUR,
        )
        self.assertEqual(ordinary, {"original": 26 * HOUR})

    def test_outage_only_extends_ordinary_eligibility_from_the_last_success(self):
        nodes = {"node": "effective-path"}
        events = [found("health", 1), found("openai", 5, country="US"), found("health", 13, "unknown")]
        ordinary, fresh, ai = qualified_deadlines(nodes, events, 13 * HOUR, census_outage=True)
        self.assertEqual(ordinary, {"node": 25 * HOUR})
        self.assertEqual(fresh, {})
        self.assertEqual(ai["openai"], {})
        self.assertEqual(qualified_deadlines(nodes, events, 25 * HOUR, census_outage=True)[0], {})

    def test_current_unknown_cannot_grant_new_special_eligibility(self):
        events = [found("health", 1), found("health", 7, "unknown"), found("claude", 7)]
        ordinary, fresh, ai = qualified_deadlines({"node": "effective-path"}, events, 7 * HOUR,
                                                  current_round=7 * HOUR)
        self.assertIn("node", ordinary)
        self.assertFalse(fresh)
        self.assertFalse(ai["claude"])

    def test_business_geography_freshness_and_failure_are_independent(self):
        nodes = {"node": "effective-path"}
        events = [
            found("health", 5),
            found("exit", 5, country="US", ip="8.8.8.8"),
            found("openai", 5, country="US"),
            found("gemini", 5, country="US"),
            found("gemini", 11, "failed"),
            found("claude", 5),
        ]
        _, _, ai = qualified_deadlines(nodes, events, 12 * HOUR)
        self.assertEqual(ai, {"openai": {"node": 17 * HOUR}, "claude": {"node": 17 * HOUR}, "gemini": {}})
        events += [found("openai", 12, "failed"), found("openai", 5, country="US")]
        _, _, ai = qualified_deadlines(nodes, events, 12 * HOUR)
        self.assertFalse(ai["openai"])
        self.assertEqual(ai["claude"], {"node": 17 * HOUR})

    def test_native_us_label_never_substitutes_for_current_path_exit(self):
        nodes = {"node": "effective-path"}
        events = [found("health", 8), found("openai", 7, country="US"), found("claude", 7)]
        for evidence in ([], [found("exit", 7, country="US", ip="8.8.8.8")],
                         [found("exit", 8, country="SG", ip="8.8.8.8")],
                         [found("exit", 8, country="US")],
                         [found("exit", 8, country="US", ip="8.8.8.8", identity="other")],
                         [found("exit", 8, country="US", ip="8.8.8.8"),
                          found("exit", 8, "unknown", offset=1)]):
            ordinary, _, ai = qualified_deadlines(nodes, events + evidence, 9 * HOUR)
            self.assertIn("node", ordinary)
            self.assertNotIn("node", ai["openai"])
            self.assertIn("node", ai["claude"])

    def test_inconsistent_or_future_observations_fail_validation(self):
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            qualified_deadlines({}, [found("health", 1), found("health", 1, "failed")], 2 * HOUR)
        with self.assertRaisesRegex(ValueError, "Invalid"):
            qualified_deadlines({}, [found("health", 3)], 2 * HOUR)

    def test_upstream_hint_has_equal_country_eligibility_but_never_overrides_measurement(self):
        now = 7 * HOUR
        events = [found("health", 7), found("openai", 7), found("gemini", 7, "failed")]
        for result, country, checks, eligible in (
            ("unknown", None, {"trace": "timeout", "json": "http_429"}, True),
            ("unknown", "SG", {"trace": "SG", "json": "http_429"}, False),
            ("failed", None, {"trace": "US", "json": "SG"}, False),
            ("success", "US", {"trace": "US", "json": "US"}, True),
        ):
            with self.subTest(result=result, country=country):
                evidence = Observation("effective-path", "exit", now, now, result, country, None, checks)
                _, _, groups = qualified_deadlines({"node": "effective-path"}, events + [evidence], now,
                                                    region_hints={"node": "US"})
                self.assertEqual("node" in groups["openai"], eligible)
                self.assertFalse(groups["gemini"])

    def test_recovered_health_can_reuse_unexpired_native_unlock(self):
        nodes = {"node": "effective-path"}
        observations = [
            found("health", 1), found("openai", 1, country="US"),
            found("health", 7, "failed"),
        ]
        ordinary, _, ai = qualified_deadlines(nodes, observations, 7 * HOUR)
        self.assertNotIn("node", ordinary)
        self.assertFalse(ai["openai"])
        observations.extend([found("health", 8), found("exit", 8, country="US", ip="8.8.8.8")])
        self.assertIn("node", qualified_deadlines(nodes, observations, 8 * HOUR)[2]["openai"])
        self.assertFalse(qualified_deadlines(nodes, observations, 13 * HOUR)[2]["openai"])
