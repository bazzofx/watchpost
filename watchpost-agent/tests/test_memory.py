import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from agent import Agent
from state import State, iso, now
from tests.test_agent import NGINX, SETTINGS, WEB_SHELL, FakeModel, FakeWatchpost, event, run_of

MEMORY = {"id": 7, "verdict": "false_positive", "reason": "health check", "detectors": ["service_shell"],
          "host": "web01", "program": "/usr/bin/dash", "command": "sh -c id", "address": "", "suppress": False}


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.state = State(Path(self.folder.name) / "agent.db")
        self.addCleanup(self.state.close)
        self.watchpost, self.model = FakeWatchpost([NGINX, WEB_SHELL]), FakeModel()
        self.agent = Agent(self.state, self.watchpost, self.model)

    def cycle(self, *memories, **settings):
        run = self.agent.cycle({**SETTINGS, "memories": list(memories), **settings})
        self.agent.report(run)
        return self.watchpost.runs[-1]

    def test_a_match_labels_the_finding_and_is_counted_once(self):
        run = self.cycle(MEMORY)
        self.assertEqual(self.watchpost.findings[0]["memory"], [7])
        self.assertEqual(self.watchpost.findings[0]["subjects"][0]["command"], "sh -c id")
        self.assertEqual(run["memory_hits"], {7: 1})
        self.assertEqual(self.cycle(MEMORY)["memory_hits"], {})

    def test_the_model_is_told_the_verdict(self):
        seen = []
        original = self.model.analyse
        self.model.analyse = lambda model, bundle: seen.append(bundle) or original(model, bundle)
        self.cycle(MEMORY)
        self.assertEqual(seen[0]["analyst_history"], [{"verdict": "false_positive", "reason": "health check"}])

    def test_the_model_is_given_the_typed_notes(self):
        self.cycle(remarks=["web01 is patched on Saturday", "x" * 3000])
        # The list is bounded, so a long one cannot crowd out the events.
        self.assertEqual(self.model.calls[0]["analyst_notes"], ["web01 is patched on Saturday"])
        self.assertEqual(len(self.watchpost.findings), 1)   # a note drops nothing

    def test_dont_raise_again_drops_the_lead_and_says_so(self):
        run = self.cycle({**MEMORY, "suppress": True})
        self.assertEqual(self.watchpost.findings, [])
        self.assertIn("remembered", [line["action"] for line in run["activity"]])

    def test_another_host_program_or_detector_is_not_covered(self):
        for changes in ({"host": "db01"}, {"program": "/usr/bin/bash"}, {"command": "sh -c whoami"},
                        {"detectors": ["rare_program"]}, {"address": "203.0.113.9"}):
            self.setUp()
            self.cycle({**MEMORY, "suppress": True, **changes})
            self.assertEqual(len(self.watchpost.findings), 1, changes)

    def test_a_threat_listed_event_is_never_dropped(self):
        self.watchpost.stored = [NGINX, {**WEB_SHELL, "threat": "feed:x"}]
        self.cycle({**MEMORY, "suppress": True})
        self.assertEqual(len(self.watchpost.findings), 1)

    def test_weak_leads_and_new_log_shapes_go_to_the_notebook_once(self):
        old = iso(now() - timedelta(days=2))
        self.state.store_events([event(1)])
        self.state.conn.execute("UPDATE hosts SET first_seen = ?", (old,))
        self.watchpost.stored = [event(2, message="widget 12 jammed"), event(3, message="widget 99 jammed"),
                                 run_of(4, "/usr/bin/lsof", "lsof -i")]
        self.state.put("cursor", 1)
        self.cycle()
        self.cycle()
        self.assertEqual(sorted(n["kind"] for n in self.watchpost.notes), ["new_log", "weak_lead"])
        self.assertEqual(self.watchpost.findings, [])


if __name__ == "__main__":
    unittest.main()
