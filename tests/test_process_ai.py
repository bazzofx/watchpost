"""Analyze with AI: the local model's advice on excluding learned commands. The model is stubbed."""

import json
from unittest import mock

from watchpost import agent_api, agent_chat, process_ai, process_learning

from .helpers import ServerTestCase
from .test_process_learning import PG, Base, audit_event


def reply(*results):
    return {"message": {"content": json.dumps({"results": list(results)})}}


class ProcessAiTests(Base):
    def setUp(self):
        super().setUp()
        self.learn(audit_event(), audit_event())
        self.pattern = process_learning.detail(self.conn, "web01")["patterns"][0]["id"]

    def analyze(self, send, ids=None):
        with mock.patch.object(agent_chat, "_send", send):
            return process_ai.analyze(self.conn, "web01", [self.pattern] if ids is None else ids)

    def test_the_model_gets_the_stored_command_and_its_answer_is_returned(self):
        send = mock.Mock(return_value=reply({"id": self.pattern, "confidence": 92, "reason": "A health check."}))
        out = self.analyze(send)
        self.assertEqual(out["results"], [{"id": self.pattern, "confidence": 92, "reason": "A health check."}])
        question = json.loads(send.call_args[0][1]["messages"][1]["content"])
        self.assertEqual((question["server"], question["commands"][0]["program"]), ("web01", PG))

    def test_analyzing_excludes_nothing(self):
        self.analyze(mock.Mock(return_value=reply({"id": self.pattern, "confidence": 100, "reason": "Safe."})))
        info = process_learning.detail(self.conn, "web01")
        self.assertEqual((info["exceptions"], info["patterns"][0]["status"]), ([], "pending"))

    def test_a_skipped_or_unusable_answer_has_no_confidence(self):
        for result in ({"id": self.pattern + 99, "confidence": 90, "reason": "Other."},
                       {"id": self.pattern, "confidence": 250, "reason": "Too much."},
                       {"id": self.pattern, "confidence": "high", "reason": "Not a number."}):
            out = self.analyze(mock.Mock(return_value=reply(result)))
            self.assertIsNone(out["results"][0]["confidence"], result)

    def test_a_fraction_is_read_as_a_percentage(self):
        out = self.analyze(mock.Mock(return_value=reply({"id": self.pattern, "confidence": 0.8, "reason": "ok"})))
        self.assertEqual(out["results"][0]["confidence"], 80)

    def test_bad_requests_and_a_stopped_model_are_refused(self):
        for ids in ([], "1", [True], list(range(1, process_ai.BATCH + 2)), [self.pattern + 99]):
            with self.assertRaises(agent_api.AgentApiError, msg=ids):
                self.analyze(mock.Mock(), ids)
        with self.assertRaisesRegex(agent_api.AgentApiError, "Is it running"):
            self.analyze(mock.Mock(side_effect=OSError("refused")))
        self.assertFalse(agent_chat._BUSY.locked())


class ProcessAiRouteTests(ServerTestCase):
    def test_only_an_admin_may_ask_the_model(self):
        body = {"host": "web01", "pattern_ids": [1]}
        for role, expected in (("viewer", 403), ("analyst", 403)):
            self.assertEqual(self.client(role).request("POST", "/api/endpoints/process/analyze", body)[0], expected)
