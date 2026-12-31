import tempfile
import unittest
from pathlib import Path

import main


class ControlTests(unittest.TestCase):
    def test_only_a_new_stop_request_ends_the_agent(self):
        last = {}
        main.check_stop({"stop": "old"}, last)
        main.check_stop({"stop": "old"}, last)
        main.check_stop({"stop": None}, last)   # a restarted server
        with self.assertRaises(main.StopRequested):
            main.check_stop({"stop": "new"}, last)

    def test_stop_is_noticed_during_a_long_wait(self):
        replies, naps = iter([{"stop": None}, {"stop": "now"}]), []

        class Server:
            def config(self):
                return next(replies)

        with self.assertRaises(main.StopRequested):
            main.wait(Server(), 30, {"stop": None}, sleep=naps.append)
        self.assertEqual(naps, [5, 5])

    def test_one_agent_holds_the_lock(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "agent.lock"
            first = main.single_instance(path)
            self.assertIsNotNone(first)
            self.assertIsNone(main.single_instance(path))
            first.close()
            second = main.single_instance(path)
            self.assertIsNotNone(second)
            second.close()
