import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ServerTestCase
from watchpost import agent_process
from watchpost.agent_process import AgentProcess

SETTINGS = {"llm_enabled": False, "model": "m", "fast_poll_seconds": 30}
DOWN, UP = {"running": False}, {"running": True}


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


class AgentProcessTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.dir, self.clock = Path(folder.name), Clock()
        self.agent = AgentProcess(8080, agent_dir=self.dir, clock=self.clock)
        env = mock.patch.dict("os.environ", {"OLLAMA_URL": "http://127.0.0.1:11434", "AGENT_DATA": ""})
        env.start()
        self.addCleanup(env.stop)

    def patch(self, name, **kwargs):
        patcher = mock.patch.object(agent_process, name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_start_suggests_installing_a_missing_ollama_and_launches_nothing(self):
        self.patch("ollama_status", return_value=DOWN)
        self.patch("find_ollama", return_value=None)
        spawn = self.patch("_spawn")
        result = self.agent.start(SETTINGS)
        self.assertEqual((result["ok"], result["reason"]), (False, "not_installed"))
        self.assertEqual(result["install_url"], agent_process.INSTALL_URL)
        spawn.assert_not_called()

    def test_start_runs_ollama_first_then_the_agent(self):
        (self.dir / "main.py").write_text("")
        self.patch("ollama_status", side_effect=[DOWN, UP])
        self.patch("find_ollama", return_value="ollama")
        child = mock.Mock()
        child.wait.side_effect = subprocess.TimeoutExpired("agent", 1)
        child.poll.return_value = None
        spawn = self.patch("_spawn", return_value=child)
        result = self.agent.start(SETTINGS)
        self.assertTrue(result["ok"], result)
        serve, agent = spawn.call_args_list
        self.assertEqual(serve.args[0], ["ollama", "serve"])
        self.assertEqual(agent.args[0][-1], str(self.dir / "main.py"))
        self.assertEqual(agent.args[1]["WATCHPOST_URL"], "http://127.0.0.1:8080")
        self.patch("ollama_status", return_value=UP)
        self.assertTrue(self.agent.start(SETTINGS)["ok"])
        self.assertEqual(spawn.call_count, 2, "a second Start launches nothing")

    def test_start_reports_why_the_agent_ended(self):
        (self.dir / "main.py").write_text("import sys; print('no API token here'); sys.exit(2)")
        self.patch("ollama_status", return_value=UP)
        with mock.patch.object(agent_process, "AGENT_SETTLE_SECONDS", 30):
            result = self.agent.start(SETTINGS)
        self.assertFalse(result["ok"])
        self.assertIn("no API token here", result["message"])

    def test_stop_ends_an_agent_started_here(self):
        (self.dir / "main.py").write_text("import time; time.sleep(60)")
        self.patch("ollama_status", return_value=UP)
        with mock.patch.object(agent_process, "AGENT_SETTLE_SECONDS", 0.2):
            self.assertTrue(self.agent.start(SETTINGS)["ok"])
        child = self.agent.proc
        self.assertTrue(self.agent.stop(30)["ok"])
        self.assertIsNotNone(child.poll())
        self.assertIs(self.agent.running(30), False)

    def test_start_ollama_serves_only_when_it_is_down_and_leaves_the_agent_alone(self):
        self.patch("ollama_status", side_effect=[DOWN, UP, UP])
        self.patch("find_ollama", return_value="ollama")
        spawn = self.patch("_spawn")
        self.assertEqual(self.agent.start_ollama(), {"ok": True, "message": "Ollama was started"})
        self.assertEqual(self.agent.start_ollama(), {"ok": True, "message": "Ollama is running"})
        spawn.assert_called_once()
        self.assertEqual(spawn.call_args.args[0], ["ollama", "serve"])

    def test_running_follows_the_requests_of_an_agent_started_elsewhere(self):
        self.assertIsNone(self.agent.running(30))
        self.agent.polled()
        self.assertIs(self.agent.running(30), True)
        self.clock.now += 100
        self.assertIs(self.agent.running(30), False)


class AgentControlRouteTests(ServerTestCase):
    def test_only_a_signed_in_admin_controls_the_agent(self):
        created = self.client("admin").post(
            "/api/tokens", {"name": "soc", "role": "analyst", "capabilities": ["read", "agent"]})[1]
        headers, bot = {"Authorization": f"Bearer {created['token']}"}, self.client()
        for path in ("/api/agent/start", "/api/agent/ollama-start", "/api/agent/pause", "/api/agent/stop"):
            self.assertEqual(self.client("analyst").post(path, {})[0], 403, path)
            self.assertEqual(bot.post(path, {}, headers=headers)[0], 403, path)

    def test_pause_stop_and_the_status_the_page_reads(self):
        created = self.client("admin").post(
            "/api/tokens", {"name": "soc", "role": "analyst", "capabilities": ["read", "agent"]})[1]
        headers, bot, admin = {"Authorization": f"Bearer {created['token']}"}, self.client(), self.client("admin")
        self.assertIsNone(bot.get("/api/agent/config", headers=headers)[1]["stop"])
        self.assertTrue(admin.get("/api/agent/status")[1]["running"])
        self.assertEqual(admin.post("/api/agent/pause", {})[0], 200)
        self.assertFalse(admin.get("/api/agent/status")[1]["enabled"])
        self.assertEqual(admin.post("/api/agent/stop", {})[0], 200)
        self.assertTrue(bot.get("/api/agent/config", headers=headers)[1]["stop"])
        bot.get("/api/agent/config?stopping=1", headers=headers)
        self.assertFalse(admin.get("/api/agent/findings")[1]["status"]["running"])


if __name__ == "__main__":
    unittest.main()
