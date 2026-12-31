import unittest
from unittest import mock

from watchpost import host_health


class HostHealthTest(unittest.TestCase):
    def test_sample_reads_this_machine(self):
        out = host_health.sample(0.2)
        self.assertGreater(out["ram_total"], out["ram_used"])
        self.assertGreater(out["ram_used"], 0)
        self.assertTrue(0 <= out["cpu_percent"] <= 100)

    def test_gpu_lines(self):
        gpus = host_health.parse_gpus("NVIDIA GeForce GTX 1070, 7, 859, 8192, 30\nCard, [N/A], 1, 2, [N/A]\nbad\n")
        self.assertEqual(len(gpus), 2)
        self.assertEqual(gpus[0]["percent"], 7)
        self.assertEqual(gpus[0]["memory_total"], 8192 * 1024 * 1024)
        self.assertIsNone(gpus[1]["percent"])

    def test_model_runner_counts_as_ollama(self):
        table = {1: (0, "init"), 2: (1, "ollama app.exe"), 3: (2, "Ollama.exe"), 4: (3, "llama-server.exe"),
                 5: (1, "python.exe")}
        self.assertEqual(host_health._family(table, "ollama"), {2, 3, 4})

    def test_ollama_not_running(self):
        with mock.patch.object(host_health, "_ollama_get", side_effect=OSError("refused")):
            self.assertEqual(host_health.ollama_status(), {"running": False, "version": None, "models": []})


if __name__ == "__main__":
    unittest.main()
