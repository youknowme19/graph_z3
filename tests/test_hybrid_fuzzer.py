import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from core.binary_loader import BinaryLoader
from core.hybrid_fuzzer import load_fuzzer_dir, run_hybrid_fuzz, _is_native_executable
from core.interfaces import AnalysisBackendProvider, verify_live_crash


_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_DEMO_BIN = os.path.join(_ROOT, "data", "samples", "demo_multi_cwe.bin")
_SECURE_BIN = os.path.join(_ROOT, "data", "samples", "secure_program.bin")


class TestHybridFuzzer(unittest.TestCase):
    def test_foreign_binary_skips_native_exec_safely(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
            fake_elf = tf.name
        try:
            res = run_hybrid_fuzz(fake_elf, verify_fn=verify_live_crash, budget_seconds=0.2)
            if os.uname().sysname.lower() == "darwin":
                self.assertEqual(res.backend, "skipped")
                self.assertEqual(res.crashes, [])
        finally:
            os.unlink(fake_elf)

    def test_afl_and_libafl_dir_ingestion_plus_concolic_seed_fallback(self):
        self.assertTrue(os.path.exists(_DEMO_BIN))
        with tempfile.TemporaryDirectory() as tmp:
            q_dir = os.path.join(tmp, "default", "queue")
            c_dir = os.path.join(tmp, "default", "crashes")
            os.makedirs(q_dir)
            os.makedirs(c_dir)
            with open(os.path.join(q_dir, "id:000000"), "wb") as fh:
                fh.write(b"Fhello")
            with open(os.path.join(c_dir, "id:000000,sig:11"), "wb") as fh:
                fh.write(b"B" + b"A" * 64)

            q_seeds, crashes, kind = load_fuzzer_dir(tmp)
            self.assertEqual(kind, "afl++_queue")
            self.assertEqual(len(q_seeds), 1)
            self.assertEqual(len(crashes), 1)

            # Even with max_steps=1 (symbolic engine starved), AFL++ crash dir surfaces VERIFIED crash
            provider = AnalysisBackendProvider(
                _DEMO_BIN,
                max_steps=1,
                timeout_seconds=10.0,
                enable_fuzz=True,
                fuzz_dir=tmp,
            )
            vulns = provider.scan_vulnerabilities()
            self.assertGreaterEqual(len(vulns), 1)
            self.assertTrue(any(v.get("fuzz_confirmed") for v in vulns))
            self.assertEqual(provider.scheduler_telemetry["hybrid_fuzzer"]["backend"], "afl++_queue")

    def test_libafl_layout_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "corpus"))
            with open(os.path.join(tmp, "corpus", "seed1"), "wb") as fh:
                fh.write(b"Shello")
            q_seeds, crashes, kind = load_fuzzer_dir(tmp)
            self.assertEqual(kind, "libafl_queue")
            self.assertEqual(q_seeds, [b"Shello"])
            self.assertEqual(crashes, [])

    def test_native_hybrid_demo_finds_overflow_and_format_string_cleanly(self):
        self.assertTrue(os.path.exists(_DEMO_BIN))
        loader = BinaryLoader(_DEMO_BIN)
        loader.analyze()
        provider = AnalysisBackendProvider(
            _DEMO_BIN,
            max_steps=300,
            symbolic_input_size=32,
            timeout_seconds=15.0,
            enable_fuzz=True,
            fuzz_budget_seconds=0.45,
            _shared_loader=loader,
        )
        vulns = provider.scan_vulnerabilities()
        types = {v["vuln_type"] for v in vulns}
        self.assertIn("STACK_OVERFLOW", types)
        self.assertIn("TAINT_CONTROLLED_FORMAT_STRING", types)
        self.assertFalse(any(v.get("function_name") == "process_safe_note" for v in vulns))
        tel = provider.scheduler_telemetry["hybrid_fuzzer"]
        self.assertGreater(tel.get("execs", 0), 0)
        self.assertGreater(tel.get("exec_per_sec", 0.0), 0.0)

    def test_hybrid_secure_program_no_false_positives(self):
        if not os.path.exists(_SECURE_BIN):
            self.skipTest("secure_program.bin absent")
        provider = AnalysisBackendProvider(
            _SECURE_BIN,
            max_steps=200,
            timeout_seconds=10.0,
            enable_fuzz=True,
            fuzz_budget_seconds=0.35,
        )
        vulns = provider.scan_vulnerabilities()
        self.assertEqual(vulns, [])


if __name__ == "__main__":
    unittest.main()
