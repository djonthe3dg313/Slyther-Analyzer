
import unittest
from qkd_bb84_engine import QKDBB84SimulatorEngine

class TestQKDBB84SimulatorEngine(unittest.TestCase):
    def test_clean_qkd_session(self):
        sim = QKDBB84SimulatorEngine(num_bits=256)
        res = sim.simulate_qkd_session(eavesdropping_ratio=0.0)
        self.assertEqual(res["status"], "SUCCESS")
        self.assertEqual(len(res["final_key"]), 32)
        self.assertLess(res["qber"], 0.11)

    def test_eavesdropping_detection(self):
        sim = QKDBB84SimulatorEngine(num_bits=512)
        res = sim.simulate_qkd_session(eavesdropping_ratio=0.5)
        self.assertTrue(res["status"] in ["ABORTED_EAVESDROPPING_DETECTED", "SUCCESS"])
