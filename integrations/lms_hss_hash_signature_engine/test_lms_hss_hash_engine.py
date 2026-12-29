
import unittest
from lms_hss_hash_engine import LMSHSSEngine

class TestLMSHSSEngine(unittest.TestCase):
    def test_lms_stateful_roundtrip(self):
        engine = LMSHSSEngine(height=3)
        pk, sk = engine.generate_keypair()
        msg = b"NIST SP 800-208 LMS Stateful Hash Signature"
        sig = engine.sign(sk, msg)
        valid = engine.verify(pk, msg, sig)
        self.assertTrue(valid)

    def test_state_exhaustion(self):
        engine = LMSHSSEngine(height=2)
        pk, sk = engine.generate_keypair()
        for i in range(4):
            engine.sign(sk, f"msg_{i}".encode())
        with self.assertRaises(RuntimeError):
            engine.sign(sk, b"exceeded")
