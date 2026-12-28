
import unittest
from sqisign_isogeny_engine import SQIsignEngine

class TestSQIsignEngine(unittest.TestCase):
    def test_sqisign_roundtrip(self):
        engine = SQIsignEngine()
        pk, sk = engine.generate_keypair()
        message = b"SQIsign Post-Quantum Signature Verification"
        sig = engine.sign(sk, message)
        is_valid = engine.verify(pk, message, sig)
        self.assertTrue(is_valid)
