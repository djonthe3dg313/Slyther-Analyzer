
import unittest
from mayo_multivariate_engine import MAYOEngine

class TestMAYOEngine(unittest.TestCase):
    def test_mayo_roundtrip(self):
        engine = MAYOEngine()
        pk, sk = engine.generate_keypair()
        message = b"MAYO Post-Quantum Multivariate Signature Payload"
        sig = engine.sign(sk, message)
        valid = engine.verify(pk, message, sig)
        self.assertTrue(valid)
