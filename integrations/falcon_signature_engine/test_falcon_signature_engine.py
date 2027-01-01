import unittest
from falcon_signature_engine import FalconSignatureEngine

class TestFalconSignatureEngine(unittest.TestCase):
    def test_falcon512_sign_verify(self):
        engine = FalconSignatureEngine(512)
        engine.generate_keys()
        msg = b"Falcon-512 signature payload."
        sig = engine.sign(msg)
        self.assertTrue(engine.verify(msg, sig))

    def test_falcon1024_sign_verify(self):
        engine = FalconSignatureEngine(1024)
        engine.generate_keys()
        msg = b"Falcon-1024 signature payload."
        sig = engine.sign(msg)
        self.assertTrue(engine.verify(msg, sig))

    def test_falcon_tamper(self):
        engine = FalconSignatureEngine(512)
        engine.generate_keys()
        msg = b"Authentic payload"
        sig = engine.sign(msg)
        self.assertFalse(engine.verify(b"Tampered payload", sig))

if __name__ == "__main__":
    unittest.main()
