import unittest
from eddsa_signature_engine import EdDSASignatureEngine

class TestEdDSASignatureEngine(unittest.TestCase):
    def test_ed25519(self):
        engine = EdDSASignatureEngine("ed25519")
        engine.generate_keys()
        msg = b"Ed25519 fast signature message."
        sig = engine.sign(msg)
        self.assertTrue(engine.verify(msg, sig))
        self.assertFalse(engine.verify(b"Corrupted msg", sig))

    def test_ed448(self):
        engine = EdDSASignatureEngine("ed448")
        engine.generate_keys()
        msg = b"Ed448 high-security signature message."
        sig = engine.sign(msg)
        self.assertTrue(engine.verify(msg, sig))

    def test_batch_verify(self):
        items = []
        for _ in range(5):
            eng = EdDSASignatureEngine("ed25519")
            eng.generate_keys()
            m = f"Message {_}".encode()
            s = eng.sign(m)
            items.append((eng.public_key, m, s))
        self.assertTrue(EdDSASignatureEngine.batch_verify(items))

if __name__ == "__main__":
    unittest.main()
