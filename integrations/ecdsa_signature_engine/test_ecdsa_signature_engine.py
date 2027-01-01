import unittest
from ecdsa_signature_engine import ECDSASignatureEngine

class TestECDSASignatureEngine(unittest.TestCase):
    def test_secp256r1(self):
        engine = ECDSASignatureEngine("secp256r1")
        engine.generate_keys()
        msg = b"ECDSA verification payload."
        sig = engine.sign(msg)
        self.assertTrue(engine.verify(msg, sig))
        self.assertFalse(engine.verify(b"Corrupted msg", sig))

    def test_secp256k1(self):
        engine = ECDSASignatureEngine("secp256k1")
        engine.generate_keys()
        msg = b"Bitcoin/Ethereum curve test."
        sig = engine.sign(msg)
        self.assertTrue(engine.verify(msg, sig))

    def test_pem_roundtrip(self):
        engine = ECDSASignatureEngine("secp256r1")
        engine.generate_keys()
        msg = b"PEM roundtrip payload"
        sig = engine.sign(msg)
        pub_pem = engine.export_public_key_pem()
        pub_key = ECDSASignatureEngine.load_public_key_pem(pub_pem)
        self.assertTrue(engine.verify(msg, sig, public_key=pub_key))

if __name__ == "__main__":
    unittest.main()
