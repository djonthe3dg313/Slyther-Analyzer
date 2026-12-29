import unittest
from dilithium_mldsa_signature_engine import MLDSAEngine

class TestMLDSAEngine(unittest.TestCase):
    def test_dilithium3_sign_verify(self):
        engine = MLDSAEngine("Dilithium3")
        engine.generate_keys()
        msg = b"Post-quantum lattice signature payload."
        sig = engine.sign(msg)
        self.assertTrue(engine.verify(msg, sig))

    def test_dilithium_tamper(self):
        engine = MLDSAEngine("Dilithium2")
        engine.generate_keys()
        msg = b"Authentic message"
        sig = engine.sign(msg)
        self.assertFalse(engine.verify(b"Altered message", sig))

    def test_modes(self):
        for mode in ["Dilithium2", "Dilithium3", "Dilithium5"]:
            eng = MLDSAEngine(mode)
            eng.generate_keys()
            s = eng.sign(b"Mode test")
            self.assertTrue(eng.verify(b"Mode test", s))

if __name__ == "__main__":
    unittest.main()
