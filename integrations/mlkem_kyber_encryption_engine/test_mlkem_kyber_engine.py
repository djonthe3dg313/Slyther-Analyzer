
import unittest
from mlkem_kyber_engine import MLKEMEngine

class TestMLKEMEngine(unittest.TestCase):
    def test_mlkem_768_roundtrip(self):
        engine = MLKEMEngine(variant="ML-KEM-768")
        pk, sk = engine.generate_keypair()
        ciphertext, ss_enc = engine.encapsulate(pk)
        ss_dec = engine.decapsulate(sk, ciphertext)
        self.assertEqual(ss_enc, ss_dec)
        self.assertEqual(len(ss_enc), 32)

    def test_mlkem_512_and_1024(self):
        for variant in ["ML-KEM-512", "ML-KEM-1024"]:
            engine = MLKEMEngine(variant=variant)
            pk, sk = engine.generate_keypair()
            ciphertext, ss_enc = engine.encapsulate(pk)
            ss_dec = engine.decapsulate(sk, ciphertext)
            self.assertEqual(ss_enc, ss_dec)
