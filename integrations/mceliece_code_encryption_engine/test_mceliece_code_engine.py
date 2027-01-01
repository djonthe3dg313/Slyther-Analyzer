
import unittest
from mceliece_code_engine import ClassicMcElieceEngine

class TestClassicMcElieceEngine(unittest.TestCase):
    def test_mceliece_roundtrip(self):
        engine = ClassicMcElieceEngine(n=128, k=64, t=4)
        pk, sk = engine.generate_keypair()
        ct, ss_enc = engine.encapsulate(pk)
        ss_dec = engine.decapsulate(sk, ct)
        self.assertEqual(ss_enc, ss_dec)
        self.assertEqual(len(ss_enc), 32)
