
import unittest
from ntru_lattice_engine import NTRUEngine

class TestNTRUEngine(unittest.TestCase):
    def test_ntru_encrypt_decrypt(self):
        engine = NTRUEngine()
        pk, sk = engine.generate_keypair()
        message = b"PQC NTRU Test Payload"
        ct = engine.encrypt(pk, message)
        decrypted = engine.decrypt(sk, ct)
        self.assertEqual(decrypted, message)
