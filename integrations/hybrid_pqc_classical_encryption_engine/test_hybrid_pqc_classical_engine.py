
import unittest
from hybrid_pqc_classical_engine import HybridPQCClassicalEngine

class TestHybridPQCClassicalEngine(unittest.TestCase):
    def test_hybrid_encrypt_decrypt(self):
        engine = HybridPQCClassicalEngine()
        pk, sk = engine.generate_keypair()
        plaintext = b"Hybrid Quantum-Classical Confidential Data Stream"
        aad = b"header_metadata_v1"
        
        header, ciphertext = engine.encrypt(pk, plaintext, aad)
        decrypted = engine.decrypt(sk, header, ciphertext, aad)
        self.assertEqual(decrypted, plaintext)

    def test_tamper_rejection(self):
        engine = HybridPQCClassicalEngine()
        pk, sk = engine.generate_keypair()
        header, ciphertext = engine.encrypt(pk, b"Secret")
        with self.assertRaises(ValueError):
            engine.decrypt(sk, header, ciphertext, aad=b"tampered_aad")
