
import unittest
from chacha20_poly1305_pqc_engine import ChaCha20Poly1305PQCEngine

class TestChaCha20Poly1305PQCEngine(unittest.TestCase):
    def test_chacha20_roundtrip(self):
        engine = ChaCha20Poly1305PQCEngine()
        payload = b"High-Speed Mobile Quantum-Resistant Stream"
        aad = b"packet_header_404"
        header, ct = engine.encrypt(payload, aad)
        decrypted = engine.decrypt(header, ct, aad)
        self.assertEqual(decrypted, payload)

    def test_mac_failure(self):
        engine = ChaCha20Poly1305PQCEngine()
        header, ct = engine.encrypt(b"Payload")
        tampered_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with self.assertRaises(ValueError):
            engine.decrypt(header, tampered_ct)
