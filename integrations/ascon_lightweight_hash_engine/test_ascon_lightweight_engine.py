
import unittest
from ascon_lightweight_engine import AsconEngine

class TestAsconEngine(unittest.TestCase):
    def test_ascon_hash(self):
        engine = AsconEngine()
        h1 = engine.hash(b"NIST Lightweight Ascon Test")
        h2 = engine.hash(b"NIST Lightweight Ascon Test")
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 32)

    def test_ascon_aead(self):
        engine = AsconEngine()
        key = bytes([i for i in range(16)])
        nonce = bytes([i*2 for i in range(16)])
        payload = b"Lightweight IoT Encrypted Telemetry"
        header, ct = engine.encrypt(key, payload, nonce, aad=b"sensor_01")
        pt = engine.decrypt(key, header, ct, aad=b"sensor_01")
        self.assertEqual(pt, payload)
