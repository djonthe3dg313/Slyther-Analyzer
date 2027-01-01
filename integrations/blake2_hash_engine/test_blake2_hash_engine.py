import unittest
import hashlib
from blake2_hash_engine import BLAKE2HashEngine

class TestBLAKE2HashEngine(unittest.TestCase):
    def test_blake2b_basic(self):
        engine = BLAKE2HashEngine("blake2b", digest_size=64)
        engine.update(b"BLAKE2b message digest payload")
        expected = hashlib.blake2b(b"BLAKE2b message digest payload", digest_size=64).hexdigest()
        self.assertEqual(engine.hexdigest(), expected)

    def test_blake2s_keyed(self):
        key = b"secret_mac_key_123"
        engine = BLAKE2HashEngine("blake2s", digest_size=32, key=key)
        engine.update(b"Authenticated MAC payload")
        expected = hashlib.blake2s(b"Authenticated MAC payload", digest_size=32, key=key).hexdigest()
        self.assertEqual(engine.hexdigest(), expected)

if __name__ == "__main__":
    unittest.main()
