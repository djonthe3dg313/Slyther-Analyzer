import unittest
from blake3_hash_engine import BLAKE3Engine

class TestBLAKE3Engine(unittest.TestCase):
    def test_basic_hash(self):
        engine = BLAKE3Engine()
        engine.update(b"BLAKE3 tree hashing message payload")
        out = engine.hexdigest(32)
        self.assertEqual(len(out), 64)

    def test_arbitrary_length_xof(self):
        engine = BLAKE3Engine()
        engine.update(b"XOF output test")
        out100 = engine.hexdigest(100)
        self.assertEqual(len(out100), 200)

    def test_keyed_mode(self):
        key = b"0123456789abcdef0123456789abcdef"
        e1 = BLAKE3Engine(key=key)
        e1.update(b"Keyed message")
        e2 = BLAKE3Engine()
        e2.update(b"Keyed message")
        self.assertNotEqual(e1.hexdigest(32), e2.hexdigest(32))

if __name__ == "__main__":
    unittest.main()
