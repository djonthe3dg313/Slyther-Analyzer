import unittest
import hashlib
from sha3_hash_engine import SHA3HashEngine

class TestSHA3HashEngine(unittest.TestCase):
    def test_sha3_256(self):
        engine = SHA3HashEngine("sha3_256")
        engine.update(b"SHA-3 test message")
        expected = hashlib.sha3_256(b"SHA-3 test message").hexdigest()
        self.assertEqual(engine.hexdigest(), expected)

    def test_shake128_xof(self):
        engine = SHA3HashEngine("shake_128")
        engine.update(b"Extendable output function test")
        out32 = engine.hexdigest(32)
        out64 = engine.hexdigest(64)
        self.assertEqual(len(out32), 64)
        self.assertEqual(len(out64), 128)
        self.assertTrue(out64.startswith(out32))

if __name__ == "__main__":
    unittest.main()
