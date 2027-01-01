import unittest
import hashlib
from sha2_hash_engine import SHA2HashEngine

class TestSHA2HashEngine(unittest.TestCase):
    def test_sha256_vector(self):
        engine = SHA2HashEngine("sha256")
        engine.update(b"abc")
        expected = hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(engine.hexdigest(), expected)

    def test_sha512_vector(self):
        engine = SHA2HashEngine("sha512")
        engine.update(b"The quick brown fox jumps over the lazy dog")
        expected = hashlib.sha512(b"The quick brown fox jumps over the lazy dog").hexdigest()
        self.assertEqual(engine.hexdigest(), expected)

    def test_hmac_sha2(self):
        key = b"secret_key"
        msg = b"hmac message payload"
        mac = SHA2HashEngine.hmac_sha2(key, msg, "sha256")
        self.assertEqual(len(mac), 32)

if __name__ == "__main__":
    unittest.main()
