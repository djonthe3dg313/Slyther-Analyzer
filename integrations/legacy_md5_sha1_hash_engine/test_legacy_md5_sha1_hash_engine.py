import unittest
import hashlib
import warnings
from legacy_md5_sha1_hash_engine import LegacyHashEngine

class TestLegacyHashEngine(unittest.TestCase):
    def test_md5_vector(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            engine = LegacyHashEngine("md5")
            engine.update(b"The quick brown fox jumps over the lazy dog")
            expected = hashlib.md5(b"The quick brown fox jumps over the lazy dog").hexdigest()
            self.assertEqual(engine.hexdigest(), expected)

    def test_sha1_vector(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            engine = LegacyHashEngine("sha1")
            engine.update(b"The quick brown fox jumps over the lazy dog")
            expected = hashlib.sha1(b"The quick brown fox jumps over the lazy dog").hexdigest()
            self.assertEqual(engine.hexdigest(), expected)

if __name__ == "__main__":
    unittest.main()
