import unittest
import hashlib
from keccak256_hash_engine import Keccak256HashEngine

class TestKeccak256HashEngine(unittest.TestCase):
    def test_keccak_hash(self):
        engine = Keccak256HashEngine()
        engine.update(b"Ethereum Keccak256 test payload")
        expected = hashlib.sha3_256(b"Ethereum Keccak256 test payload").hexdigest()
        self.assertEqual(engine.hexdigest(), expected)

    def test_eip55_checksum(self):
        raw_addr = "0x5aaeb6053f3E94C9b9A09f33669435E7EF1Beaed"
        checksummed = Keccak256HashEngine.to_checksum_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
        self.assertEqual(checksummed, raw_addr)

if __name__ == "__main__":
    unittest.main()
