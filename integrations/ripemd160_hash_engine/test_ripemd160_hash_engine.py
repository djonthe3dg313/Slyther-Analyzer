import unittest
from ripemd160_hash_engine import RIPEMD160Engine

class TestRIPEMD160Engine(unittest.TestCase):
    def test_ripemd160_hash(self):
        engine = RIPEMD160Engine()
        engine.update(b"abc")
        res = engine.digest()
        self.assertEqual(len(res), 20)

    def test_bitcoin_hash160(self):
        pubkey = b"0450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6"
        h160 = RIPEMD160Engine.bitcoin_hash160(bytes.fromhex(pubkey.decode("ascii")))
        self.assertEqual(len(h160), 20)

if __name__ == "__main__":
    unittest.main()
