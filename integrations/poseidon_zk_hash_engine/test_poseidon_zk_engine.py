
import unittest
from poseidon_zk_engine import PoseidonZKEngine

class TestPoseidonZKEngine(unittest.TestCase):
    def test_poseidon_hash(self):
        engine = PoseidonZKEngine()
        h1 = engine.hash([b"zk_witness_1", b"zk_witness_2"])
        h2 = engine.hash([b"zk_witness_1", b"zk_witness_2"])
        h3 = engine.hash([b"zk_witness_1", b"different"])
        
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)
        self.assertEqual(len(h1), 8)
