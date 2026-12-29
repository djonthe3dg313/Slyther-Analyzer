
import unittest
from kangarootwelve_parallel_engine import KangarooTwelveEngine

class TestKangarooTwelveEngine(unittest.TestCase):
    def test_single_and_multi_chunk(self):
        engine = KangarooTwelveEngine(custom_string=b"ALETHEIA_K12")
        h1 = engine.hash(b"Short payload")
        
        large_data = b"X" * 20000
        h2 = engine.hash(large_data)
        
        self.assertEqual(len(h1), 32)
        self.assertEqual(len(h2), 32)
        self.assertNotEqual(h1, h2)
