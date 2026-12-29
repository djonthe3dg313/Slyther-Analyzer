
import unittest
from rescue_prime_zk_engine import RescuePrimeEngine

class TestRescuePrimeEngine(unittest.TestCase):
    def test_rescue_hash(self):
        engine = RescuePrimeEngine()
        h1 = engine.hash([b"field_element_a", b"field_element_b"])
        h2 = engine.hash([b"field_element_a", b"field_element_b"])
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 16)
