import unittest
from sm3_hash_engine import SM3HashEngine

class TestSM3HashEngine(unittest.TestCase):
    def test_sm3_vector_abc(self):
        engine = SM3HashEngine()
        engine.update(b"abc")
        expected = "2a9d36a2c692c28e6fa932cd7323ece9c3adf84e159c810d36281d7a32300049"
        self.assertEqual(engine.hexdigest(), expected)

    def test_hmac_sm3(self):
        key = b"secret"
        msg = b"message"
        mac = SM3HashEngine.hmac_sm3(key, msg)
        self.assertEqual(len(mac), 32)

if __name__ == "__main__":
    unittest.main()
