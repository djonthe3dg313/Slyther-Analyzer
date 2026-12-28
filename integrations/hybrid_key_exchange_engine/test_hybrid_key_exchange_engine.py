
import unittest
import sys

sys.path.insert(0, "/workspace/scratch/pqc_suite/mlkem_kyber_engine")
from hybrid_key_exchange_engine import HybridKeyExchangeEngine

class TestHybridKeyExchangeEngine(unittest.TestCase):
    def test_handshake_roundtrip(self):
        engine = HybridKeyExchangeEngine()
        c_state, init_msg = engine.client_initiate()
        s_session_key, resp_msg = engine.server_respond(init_msg)
        c_session_key = engine.client_finalize(c_state, resp_msg)
        
        self.assertEqual(s_session_key, c_session_key)
        self.assertEqual(len(s_session_key), 32)
