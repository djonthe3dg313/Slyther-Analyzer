
import unittest
from xmss_hash_engine import XMSSEngine

class TestXMSSEngine(unittest.TestCase):
    def test_xmss_roundtrip(self):
        engine = XMSSEngine(tree_height=3)
        pk, sk = engine.generate_keypair()
        msg = b"RFC 8391 XMSS Quantum-Resistant Digital Signature"
        sig = engine.sign(sk, msg)
        valid = engine.verify(pk, msg, sig)
        self.assertTrue(valid)
