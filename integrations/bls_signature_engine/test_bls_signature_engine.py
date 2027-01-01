import unittest
from bls_signature_engine import BLS12381SignatureEngine

class TestBLSSignatureEngine(unittest.TestCase):
    def test_sign_and_verify(self):
        engine = BLS12381SignatureEngine()
        msg = b"BLS12-381 payload message."
        sig = engine.sign(msg)
        self.assertTrue(BLS12381SignatureEngine.verify(engine.pk, msg, sig))

    def test_invalid_signature(self):
        engine = BLS12381SignatureEngine()
        msg = b"BLS12-381 payload message."
        sig = engine.sign(msg)
        self.assertFalse(BLS12381SignatureEngine.verify(engine.pk, b"Wrong message", sig))

    def test_aggregate_signatures(self):
        signers = [BLS12381SignatureEngine() for _ in range(3)]
        messages = [f"Payload {i}".encode() for i in range(3)]
        signatures = [signers[i].sign(messages[i]) for i in range(3)]
        
        agg_sig = BLS12381SignatureEngine.aggregate_signatures(signatures)
        pks = [s.pk for s in signers]
        
        self.assertTrue(BLS12381SignatureEngine.verify_aggregate(pks, messages, agg_sig))

if __name__ == "__main__":
    unittest.main()
