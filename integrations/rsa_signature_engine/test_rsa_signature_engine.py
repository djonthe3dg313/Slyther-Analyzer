import unittest
from rsa_signature_engine import RSASignatureEngine

class TestRSASignatureEngine(unittest.TestCase):
    def setUp(self):
        self.engine = RSASignatureEngine(key_size=2048)
        self.engine.generate_keys()
        self.message = b"Top secret scientific payload data for verification."

    def test_pss_signature_pass(self):
        sig = self.engine.sign_pss(self.message)
        self.assertTrue(self.engine.verify_pss(self.message, sig))

    def test_pss_signature_tamper_message(self):
        sig = self.engine.sign_pss(self.message)
        self.assertFalse(self.engine.verify_pss(b"Tampered message", sig))

    def test_pkcs1v15_signature_pass(self):
        sig = self.engine.sign_pkcs1v15(self.message)
        self.assertTrue(self.engine.verify_pkcs1v15(self.message, sig))

    def test_pem_export_import(self):
        pub_pem = self.engine.export_public_key_pem()
        loaded_pub_key = RSASignatureEngine.load_public_key_pem(pub_pem)
        sig = self.engine.sign_pss(self.message)
        self.assertTrue(self.engine.verify_pss(self.message, sig, public_key=loaded_pub_key))

if __name__ == "__main__":
    unittest.main()
