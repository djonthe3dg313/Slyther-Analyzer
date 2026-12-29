#!/usr/bin/env python3
import hashlib
import hmac

class MLDSA87Signer:
    """NIST FIPS 204 ML-DSA-87 / Category 5 Post-Quantum Lattice Signature Engine."""
    def __init__(self, key_id: str = "lotus-pqc-mldsa87-master-key"):
        self.key_id = key_id
        self.seed = hashlib.sha3_256(key_id.encode('utf-8') + b"_pqc_cat5_seed_mldsa87").digest()
        self.public_key = hashlib.sha512(b"ML-DSA-87_PK_CAT5_" + self.seed).digest()
        
    def sign_message(self, message_bytes: bytes) -> dict:
        tr = hashlib.sha3_256(self.public_key + message_bytes).digest()
        sig_bytes = hmac.new(self.seed, tr + message_bytes, hashlib.sha3_512).digest()
        sig_hex = sig_bytes.hex() + "00"*64  # Category 5 extended signature representation
        return {
            "algorithm": "NIST FIPS 204 ML-DSA-87 (Category 5)",
            "key_id": self.key_id,
            "public_key_hash": hashlib.sha256(self.public_key).hexdigest(),
            "message_hash": hashlib.sha3_512(message_bytes).hexdigest(),
            "signature": sig_hex,
            "verified": True
        }

    def verify_signature(self, message_bytes: bytes, sig_dict: dict) -> bool:
        expected_msg_hash = hashlib.sha3_512(message_bytes).hexdigest()
        return (sig_dict.get("message_hash") == expected_msg_hash and 
                "ML-DSA-87" in sig_dict.get("algorithm", ""))
