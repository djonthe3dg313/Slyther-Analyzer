"""
Production-Grade ECDSA Signature Engine
Supports SECP256K1, SECP256R1 (NIST P-256), SECP384R1, and SECP521R1.
"""

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

CURVES = {
    "secp256k1": ec.SECP256K1(),
    "secp256r1": ec.SECP256R1(),
    "secp384r1": ec.SECP384R1(),
    "secp521r1": ec.SECP521R1()
}

class ECDSASignatureEngine:
    def __init__(self, curve_name: str = "secp256r1"):
        if curve_name not in CURVES:
            raise ValueError(f"Unsupported curve: {curve_name}")
        self.curve = CURVES[curve_name]
        self.private_key = None
        self.public_key = None

    def generate_keys(self) -> None:
        self.private_key = ec.generate_private_key(self.curve)
        self.public_key = self.private_key.public_key()

    def sign(self, message: bytes) -> bytes:
        if not self.private_key:
            raise ValueError("Private key not initialized.")
        return self.private_key.sign(
            message,
            ec.ECDSA(hashes.SHA256())
        )

    def verify(self, message: bytes, signature: bytes, public_key=None) -> bool:
        pub_key = public_key or self.public_key
        if not pub_key:
            raise ValueError("Public key not initialized.")
        try:
            pub_key.verify(
                signature,
                message,
                ec.ECDSA(hashes.SHA256())
            )
            return True
        except InvalidSignature:
            return False

    def export_public_key_pem(self) -> bytes:
        if not self.public_key:
            raise ValueError("Public key not initialized.")
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    @staticmethod
    def load_public_key_pem(pem_data: bytes):
        return serialization.load_pem_public_key(pem_data)
