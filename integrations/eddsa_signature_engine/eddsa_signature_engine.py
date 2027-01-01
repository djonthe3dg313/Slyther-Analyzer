"""
Production-Grade EdDSA Signature Engine
Supports Ed25519 and Ed448 Twisted Edwards Curves.
"""

from cryptography.hazmat.primitives.asymmetric import ed25519, ed448
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

class EdDSASignatureEngine:
    def __init__(self, scheme: str = "ed25519"):
        if scheme.lower() not in ["ed25519", "ed448"]:
            raise ValueError("Scheme must be 'ed25519' or 'ed448'")
        self.scheme = scheme.lower()
        self.private_key = None
        self.public_key = None

    def generate_keys(self) -> None:
        if self.scheme == "ed25519":
            self.private_key = ed25519.Ed25519PrivateKey.generate()
            self.public_key = self.private_key.public_key()
        else:
            self.private_key = ed448.Ed448PrivateKey.generate()
            self.public_key = self.private_key.public_key()

    def sign(self, message: bytes) -> bytes:
        if not self.private_key:
            raise ValueError("Private key not initialized.")
        return self.private_key.sign(message)

    def verify(self, message: bytes, signature: bytes, public_key=None) -> bool:
        pub_key = public_key or self.public_key
        if not pub_key:
            raise ValueError("Public key not initialized.")
        try:
            pub_key.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def export_public_bytes(self) -> bytes:
        if not self.public_key:
            raise ValueError("Public key not initialized.")
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

    @staticmethod
    def batch_verify(items: list) -> bool:
        for pub_key, message, signature in items:
            try:
                pub_key.verify(signature, message)
            except InvalidSignature:
                return False
        return True
