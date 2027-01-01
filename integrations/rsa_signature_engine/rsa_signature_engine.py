"""
Production-Grade RSA Signature Engine
Supports RSA Keygen (2048, 3072, 4096-bit), PSS Padding, PKCS#1 v1.5 Padding, and PEM Export/Import.
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

class RSASignatureEngine:
    def __init__(self, key_size: int = 2048):
        self.key_size = key_size
        self.private_key = None
        self.public_key = None

    def generate_keys(self) -> None:
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self.key_size
        )
        self.public_key = self.private_key.public_key()

    def sign_pss(self, message: bytes) -> bytes:
        if not self.private_key:
            raise ValueError("Private key not initialized.")
        return self.private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    def verify_pss(self, message: bytes, signature: bytes, public_key=None) -> bool:
        pub_key = public_key or self.public_key
        if not pub_key:
            raise ValueError("Public key not initialized.")
        try:
            pub_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            return False

    def sign_pkcs1v15(self, message: bytes) -> bytes:
        if not self.private_key:
            raise ValueError("Private key not initialized.")
        return self.private_key.sign(
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )

    def verify_pkcs1v15(self, message: bytes, signature: bytes, public_key=None) -> bool:
        pub_key = public_key or self.public_key
        if not pub_key:
            raise ValueError("Public key not initialized.")
        try:
            pub_key.verify(
                signature,
                message,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            return False

    def export_private_key_pem(self) -> bytes:
        if not self.private_key:
            raise ValueError("Private key not initialized.")
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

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
