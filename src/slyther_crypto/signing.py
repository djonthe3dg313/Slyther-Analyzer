"""Classical signing primitives selected from signing_engines_benchmark.csv."""

from __future__ import annotations

from typing import Any


class Ed25519Signer:
    """Ed25519 signer (fastest in signing_engines_benchmark.csv: 3176.1 ops/s)."""

    def __init__(self, private_key: Any = None) -> None:
        from cryptography.hazmat.primitives.asymmetric import ed25519

        self._sk = private_key or ed25519.Ed25519PrivateKey.generate()

    @property
    def public_key_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)

    @staticmethod
    def verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519

        try:
            pk = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
            pk.verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False


class Secp256k1Signer:
    """ECDSA secp256k1 signer for EVM-compatible signature workflows."""

    def __init__(self, private_key: Any = None) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec

        self._sk = private_key or ec.generate_private_key(ec.SECP256K1())

    @property
    def public_key_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._sk.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )

    def sign(self, message: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        return self._sk.sign(message, ec.ECDSA(hashes.SHA256()))

    @staticmethod
    def verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        try:
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public_key_bytes)
            pk.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False
