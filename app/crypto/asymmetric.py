from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

ELLIPTIC_CURVES = {
    "SECP256R1": ec.SECP256R1,
    "SECP384R1": ec.SECP384R1,
    "SECP521R1": ec.SECP521R1,
}


def generate_rsa_keypair(key_size: int = 2048) -> dict[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key()
    return {
        "type": "RSA",
        "keySize": key_size,
        "publicKeyPem": _serialize_public(public_key),
        "privateKeyPem": _serialize_private(private_key),
    }


def generate_ecc_keypair(curve_name: str = "SECP256R1") -> dict[str, str]:
    try:
        curve_cls = ELLIPTIC_CURVES[curve_name.upper()]
    except KeyError as exc:  # noqa: BLE001
        raise ValueError(f"Unsupported curve: {curve_name}") from exc
    private_key = ec.generate_private_key(curve_cls())
    public_key = private_key.public_key()
    return {
        "type": "ECC",
        "curve": curve_name.upper(),
        "publicKeyPem": _serialize_public(public_key),
        "privateKeyPem": _serialize_private(private_key),
    }


def _serialize_private(key) -> str:
    return (
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        .decode("utf-8")
        .strip()
    )


def _serialize_public(key) -> str:
    return (
        key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
        .strip()
    )




