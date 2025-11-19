from __future__ import annotations

import base64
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
        "publicKey": _extract_key_from_pem(_serialize_public(public_key)),
        "privateKey": _extract_key_from_pem(_serialize_private(private_key)),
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
        "publicKey": _extract_key_from_pem(_serialize_public(public_key)),
        "privateKey": _extract_key_from_pem(_serialize_private(private_key)),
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


def _extract_key_from_pem(pem_string: str) -> str:
    """Extract the key data from PEM format, removing headers and footers."""
    lines = pem_string.strip().split('\n')
    # Remove the first and last lines (BEGIN/END headers)
    key_lines = lines[1:-1]
    # Join and decode from base64
    key_data = ''.join(key_lines)
    # For display purposes, format the base64 key with line breaks
    return '\n'.join(key_data[i:i+64] for i in range(0, len(key_data), 64))





