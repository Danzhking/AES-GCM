from __future__ import annotations

from app.crypto.asymmetric import generate_ecc_keypair, generate_rsa_keypair


def test_rsa_key_generation() -> None:
    result = generate_rsa_keypair(2048)
    assert "BEGIN PRIVATE KEY" in result["privateKeyPem"]
    assert "BEGIN PUBLIC KEY" in result["publicKeyPem"]


def test_ecc_key_generation() -> None:
    result = generate_ecc_keypair("SECP256R1")
    assert result["curve"] == "SECP256R1"
    assert "BEGIN PRIVATE KEY" in result["privateKeyPem"]





