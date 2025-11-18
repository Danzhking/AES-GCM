from __future__ import annotations

import base64

import pytest

from app.crypto.symmetric import decrypt_message, encrypt_message


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_roundtrip_symmetric(algorithm: str) -> None:
    plaintext = "crypto is fun"
    aad = b"context"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode(), aad=aad)

    decrypted = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result["ciphertext"]),
        aad=aad,
        key=base64.b64decode(result["key"]["base64"]),
        nonce=base64.b64decode(result["nonce"]["base64"]),
    )

    assert decrypted["plaintext"] == plaintext



