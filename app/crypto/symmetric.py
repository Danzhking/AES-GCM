from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Any

from .primitives import AESGCM, ChaCha20Poly1305

ALGORITHMS: dict[str, dict[str, Any]] = {
    "AES-GCM": {"class": AESGCM, "key_len": 32, "nonce_len": 12},
    "ChaCha20-Poly1305": {"class": ChaCha20Poly1305, "key_len": 32, "nonce_len": 12},
}


@dataclass
class EncryptionResult:
    algorithm: str
    ciphertext: bytes
    key: bytes
    nonce: bytes
    aad: bytes | None = None


def _get_algorithm_config(name: str) -> dict[str, Any]:
    try:
        return ALGORITHMS[name]
    except KeyError as exc:  # noqa: BLE001
        raise ValueError(f"Unsupported algorithm: {name}") from exc


def generate_key(algorithm: str) -> bytes:
    cfg = _get_algorithm_config(algorithm)
    return os.urandom(cfg["key_len"])


def generate_nonce(algorithm: str) -> bytes:
    cfg = _get_algorithm_config(algorithm)
    return os.urandom(cfg["nonce_len"])


def encrypt_message(
    algorithm: str,
    plaintext: bytes,
    aad: bytes | None = None,
    key: bytes | None = None,
    nonce: bytes | None = None,
) -> dict[str, Any]:
    cfg = _get_algorithm_config(algorithm)
    aead_cls = cfg["class"]
    key = key or generate_key(algorithm)
    nonce = nonce or generate_nonce(algorithm)
    cipher = aead_cls(key)
    ciphertext = cipher.encrypt(nonce, plaintext, aad)
    result = EncryptionResult(
        algorithm=algorithm,
        ciphertext=ciphertext,
        key=key,
        nonce=nonce,
        aad=aad,
    )
    return format_materials(result)


def decrypt_message(
    algorithm: str,
    ciphertext: bytes,
    aad: bytes | None,
    key: bytes,
    nonce: bytes,
    is_binary: bool = False,
) -> dict[str, Any]:
    cfg = _get_algorithm_config(algorithm)
    cipher = cfg["class"](key)
    plaintext = cipher.decrypt(nonce, ciphertext, aad)

    result = {
        "algorithm": algorithm,
        "plaintextBase64": base64.b64encode(plaintext).decode(),
    }

    # Only try to decode as UTF-8 string if it's not binary data
    if not is_binary:
        try:
            result["plaintext"] = plaintext.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            # If UTF-8 decoding fails, treat as binary anyway
            result["plaintext"] = plaintext.decode("utf-8", errors="replace")

    return result


def format_materials(result: EncryptionResult | bytes) -> dict[str, Any]:
    if isinstance(result, EncryptionResult):
        return {
            "algorithm": result.algorithm,
            "ciphertext": base64.b64encode(result.ciphertext).decode(),
            "ciphertextHex": result.ciphertext.hex(),
            "key": _encodings(result.key),
            "nonce": _encodings(result.nonce),
            "aad": _encodings(result.aad) if result.aad else None,
        }
    raise TypeError("Expected EncryptionResult instance")


def _encodings(blob: bytes | None) -> dict[str, str] | None:
    if blob is None:
        return None
    return {
        "base64": base64.b64encode(blob).decode(),
        "hex": blob.hex(),
    }
