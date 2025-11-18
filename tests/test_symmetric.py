from __future__ import annotations

import base64
import os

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


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_roundtrip_empty_string(algorithm: str) -> None:
    """Тест с пустой строкой"""
    plaintext = ""
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode())

    decrypted = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result["ciphertext"]),
        aad=None,
        key=base64.b64decode(result["key"]["base64"]),
        nonce=base64.b64decode(result["nonce"]["base64"]),
    )

    assert decrypted["plaintext"] == plaintext


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_roundtrip_large_data(algorithm: str) -> None:
    """Тест с очень большими данными (10 MB)"""
    plaintext = os.urandom(10 * 1024 * 1024)  # 10 MB
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext)

    decrypted = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result["ciphertext"]),
        aad=None,
        key=base64.b64decode(result["key"]["base64"]),
        nonce=base64.b64decode(result["nonce"]["base64"]),
    )

    assert decrypted["plaintext"] == plaintext


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_roundtrip_very_large_data(algorithm: str) -> None:
    """Тест с очень большими данными (50 MB)"""
    plaintext = os.urandom(50 * 1024 * 1024)  # 50 MB
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext)

    decrypted = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result["ciphertext"]),
        aad=None,
        key=base64.b64decode(result["key"]["base64"]),
        nonce=base64.b64decode(result["nonce"]["base64"]),
    )

    assert decrypted["plaintext"] == plaintext


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_roundtrip_binary_data(algorithm: str) -> None:
    """Тест с бинарными данными"""
    plaintext = bytes(range(256)) * 10  # Все возможные байты
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext)

    decrypted = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result["ciphertext"]),
        aad=None,
        key=base64.b64decode(result["key"]["base64"]),
        nonce=base64.b64decode(result["nonce"]["base64"]),
    )

    assert decrypted["plaintext"] == plaintext


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_roundtrip_with_aad(algorithm: str) -> None:
    """Тест с AAD"""
    plaintext = "sensitive data"
    aad = b"metadata: user123"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode(), aad=aad)

    decrypted = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result["ciphertext"]),
        aad=aad,
        key=base64.b64decode(result["key"]["base64"]),
        nonce=base64.b64decode(result["nonce"]["base64"]),
    )

    assert decrypted["plaintext"] == plaintext


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_wrong_key_fails(algorithm: str) -> None:
    """Уязвимость: неправильный ключ должен привести к ошибке"""
    plaintext = "secret message"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode())

    # Генерируем неправильный ключ
    wrong_key = os.urandom(32)

    with pytest.raises(ValueError, match="Invalid authentication tag"):
        decrypt_message(
            algorithm=algorithm,
            ciphertext=base64.b64decode(result["ciphertext"]),
            aad=None,
            key=wrong_key,
            nonce=base64.b64decode(result["nonce"]["base64"]),
        )


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_wrong_nonce_fails(algorithm: str) -> None:
    """Уязвимость: неправильный nonce должен привести к ошибке"""
    plaintext = "secret message"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode())

    # Генерируем неправильный nonce
    wrong_nonce = os.urandom(12)

    with pytest.raises(ValueError, match="Invalid authentication tag"):
        decrypt_message(
            algorithm=algorithm,
            ciphertext=base64.b64decode(result["ciphertext"]),
            aad=None,
            key=base64.b64decode(result["key"]["base64"]),
            nonce=wrong_nonce,
        )


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_wrong_aad_fails(algorithm: str) -> None:
    """Уязвимость: неправильный AAD должен привести к ошибке"""
    plaintext = "secret message"
    aad = b"correct context"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode(), aad=aad)

    wrong_aad = b"wrong context"

    with pytest.raises(ValueError, match="Invalid authentication tag"):
        decrypt_message(
            algorithm=algorithm,
            ciphertext=base64.b64decode(result["ciphertext"]),
            aad=wrong_aad,
            key=base64.b64decode(result["key"]["base64"]),
            nonce=base64.b64decode(result["nonce"]["base64"]),
        )


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_nonce_reuse_vulnerability(algorithm: str) -> None:
    """Уязвимость: повторное использование nonce с одним ключом"""
    key = os.urandom(32)
    nonce = os.urandom(12)

    plaintext1 = "first message"
    plaintext2 = "second message"

    result1 = encrypt_message(
        algorithm=algorithm,
        plaintext=plaintext1.encode(),
        key=key,
        nonce=nonce,
    )

    result2 = encrypt_message(
        algorithm=algorithm,
        plaintext=plaintext2.encode(),
        key=key,
        nonce=nonce,
    )

    # Оба должны успешно расшифроваться, но это уязвимость!
    decrypted1 = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result1["ciphertext"]),
        aad=None,
        key=key,
        nonce=nonce,
    )

    decrypted2 = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result2["ciphertext"]),
        aad=None,
        key=key,
        nonce=nonce,
    )

    assert decrypted1["plaintext"] == plaintext1
    assert decrypted2["plaintext"] == plaintext2
    # ВАЖНО: В реальном приложении повторное использование nonce - это критическая уязвимость!


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_tampered_ciphertext_fails(algorithm: str) -> None:
    """Уязвимость: изменённый ciphertext должен привести к ошибке"""
    plaintext = "secret message"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode())

    ciphertext = base64.b64decode(result["ciphertext"])
    # Изменяем один байт в ciphertext
    tampered = bytearray(ciphertext)
    tampered[0] = (tampered[0] + 1) % 256

    with pytest.raises(ValueError, match="Invalid authentication tag"):
        decrypt_message(
            algorithm=algorithm,
            ciphertext=bytes(tampered),
            aad=None,
            key=base64.b64decode(result["key"]["base64"]),
            nonce=base64.b64decode(result["nonce"]["base64"]),
        )


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_tampered_tag_fails(algorithm: str) -> None:
    """Уязвимость: изменённый тег аутентификации должен привести к ошибке"""
    plaintext = "secret message"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode())

    ciphertext = base64.b64decode(result["ciphertext"])
    # Изменяем последний байт (тег)
    tampered = bytearray(ciphertext)
    tampered[-1] = (tampered[-1] + 1) % 256

    with pytest.raises(ValueError, match="Invalid authentication tag"):
        decrypt_message(
            algorithm=algorithm,
            ciphertext=bytes(tampered),
            aad=None,
            key=base64.b64decode(result["key"]["base64"]),
            nonce=base64.b64decode(result["nonce"]["base64"]),
        )


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_invalid_ciphertext_too_short(algorithm: str) -> None:
    """Некорректный ввод: слишком короткий ciphertext"""
    key = os.urandom(32)
    nonce = os.urandom(12)
    short_ciphertext = b"short"  # Меньше 16 байт (минимальный размер с тегом)

    with pytest.raises(ValueError, match="Ciphertext too short"):
        decrypt_message(
            algorithm=algorithm,
            ciphertext=short_ciphertext,
            aad=None,
            key=key,
            nonce=nonce,
        )


def test_invalid_algorithm() -> None:
    """Некорректный ввод: неподдерживаемый алгоритм"""
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        encrypt_message(algorithm="INVALID-ALGORITHM", plaintext=b"test")


def test_invalid_key_length_aes() -> None:
    """Некорректный ввод: неправильная длина ключа для AES-GCM"""
    wrong_key = os.urandom(16)  # Должно быть 32 байта

    # Попытка зашифровать с неправильным ключом должна привести к ошибке
    with pytest.raises(ValueError, match="AES key must be 128 or 256 bits long"):
        encrypt_message(algorithm="AES-GCM", plaintext=b"test", key=wrong_key)


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_invalid_nonce_length(algorithm: str) -> None:
    """Некорректный ввод: неправильная длина nonce"""
    key = os.urandom(32)
    wrong_nonce = os.urandom(8)  # Должно быть 12 байт

    # Попытка зашифровать с неправильным nonce должна привести к ошибке
    with pytest.raises(
        ValueError, match="(GCM nonce must be 96 bits|Nonce must be 96 bits)"
    ):
        encrypt_message(
            algorithm=algorithm, plaintext=b"test", key=key, nonce=wrong_nonce
        )


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_unicode_text(algorithm: str) -> None:
    """Тест с Unicode текстом"""
    plaintext = "Привет! 🌍 你好 مرحبا"
    result = encrypt_message(algorithm=algorithm, plaintext=plaintext.encode("utf-8"))

    decrypted = decrypt_message(
        algorithm=algorithm,
        ciphertext=base64.b64decode(result["ciphertext"]),
        aad=None,
        key=base64.b64decode(result["key"]["base64"]),
        nonce=base64.b64decode(result["nonce"]["base64"]),
    )

    assert decrypted["plaintext"] == plaintext


@pytest.mark.parametrize("algorithm", ["AES-GCM", "ChaCha20-Poly1305"])
def test_multiple_encryptions_different_nonces(algorithm: str) -> None:
    """Тест: множественные шифрования с разными nonce должны работать"""
    key = os.urandom(32)
    plaintext = "same message"

    results = []
    for _ in range(10):
        result = encrypt_message(
            algorithm=algorithm,
            plaintext=plaintext.encode(),
            key=key,
        )
        results.append(result)

    # Все ciphertext должны быть разными из-за разных nonce
    ciphertexts = [r["ciphertext"] for r in results]
    assert len(set(ciphertexts)) == 10, "Все ciphertext должны быть уникальными"

    # Все должны успешно расшифроваться
    for i, result in enumerate(results):
        decrypted = decrypt_message(
            algorithm=algorithm,
            ciphertext=base64.b64decode(result["ciphertext"]),
            aad=None,
            key=key,
            nonce=base64.b64decode(result["nonce"]["base64"]),
        )
        assert decrypted["plaintext"] == plaintext
