from __future__ import annotations

import base64
from flask import Flask, jsonify, render_template, request

from .crypto.symmetric import ALGORITHMS, decrypt_message, encrypt_message
from .crypto.asymmetric import generate_ecc_keypair, generate_rsa_keypair
from .performance import gather_symmetric_metrics


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB max file size

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            algorithms=list(ALGORITHMS.keys()),
            default_algorithm="AES-GCM",
        )

    @app.post("/api/symmetric")
    def symmetric_handler():
        # Check if file upload
        if "file" in request.files:
            file = request.files["file"]
            if file.filename:
                action = request.form.get("action", "encrypt")
                algorithm = request.form.get("algorithm", "AES-GCM")
                aad = request.form.get("aad")
                key = request.form.get("key")
                nonce = request.form.get("nonce")

                try:
                    file_data = file.read()
                    if action == "encrypt":
                        result = encrypt_message(
                            algorithm=algorithm,
                            plaintext=file_data,
                            aad=aad.encode("utf-8") if aad else None,
                            key=base64.b64decode(key) if key else None,
                            nonce=base64.b64decode(nonce) if nonce else None,
                        )
                        return jsonify(result)

                    if action == "decrypt":
                        # For decrypt, file_data is the ciphertext (binary)
                        result = decrypt_message(
                            algorithm=algorithm,
                            ciphertext=file_data,
                            aad=aad.encode("utf-8") if aad else None,
                            key=base64.b64decode(key) if key else None,
                            nonce=base64.b64decode(nonce) if nonce else None,
                            is_binary=True,  # Indicate this is binary file data
                        )
                        # Return as base64 for file download
                        return jsonify(
                            {**result, "fileData": result.get("plaintextBase64", "")}
                        )
                except Exception as exc:  # noqa: BLE001
                    return jsonify({"error": str(exc)}), 400

        # JSON payload (text mode)
        payload = request.get_json(force=True)
        action = payload.get("action", "encrypt")
        algorithm = payload.get("algorithm", "AES-GCM")
        plaintext = payload.get("plaintext", "")
        ciphertext = payload.get("ciphertext", "")
        aad = payload.get("aad")
        key = payload.get("key")
        nonce = payload.get("nonce")

        try:
            if action == "encrypt":
                result = encrypt_message(
                    algorithm=algorithm,
                    plaintext=plaintext.encode("utf-8"),
                    aad=aad.encode("utf-8") if aad else None,
                    key=base64.b64decode(key) if key else None,
                    nonce=base64.b64decode(nonce) if nonce else None,
                )
                return jsonify(result)

            if action == "decrypt":
                result = decrypt_message(
                    algorithm=algorithm,
                    ciphertext=base64.b64decode(ciphertext),
                    aad=aad.encode("utf-8") if aad else None,
                    key=base64.b64decode(key),
                    nonce=base64.b64decode(nonce),
                )
                return jsonify(result)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": str(exc)}), 400

        return jsonify({"error": "Unknown action"}), 400

    @app.post("/api/keygen")
    def keygen_handler():
        payload = request.get_json(force=True)
        key_type = payload.get("type", "RSA").upper()

        try:
            if key_type == "RSA":
                key_size = int(payload.get("keySize", 2048))
                result = generate_rsa_keypair(key_size=key_size)
            elif key_type == "ECC":
                curve = payload.get("curve", "SECP256R1")
                result = generate_ecc_keypair(curve_name=curve)
            else:
                return jsonify({"error": "Unsupported key type"}), 400
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": str(exc)}), 400

        return jsonify(result)

    @app.get("/api/performance")
    def performance_handler():
        algorithm = request.args.get("algorithm", "AES-GCM")
        try:
            result = gather_symmetric_metrics(algorithm)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    return app


app = create_app()
