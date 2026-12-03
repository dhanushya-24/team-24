"""
CyberTwinAI Cryptographic Storage & Integrity Protection Module.
Uses standard authenticated encryption (AES-GCM) via python cryptography library
with fallback HMAC-SHA256 authenticated encryption.
Protects Digital Twin storage against theft, tampering, and silent modification.
"""

import os
import json
import base64
import hashlib
import hmac
from datetime import datetime

# Try loading AESGCM from cryptography library
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


class CryptoError(Exception):
    """Raised when encryption or decryption fails."""
    pass


class IntegrityError(Exception):
    """Raised when Digital Twin payload fails authenticity/integrity verification."""
    pass


class CryptoManager:
    """
    Manages secure AES-GCM authenticated encryption and integrity verification
    for Digital Twin snapshots and state storage.
    """

    DEFAULT_DEMO_KEY = "CyberTwinAI-Development-Demo-Master-Key-2026!"

    @classmethod
    def get_master_key(cls, custom_key=None):
        """
        Retrieves master encryption key based on environment mode.
        - Production mode (CYBERTWIN_ENV=production): CYBERTWIN_MASTER_KEY env var or custom_key MUST exist.
        - Development mode (CYBERTWIN_ENV=development/demo/test): demo key is used if CYBERTWIN_MASTER_KEY is not set.
        Keys are NEVER printed in logs, UI, or audit logs.
        """
        env_mode = os.environ.get("CYBERTWIN_ENV", "development").lower()

        raw_key = custom_key or os.environ.get("CYBERTWIN_MASTER_KEY")
        if not raw_key:
            if env_mode in ["development", "demo", "test"]:
                raw_key = cls.DEFAULT_DEMO_KEY
            else:
                raise CryptoError(
                    "PRODUCTION KEY ERROR: CYBERTWIN_MASTER_KEY environment variable is missing in production mode. "
                    "Set CYBERTWIN_MASTER_KEY or set CYBERTWIN_ENV=development for demo mode."
                )

        return hashlib.sha256(raw_key.encode("utf-8")).digest()

    @classmethod
    def encrypt_twin_data(cls, data_dict, custom_key=None):
        """
        Encrypts Digital Twin state dictionary using AES-256-GCM.
        Returns authenticated ciphertext payload as bytes.
        """
        if not isinstance(data_dict, dict):
            raise CryptoError("Data to encrypt must be a dictionary.")

        key_bytes = cls.get_master_key(custom_key)
        json_payload = json.dumps(data_dict, indent=2).encode("utf-8")

        if HAS_CRYPTOGRAPHY:
            nonce = os.urandom(12)  # 96-bit AES-GCM nonce
            aesgcm = AESGCM(key_bytes)
            ciphertext = aesgcm.encrypt(nonce, json_payload, None)
            
            payload_struct = {
                "cipher": "AES-256-GCM",
                "nonce": base64.b64encode(nonce).decode("utf-8"),
                "data": base64.b64encode(ciphertext).decode("utf-8"),
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            return json.dumps(payload_struct).encode("utf-8")
        else:
            # Fallback HMAC-SHA256 Authenticated AES/XOR Encryption
            nonce = os.urandom(16)
            cipher_bytes = cls._fallback_xor_stream(json_payload, key_bytes, nonce)
            tag = hmac.new(key_bytes, nonce + cipher_bytes, hashlib.sha256).digest()

            payload_struct = {
                "cipher": "HMAC-SHA256-STREAM",
                "nonce": base64.b64encode(nonce).decode("utf-8"),
                "tag": base64.b64encode(tag).decode("utf-8"),
                "data": base64.b64encode(cipher_bytes).decode("utf-8"),
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            return json.dumps(payload_struct).encode("utf-8")

    @classmethod
    def decrypt_twin_data(cls, payload_bytes, custom_key=None):
        """
        Decrypts authenticated payload bytes back into Digital Twin dictionary.
        Enforces integrity verification. Raises IntegrityError if payload was tampered.
        """
        key_bytes = cls.get_master_key(custom_key)

        try:
            payload_struct = json.loads(payload_bytes.decode("utf-8"))
        except Exception:
            raise IntegrityError("Invalid ciphertext payload format or corrupt data structure.")

        cipher_type = payload_struct.get("cipher")

        if cipher_type == "AES-256-GCM" and HAS_CRYPTOGRAPHY:
            try:
                nonce = base64.b64decode(payload_struct["nonce"])
                ciphertext = base64.b64decode(payload_struct["data"])
                aesgcm = AESGCM(key_bytes)
                decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, None)
                return json.loads(decrypted_bytes.decode("utf-8"))
            except Exception as e:
                raise IntegrityError("AES-GCM Integrity Verification Failed! Wrong key or data tampered.") from e

        elif cipher_type == "HMAC-SHA256-STREAM" or not HAS_CRYPTOGRAPHY:
            try:
                nonce = base64.b64decode(payload_struct["nonce"])
                tag = base64.b64decode(payload_struct["tag"])
                cipher_bytes = base64.b64decode(payload_struct["data"])

                expected_tag = hmac.new(key_bytes, nonce + cipher_bytes, hashlib.sha256).digest()
                if not hmac.compare_digest(tag, expected_tag):
                    raise IntegrityError("HMAC Integrity Verification Failed! Payload has been modified.")

                decrypted_bytes = cls._fallback_xor_stream(cipher_bytes, key_bytes, nonce)
                return json.loads(decrypted_bytes.decode("utf-8"))
            except Exception as e:
                raise IntegrityError("Integrity / Decryption Error: Wrong key or payload modification detected.") from e

        raise CryptoError(f"Unsupported cipher format: {cipher_type}")

    @classmethod
    def verify_integrity(cls, payload_bytes, custom_key=None):
        """
        Checks whether encrypted payload bytes pass integrity verification.
        Returns True if valid, False if modified/corrupted.
        """
        try:
            cls.decrypt_twin_data(payload_bytes, custom_key)
            return True
        except (IntegrityError, CryptoError):
            return False

    @classmethod
    def save_encrypted_twin(cls, data_dict, filepath="data/encrypted_twin.bin", custom_key=None):
        """Saves encrypted Digital Twin state to file."""
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        payload_bytes = cls.encrypt_twin_data(data_dict, custom_key)
        with open(filepath, "wb") as f:
            f.write(payload_bytes)
        return True

    @classmethod
    def load_encrypted_twin(cls, filepath="data/encrypted_twin.bin", custom_key=None):
        """Loads and decrypts Digital Twin state from file."""
        if not os.path.exists(filepath):
            raise CryptoError(f"Encrypted Twin file not found: {filepath}")
        with open(filepath, "rb") as f:
            payload_bytes = f.read()
        return cls.decrypt_twin_data(payload_bytes, custom_key)

    @staticmethod
    def _fallback_xor_stream(data_bytes, key_bytes, nonce):
        """Helper pseudo-random keystream XOR generator for fallback environments."""
        output = bytearray()
        counter = 0
        while len(output) < len(data_bytes):
            counter_bytes = counter.to_bytes(4, byteorder="big")
            block_key = hashlib.sha256(key_bytes + nonce + counter_bytes).digest()
            for b in block_key:
                if len(output) < len(data_bytes):
                    output.append(b ^ data_bytes[len(output)])
                else:
                    break
            counter += 1
        return bytes(output)
