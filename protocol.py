"""SecureATM cryptographic helpers.

This file preserves the project's original primitives and function names:
AES-256-CBC, HMAC-SHA256, and HKDF-SHA256.
Educational prototype only; see README for security limitations.
"""
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os


def aes_encrypt(key, plaintext):
    iv = os.urandom(16)
    while len(plaintext) % 16 != 0:
        plaintext += b" "
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return iv + encryptor.update(plaintext) + encryptor.finalize()


def aes_decrypt(key, ciphertext):
    iv = ciphertext[:16]
    data = ciphertext[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    out = decryptor.update(data) + decryptor.finalize()
    return out.rstrip(b" ")


def hmac_sha256(key, message):
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(message)
    return h.finalize()


def derive_keys(shared_secret):
    aes_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"aes-key"
    ).derive(shared_secret)
    hmac_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"hmac-key"
    ).derive(shared_secret)
    return aes_key, hmac_key
