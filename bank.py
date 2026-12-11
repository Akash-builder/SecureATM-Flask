"""Bank-side simulation for the SecureATM demonstration."""
import os
from protocol import aes_decrypt, hmac_sha256
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


class BankServer:
    def __init__(self, user_pin="1234"):
        self.bank_private = ed25519.Ed25519PrivateKey.generate()
        self.bank_public = self.bank_private.public_key()
        self.user_pin = user_pin
        self.atm_public = None
        self.challenge = None
        self.ephemeral_private = x25519.X25519PrivateKey.generate()
        self.ephemeral_public = self.ephemeral_private.public_key()

    def authenticate_atm(self, atm_public_bytes):
        self.atm_public = ed25519.Ed25519PublicKey.from_public_bytes(atm_public_bytes)
        self.challenge = os.urandom(16)
        return self.challenge

    def verify_challenge(self, signed_challenge, hmac_resp, session_hmac_key):
        try:
            self.atm_public.verify(signed_challenge, self.challenge)
        except Exception:
            return False
        expected_hmac = hmac_sha256(session_hmac_key, self.challenge)
        return expected_hmac == hmac_resp

    def process_pin_change(self, aes_key, encrypted_payload):
        try:
            data = aes_decrypt(aes_key, encrypted_payload).decode("utf-8")
            old_pin, new_pin = data.split(",", 1)
        except Exception:
            return "ERROR: Invalid encrypted request"

        if old_pin != self.user_pin:
            return "ERROR: Wrong old PIN"
        self.user_pin = new_pin
        return "SUCCESS: PIN changed"
