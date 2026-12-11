"""ATM-side client simulation; the cryptographic flow is retained."""
from protocol import aes_encrypt, derive_keys, hmac_sha256
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


class ATMClient:
    def __init__(self, bank):
        self.bank = bank
        self.atm_private = ed25519.Ed25519PrivateKey.generate()
        self.atm_public = self.atm_private.public_key()
        self.ephemeral_private = x25519.X25519PrivateKey.generate()
        self.ephemeral_public = self.ephemeral_private.public_key()

    def start_handshake(self):
        self.challenge = self.bank.authenticate_atm(
            self.atm_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )
        return self.challenge

    def respond_to_challenge(self):
        dh_shared = self.ephemeral_private.exchange(self.bank.ephemeral_public)
        _, hmac_key = derive_keys(dh_shared)
        signed = self.atm_private.sign(self.challenge)
        hmac_resp = hmac_sha256(hmac_key, self.challenge)
        return self.bank.verify_challenge(signed, hmac_resp, hmac_key)

    def send_pin_change(self, old_pin, new_pin):
        dh_shared = self.ephemeral_private.exchange(self.bank.ephemeral_public)
        aes_key, _ = derive_keys(dh_shared)
        payload = f"{old_pin},{new_pin}".encode("utf-8")
        encrypted = aes_encrypt(aes_key, payload)
        return self.bank.process_pin_change(aes_key, encrypted)


if __name__ == "__main__":
    from bank import BankServer
    bank = BankServer()
    atm = ATMClient(bank)
    atm.start_handshake()
    if atm.respond_to_challenge():
        old_pin = input("Enter your OLD PIN: ")
        new_pin = input("Enter your NEW PIN: ")
        print(atm.send_pin_change(old_pin, new_pin))
