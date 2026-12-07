import base64
import binascii
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from my_project import decrypt_text, encrypt_text


class EncryptionTests(unittest.TestCase):
    def test_round_trip_preserves_unicode_and_empty_text(self):
        password = "une phrase de passe"
        plaintext = "Élève 😊\nPonctuation : !?"

        encrypted = encrypt_text(plaintext, password)

        self.assertEqual(decrypt_text(encrypted, password), plaintext)
        self.assertEqual(decrypt_text(encrypt_text("", password), password), "")

    def test_each_encryption_uses_fresh_randomness(self):
        plaintext = "même texte"
        password = "une phrase de passe"

        first = encrypt_text(plaintext, password)
        second = encrypt_text(plaintext, password)
        self.assertNotEqual(first, second)
        self.assertEqual(base64.urlsafe_b64decode(first)[:2], b"v2")

    def test_decrypts_legacy_scrypt_envelope(self):
        password = "legacy password"
        plaintext = "ancien texte"
        salt = bytes(range(16))
        nonce = bytes(range(16, 28))
        key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(
            password.encode("utf-8")
        )
        ciphertext = AESGCM(key).encrypt(
            nonce, plaintext.encode("utf-8"), b"my-project:v1"
        )
        token = base64.urlsafe_b64encode(
            b"v1" + salt + nonce + ciphertext
        ).decode("ascii")

        self.assertEqual(decrypt_text(token, password), plaintext)

    def test_wrong_password_is_rejected(self):
        encrypted = encrypt_text("secret", "correct password")

        with self.assertRaises(InvalidTag):
            decrypt_text(encrypted, "wrong password")

    def test_modified_ciphertext_is_rejected(self):
        encrypted = encrypt_text("secret", "password")
        payload = bytearray(base64.urlsafe_b64decode(encrypted))
        payload[-1] ^= 1
        modified = base64.urlsafe_b64encode(payload).decode("ascii")

        with self.assertRaises(InvalidTag):
            decrypt_text(modified, "password")

    def test_malformed_or_unsupported_envelope_is_rejected(self):
        unsupported = base64.urlsafe_b64encode(b"x1" + bytes(44)).decode("ascii")

        for token in ("not valid base64!", unsupported):
            with self.subTest(token=token):
                with self.assertRaises((ValueError, binascii.Error)):
                    decrypt_text(token, "password")

    def test_empty_password_is_rejected(self):
        with self.assertRaises(ValueError):
            encrypt_text("secret", "")

        with self.assertRaises(ValueError):
            decrypt_text("anything", "")


if __name__ == "__main__":
    unittest.main()
