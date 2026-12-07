import base64
import binascii
import unittest

from cryptography.exceptions import InvalidTag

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

        self.assertNotEqual(
            encrypt_text(plaintext, password),
            encrypt_text(plaintext, password),
        )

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
