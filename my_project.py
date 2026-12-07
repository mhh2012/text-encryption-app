import base64
import binascii
import os
import tkinter as tk
from tkinter import ttk

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = b"v2"
LEGACY_VERSION = b"v1"
SALT_LENGTH = 16
NONCE_LENGTH = 12
TAG_LENGTH = 16
PBKDF2_ITERATIONS = 600_000


def derive_key(password, salt, version=VERSION):
    password_bytes = password.encode("utf-8")
    if version == LEGACY_VERSION:
        kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    elif version == VERSION:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        )
    else:
        raise ValueError("Version de chiffrement inconnue.")
    return kdf.derive(password_bytes)


def encrypt_text(text, password):
    if not password:
        raise ValueError("Le mot de passe ne peut pas être vide.")

    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    key = derive_key(password, salt, VERSION)
    ciphertext = AESGCM(key).encrypt(
        nonce, text.encode("utf-8"), b"my-project:" + VERSION
    )
    payload = VERSION + salt + nonce + ciphertext
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decrypt_text(token, password):
    if not password:
        raise ValueError("Le mot de passe ne peut pas être vide.")

    payload = base64.b64decode(
        token.encode("ascii"), altchars=b"-_", validate=True
    )
    minimum_length = len(VERSION) + SALT_LENGTH + NONCE_LENGTH + TAG_LENGTH
    version = payload[: len(VERSION)]
    if len(payload) < minimum_length or version not in (VERSION, LEGACY_VERSION):
        raise ValueError("Format de texte chiffré invalide.")

    offset = len(VERSION)
    salt = payload[offset : offset + SALT_LENGTH]
    offset += SALT_LENGTH
    nonce = payload[offset : offset + NONCE_LENGTH]
    ciphertext = payload[offset + NONCE_LENGTH :]

    key = derive_key(password, salt, version)
    plaintext = AESGCM(key).decrypt(
        nonce, ciphertext, b"my-project:" + version
    )
    return plaintext.decode("utf-8")


def main():
    root = tk.Tk()
    root.title("Chiffrement de texte")
    root.geometry("720x620")
    root.minsize(580, 520)
    root.configure(bg="#f1f5f9")

    style = ttk.Style(root)
    style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"))
    style.configure("Hint.TLabel", font=("Segoe UI", 10))
    style.configure("Section.TLabel", font=("Segoe UI", 11, "bold"))

    content = ttk.Frame(root, padding=24)
    content.pack(fill="both", expand=True)

    ttk.Label(content, text="Chiffrement de texte", style="Title.TLabel").pack(
        anchor="w"
    )
    ttk.Label(
        content,
        text="Chiffre ou déchiffre un texte avec une phrase de passe.",
        style="Hint.TLabel",
    ).pack(anchor="w", pady=(4, 18))

    ttk.Label(content, text="Mot de passe", style="Section.TLabel").pack(anchor="w")
    password_entry = ttk.Entry(content, show="*", font=("Segoe UI", 11))
    password_entry.pack(fill="x", pady=(6, 12))

    ttk.Label(content, text="Texte", style="Section.TLabel").pack(anchor="w")
    input_box = tk.Text(
        content,
        height=8,
        wrap="word",
        font=("Segoe UI", 11),
        relief="solid",
        borderwidth=1,
        padx=10,
        pady=8,
    )
    input_box.pack(fill="both", expand=True, pady=(6, 12))

    status = tk.StringVar(
        value="Garde le mot de passe : il est nécessaire pour déchiffrer."
    )

    def show_result(transform, message):
        source = input_box.get("1.0", "end-1c")
        password = password_entry.get()
        if not password:
            result_box.delete("1.0", "end")
            status.set("Saisis un mot de passe.")
            password_entry.focus_set()
            return

        try:
            result = transform(source, password)
        except InvalidTag:
            result_box.delete("1.0", "end")
            status.set("Mot de passe incorrect ou texte chiffré modifié.")
            return
        except (binascii.Error, UnicodeError, ValueError):
            result_box.delete("1.0", "end")
            status.set("Texte chiffré invalide.")
            return

        result_box.delete("1.0", "end")
        result_box.insert("1.0", result)
        status.set(message)

    buttons = ttk.Frame(content)
    buttons.pack(fill="x", pady=(0, 16))
    ttk.Button(
        buttons,
        text="Chiffrer",
        command=lambda: show_result(encrypt_text, "Texte chiffré."),
    ).pack(side="left", padx=(0, 8))
    ttk.Button(
        buttons,
        text="Déchiffrer",
        command=lambda: show_result(decrypt_text, "Texte déchiffré."),
    ).pack(side="left", padx=(0, 8))

    def clear_fields():
        input_box.delete("1.0", "end")
        result_box.delete("1.0", "end")
        password_entry.delete(0, "end")
        status.set("Champs effacés.")
        password_entry.focus_set()

    ttk.Button(buttons, text="Effacer", command=clear_fields).pack(side="left")

    ttk.Label(content, text="Résultat", style="Section.TLabel").pack(anchor="w")
    result_box = tk.Text(
        content,
        height=8,
        wrap="word",
        font=("Segoe UI", 11),
        relief="solid",
        borderwidth=1,
        padx=10,
        pady=8,
    )
    result_box.pack(fill="both", expand=True, pady=(6, 8))

    def copy_result():
        result = result_box.get("1.0", "end-1c")
        root.clipboard_clear()
        root.clipboard_append(result)
        status.set("Résultat copié.")

    footer = ttk.Frame(content)
    footer.pack(fill="x")
    ttk.Button(footer, text="Copier le résultat", command=copy_result).pack(
        side="right"
    )
    ttk.Label(footer, textvariable=status, style="Hint.TLabel").pack(side="left")

    input_box.focus_set()
    root.mainloop()


if __name__ == "__main__":
    main()
