# Text Encryption App

The browser app is deployed at <https://mhh2012.github.io/text-encryption-app/>.
It encrypts and decrypts in the browser with AES-GCM and PBKDF2-SHA-256; it
does not send text or passphrases to a server. Keep the passphrase safe: it
cannot be recovered.

The repository also contains a Tkinter desktop app. Run it on Windows with:

```powershell
python -m pip install -r requirements.txt
python my_project.py
```

The web and desktop apps can decrypt each other's new-format (`v2`) messages.
The desktop app can also decrypt legacy (`v1`) messages; the browser app cannot.

Run the test suites with:

```powershell
python -m unittest -v
node --test tests/test_web_crypto.mjs
```
