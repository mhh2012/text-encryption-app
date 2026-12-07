import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { webcrypto } from "node:crypto";

Object.defineProperty(globalThis, "crypto", {
  value: webcrypto,
  configurable: true,
});

const {
  decryptText,
  deriveRoomAccessToken,
  encryptText,
  hashRoomAccessToken,
} = await import("../web/crypto.mjs");

test("room access tokens are repeatable and unique to each room", async () => {
  const first = await deriveRoomAccessToken("a long room passphrase", "room-a");
  const sameRoom = await deriveRoomAccessToken("a long room passphrase", "room-a");
  const otherRoom = await deriveRoomAccessToken("a long room passphrase", "room-b");

  assert.equal(first, sameRoom);
  assert.notEqual(first, otherRoom);
  assert.match(first, /^[0-9a-f]{64}$/);

  const hash = await hashRoomAccessToken(first);
  assert.match(hash, /^[0-9a-f]{64}$/);
  assert.notEqual(hash, first);
});

test("web encryption round-trips Unicode and empty text", async () => {
  const password = "a strong passphrase";
  const plaintext = "Élève 😊\nSecond line";

  assert.equal(
    await decryptText(await encryptText(plaintext, password), password),
    plaintext,
  );
  assert.equal(await decryptText(await encryptText("", password), password), "");
});

test("each web encryption uses fresh randomness", async () => {
  const first = await encryptText("same message", "password");
  const second = await encryptText("same message", "password");

  assert.notEqual(first, second);
});

test("wrong password and modified ciphertext are rejected", async () => {
  const token = await encryptText("secret", "correct password");

  await assert.rejects(
    decryptText(token, "wrong password"),
    /Mot de passe incorrect ou texte chiffré modifié/,
  );

  const payload = Buffer.from(token, "base64url");
  payload[payload.length - 1] ^= 1;
  await assert.rejects(
    decryptText(payload.toString("base64url"), "correct password"),
    /Mot de passe incorrect ou texte chiffré modifié/,
  );
});

test("the web app rejects legacy desktop tokens with a clear message", async () => {
  const legacyToken = Buffer.concat([
    Buffer.from("v1"),
    Buffer.alloc(16 + 12 + 16),
  ]).toString("base64url");

  await assert.rejects(
    decryptText(legacyToken, "password"),
    /ancien format de l'application de bureau/,
  );
});

test("web and Python implementations share the v2 format", async () => {
  const password = "interop passphrase";
  const plaintext = "Cross-platform: café 🌿";
  const decryptScript =
    "import json,sys; from my_project import decrypt_text; " +
    "data=json.load(sys.stdin); print(json.dumps(decrypt_text(data['token'], data['password'])))";
  const pythonEncrypted = spawnSync(
    "python",
    [
      "-c",
      "import json,sys; from my_project import encrypt_text; " +
        "data=json.load(sys.stdin); print(json.dumps(encrypt_text(data['text'], data['password'])))",
    ],
    {
      input: JSON.stringify({ text: plaintext, password }),
      encoding: "utf-8",
    },
  );
  assert.equal(pythonEncrypted.status, 0, pythonEncrypted.stderr);
  const pythonToken = JSON.parse(pythonEncrypted.stdout);
  assert.equal(await decryptText(pythonToken, password), plaintext);

  const webToken = await encryptText(plaintext, password);
  const pythonDecrypted = spawnSync("python", ["-c", decryptScript], {
    input: JSON.stringify({ token: webToken, password }),
    encoding: "utf-8",
  });
  assert.equal(pythonDecrypted.status, 0, pythonDecrypted.stderr);
  assert.equal(JSON.parse(pythonDecrypted.stdout), plaintext);
});
