const VERSION = new Uint8Array([0x76, 0x32]);
const LEGACY_VERSION = new Uint8Array([0x76, 0x31]);
const SALT_LENGTH = 16;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const PBKDF2_ITERATIONS = 600_000;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

async function deriveKey(password, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function concatenate(...parts) {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function encodeToken(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_");
}

function decodeToken(token) {
  const compact = token.trim();
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(compact)) {
    throw new Error("Le texte chiffré n'est pas au bon format.");
  }

  const unpadded = compact.replace(/=+$/, "");
  if (unpadded.length % 4 === 1) {
    throw new Error("Le texte chiffré n'est pas au bon format.");
  }

  const base64 = unpadded
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(unpadded.length / 4) * 4, "=");
  try {
    const binary = atob(base64);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch (error) {
    if (error instanceof DOMException) {
      throw new Error("Le texte chiffré n'est pas au bon format.", {
        cause: error,
      });
    }
    throw error;
  }
}

function hasVersion(payload, version) {
  return payload[0] === version[0] && payload[1] === version[1];
}

export async function encryptText(text, password) {
  if (!password) {
    throw new Error("Saisis une phrase de passe.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
  const key = await deriveKey(password, salt);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode("my-project:v2"),
      },
      key,
      encoder.encode(text),
    ),
  );

  return encodeToken(concatenate(VERSION, salt, nonce, ciphertext));
}

export async function decryptText(token, password) {
  if (!password) {
    throw new Error("Saisis une phrase de passe.");
  }

  const payload = decodeToken(token);
  const minimumLength =
    VERSION.length + SALT_LENGTH + NONCE_LENGTH + TAG_LENGTH;
  if (payload.length < minimumLength) {
    throw new Error("Le texte chiffré est incomplet ou invalide.");
  }
  if (hasVersion(payload, LEGACY_VERSION)) {
    throw new Error(
      "Ce texte utilise l'ancien format de l'application de bureau. " +
        "Déchiffre-le avec cette application, puis chiffre-le à nouveau.",
    );
  }
  if (!hasVersion(payload, VERSION)) {
    throw new Error("Cette version du texte chiffré n'est pas prise en charge.");
  }

  const offset = VERSION.length;
  const salt = payload.slice(offset, offset + SALT_LENGTH);
  const nonce = payload.slice(
    offset + SALT_LENGTH,
    offset + SALT_LENGTH + NONCE_LENGTH,
  );
  const ciphertext = payload.slice(offset + SALT_LENGTH + NONCE_LENGTH);
  const key = await deriveKey(password, salt);

  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode("my-project:v2"),
      },
      key,
      ciphertext,
    );
  } catch (error) {
    if (error instanceof DOMException && error.name === "OperationError") {
      throw new Error("Mot de passe incorrect ou texte chiffré modifié.", {
        cause: error,
      });
    }
    throw error;
  }

  try {
    return decoder.decode(plaintext);
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error("Le texte déchiffré n'est pas un texte UTF-8 valide.", {
        cause: error,
      });
    }
    throw error;
  }
}

export async function deriveRoomAccessToken(password, roomId) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const token = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: encoder.encode(`my-project:room-access:v1:${roomId}`),
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256",
      },
      material,
      256,
    ),
  );
  return Array.from(token, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function hashRoomAccessToken(accessToken) {
  const hash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(accessToken)),
  );
  return Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
