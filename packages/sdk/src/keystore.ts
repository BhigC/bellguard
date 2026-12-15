import {
  ML_DSA_PUBLIC_KEY_BYTES,
  ML_DSA_SECRET_KEY_BYTES,
  bytesToHex,
  constantTimeEqual,
  hexToBytes,
} from "./constants.js";
import { type MlDsa65Keypair, computeMasterPkHash } from "./ml-dsa.js";

const KEYSTORE_VERSION = 1;
const KEYSTORE_KDF_ITERATIONS = 210_000;
const KEYSTORE_SALT_BYTES = 16;
const KEYSTORE_IV_BYTES = 12;

export interface EncryptedKeystoreJson {
  version: 1;
  scheme: "ML-DSA-65";
  kdf: "PBKDF2-SHA256";
  iterations: number;
  cipher: "AES-256-GCM";
  salt: string;
  iv: string;
  pkHashHex: string;
  ciphertext: string;
}

function getWebCrypto(): Crypto {
  const webCrypto = globalThis.crypto;
  if (!webCrypto?.subtle || typeof webCrypto.getRandomValues !== "function") {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this runtime.");
  }
  return webCrypto;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 8192;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return globalThis.btoa(binary);
}

function base64ToBytes(encoded: string): Uint8Array {
  const binary = globalThis.atob(encoded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveAesGcmKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const webCrypto = getWebCrypto();
  const baseKey = await webCrypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return webCrypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: new Uint8Array(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    usage,
  );
}

/** Encrypts an ML-DSA-65 keypair using WebCrypto PBKDF2-SHA256 + AES-256-GCM. */
export async function encryptKeystore(
  keypair: Pick<MlDsa65Keypair, "publicKey" | "secretKey"> & { pkHash?: Uint8Array },
  passphrase: string,
): Promise<EncryptedKeystoreJson> {
  if (!passphrase) {
    throw new Error("Keystore passphrase must not be empty.");
  }
  if (keypair.publicKey.length !== ML_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Expected ${ML_DSA_PUBLIC_KEY_BYTES}-byte publicKey, got ${keypair.publicKey.length}.`,
    );
  }
  if (keypair.secretKey.length !== ML_DSA_SECRET_KEY_BYTES) {
    throw new Error(
      `Expected ${ML_DSA_SECRET_KEY_BYTES}-byte secretKey, got ${keypair.secretKey.length}.`,
    );
  }

  const webCrypto = getWebCrypto();
  const pkHash = keypair.pkHash ?? computeMasterPkHash(keypair.publicKey);
  const salt = webCrypto.getRandomValues(new Uint8Array(KEYSTORE_SALT_BYTES));
  const iv = webCrypto.getRandomValues(new Uint8Array(KEYSTORE_IV_BYTES));
  const aesKey = await deriveAesGcmKey(passphrase, salt, KEYSTORE_KDF_ITERATIONS, ["encrypt"]);

  const plaintext = new TextEncoder().encode(
    JSON.stringify({
      publicKey: bytesToBase64(keypair.publicKey),
      secretKey: bytesToBase64(keypair.secretKey),
    }),
  );
  const encryptedBuf = await webCrypto.subtle.encrypt(
    { name: "AES-GCM", iv: new Uint8Array(iv) },
    aesKey,
    plaintext,
  );

  return {
    version: KEYSTORE_VERSION,
    scheme: "ML-DSA-65",
    kdf: "PBKDF2-SHA256",
    iterations: KEYSTORE_KDF_ITERATIONS,
    cipher: "AES-256-GCM",
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    pkHashHex: bytesToHex(pkHash),
    ciphertext: bytesToBase64(new Uint8Array(encryptedBuf)),
  };
}

/** Decrypts an AES-256-GCM BellGuard keystore JSON object or serialized string. */
export async function decryptKeystore(
  json: EncryptedKeystoreJson | string,
  passphrase: string,
): Promise<MlDsa65Keypair> {
  if (!passphrase) {
    throw new Error("Keystore passphrase must not be empty.");
  }

  let parsed: EncryptedKeystoreJson;
  try {
    parsed = typeof json === "string" ? (JSON.parse(json) as EncryptedKeystoreJson) : json;
  } catch {
    throw new Error("Invalid BellGuard keystore JSON.");
  }

  if (
    !parsed ||
    parsed.version !== KEYSTORE_VERSION ||
    parsed.scheme !== "ML-DSA-65" ||
    parsed.kdf !== "PBKDF2-SHA256" ||
    parsed.cipher !== "AES-256-GCM" ||
    typeof parsed.salt !== "string" ||
    typeof parsed.iv !== "string" ||
    typeof parsed.ciphertext !== "string" ||
    !Number.isInteger(parsed.iterations) ||
    parsed.iterations < 1
  ) {
    throw new Error("Unsupported or malformed BellGuard keystore format.");
  }

  const webCrypto = getWebCrypto();
  const salt = base64ToBytes(parsed.salt);
  const iv = base64ToBytes(parsed.iv);
  const ciphertext = base64ToBytes(parsed.ciphertext);
  const aesKey = await deriveAesGcmKey(passphrase, salt, parsed.iterations, ["decrypt"]);

  let decryptedBuf: ArrayBuffer;
  try {
    decryptedBuf = await webCrypto.subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(iv) },
      aesKey,
      new Uint8Array(ciphertext),
    );
  } catch {
    throw new Error("Failed to decrypt BellGuard keystore: wrong passphrase or corrupted data.");
  }

  let payload: { publicKey: string; secretKey: string };
  try {
    payload = JSON.parse(new TextDecoder().decode(decryptedBuf)) as {
      publicKey: string;
      secretKey: string;
    };
  } catch {
    throw new Error("Decrypted keystore payload is malformed.");
  }

  const publicKey = base64ToBytes(payload.publicKey);
  const secretKey = base64ToBytes(payload.secretKey);
  if (
    publicKey.length !== ML_DSA_PUBLIC_KEY_BYTES ||
    secretKey.length !== ML_DSA_SECRET_KEY_BYTES
  ) {
    throw new Error("Decrypted keystore contains invalid ML-DSA-65 key lengths.");
  }

  const pkHash = computeMasterPkHash(publicKey);
  if (parsed.pkHashHex) {
    const expectedHash = hexToBytes(parsed.pkHashHex);
    if (!constantTimeEqual(pkHash, expectedHash)) {
      throw new Error("Decrypted public key does not match keystore pkHashHex.");
    }
  }

  return { publicKey, secretKey, pkHash };
}
