import { describe, expect, it } from "vitest";
import {
  decryptKeystore,
  encryptKeystore,
  generateMlDsa65Keypair,
} from "../index.js";

describe("AES-GCM Keystore", () => {
  it("encrypts and decrypts ML-DSA-65 keypairs with exact byte fidelity", async () => {
    const original = generateMlDsa65Keypair();
    const passphrase = "bellguard-demo-passphrase-2026";

    const encrypted = await encryptKeystore(original, passphrase);
    expect(encrypted.version).toBe(1);
    expect(encrypted.scheme).toBe("ML-DSA-65");
    expect(encrypted.cipher).toBe("AES-256-GCM");
    expect(encrypted.kdf).toBe("PBKDF2-SHA256");

    const decryptedFromObj = await decryptKeystore(encrypted, passphrase);
    expect(decryptedFromObj.publicKey).toEqual(original.publicKey);
    expect(decryptedFromObj.secretKey).toEqual(original.secretKey);
    expect(decryptedFromObj.pkHash).toEqual(original.pkHash);

    const decryptedFromStr = await decryptKeystore(JSON.stringify(encrypted), passphrase);
    expect(decryptedFromStr.publicKey).toEqual(original.publicKey);
    expect(decryptedFromStr.secretKey).toEqual(original.secretKey);
    expect(decryptedFromStr.pkHash).toEqual(original.pkHash);
  });

  it("throws on wrong passphrase or tampered ciphertext", async () => {
    const original = generateMlDsa65Keypair();
    const encrypted = await encryptKeystore(original, "correct-horse-battery");

    await expect(decryptKeystore(encrypted, "wrong-passphrase")).rejects.toThrow();

    const tampered = {
      ...encrypted,
      ciphertext:
        encrypted.ciphertext.slice(0, -4) +
        (encrypted.ciphertext.endsWith("AAAA") ? "BBBB" : "AAAA"),
    };
    await expect(decryptKeystore(tampered, "correct-horse-battery")).rejects.toThrow();
  });

  it("rejects empty passphrases", async () => {
    const original = generateMlDsa65Keypair();
    await expect(encryptKeystore(original, "")).rejects.toThrow();
    const encrypted = await encryptKeystore(original, "non-empty");
    await expect(decryptKeystore(encrypted, "")).rejects.toThrow();
  });
});
