import { describe, expect, it } from "vitest";
import {
  ML_DSA_CONTEXT,
  generateMlDsa65Keypair,
  signMlDsa65,
  verifyMlDsa65,
} from "../index.js";

describe("ML-DSA-65 (FIPS 204)", () => {
  it("generates 1952B public key and 32B SHA-256 commitment matching context", async () => {
    const keypair = generateMlDsa65Keypair();

    expect(new TextDecoder().decode(ML_DSA_CONTEXT)).toBe("bellguard:v1:ml-dsa-65");
    expect(keypair.publicKey).toBeInstanceOf(Uint8Array);
    expect(keypair.secretKey).toBeInstanceOf(Uint8Array);
    expect(keypair.pkHash).toBeInstanceOf(Uint8Array);
    expect(keypair.publicKey.length).toBe(1952);
    expect(keypair.pkHash.length).toBe(32);

    const expectedDigest = new Uint8Array(
      await globalThis.crypto.subtle.digest("SHA-256", new Uint8Array(keypair.publicKey)),
    );
    expect(keypair.pkHash).toEqual(expectedDigest);
  });

  it("signs 32B payloads into 3309B signatures and verifies with exact context", () => {
    const keypair = generateMlDsa65Keypair();
    const payload = globalThis.crypto.getRandomValues(new Uint8Array(32));

    const signature = signMlDsa65(payload, keypair.secretKey);
    expect(signature).toBeInstanceOf(Uint8Array);
    expect(signature.length).toBe(3309);
    expect(verifyMlDsa65(payload, signature, keypair.publicKey)).toBe(true);
  });

  it("rejects tampered payloads, wrong contexts, and mismatched public keys", () => {
    const keypair = generateMlDsa65Keypair();
    const other = generateMlDsa65Keypair();
    const payload = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const signature = signMlDsa65(payload, keypair.secretKey);

    const tamperedPayload = Uint8Array.from(payload);
    tamperedPayload[0] = (tamperedPayload[0] ?? 0) ^ 0xff;
    expect(verifyMlDsa65(tamperedPayload, signature, keypair.publicKey)).toBe(false);

    const wrongContext = new TextEncoder().encode("wrong-context");
    const wrongCtxSig = signMlDsa65(payload, keypair.secretKey, wrongContext);
    expect(verifyMlDsa65(payload, wrongCtxSig, keypair.publicKey)).toBe(false);
    expect(verifyMlDsa65(payload, signature, keypair.publicKey, wrongContext)).toBe(false);

    expect(verifyMlDsa65(payload, signature, other.publicKey)).toBe(false);
  });

  it("rejects non-32-byte signing payloads", () => {
    const keypair = generateMlDsa65Keypair();
    expect(() => signMlDsa65(new Uint8Array(31), keypair.secretKey)).toThrow();
  });
});
