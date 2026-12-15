import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { hash } from "@stellar/stellar-sdk";
import {
  ML_DSA_CONTEXT,
  ML_DSA_PK_HASH_BYTES,
  ML_DSA_PUBLIC_KEY_BYTES,
  ML_DSA_SECRET_KEY_BYTES,
  ML_DSA_SIGNATURE_BYTES,
} from "./constants.js";

export interface MlDsa65Keypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  pkHash: Uint8Array;
}

export interface MlDsa65SigningKeys {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** Computes the 32-byte SHA-256 on-chain key commitment for a 1,952-byte ML-DSA-65 public key. */
export function computeMasterPkHash(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== ML_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Expected ${ML_DSA_PUBLIC_KEY_BYTES}-byte ML-DSA-65 public key, got ${publicKey.length}.`,
    );
  }
  const digest = Uint8Array.from(hash(publicKey));
  if (digest.length !== ML_DSA_PK_HASH_BYTES) {
    throw new Error(`Expected ${ML_DSA_PK_HASH_BYTES}-byte SHA-256 digest, got ${digest.length}.`);
  }
  return digest;
}

/** Generates a FIPS 204 ML-DSA-65 keypair and its 32-byte SHA-256 commitment. */
export function generateMlDsa65Keypair(seed?: Uint8Array): MlDsa65Keypair {
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  if (publicKey.length !== ML_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 public key length: ${publicKey.length}.`);
  }
  if (secretKey.length !== ML_DSA_SECRET_KEY_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 secret key length: ${secretKey.length}.`);
  }
  const pk = Uint8Array.from(publicKey);
  const sk = Uint8Array.from(secretKey);
  const pkHash = computeMasterPkHash(pk);
  return { publicKey: pk, secretKey: sk, pkHash };
}

/** Signs a 32-byte Soroban authorization payload using FIPS 204 ML-DSA-65 with BellGuard domain separation. */
export function signMlDsa65(
  payload32: Uint8Array,
  secretKey: Uint8Array,
  context: Uint8Array = ML_DSA_CONTEXT,
): Uint8Array {
  if (payload32.length !== 32) {
    throw new Error(`ML-DSA-65 payload must be 32 bytes, got ${payload32.length}.`);
  }
  if (secretKey.length !== ML_DSA_SECRET_KEY_BYTES) {
    throw new Error(
      `ML-DSA-65 secret key must be ${ML_DSA_SECRET_KEY_BYTES} bytes, got ${secretKey.length}.`,
    );
  }
  const sig = ml_dsa65.sign(payload32, secretKey, { context });
  if (sig.length !== ML_DSA_SIGNATURE_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 signature length: ${sig.length}.`);
  }
  return Uint8Array.from(sig);
}

/** Verifies a 3,309-byte ML-DSA-65 signature against a 32-byte payload and 1,952-byte public key. */
export function verifyMlDsa65(
  payload32: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array = ML_DSA_CONTEXT,
): boolean {
  if (
    payload32.length !== 32 ||
    signature.length !== ML_DSA_SIGNATURE_BYTES ||
    publicKey.length !== ML_DSA_PUBLIC_KEY_BYTES
  ) {
    return false;
  }
  try {
    return ml_dsa65.verify(signature, payload32, publicKey, { context });
  } catch {
    return false;
  }
}
