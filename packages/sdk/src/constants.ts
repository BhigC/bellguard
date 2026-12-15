import {
  NETWORK_PASSPHRASE,
  SOROBAN_RPC_URLS,
  STELLAR_TESTNET,
  USDC_SAC_TESTNET,
  XLM_SAC_TESTNET,
  fromBaseUnits,
  toBaseUnits,
} from "@stellar/mpp";

export { fromBaseUnits, toBaseUnits };

/** FIPS 204 domain separation context string enforced by BellGuardAccount. */
export const ML_DSA_CONTEXT_STR = "bellguard:v1:ml-dsa-65";

/** FIPS 204 domain separation context bytes (`b"bellguard:v1:ml-dsa-65"`). */
export const ML_DSA_CONTEXT: Uint8Array = new TextEncoder().encode(ML_DSA_CONTEXT_STR);

/** Exact byte sizes for FIPS 204 ML-DSA-65 and delegated Ed25519 keys/signatures. */
export const ML_DSA_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_SECRET_KEY_BYTES = 4032;
export const ML_DSA_SIGNATURE_BYTES = 3309;
export const ML_DSA_PK_HASH_BYTES = 32;
export const ED25519_PUBLIC_KEY_BYTES = 32;
export const ED25519_SIGNATURE_BYTES = 64;

/** Token precision for BellGuard USD (`bUSD`) matching Stellar SACs. */
export const BUSD_DECIMALS = 7;

/** Maximum bUSD mintable per faucet call (1,000 bUSD in 7-decimal base units). */
export const MAX_BUSD_MINT_BASE_UNITS = 10_000_000_000n;

/** Deployed Stellar Protocol 30 ("Bell") Testnet configuration (`deployments/testnet.json`). */
export const TESTNET_NETWORK_ID = STELLAR_TESTNET;
export const TESTNET_RPC_URL = SOROBAN_RPC_URLS[STELLAR_TESTNET];
export const TESTNET_NETWORK_PASSPHRASE: string = NETWORK_PASSPHRASE[STELLAR_TESTNET];
export const TESTNET_FACTORY_ID = "CBLXOFFR7VLJ5NMVSKWZBEQ7ZGRAKLMJ2TMTJM66224U5PWNAMSIJ62N";
export const TESTNET_BUSD_ID = "CCH2JSJRNKXYG6OO2FULC5KEMF2PUBMRY5ICCL4IU7ZTG6CYGK7DRBNF";
export const TESTNET_XLM_SAC_ID = XLM_SAC_TESTNET;
export const TESTNET_USDC_SAC_ID = USDC_SAC_TESTNET;
export const TESTNET_ACCOUNT_WASM_HASH =
  "88fc54486ccad24d1a11416857b5afeacdd9d3b64bda6ede9a01d5a639e0a250";

export const TESTNET_DEPLOYMENTS = {
  network: "testnet",
  rpcUrl: TESTNET_RPC_URL,
  networkPassphrase: TESTNET_NETWORK_PASSPHRASE,
  factoryId: TESTNET_FACTORY_ID,
  busdId: TESTNET_BUSD_ID,
  accountWasmHash: TESTNET_ACCOUNT_WASM_HASH,
} as const;

export interface BellGuardErrorMeta {
  name: string;
  summary: string;
}

/** Deterministic Soroban contract errors matching `contracts/bellguard-account/src/types.rs` (`1..=15`). */
export const BELLGUARD_ERRORS: Record<number, BellGuardErrorMeta> = {
  1: {
    name: "AlreadyInitialized",
    summary: "Account master key commitment is already initialized.",
  },
  2: {
    name: "NotInitialized",
    summary: "Account has not been initialized with a master key commitment.",
  },
  3: {
    name: "AccountFrozen",
    summary: "Account is frozen; delegated agent keys are blocked until unfrozen by ML-DSA-65 master.",
  },
  4: {
    name: "InvalidMasterKeyHash",
    summary: "ML-DSA-65 public key does not match the on-chain 32-byte SHA-256 commitment.",
  },
  5: {
    name: "AgentNotFound",
    summary: "Ed25519 agent key is not registered on this smart account.",
  },
  6: {
    name: "AgentRevoked",
    summary: "Ed25519 agent key has been permanently revoked by the master key.",
  },
  7: {
    name: "AgentExpired",
    summary: "Ed25519 agent key policy has expired past its configured ledger timestamp.",
  },
  8: {
    name: "MethodNotAllowed",
    summary: "Agent keys may only invoke SEP-41 transfer and cannot call admin or non-transfer methods.",
  },
  9: {
    name: "TokenNotAllowed",
    summary: "Target token contract is not in the agent's allowed_tokens list.",
  },
  10: {
    name: "RecipientNotAllowed",
    summary: "Transfer recipient address is not in the agent's allowed_recipients list.",
  },
  11: {
    name: "PerTxLimitExceeded",
    summary: "Total transfer amount in this transaction exceeds the agent's max_per_tx cap.",
  },
  12: {
    name: "WindowLimitExceeded",
    summary: "Cumulative spend would exceed the agent's rolling window_limit.",
  },
  13: {
    name: "InvalidPolicy",
    summary:
      "Agent policy requires positive caps, window_limit >= max_per_tx, window_secs > 0, and non-empty allowed_tokens.",
  },
  14: {
    name: "UnsupportedContext",
    summary: "Authorization context is empty or contains a forbidden contract-creation host function.",
  },
  15: {
    name: "InvalidTransferArgs",
    summary: "Transfer invocation arguments are malformed, non-positive, or do not originate from this account.",
  },
};

/** Encodes raw bytes to lowercase hexadecimal without Node `Buffer`. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

/** Decodes a hexadecimal string into raw bytes without Node `Buffer`. */
export function hexToBytes(hex: string): Uint8Array {
  const normalized = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (normalized.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(normalized)) {
    throw new Error("Invalid hexadecimal string.");
  }
  const out = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Compares two byte arrays in constant time. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}
