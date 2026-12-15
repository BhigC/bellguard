import { ChargeMethods, NETWORK_PASSPHRASE, STELLAR_TESTNET } from "@stellar/mpp";
import type { Keypair } from "@stellar/stellar-sdk";
import { Challenge, Credential } from "mppx";
import type { BellGuardClient } from "./client.js";
import { bytesToHex } from "./constants.js";
import { BellGuardRpcError, type DecodedError, decodeContractError } from "./rpc.js";

export interface FetchWithMppBellGuardOptions {
  client: BellGuardClient;
  agentKeypair: Keypair;
  feePayerSecret: string;
  init?: RequestInit;
  fetch?: typeof globalThis.fetch;
}

export interface MppBellGuardResult {
  status: number;
  paidTxHash?: string;
  data?: unknown;
  error?: DecodedError;
}

async function parseResponseBody(res: Response): Promise<unknown> {
  const contentType = res.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      return await res.json();
    } catch {
      return undefined;
    }
  }
  const text = await res.text();
  if (!text) {
    return undefined;
  }
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function selectStellarChargeChallenge(res: Response): Challenge.Challenge {
  let challenges: Challenge.Challenge[];
  try {
    challenges = Challenge.fromResponseList(res);
  } catch {
    challenges = [Challenge.fromResponse(res)];
  }
  const stellarCharge = challenges.find(
    (item) => item.method === "stellar" && item.intent === "charge",
  );
  if (!stellarCharge) {
    throw new Error(
      'No Stellar charge challenge found in WWW-Authenticate header (expected method="stellar", intent="charge").',
    );
  }
  return stellarCharge;
}

/**
 * Fetches an `@stellar/mpp` 402-gated URL and settles Stellar Charge challenges
 * through a BellGuard `C...` smart account using `signAuthEntryAsAgent`.
 *
 * Uses `mppx`'s `Challenge` + `Credential` wire serialization and `@stellar/mpp`'s
 * `ChargeMethods.charge` schema, while delegating Soroban `C...` auth-entry
 * execution to `client.agentTransfer`. Never retries if `__check_auth` rejects.
 */
export async function fetchWithMppBellGuard(
  url: string,
  opts: FetchWithMppBellGuardOptions,
): Promise<MppBellGuardResult> {
  const fetchFn: typeof globalThis.fetch =
    opts.fetch ?? ((input, init) => globalThis.fetch(input, init));
  const initialRes = await fetchFn(url, opts.init);

  if (initialRes.status !== 402) {
    const data = await parseResponseBody(initialRes);
    if (initialRes.ok) {
      return { status: initialRes.status, data };
    }
    return {
      status: initialRes.status,
      data,
      error: {
        code: null,
        name: `HttpError${initialRes.status}`,
        summary: `HTTP ${initialRes.status} ${initialRes.statusText}`.trim(),
      },
    };
  }

  let challenge: Challenge.Challenge;
  let parsedRequest: ReturnType<typeof ChargeMethods.charge.schema.request.parse>;
  try {
    challenge = selectStellarChargeChallenge(initialRes);
    parsedRequest = ChargeMethods.charge.schema.request.parse(challenge.request);
  } catch (err) {
    return {
      status: 402,
      error: {
        code: null,
        name: "InvalidMppChallenge",
        summary: err instanceof Error ? err.message : String(err),
      },
    };
  }

  if (challenge.expires) {
    const expiresMs = Date.parse(challenge.expires);
    if (Number.isFinite(expiresMs) && expiresMs <= Date.now()) {
      return {
        status: 402,
        error: {
          code: null,
          name: "ExpiredMppChallenge",
          summary: `Payment challenge ${challenge.id} expired at ${challenge.expires}.`,
        },
      };
    }
  }

  const networkFromPassphrase =
    Object.entries(NETWORK_PASSPHRASE).find(
      ([, passphrase]) => passphrase === opts.client.networkPassphrase,
    )?.[0] ?? STELLAR_TESTNET;
  const challengeNetwork = parsedRequest.methodDetails?.network;
  if (challengeNetwork !== undefined) {
    const expectedPassphrase = (NETWORK_PASSPHRASE as Record<string, string>)[challengeNetwork];
    if (!expectedPassphrase || expectedPassphrase !== opts.client.networkPassphrase) {
      return {
        status: 402,
        error: {
          code: null,
          name: "MppNetworkMismatch",
          summary: `Challenge network "${challengeNetwork}" does not match client network "${opts.client.networkPassphrase}".`,
        },
      };
    }
  }

  let txHash: string;
  try {
    const settled = await opts.client.agentTransfer({
      tokenId: parsedRequest.currency,
      to: parsedRequest.recipient,
      amount: BigInt(parsedRequest.amount),
      agentKeypair: opts.agentKeypair,
      feePayerSecret: opts.feePayerSecret,
    });
    txHash = settled.txHash;
  } catch (err) {
    const decoded =
      err instanceof BellGuardRpcError
        ? err.decoded
        : decodeContractError(err instanceof Error ? err.message : String(err));
    return {
      status: 402,
      error: decoded,
    };
  }

  const network = challengeNetwork ?? networkFromPassphrase;
  const payerAddress = opts.client.accountId ?? opts.agentKeypair.publicKey();
  const credentialTypes = parsedRequest.methodDetails?.credentialTypes;
  const useLegacyHashOnly =
    Boolean(credentialTypes?.includes("hash")) && !credentialTypes?.includes("signedHash");

  const payload = useLegacyHashOnly
    ? { type: "hash" as const, hash: txHash }
    : {
        type: "signedHash" as const,
        hash: txHash,
        sourceSignature: bytesToHex(
          opts.agentKeypair.sign(
            new TextEncoder().encode(`${challenge.id}:${txHash.toLowerCase()}`),
          ),
        ),
      };

  const credential = Credential.from({
    challenge,
    source: `did:pkh:${network}:${payerAddress}`,
    payload,
  });

  const retryHeaders = new Headers(opts.init?.headers);
  retryHeaders.set("Authorization", Credential.serialize(credential));

  const retryRes = await fetchFn(url, {
    ...opts.init,
    headers: retryHeaders,
  });
  const retryData = await parseResponseBody(retryRes);

  if (retryRes.ok) {
    return {
      status: retryRes.status,
      paidTxHash: txHash,
      data: retryData,
    };
  }

  return {
    status: retryRes.status,
    paidTxHash: txHash,
    data: retryData,
    error: {
      code: null,
      name: `HttpError${retryRes.status}`,
      summary: `Payment verification failed with HTTP ${retryRes.status}.`,
    },
  };
}
