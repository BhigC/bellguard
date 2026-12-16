import { bytesToHex, hexToBytes } from "@bellguard/sdk";
import { ChargeMethods, STELLAR_TESTNET } from "@stellar/mpp";
import {
  Address,
  FeeBumpTransaction,
  Keypair,
  StrKey,
  Transaction,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { Challenge, Credential, Receipt } from "mppx";
import { getExplorerTxUrl, getPublicConfig, isValidStellarAddress } from "./server-relayer";

export const MARKET_BRIEF_AMOUNT_STROOPS = 5_000_000n;
export const MARKET_BRIEF_AMOUNT_DISPLAY = "0.50 bUSD";
const CHALLENGE_TTL_MS = 300_000;

export interface MarketBriefTxResponse {
  status: rpc.Api.GetTransactionStatus | "SUCCESS" | "FAILED" | "NOT_FOUND";
  txHash?: string;
  ledger?: number;
  envelopeXdr?: xdr.TransactionEnvelope | string;
}

export type GetTransactionFn = (
  hash: string,
) => Promise<rpc.Api.GetTransactionResponse | MarketBriefTxResponse>;

export interface MarketBriefDeps {
  getTransaction?: GetTransactionFn;
  usedHashes?: Set<string>;
}

const globalMppState = globalThis as typeof globalThis & {
  __bellguardUsedMppTxHashes?: Set<string>;
};

export function getUsedMppTxHashes(): Set<string> {
  globalMppState.__bellguardUsedMppTxHashes ??= new Set<string>();
  return globalMppState.__bellguardUsedMppTxHashes;
}

function createChallenge(busdId: string, merchantAddress: string): Challenge.Challenge {
  return Challenge.fromMethod(ChargeMethods.charge, {
    id: `bg_ch_${globalThis.crypto.randomUUID().replace(/-/g, "")}`,
    realm: "bellguard.testnet",
    expires: new Date(Date.now() + CHALLENGE_TTL_MS).toISOString(),
    request: {
      amount: MARKET_BRIEF_AMOUNT_STROOPS.toString(),
      currency: busdId,
      recipient: merchantAddress,
      description: "BellGuard Protocol 30 Market Brief (0.50 bUSD)",
      methodDetails: {
        network: STELLAR_TESTNET,
      },
    },
  });
}

function paymentRequiredResponse(
  message: string,
  busdId: string,
  merchantAddress: string,
): Response {
  const challenge = createChallenge(busdId, merchantAddress);
  return Response.json(
    {
      error: message,
      protocol: "@stellar/mpp",
      method: "stellar",
      intent: "charge",
      amount: MARKET_BRIEF_AMOUNT_STROOPS.toString(),
      amountDisplay: MARKET_BRIEF_AMOUNT_DISPLAY,
      currency: busdId,
      recipient: merchantAddress,
      network: STELLAR_TESTNET,
      challengeId: challenge.id,
    },
    {
      status: 402,
      headers: {
        "WWW-Authenticate": Challenge.serialize(challenge),
        "Cache-Control": "no-store",
      },
    },
  );
}

function parseSourceDid(source: string | undefined): string | undefined {
  if (source === undefined) {
    return undefined;
  }
  const prefix = `did:pkh:${STELLAR_TESTNET}:`;
  if (!source.startsWith(prefix)) {
    throw new Error(`Invalid credential source DID; expected prefix "${prefix}".`);
  }
  const address = source.slice(prefix.length);
  if (!isValidStellarAddress(address)) {
    throw new Error("Credential source DID does not contain a valid Stellar C- or G-address.");
  }
  return address;
}

function toBigIntAmount(value: unknown): bigint {
  if (typeof value === "bigint") {
    return value;
  }
  if (typeof value === "number" || typeof value === "string") {
    return BigInt(value);
  }
  throw new Error("Transfer amount is not a valid integer.");
}

function extractInnerTransaction(
  envelopeXdr: xdr.TransactionEnvelope | string,
  networkPassphrase: string,
): Transaction {
  const xdrBase64 =
    typeof envelopeXdr === "string" ? envelopeXdr : envelopeXdr.toXdr("base64");
  const parsed = TransactionBuilder.fromXDR(xdrBase64, networkPassphrase);
  if (parsed instanceof FeeBumpTransaction) {
    return parsed.innerTransaction;
  }
  const maybeFeeBump = parsed as unknown as { innerTransaction?: Transaction };
  if (maybeFeeBump.innerTransaction) {
    return maybeFeeBump.innerTransaction;
  }
  return parsed;
}

function verifyAgentSourceSignatureIfPresent(
  authEntries: readonly xdr.SorobanAuthorizationEntry[],
  fromAddress: string,
  challengeId: string,
  presentedHash: string,
  sourceSignatureHex: string,
): void {
  const sigBytes = hexToBytes(sourceSignatureHex);
  if (sigBytes.length !== 64) {
    throw new Error("signedHash sourceSignature must be 64 bytes.");
  }

  for (const entry of authEntries) {
    const creds = entry.credentials;
    const addrCreds =
      creds.type === "sorobanCredentialsAddress"
        ? creds.address
        : creds.type === "sorobanCredentialsAddressV2"
          ? creds.addressV2
          : creds.type === "sorobanCredentialsAddressWithDelegates"
            ? creds.addressWithDelegates.addressCredentials
            : null;
    if (!addrCreds) {
      continue;
    }
    const authorizer = Address.fromScAddress(addrCreds.address).toString();
    if (authorizer !== fromAddress) {
      continue;
    }
    const sigVal = addrCreds.signature;
    if (sigVal.type !== "scvVec" || !sigVal.vec || sigVal.vec.length !== 3) {
      continue;
    }
    const [variant, pkVal] = sigVal.vec;
    if (variant?.type === "scvSymbol" && variant.value === "Agent" && pkVal?.type === "scvBytes") {
      const pk32 = Uint8Array.from(pkVal.bytes.value);
      if (pk32.length !== 32) {
        continue;
      }
      const agentPubKey = StrKey.encodeEd25519PublicKey(Buffer.from(pk32));
      const msg = new TextEncoder().encode(`${challengeId}:${presentedHash}`);
      if (!Keypair.fromPublicKey(agentPubKey).verify(msg, Buffer.from(sigBytes))) {
        throw new Error("signedHash sourceSignature does not match the authorizing Ed25519 agent key.");
      }
      return;
    }
  }
}

export async function handleMarketBriefRequest(
  req: Request,
  deps: MarketBriefDeps = {},
): Promise<Response> {
  const { busdId, merchantAddress, rpcUrl, networkPassphrase } = getPublicConfig();
  const usedHashes = deps.usedHashes ?? getUsedMppTxHashes();
  const getTransaction: GetTransactionFn =
    deps.getTransaction ?? ((txHash) => new rpc.Server(rpcUrl).getTransaction(txHash));

  const authHeader = req.headers.get("authorization");
  if (!authHeader) {
    return paymentRequiredResponse(
      "Payment required to access Stellar Protocol 30 market brief.",
      busdId,
      merchantAddress,
    );
  }

  let credential: Credential.Credential;
  try {
    credential = Credential.fromRequest(req);
  } catch (err) {
    return paymentRequiredResponse(
      err instanceof Error ? err.message : "Invalid Payment credential header.",
      busdId,
      merchantAddress,
    );
  }

  let presentedHash = "";
  let reservedPresentedHash = false;

  try {
    const { challenge } = credential;
    if (challenge.method !== "stellar" || challenge.intent !== "charge") {
      throw new Error('Challenge must specify method="stellar" and intent="charge".');
    }
    if (!challenge.expires) {
      throw new Error("Payment challenge must include an expires timestamp.");
    }
    const expiresMs = Date.parse(challenge.expires);
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
      throw new Error("Payment challenge has expired.");
    }

    const challengeReq = ChargeMethods.charge.schema.request.parse(challenge.request);
    if (challengeReq.currency !== busdId) {
      throw new Error("Challenge currency does not match bUSD contract.");
    }
    if (challengeReq.recipient !== merchantAddress) {
      throw new Error("Challenge recipient does not match merchant address.");
    }
    if (BigInt(challengeReq.amount) < MARKET_BRIEF_AMOUNT_STROOPS) {
      throw new Error("Challenge amount is below the required 0.50 bUSD price.");
    }
    if (
      challengeReq.methodDetails?.network !== undefined &&
      challengeReq.methodDetails.network !== STELLAR_TESTNET
    ) {
      throw new Error(`Challenge network must be "${STELLAR_TESTNET}".`);
    }

    const sourceAddress = parseSourceDid(credential.source);
    const payload = ChargeMethods.charge.schema.credential.payload.parse(credential.payload);

    if (payload.type === "transaction") {
      throw new Error('Push-mode "signedHash" or "hash" payment proof is required.');
    }

    if (!/^[0-9a-f]{64}$/i.test(payload.hash)) {
      throw new Error("Invalid 64-character hexadecimal transaction hash.");
    }
    presentedHash = payload.hash.toLowerCase();

    if (usedHashes.has(presentedHash)) {
      throw new Error("Payment transaction hash already used (replay rejected).");
    }
    usedHashes.add(presentedHash);
    reservedPresentedHash = true;

    const txRes = await getTransaction(presentedHash);
    if (txRes.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
      throw new Error(
        `Transaction ${presentedHash} is not confirmed SUCCESS on Soroban RPC (status=${txRes.status}).`,
      );
    }
    const envelopeXdr = "envelopeXdr" in txRes ? txRes.envelopeXdr : undefined;
    if (!envelopeXdr) {
      throw new Error("Confirmed transaction response is missing envelopeXdr.");
    }

    const innerTx = extractInnerTransaction(envelopeXdr, networkPassphrase);
    const canonicalInnerHash = bytesToHex(Uint8Array.from(innerTx.hash())).toLowerCase();
    if (canonicalInnerHash !== presentedHash && usedHashes.has(canonicalInnerHash)) {
      throw new Error("Inner payment transaction hash already used (replay rejected).");
    }

    if (innerTx.operations.length !== 1) {
      throw new Error(`Expected exactly 1 transaction operation, found ${innerTx.operations.length}.`);
    }
    const op = innerTx.operations[0];
    if (!op || op.type !== "invokeHostFunction") {
      throw new Error("Payment transaction must contain an invokeHostFunction operation.");
    }
    if (op.func.type !== "hostFunctionTypeInvokeContract") {
      throw new Error("Payment host function must be invokeContract.");
    }

    const inv = op.func.invokeContract;
    const contractAddress = Address.fromScAddress(inv.contractAddress).toString();
    if (contractAddress !== busdId) {
      throw new Error(`Transfer contract (${contractAddress}) does not match bUSD (${busdId}).`);
    }
    const fnName = inv.functionName.toString();
    if (fnName !== "transfer") {
      throw new Error(`Expected SEP-41 transfer invocation, got "${fnName}".`);
    }
    if (inv.args.length !== 3) {
      throw new Error(`Expected 3 transfer arguments (from, to, amount), got ${inv.args.length}.`);
    }

    const [fromVal, toVal, amountVal] = inv.args;
    const fromAddress = Address.fromScVal(fromVal!).toString();
    const toAddress = Address.fromScVal(toVal!).toString();
    const amount = toBigIntAmount(scValToNative(amountVal!));

    if (sourceAddress && fromAddress !== sourceAddress) {
      throw new Error(`Transfer sender (${fromAddress}) does not match credential source (${sourceAddress}).`);
    }
    if (toAddress !== merchantAddress) {
      throw new Error(`Transfer recipient (${toAddress}) does not match merchant (${merchantAddress}).`);
    }
    if (amount < MARKET_BRIEF_AMOUNT_STROOPS) {
      throw new Error(
        `Transfer amount (${amount.toString()}) is below required ${MARKET_BRIEF_AMOUNT_STROOPS.toString()} stroops.`,
      );
    }

    if (payload.type === "signedHash") {
      verifyAgentSourceSignatureIfPresent(
        op.auth ?? [],
        fromAddress,
        challenge.id,
        presentedHash,
        payload.sourceSignature,
      );
    }

    usedHashes.add(presentedHash);
    usedHashes.add(canonicalInnerHash);
    reservedPresentedHash = false;

    const timestamp = new Date().toISOString();
    const receipt = Receipt.from({
      method: "stellar",
      reference: presentedHash,
      status: "success",
      timestamp,
    });

    return Response.json(
      {
        ok: true,
        txHash: presentedHash,
        explorerUrl: getExplorerTxUrl(presentedHash),
        pricePaid: MARKET_BRIEF_AMOUNT_DISPLAY,
        amountStroops: amount.toString(),
        payer: fromAddress,
        recipient: merchantAddress,
        tokenId: busdId,
        ledger: "ledger" in txRes ? (txRes.ledger ?? null) : null,
        brief: {
          headline: "Stellar Protocol 30 (Bell) — Post-Quantum Smart Account & MPP Telemetry",
          network: "Stellar Testnet (Protocol 30)",
          generatedAt: timestamp,
          metrics: {
            pqAuthScheme: "FIPS 204 ML-DSA-65 (CAP-0079)",
            agentDelegation: "Bounded Ed25519 via __check_auth",
            settlementRail: "@stellar/mpp Charge (SEP-41 bUSD)",
          },
          assets: [
            {
              symbol: "XLM",
              role: "Protocol 30 Gas & Fee Sponsorship",
              note: "Sponsored by BellGuard server relayer for smart accounts",
            },
            {
              symbol: "bUSD",
              role: "SEP-41 Agent Payment Rail",
              contractId: busdId,
            },
          ],
        },
      },
      {
        status: 200,
        headers: {
          "Payment-Receipt": Receipt.serialize(receipt),
          "Cache-Control": "no-store",
        },
      },
    );
  } catch (err) {
    if (reservedPresentedHash && presentedHash) {
      usedHashes.delete(presentedHash);
    }
    return paymentRequiredResponse(
      err instanceof Error ? err.message : "Payment verification failed.",
      busdId,
      merchantAddress,
    );
  }
}
