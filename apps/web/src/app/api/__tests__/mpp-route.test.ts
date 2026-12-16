import { TESTNET_BUSD_ID, bytesToHex } from "@bellguard/sdk";
import { ChargeMethods, STELLAR_TESTNET } from "@stellar/mpp";
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  FeeBumpTransaction,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import { Challenge, Credential, Receipt } from "mppx";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GET } from "../mpp/market-brief/route";
import { handleMarketBriefRequest } from "@/lib/mpp-market-brief";
import { getPublicConfig } from "@/lib/server-relayer";

function buildTransferEnvelope(opts: {
  tokenId: string;
  from: string;
  to: string;
  amount: bigint;
  feeBumpSponsor?: Keypair;
}): { envelopeXdr: xdr.TransactionEnvelope; txHash: string; innerHash: string } {
  const source = Keypair.random();
  const token = new Contract(opts.tokenId);
  const tx = new TransactionBuilder(new Account(source.publicKey(), "100"), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      token.call(
        "transfer",
        new Address(opts.from).toScVal(),
        new Address(opts.to).toScVal(),
        nativeToScVal(opts.amount, { type: "i128" }),
      ),
    )
    .setTimeout(30)
    .build();

  const innerHash = bytesToHex(Uint8Array.from(tx.hash()));

  if (opts.feeBumpSponsor) {
    const fb = TransactionBuilder.buildFeeBumpTransaction(
      opts.feeBumpSponsor,
      "10000",
      tx,
      Networks.TESTNET,
    );
    return {
      envelopeXdr: fb.toEnvelope(),
      txHash: bytesToHex(Uint8Array.from(fb.hash())),
      innerHash,
    };
  }

  return {
    envelopeXdr: tx.toEnvelope(),
    txHash: innerHash,
    innerHash,
  };
}

describe("GET /api/mpp/market-brief", () => {
  const smartAccountId = StrKey.encodeContract(new Uint8Array(32).fill(42));
  const agentKeypair = Keypair.random();
  const { merchantAddress } = getPublicConfig();

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("returns HTTP 402 with @stellar/mpp Challenge header when unpaid", async () => {
    const req = new Request("http://localhost:3000/api/mpp/market-brief");
    const res = await GET(req);

    expect(res.status).toBe(402);
    const wwwAuth = res.headers.get("WWW-Authenticate");
    expect(wwwAuth).toBeTruthy();
    expect(wwwAuth!.startsWith("Payment ")).toBe(true);

    const challenge = Challenge.fromResponse(res);
    expect(challenge.method).toBe("stellar");
    expect(challenge.intent).toBe("charge");

    const parsedRequest = ChargeMethods.charge.schema.request.parse(challenge.request);
    expect(parsedRequest.amount).toBe("5000000");
    expect(parsedRequest.currency).toBe(TESTNET_BUSD_ID);
    expect(parsedRequest.recipient).toBe(merchantAddress);
    expect(parsedRequest.methodDetails?.network).toBe(STELLAR_TESTNET);
  });

  it("returns HTTP 402 when Authorization payment tx hash is not found or failed on Soroban RPC", async () => {
    const challengeRes = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const challenge = Challenge.fromResponse(challengeRes);
    const missingHash = "b".repeat(64);

    const credential = Credential.from({
      challenge,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: {
        type: "signedHash",
        hash: missingHash,
        sourceSignature: bytesToHex(
          agentKeypair.sign(new TextEncoder().encode(`${challenge.id}:${missingHash}`)),
        ),
      },
    });

    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
      txHash: missingHash,
    });

    const paidReq = new Request("http://localhost:3000/api/mpp/market-brief", {
      headers: { Authorization: Credential.serialize(credential) },
    });

    const res = await handleMarketBriefRequest(paidReq, {
      getTransaction,
      usedHashes: new Set<string>(),
    });

    expect(res.status).toBe(402);
    expect(res.headers.get("WWW-Authenticate")).toBeTruthy();
    expect(getTransaction).toHaveBeenCalledWith(missingHash);
  });

  it("returns HTTP 402 if confirmed transfer goes to wrong recipient or underpays", async () => {
    const challengeRes = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const challenge = Challenge.fromResponse(challengeRes);
    const wrongRecipient = Keypair.random().publicKey();

    const { envelopeXdr, txHash } = buildTransferEnvelope({
      tokenId: TESTNET_BUSD_ID,
      from: smartAccountId,
      to: wrongRecipient,
      amount: 5_000_000n,
    });

    const credential = Credential.from({
      challenge,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: {
        type: "hash",
        hash: txHash,
      },
    });

    const usedHashes = new Set<string>();
    const res = await handleMarketBriefRequest(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(credential) },
      }),
      {
        getTransaction: vi.fn().mockResolvedValue({
          status: rpc.Api.GetTransactionStatus.SUCCESS,
          txHash,
          ledger: 6_270_500,
          envelopeXdr,
        }),
        usedHashes,
      },
    );

    expect(res.status).toBe(402);
    expect(usedHashes.size).toBe(0);
  });

  it("verifies a valid mocked RPC SUCCESS transfer to merchant, returns 200 with receipt, and rejects replay with 402", async () => {
    const challengeRes = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const challenge = Challenge.fromResponse(challengeRes);

    const { envelopeXdr, txHash, innerHash } = buildTransferEnvelope({
      tokenId: TESTNET_BUSD_ID,
      from: smartAccountId,
      to: merchantAddress,
      amount: 5_000_000n,
      feeBumpSponsor: Keypair.random(),
    });

    const credential = Credential.from({
      challenge,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: {
        type: "signedHash",
        hash: txHash,
        sourceSignature: bytesToHex(
          agentKeypair.sign(new TextEncoder().encode(`${challenge.id}:${txHash}`)),
        ),
      },
    });

    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.SUCCESS,
      txHash,
      ledger: 6_270_501,
      feeBump: true,
      envelopeXdr,
    });
    const usedHashes = new Set<string>();

    const firstRes = await handleMarketBriefRequest(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(credential) },
      }),
      { getTransaction, usedHashes },
    );

    expect(firstRes.status).toBe(200);
    const receipt = Receipt.fromResponse(firstRes);
    expect(receipt.method).toBe("stellar");
    expect(receipt.status).toBe("success");
    expect(receipt.reference).toBe(txHash);

    const body = (await firstRes.json()) as {
      ok: boolean;
      txHash: string;
      explorerUrl: string;
      pricePaid: string;
      payer: string;
      recipient: string;
      brief: { headline: string; assets: unknown[] };
    };
    expect(body.ok).toBe(true);
    expect(body.txHash).toBe(txHash);
    expect(body.explorerUrl).toContain(txHash);
    expect(body.pricePaid).toBe("0.50 bUSD");
    expect(body.payer).toBe(smartAccountId);
    expect(body.recipient).toBe(merchantAddress);
    expect(body.brief.assets.length).toBeGreaterThan(0);

    // Replay with the same txHash (or innerHash under a fresh challenge) must return 402
    const secondChallengeRes = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const secondChallenge = Challenge.fromResponse(secondChallengeRes);
    const replayCredential = Credential.from({
      challenge: secondChallenge,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: {
        type: "signedHash",
        hash: innerHash,
        sourceSignature: bytesToHex(
          agentKeypair.sign(new TextEncoder().encode(`${secondChallenge.id}:${innerHash}`)),
        ),
      },
    });

    const replayRes = await handleMarketBriefRequest(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(replayCredential) },
      }),
      { getTransaction, usedHashes },
    );

    expect(replayRes.status).toBe(402);
    const replayBody = (await replayRes.json()) as { error: string };
    expect(replayBody.error.toLowerCase()).toContain("replay");
  });

  it("works directly through Next.js GET handler when Soroban RPC returns SUCCESS", async () => {
    const challengeRes = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const challenge = Challenge.fromResponse(challengeRes);

    const { envelopeXdr, txHash } = buildTransferEnvelope({
      tokenId: TESTNET_BUSD_ID,
      from: smartAccountId,
      to: merchantAddress,
      amount: 5_000_000n,
    });

    vi.spyOn(rpc.Server.prototype, "getTransaction").mockResolvedValueOnce({
      status: rpc.Api.GetTransactionStatus.SUCCESS,
      txHash,
      ledger: 6_270_502,
      envelopeXdr,
    } as unknown as rpc.Api.GetSuccessfulTransactionResponse);

    const credential = Credential.from({
      challenge,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: {
        type: "signedHash",
        hash: txHash,
        sourceSignature: bytesToHex(
          agentKeypair.sign(new TextEncoder().encode(`${challenge.id}:${txHash}`)),
        ),
      },
    });

    const paidRes = await GET(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(credential) },
      }),
    );

    expect(paidRes.status).toBe(200);

    // Replaying through GET immediately rejects with 402 from global replay protection Set
    const replayRes = await GET(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(credential) },
      }),
    );
    expect(replayRes.status).toBe(402);
  });

  it("rejects signedHash credential when sourceSignature does not match authorizing Agent key in op.auth", async () => {
    const challengeRes = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const challenge = Challenge.fromResponse(challengeRes);

    const source = Keypair.random();
    const realAgent = Keypair.random();
    const wrongAgent = Keypair.random();

    const signedAuth = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(smartAccountId).toScAddress(),
          nonce: 1n,
          signatureExpirationLedger: 6_270_900,
          signature: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("Agent"),
            xdr.ScVal.scvBytes(Uint8Array.from(realAgent.rawPublicKey())),
            xdr.ScVal.scvBytes(new Uint8Array(64).fill(1)),
          ]),
        }),
      ),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(TESTNET_BUSD_ID).toScAddress(),
            functionName: "transfer",
            args: [],
          }),
        ),
        subInvocations: [],
      }),
    });

    const baseTx = new TransactionBuilder(new Account(source.publicKey(), "100"), {
      fee: BASE_FEE,
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.invokeHostFunction({
          func: xdr.HostFunction.hostFunctionTypeInvokeContract(
            new xdr.InvokeContractArgs({
              contractAddress: new Address(TESTNET_BUSD_ID).toScAddress(),
              functionName: "transfer",
              args: [
                new Address(smartAccountId).toScVal(),
                new Address(merchantAddress).toScVal(),
                nativeToScVal(5_000_000n, { type: "i128" }),
              ],
            }),
          ),
          auth: [signedAuth],
        }),
      )
      .setTimeout(30)
      .build();

    const txHash = bytesToHex(Uint8Array.from(baseTx.hash()));
    const forgedCredential = Credential.from({
      challenge,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: {
        type: "signedHash",
        hash: txHash,
        sourceSignature: bytesToHex(
          wrongAgent.sign(new TextEncoder().encode(`${challenge.id}:${txHash}`)),
        ),
      },
    });

    const res = await handleMarketBriefRequest(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(forgedCredential) },
      }),
      {
        getTransaction: vi.fn().mockResolvedValue({
          status: rpc.Api.GetTransactionStatus.SUCCESS,
          txHash,
          ledger: 6_270_503,
          envelopeXdr: baseTx.toEnvelope(),
        }),
        usedHashes: new Set<string>(),
      },
    );

    expect(res.status).toBe(402);
  });

  it("rejects credentials whose challenge is missing an expires timestamp with 402", async () => {
    const challengeWithoutExpires = Challenge.fromMethod(ChargeMethods.charge, {
      id: "bg_ch_no_expiry",
      realm: "bellguard.testnet",
      request: {
        amount: "5000000",
        currency: TESTNET_BUSD_ID,
        recipient: merchantAddress,
        methodDetails: { network: STELLAR_TESTNET },
      },
    });

    const { envelopeXdr, txHash } = buildTransferEnvelope({
      tokenId: TESTNET_BUSD_ID,
      from: smartAccountId,
      to: merchantAddress,
      amount: 5_000_000n,
    });

    const credential = Credential.from({
      challenge: challengeWithoutExpires,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: {
        type: "hash",
        hash: txHash,
      },
    });

    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.SUCCESS,
      txHash,
      ledger: 6_270_504,
      envelopeXdr,
    });

    const res = await handleMarketBriefRequest(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(credential) },
      }),
      { getTransaction, usedHashes: new Set<string>() },
    );

    expect(res.status).toBe(402);
    expect(getTransaction).not.toHaveBeenCalled();
    const body = (await res.json()) as { error: string };
    expect(body.error.toLowerCase()).toContain("expires");
  });

  it("prevents concurrent double-redemption TOCTOU race for the same valid txHash", async () => {
    const challengeRes1 = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const challenge1 = Challenge.fromResponse(challengeRes1);
    const challengeRes2 = await GET(new Request("http://localhost:3000/api/mpp/market-brief"));
    const challenge2 = Challenge.fromResponse(challengeRes2);

    const { envelopeXdr, txHash } = buildTransferEnvelope({
      tokenId: TESTNET_BUSD_ID,
      from: smartAccountId,
      to: merchantAddress,
      amount: 5_000_000n,
    });

    const cred1 = Credential.from({
      challenge: challenge1,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: { type: "hash", hash: txHash },
    });
    const cred2 = Credential.from({
      challenge: challenge2,
      source: `did:pkh:${STELLAR_TESTNET}:${smartAccountId}`,
      payload: { type: "hash", hash: txHash },
    });

    let releaseRpc!: () => void;
    const rpcGate = new Promise<void>((resolve) => {
      releaseRpc = resolve;
    });
    const getTransaction = vi.fn(async () => {
      await rpcGate;
      return {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        txHash,
        ledger: 6_270_505,
        envelopeXdr,
      };
    });
    const usedHashes = new Set<string>();

    const p1 = handleMarketBriefRequest(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(cred1) },
      }),
      { getTransaction, usedHashes },
    );
    const p2 = handleMarketBriefRequest(
      new Request("http://localhost:3000/api/mpp/market-brief", {
        headers: { Authorization: Credential.serialize(cred2) },
      }),
      { getTransaction, usedHashes },
    );

    releaseRpc();
    const [res1, res2] = await Promise.all([p1, p2]);
    const statuses = [res1.status, res2.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 402]);
    expect(getTransaction).toHaveBeenCalledTimes(1);
  });
});
