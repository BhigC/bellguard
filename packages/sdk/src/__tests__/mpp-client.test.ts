import { ChargeMethods, STELLAR_PUBNET, STELLAR_TESTNET, toBaseUnits } from "@stellar/mpp";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { Challenge, Credential, Receipt } from "mppx";
import { describe, expect, it, vi } from "vitest";
import {
  BellGuardClient,
  BellGuardRpcError,
  TESTNET_BUSD_ID,
  decodeContractError,
  fetchWithMppBellGuard,
} from "../index.js";

function createMpp402Response(merchantAddress: string): Response {
  const challenge = Challenge.fromMethod(ChargeMethods.charge, {
    id: "ch_bellguard_test_01",
    realm: "bellguard.testnet",
    expires: new Date(Date.now() + 300_000).toISOString(),
    request: {
      amount: toBaseUnits("0.5", 7),
      currency: TESTNET_BUSD_ID,
      recipient: merchantAddress,
      description: "Market brief",
      methodDetails: {
        network: STELLAR_TESTNET,
      },
    },
  });
  return new Response(JSON.stringify({ error: "Payment required" }), {
    status: 402,
    headers: {
      "WWW-Authenticate": Challenge.serialize(challenge),
      "Content-Type": "application/json",
    },
  });
}

describe("@stellar/mpp BellGuard Client", () => {
  const accountId = StrKey.encodeContract(new Uint8Array(32).fill(9));
  const merchant = Keypair.random().publicKey();
  const feePayerSecret = Keypair.random().secret();

  it("handles HTTP 402 challenge, settles via agentTransfer, and retries with Credential header", async () => {
    const agentKeypair = Keypair.random();
    const txHash = "a".repeat(64);
    const client = new BellGuardClient({ accountId });
    const transferSpy = vi
      .spyOn(client, "agentTransfer")
      .mockResolvedValue({ txHash });

    const fetchMock = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(createMpp402Response(merchant))
      .mockImplementationOnce(async (_input, init) => {
        const headers = new Headers(init?.headers);
        const auth = headers.get("Authorization");
        expect(auth).toBeTruthy();
        expect(auth!.startsWith("Payment ")).toBe(true);

        const credential = Credential.deserialize(auth!);
        expect(credential.challenge.id).toBe("ch_bellguard_test_01");
        expect(credential.source).toBe(`did:pkh:${STELLAR_TESTNET}:${accountId}`);

        const parsedPayload = ChargeMethods.charge.schema.credential.payload.parse(
          credential.payload,
        );
        expect(parsedPayload.type).toBe("signedHash");
        if (parsedPayload.type === "signedHash") {
          expect(parsedPayload.hash).toBe(txHash);
          const msg = new TextEncoder().encode(`ch_bellguard_test_01:${txHash}`);
          expect(
            agentKeypair.verify(
              msg,
              Uint8Array.from(Buffer.from(parsedPayload.sourceSignature, "hex")),
            ),
          ).toBe(true);
        }

        const receiptHeader = Receipt.serialize(
          Receipt.from({
            method: "stellar",
            reference: txHash,
            status: "success",
            timestamp: new Date().toISOString(),
          }),
        );
        return new Response(JSON.stringify({ ok: true, pricePaid: "0.50 bUSD" }), {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Payment-Receipt": receiptHeader,
          },
        });
      });

    const result = await fetchWithMppBellGuard("https://bellguard.local/api/mpp/market-brief", {
      client,
      agentKeypair,
      feePayerSecret,
      fetch: fetchMock,
    });

    expect(transferSpy).toHaveBeenCalledTimes(1);
    expect(transferSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        tokenId: TESTNET_BUSD_ID,
        to: merchant,
        amount: 5_000_000n,
        agentKeypair,
        feePayerSecret,
      }),
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(result).toEqual({
      status: 200,
      paidTxHash: txHash,
      data: { ok: true, pricePaid: "0.50 bUSD" },
    });
  });

  it("returns decoded contract error without retrying when __check_auth rejects", async () => {
    const agentKeypair = Keypair.random();
    const client = new BellGuardClient({ accountId });
    const rawError = "HostError: Error(Contract, #11)";
    vi.spyOn(client, "agentTransfer").mockRejectedValue(
      new BellGuardRpcError(
        "Transaction rejected",
        decodeContractError(rawError),
        rawError,
      ),
    );

    const fetchMock = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(createMpp402Response(merchant));

    const result = await fetchWithMppBellGuard("https://bellguard.local/api/mpp/market-brief", {
      client,
      agentKeypair,
      feePayerSecret,
      fetch: fetchMock,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(result.status).toBe(402);
    expect(result.paidTxHash).toBeUndefined();
    expect(result.error).toEqual({
      code: 11,
      name: "PerTxLimitExceeded",
      summary: decodeContractError(rawError).summary,
    });
  });

  it("rejects non-Stellar Payment challenges without settling", async () => {
    const agentKeypair = Keypair.random();
    const client = new BellGuardClient({ accountId });
    const transferSpy = vi.spyOn(client, "agentTransfer");

    const tempoChallenge = Challenge.from({
      id: "ch_tempo_only",
      realm: "tempo.example",
      method: "tempo",
      intent: "charge",
      request: {
        amount: "1000000",
        currency: "0x0000000000000000000000000000000000000001",
        recipient: "0x0000000000000000000000000000000000000002",
      },
    });

    const fetchMock = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(
      new Response(null, {
        status: 402,
        headers: {
          "WWW-Authenticate": Challenge.serialize(tempoChallenge),
        },
      }),
    );

    const result = await fetchWithMppBellGuard("https://bellguard.local/api/mpp/market-brief", {
      client,
      agentKeypair,
      feePayerSecret,
      fetch: fetchMock,
    });

    expect(transferSpy).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(result.status).toBe(402);
    expect(result.error?.name).toBe("InvalidMppChallenge");
  });

  it("rejects challenges whose methodDetails.network mismatches client.networkPassphrase", async () => {
    const agentKeypair = Keypair.random();
    const client = new BellGuardClient({ accountId });
    const transferSpy = vi.spyOn(client, "agentTransfer");

    const pubnetChallenge = Challenge.fromMethod(ChargeMethods.charge, {
      id: "ch_pubnet_mismatch",
      realm: "bellguard.pubnet",
      request: {
        amount: toBaseUnits("0.5", 7),
        currency: TESTNET_BUSD_ID,
        recipient: merchant,
        methodDetails: {
          network: STELLAR_PUBNET,
        },
      },
    });

    const fetchMock = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(
      new Response(null, {
        status: 402,
        headers: {
          "WWW-Authenticate": Challenge.serialize(pubnetChallenge),
        },
      }),
    );

    const result = await fetchWithMppBellGuard("https://bellguard.local/api/mpp/market-brief", {
      client,
      agentKeypair,
      feePayerSecret,
      fetch: fetchMock,
    });

    expect(transferSpy).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(result.status).toBe(402);
    expect(result.error?.name).toBe("MppNetworkMismatch");
  });

  it("calls globalThis.fetch with globalThis receiver when opts.fetch is omitted", async () => {
    const agentKeypair = Keypair.random();
    const client = new BellGuardClient({ accountId });
    const originalFetch = globalThis.fetch;

    const receiverCheckingFetch = vi.fn(function (this: unknown) {
      if (this !== globalThis) {
        throw new TypeError("Failed to execute 'fetch' on 'Window': Illegal invocation");
      }
      return Promise.resolve(
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    });

    globalThis.fetch = receiverCheckingFetch as unknown as typeof globalThis.fetch;
    try {
      const result = await fetchWithMppBellGuard("https://bellguard.local/api/health", {
        client,
        agentKeypair,
        feePayerSecret,
      });
      expect(result).toEqual({ status: 200, data: { ok: true } });
      expect(receiverCheckingFetch).toHaveBeenCalledTimes(1);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
