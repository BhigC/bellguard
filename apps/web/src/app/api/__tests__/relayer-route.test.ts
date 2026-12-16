import {
  BellGuardClient,
  TESTNET_BUSD_ID,
  TESTNET_FACTORY_ID,
  bytesToHex,
  generateMlDsa65Keypair,
} from "@bellguard/sdk";
import { Account, Address, Keypair, StrKey, xdr } from "@stellar/stellar-sdk";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GET, POST } from "../relayer/route";
import { handleRelayerAction } from "@/lib/server-relayer";

describe("/api/relayer", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("returns public network/relayer status without leaking any secret key", async () => {
    const getRes = await GET();
    expect(getRes.status).toBe(200);
    const getBody = (await getRes.json()) as Record<string, unknown>;

    expect(typeof getBody.relayerAddress).toBe("string");
    expect((getBody.relayerAddress as string).startsWith("G")).toBe(true);
    expect(typeof getBody.merchantAddress).toBe("string");
    expect((getBody.merchantAddress as string).startsWith("G")).toBe(true);
    expect(getBody.factoryId).toBe(TESTNET_FACTORY_ID);
    expect(getBody.busdId).toBe(TESTNET_BUSD_ID);
    expect(JSON.stringify(getBody)).not.toMatch(/S[A-Z2-7]{55}/);

    const postRes = await POST(
      new Request("http://localhost:3000/api/relayer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "status" }),
      }),
    );
    expect(postRes.status).toBe(200);
    const postBody = (await postRes.json()) as Record<string, unknown>;
    expect(postBody).toEqual(getBody);
  });

  it("supports deploy-account, mint-busd (capped at 1000 bUSD), prepare-auth, and submit-signed-auth", async () => {
    const accountId = StrKey.encodeContract(new Uint8Array(32).fill(55));
    const feePayer = Keypair.random();
    const { pkHash } = generateMlDsa65Keypair();
    const client = new BellGuardClient();

    vi.spyOn(client, "deployAccount").mockResolvedValueOnce({
      accountId,
      txHash: "1".repeat(64),
    });

    const deployRes = await handleRelayerAction(
      {
        action: "deploy-account",
        masterPkHashHex: bytesToHex(pkHash),
      },
      {
        createClient: () => client,
        ensureFeePayerSecret: async () => feePayer.secret(),
      },
    );
    expect(deployRes.status).toBe(200);
    expect(await deployRes.json()).toMatchObject({
      accountId,
      txHash: "1".repeat(64),
      explorerUrl: expect.stringContaining("1".repeat(64)),
    });

    // Rejects mint-busd above 1,000 bUSD cap
    const overMintRes = await handleRelayerAction(
      {
        action: "mint-busd",
        to: accountId,
        amountStroops: "10000000001",
      },
      {
        createClient: () => client,
        ensureFeePayerSecret: async () => feePayer.secret(),
      },
    );
    expect(overMintRes.status).toBe(400);

    // Prepare unsigned auth entries for browser-side ML-DSA-65 signing
    const unsignedAuth = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(accountId).toScAddress(),
          nonce: 77n,
          signatureExpirationLedger: 0,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(accountId).toScAddress(),
            functionName: "freeze",
            args: [],
          }),
        ),
        subInvocations: [],
      }),
    });

    const mockServer = client.server as unknown as {
      simulateTransaction: ReturnType<typeof vi.fn>;
    };
    mockServer.simulateTransaction = vi.fn().mockResolvedValueOnce({
      id: "sim-record",
      latestLedger: 6_270_200,
      result: { auth: [unsignedAuth] },
    });

    const prepareRes = await handleRelayerAction(
      {
        action: "prepare-auth",
        accountId,
        method: "freeze",
        args: {},
      },
      {
        createClient: () => client,
        ensureFeePayerSecret: async () => feePayer.secret(),
      },
    );
    expect(prepareRes.status).toBe(200);
    const prepared = (await prepareRes.json()) as {
      authEntriesXdr: string[];
      validUntilLedger: number;
    };
    expect(prepared.authEntriesXdr).toHaveLength(1);
    expect(prepared.validUntilLedger).toBe(6_270_300);

    // Rejects malformed add_agent policy cleanly with HTTP 400
    const badPolicyRes = await handleRelayerAction(
      {
        action: "prepare-auth",
        accountId,
        method: "add_agent",
        args: {
          agentPublicKey: Keypair.random().publicKey(),
          policy: { maxPerTx: "not-a-number" },
        },
      },
      {
        createClient: () => client,
        ensureFeePayerSecret: async () => feePayer.secret(),
      },
    );
    expect(badPolicyRes.status).toBe(400);

    // Supports fund-relayer without returning any secret seed
    const fundRes = await handleRelayerAction(
      { action: "fund-relayer" },
      {
        createClient: () => client,
        ensureFeePayerSecret: async () => feePayer.secret(),
      },
    );
    expect(fundRes.status).toBe(200);
    const fundBody = (await fundRes.json()) as Record<string, unknown>;
    expect(fundBody.funded).toBe(true);
    expect(JSON.stringify(fundBody)).not.toMatch(/S[A-Z2-7]{55}/);

    // Decodes Soroban contract error on submit-signed-auth simulation rejection (HTTP 422)
    const enforceServer = client.server as unknown as {
      getAccount: ReturnType<typeof vi.fn>;
      simulateTransaction: ReturnType<typeof vi.fn>;
    };
    enforceServer.getAccount = vi
      .fn()
      .mockResolvedValueOnce(new Account(feePayer.publicKey(), "100"));
    enforceServer.simulateTransaction = vi.fn().mockResolvedValueOnce({
      id: "sim-enforce-fail",
      latestLedger: 6_270_201,
      error: "HostError: Error(Contract, #4)",
    });

    const submitFailRes = await handleRelayerAction(
      {
        action: "submit-signed-auth",
        accountId,
        method: "freeze",
        signedAuthEntriesXdr: [unsignedAuth.toXdr("base64")],
      },
      {
        createClient: () => client,
        ensureFeePayerSecret: async () => feePayer.secret(),
      },
    );
    expect(submitFailRes.status).toBe(422);
    expect(await submitFailRes.json()).toMatchObject({
      errorCode: 4,
      errorName: "InvalidMasterKeyHash",
    });
  });
});
