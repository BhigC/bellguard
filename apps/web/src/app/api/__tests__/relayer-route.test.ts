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
import {
  ensureRelayerFunded,
  getPublicConfig,
  handleRelayerAction,
} from "@/lib/server-relayer";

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

  it("rejects sorobanCredentialsSourceAccount, foreign-address, wrong-target, and sub-invocation auth entries in submit-signed-auth with HTTP 400", async () => {
    const accountId = StrKey.encodeContract(new Uint8Array(32).fill(66));
    const foreignAccountId = StrKey.encodeContract(new Uint8Array(32).fill(67));
    const relayerKeypair = Keypair.random();
    const client = new BellGuardClient();
    const ensureFeePayerSecret = vi.fn().mockResolvedValue(relayerKeypair.secret());

    const makeContractInvocation = (
      contractAddress: string,
      functionName: string,
      subInvocations: xdr.SorobanAuthorizedInvocation[] = [],
    ) =>
      new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(contractAddress).toScAddress(),
            functionName,
            args: [],
          }),
        ),
        subInvocations,
      });

    const sourceAccountEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: makeContractInvocation(accountId, "freeze"),
    });

    const relayerAddressEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(relayerKeypair.publicKey()).toScAddress(),
          nonce: 1n,
          signatureExpirationLedger: 6_270_500,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: makeContractInvocation(accountId, "freeze"),
    });

    const foreignAddressEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(foreignAccountId).toScAddress(),
          nonce: 2n,
          signatureExpirationLedger: 6_270_500,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: makeContractInvocation(accountId, "freeze"),
    });

    const wrongMethodEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(accountId).toScAddress(),
          nonce: 3n,
          signatureExpirationLedger: 6_270_500,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: makeContractInvocation(accountId, "unfreeze"),
    });

    const wrongTargetEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(accountId).toScAddress(),
          nonce: 4n,
          signatureExpirationLedger: 6_270_500,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: makeContractInvocation(TESTNET_BUSD_ID, "freeze"),
    });

    const nestedSubInvocationEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(accountId).toScAddress(),
          nonce: 5n,
          signatureExpirationLedger: 6_270_500,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: makeContractInvocation(accountId, "freeze", [
        makeContractInvocation(TESTNET_BUSD_ID, "transfer"),
      ]),
    });

    const validEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(accountId).toScAddress(),
          nonce: 6n,
          signatureExpirationLedger: 6_270_500,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: makeContractInvocation(accountId, "freeze"),
    });

    const rejectedPayloads: Array<{ label: string; entries: string[] }> = [
      { label: "empty array", entries: [] },
      { label: "sourceAccount entry", entries: [sourceAccountEntry.toXdr("base64")] },
      {
        label: "valid entry plus piggybacked sourceAccount entry",
        entries: [validEntry.toXdr("base64"), sourceAccountEntry.toXdr("base64")],
      },
      { label: "relayer G-address entry", entries: [relayerAddressEntry.toXdr("base64")] },
      { label: "foreign C-address entry", entries: [foreignAddressEntry.toXdr("base64")] },
      { label: "wrong method entry", entries: [wrongMethodEntry.toXdr("base64")] },
      { label: "wrong contract target entry", entries: [wrongTargetEntry.toXdr("base64")] },
      { label: "unexpected subInvocation entry", entries: [nestedSubInvocationEntry.toXdr("base64")] },
    ];

    for (const tc of rejectedPayloads) {
      const res = await handleRelayerAction(
        {
          action: "submit-signed-auth",
          accountId,
          method: "freeze",
          signedAuthEntriesXdr: tc.entries,
        },
        {
          createClient: () => client,
          ensureFeePayerSecret,
        },
      );
      expect(res.status, `Expected HTTP 400 for ${tc.label}`).toBe(400);
      const body = (await res.json()) as { errorName?: string; error?: string };
      expect(body.errorName).toBe("InvalidRequest");
    }

    expect(ensureFeePayerSecret).not.toHaveBeenCalled();
  });

  it("polls getAccount with bounded retries after Friendbot funding in ensureRelayerFunded", async () => {
    const ephemeral = Keypair.random();
    const sleep = vi.fn().mockResolvedValue(undefined);
    const getAccount = vi
      .fn()
      .mockRejectedValueOnce(new Error("Account not found"))
      .mockRejectedValueOnce(new Error("Account not yet indexed (1)"))
      .mockRejectedValueOnce(new Error("Account not yet indexed (2)"))
      .mockResolvedValueOnce(new Account(ephemeral.publicKey(), "1"));
    const requestAirdrop = vi.fn().mockResolvedValue(undefined);

    const secret = await ensureRelayerFunded(getPublicConfig(), {
      keypair: ephemeral,
      maxAttempts: 5,
      retryDelayMs: 1_200,
      sleep,
      createServer: () => ({ getAccount, requestAirdrop }),
    });

    expect(secret).toBe(ephemeral.secret());
    expect(requestAirdrop).toHaveBeenCalledTimes(1);
    expect(getAccount).toHaveBeenCalledTimes(4);
    expect(sleep).toHaveBeenCalledTimes(2);
    expect(sleep).toHaveBeenNthCalledWith(1, 1_200);
    expect(sleep).toHaveBeenNthCalledWith(2, 1_200);

    // Exhausted retries throw a clear error without caching the address as funded
    const failingKp = Keypair.random();
    const failSleep = vi.fn().mockResolvedValue(undefined);
    const failGetAccount = vi.fn().mockRejectedValue(new Error("RPC lagging"));
    const failAirdrop = vi.fn().mockResolvedValue(undefined);

    await expect(
      ensureRelayerFunded(getPublicConfig(), {
        keypair: failingKp,
        maxAttempts: 3,
        retryDelayMs: 500,
        sleep: failSleep,
        createServer: () => ({ getAccount: failGetAccount, requestAirdrop: failAirdrop }),
      }),
    ).rejects.toThrow(/after 3 attempts/i);
    expect(failGetAccount).toHaveBeenCalledTimes(4); // 1 initial check + 3 post-Friendbot polls
    expect(failSleep).toHaveBeenCalledTimes(2);
  });
});
