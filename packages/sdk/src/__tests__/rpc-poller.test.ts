import { Account, Address, Keypair, StrKey, rpc, xdr } from "@stellar/stellar-sdk";
import { describe, expect, it, vi } from "vitest";
import {
  BELLGUARD_ERRORS,
  BellGuardClient,
  BellGuardRpcError,
  TESTNET_BUSD_ID,
  decodeContractError,
  decodeSimulationError,
  pollTransaction,
} from "../index.js";

function makeDiagnosticErrorEvent(
  error: xdr.ScError,
  inTopics = true,
): xdr.DiagnosticEvent {
  return new xdr.DiagnosticEvent({
    inSuccessfulContractCall: false,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: null,
      type: xdr.ContractEventType.diagnostic,
      body: xdr.ContractEventBody.v0(
        new xdr.ContractEventV0({
          topics: inTopics
            ? [xdr.ScVal.scvSymbol("error"), xdr.ScVal.scvError(error)]
            : [xdr.ScVal.scvSymbol("error")],
          data: inTopics ? xdr.ScVal.scvVoid() : xdr.ScVal.scvError(error),
        }),
      ),
    }),
  });
}

describe("RPC Poller & Contract Error Decoder", () => {
  it("retries NOT_FOUND responses until SUCCESS", async () => {
    const getTransaction = vi
      .fn()
      .mockResolvedValueOnce({ status: rpc.Api.GetTransactionStatus.NOT_FOUND })
      .mockResolvedValueOnce({ status: rpc.Api.GetTransactionStatus.NOT_FOUND })
      .mockResolvedValueOnce({
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        ledger: 6270188,
        txHash: "abc123",
      });

    const mockServer = { getTransaction } as unknown as rpc.Server;
    const res = await pollTransaction(mockServer, "abc123", {
      timeoutMs: 250,
      intervalMs: 5,
    });

    expect(res.status).toBe(rpc.Api.GetTransactionStatus.SUCCESS);
    expect(res.ledger).toBe(6270188);
    expect(getTransaction).toHaveBeenCalledTimes(3);
  });

  it("throws an explicit timeout error after bounded timeoutMs", async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.NOT_FOUND,
    });
    const mockServer = { getTransaction } as unknown as rpc.Server;

    await expect(
      pollTransaction(mockServer, "deadbeef".repeat(8), {
        timeoutMs: 40,
        intervalMs: 10,
      }),
    ).rejects.toThrow(/timed out/i);
  });

  it("maps Error(Contract, #11) to PerTxLimitExceeded and covers all 15 BellGuard errors", () => {
    const decoded11 = decodeContractError("HostError: Error(Contract, #11)");
    expect(decoded11).toEqual({
      code: 11,
      name: "PerTxLimitExceeded",
      summary: BELLGUARD_ERRORS[11]!.summary,
    });

    for (let code = 1; code <= 15; code++) {
      const decoded = decodeContractError(`Error(Contract, #${code})`);
      expect(decoded.code).toBe(code);
      expect(decoded.name).toBe(BELLGUARD_ERRORS[code]!.name);
      expect(decoded.summary.length).toBeGreaterThan(0);
    }

    const authErr = decodeContractError("HostError: Error(Auth, InvalidAction)");
    expect(authErr.code).toBeNull();
    expect(authErr.name).toBe("InvalidAction");

    const unknownErr = decodeContractError("unexpected network reset");
    expect(unknownErr.code).toBeNull();
    expect(unknownErr.name).toBe("UnknownError");
  });

  it("throws BellGuardRpcError with decoded contract error on FAILED transaction", async () => {
    const getTransaction = vi.fn().mockResolvedValue({
      status: rpc.Api.GetTransactionStatus.FAILED,
      error: "HostError: Error(Contract, #11)",
    });
    const mockServer = { getTransaction } as unknown as rpc.Server;

    try {
      await pollTransaction(mockServer, "tx_failed_11", { timeoutMs: 100 });
      throw new Error("Expected pollTransaction to throw");
    } catch (err) {
      expect(err).toBeInstanceOf(BellGuardRpcError);
      const rpcErr = err as BellGuardRpcError;
      expect(rpcErr.decoded.code).toBe(11);
      expect(rpcErr.decoded.name).toBe("PerTxLimitExceeded");
    }
  });

  it("decodes __check_auth Error(Contract, #11) during BellGuardClient.agentTransfer enforce simulation", async () => {
    const accountId = StrKey.encodeContract(new Uint8Array(32).fill(5));
    const feePayer = Keypair.random();
    const agentKeypair = Keypair.random();
    const merchant = Keypair.random().publicKey();

    const unsignedAuth = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(accountId).toScAddress(),
          nonce: 1n,
          signatureExpirationLedger: 0,
          signature: xdr.ScVal.scvVoid(),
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

    const client = new BellGuardClient({ accountId });
    const mockServer = client.server as unknown as {
      getAccount: ReturnType<typeof vi.fn>;
      simulateTransaction: ReturnType<typeof vi.fn>;
    };
    mockServer.getAccount = vi
      .fn()
      .mockResolvedValue(new Account(feePayer.publicKey(), "100"));
    mockServer.simulateTransaction = vi
      .fn()
      .mockResolvedValueOnce({
        id: "sim-record",
        latestLedger: 6_270_000,
        result: { auth: [unsignedAuth] },
      })
      .mockResolvedValueOnce({
        id: "sim-enforce",
        latestLedger: 6_270_000,
        error: "HostError: Error(Contract, #11)",
      });

    await expect(
      client.agentTransfer({
        to: merchant,
        amount: 500_0000000n,
        agentKeypair,
        feePayerSecret: feePayer.secret(),
      }),
    ).rejects.toMatchObject({
      name: "BellGuardRpcError",
      decoded: {
        code: 11,
        name: "PerTxLimitExceeded",
      },
    });
  });

  it("extracts ScError from real xdr.DiagnosticEvent topics and data", async () => {
    const authInvalidDiag = makeDiagnosticErrorEvent(
      xdr.ScError.sceAuth(xdr.ScErrorCode.scecInvalidAction),
      true,
    );
    const contract11Diag = makeDiagnosticErrorEvent(xdr.ScError.sceContract(11), true);
    const budgetDiag = makeDiagnosticErrorEvent(
      xdr.ScError.sceBudget(xdr.ScErrorCode.scecExceededLimit),
      false,
    );

    const getTransaction = vi
      .fn()
      .mockResolvedValueOnce({
        status: rpc.Api.GetTransactionStatus.FAILED,
        diagnosticEventsXdr: [authInvalidDiag, contract11Diag],
      })
      .mockResolvedValueOnce({
        status: rpc.Api.GetTransactionStatus.FAILED,
        diagnosticEventsXdr: [authInvalidDiag],
      })
      .mockResolvedValueOnce({
        status: rpc.Api.GetTransactionStatus.FAILED,
        diagnosticEventsXdr: [budgetDiag],
      });

    const mockServer = { getTransaction } as unknown as rpc.Server;

    await expect(
      pollTransaction(mockServer, "diag_contract_11", { timeoutMs: 100 }),
    ).rejects.toMatchObject({
      name: "BellGuardRpcError",
      decoded: {
        code: 11,
        name: "PerTxLimitExceeded",
      },
    });

    await expect(
      pollTransaction(mockServer, "diag_auth_invalid", { timeoutMs: 100 }),
    ).rejects.toMatchObject({
      name: "BellGuardRpcError",
      decoded: {
        code: null,
        name: "InvalidAction",
      },
    });

    await expect(
      pollTransaction(mockServer, "diag_budget_limit", { timeoutMs: 100 }),
    ).rejects.toMatchObject({
      name: "BellGuardRpcError",
      decoded: {
        code: null,
        name: "BudgetExceededLimit",
      },
      rawError: "Error(Budget, ExceededLimit)",
    });
  });

  it("recovers __check_auth Error(Contract, #11) from diagnostic events when Soroban wraps simulation error as Error(Auth, InvalidAction)", async () => {
    const wrapped = decodeSimulationError({
      error: "HostError: Error(Auth, InvalidAction)",
      events: [
        makeDiagnosticErrorEvent(xdr.ScError.sceContract(11), true),
        makeDiagnosticErrorEvent(xdr.ScError.sceAuth(xdr.ScErrorCode.scecInvalidAction), true),
      ],
    });
    expect(wrapped.decoded).toEqual({
      code: 11,
      name: "PerTxLimitExceeded",
      summary: BELLGUARD_ERRORS[11]!.summary,
    });
    expect(wrapped.rawError).toContain("Error(Contract, #11)");

    const accountId = StrKey.encodeContract(new Uint8Array(32).fill(9));
    const feePayer = Keypair.random();
    const agentKeypair = Keypair.random();
    const merchant = Keypair.random().publicKey();

    const unsignedAuth = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(accountId).toScAddress(),
          nonce: 2n,
          signatureExpirationLedger: 0,
          signature: xdr.ScVal.scvVoid(),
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

    const client = new BellGuardClient({ accountId });
    const mockServer = client.server as unknown as {
      getAccount: ReturnType<typeof vi.fn>;
      simulateTransaction: ReturnType<typeof vi.fn>;
    };
    mockServer.getAccount = vi
      .fn()
      .mockResolvedValue(new Account(feePayer.publicKey(), "100"));
    mockServer.simulateTransaction = vi
      .fn()
      .mockResolvedValueOnce({
        id: "sim-record",
        latestLedger: 6_270_000,
        result: { auth: [unsignedAuth] },
      })
      .mockResolvedValueOnce({
        id: "sim-enforce",
        latestLedger: 6_270_000,
        error: "HostError: Error(Auth, InvalidAction)",
        events: [
          makeDiagnosticErrorEvent(xdr.ScError.sceContract(11), true),
          makeDiagnosticErrorEvent(xdr.ScError.sceAuth(xdr.ScErrorCode.scecInvalidAction), true),
        ],
      });

    await expect(
      client.agentTransfer({
        to: merchant,
        amount: 500_0000000n,
        agentKeypair,
        feePayerSecret: feePayer.secret(),
      }),
    ).rejects.toMatchObject({
      name: "BellGuardRpcError",
      decoded: {
        code: 11,
        name: "PerTxLimitExceeded",
      },
    });
  });

  it("rejects sorobanCredentialsSourceAccount, foreign-address, and empty recorded auth in BellGuardClient", async () => {
    const accountId = StrKey.encodeContract(new Uint8Array(32).fill(12));
    const foreignAccountId = StrKey.encodeContract(new Uint8Array(32).fill(13));
    const feePayer = Keypair.random();
    const agentKeypair = Keypair.random();
    const merchant = Keypair.random().publicKey();

    const makeTransferInvocation = () =>
      new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: new Address(TESTNET_BUSD_ID).toScAddress(),
            functionName: "transfer",
            args: [],
          }),
        ),
        subInvocations: [],
      });

    const sourceAccountEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: makeTransferInvocation(),
    });

    const foreignAddressEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(foreignAccountId).toScAddress(),
          nonce: 3n,
          signatureExpirationLedger: 0,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: makeTransferInvocation(),
    });

    const cases: Array<{ label: string; auth: xdr.SorobanAuthorizationEntry[]; match: RegExp }> = [
      {
        label: "sorobanCredentialsSourceAccount",
        auth: [sourceAccountEntry],
        match: /sorobanCredentialsSourceAccount/i,
      },
      {
        label: "foreign address",
        auth: [foreignAddressEntry],
        match: /unexpected address/i,
      },
      {
        label: "empty auth",
        auth: [],
        match: /no authorization entries/i,
      },
    ];

    for (const tc of cases) {
      const client = new BellGuardClient({ accountId });
      const mockServer = client.server as unknown as {
        getAccount: ReturnType<typeof vi.fn>;
        simulateTransaction: ReturnType<typeof vi.fn>;
        sendTransaction: ReturnType<typeof vi.fn>;
      };
      mockServer.getAccount = vi
        .fn()
        .mockResolvedValue(new Account(feePayer.publicKey(), "100"));
      mockServer.simulateTransaction = vi.fn().mockResolvedValueOnce({
        id: "sim-record",
        latestLedger: 6_270_000,
        result: { auth: tc.auth },
      });
      mockServer.sendTransaction = vi.fn();

      await expect(
        client.agentTransfer({
          to: merchant,
          amount: 5_000_000n,
          agentKeypair,
          feePayerSecret: feePayer.secret(),
        }),
        tc.label,
      ).rejects.toThrow(tc.match);

      expect(mockServer.simulateTransaction, tc.label).toHaveBeenCalledTimes(1);
      expect(mockServer.sendTransaction, tc.label).not.toHaveBeenCalled();
    }
  });
});
