import { ALL_ZEROS } from "@stellar/mpp";
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  Operation,
  StrKey,
  TransactionBuilder,
  inspectAuthEntry,
  nativeToScVal,
  rpc,
  scValToNative,
  scvSortedMap,
  xdr,
} from "@stellar/stellar-sdk";
import { signAuthEntryAsAgent, signAuthEntryAsMaster } from "./auth.js";
import {
  ED25519_PUBLIC_KEY_BYTES,
  ML_DSA_PK_HASH_BYTES,
  TESTNET_BUSD_ID,
  TESTNET_FACTORY_ID,
  TESTNET_NETWORK_PASSPHRASE,
  TESTNET_RPC_URL,
  bytesToHex,
} from "./constants.js";
import type { MlDsa65SigningKeys } from "./ml-dsa.js";
import type { AgentPolicyInput } from "./presets.js";
import {
  BellGuardRpcError,
  type PollTransactionOptions,
  decodeSimulationError,
  submitAndPollTransaction,
} from "./rpc.js";

export interface BellGuardClientOptions {
  accountId?: string;
  factoryId?: string;
  busdId?: string;
  rpcUrl?: string;
  networkPassphrase?: string;
  pollOptions?: PollTransactionOptions;
}

export interface PqStatus {
  scheme: string;
  masterPkHash: Uint8Array;
  masterPkHashHex: string;
  classicalAdmin: boolean;
  frozen: boolean;
  activeAgentCount: number;
  maxClassicalExposure: bigint;
}

export interface AgentPolicy {
  maxPerTx: bigint;
  windowLimit: bigint;
  windowSecs: number;
  expiresAt: number;
  allowedTokens: string[];
  allowedRecipients: string[];
}

export interface AgentRecord {
  policy: AgentPolicy;
  windowStart: number;
  spentInWindow: bigint;
  revoked: boolean;
}

export interface DeployAccountOptions {
  masterPkHash: Uint8Array;
  feePayerSecret: string;
  salt?: Uint8Array;
}

export interface MasterActionOptions {
  masterKeys: MlDsa65SigningKeys;
  feePayerSecret: string;
  accountId?: string;
  validUntilLedgers?: number;
}

export interface AddAgentOptions extends MasterActionOptions {
  agentPublicKey: Uint8Array | string;
  policy: AgentPolicyInput;
}

export interface RevokeAgentOptions extends MasterActionOptions {
  agentPublicKey: Uint8Array | string;
}

export interface RotateMasterOptions extends MasterActionOptions {
  newMasterPkHash: Uint8Array;
}

export interface AgentTransferOptions {
  to: string;
  amount: bigint | number | string;
  agentKeypair: Keypair;
  feePayerSecret: string;
  tokenId?: string;
  accountId?: string;
  validUntilLedgers?: number;
}

function toAgentPublicKeyBytes(agentPublicKey: Uint8Array | string): Uint8Array {
  const raw =
    typeof agentPublicKey === "string"
      ? Uint8Array.from(StrKey.decodeEd25519PublicKey(agentPublicKey))
      : Uint8Array.from(agentPublicKey);
  if (raw.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new Error(`Expected ${ED25519_PUBLIC_KEY_BYTES}-byte Ed25519 agent key, got ${raw.length}.`);
  }
  return raw;
}

/** Encodes an `AgentPolicyInput` into the canonical Soroban `ScMap` representation expected by `BellGuardAccount`. */
export function agentPolicyToScVal(policy: AgentPolicyInput): xdr.ScVal {
  const allowedRecipients = policy.allowedRecipients ?? [];
  return scvSortedMap([
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("max_per_tx"),
      val: nativeToScVal(BigInt(policy.maxPerTx), { type: "i128" }),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("window_limit"),
      val: nativeToScVal(BigInt(policy.windowLimit), { type: "i128" }),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("window_secs"),
      val: nativeToScVal(BigInt(policy.windowSecs), { type: "u64" }),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("expires_at"),
      val: nativeToScVal(BigInt(policy.expiresAt), { type: "u64" }),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("allowed_tokens"),
      val: xdr.ScVal.scvVec(policy.allowedTokens.map((addr) => new Address(addr).toScVal())),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("allowed_recipients"),
      val: xdr.ScVal.scvVec(allowedRecipients.map((addr) => new Address(addr).toScVal())),
    }),
  ]);
}

function parsePqStatus(raw: Record<string, unknown>): PqStatus {
  const masterPkHash = Uint8Array.from(raw.master_pk_hash as Uint8Array);
  return {
    scheme: String(raw.scheme),
    masterPkHash,
    masterPkHashHex: bytesToHex(masterPkHash),
    classicalAdmin: Boolean(raw.classical_admin),
    frozen: Boolean(raw.frozen),
    activeAgentCount: Number(raw.active_agent_count),
    maxClassicalExposure: BigInt(raw.max_classical_exposure as bigint | number | string),
  };
}

function parseAgentRecord(raw: Record<string, unknown>): AgentRecord {
  const policyRaw = raw.policy as Record<string, unknown>;
  return {
    policy: {
      maxPerTx: BigInt(policyRaw.max_per_tx as bigint | number | string),
      windowLimit: BigInt(policyRaw.window_limit as bigint | number | string),
      windowSecs: Number(policyRaw.window_secs),
      expiresAt: Number(policyRaw.expires_at),
      allowedTokens: Array.isArray(policyRaw.allowed_tokens)
        ? policyRaw.allowed_tokens.map(String)
        : [],
      allowedRecipients: Array.isArray(policyRaw.allowed_recipients)
        ? policyRaw.allowed_recipients.map(String)
        : [],
    },
    windowStart: Number(raw.window_start),
    spentInWindow: BigInt(raw.spent_in_window as bigint | number | string),
    revoked: Boolean(raw.revoked),
  };
}

/** High-level client for deploying, inspecting, administering, and spending from BellGuard smart accounts. */
export class BellGuardClient {
  accountId?: string;
  readonly factoryId: string;
  readonly busdId: string;
  readonly rpcUrl: string;
  readonly networkPassphrase: string;
  readonly server: rpc.Server;
  private readonly pollOptions?: PollTransactionOptions;

  constructor(options: BellGuardClientOptions = {}) {
    this.accountId = options.accountId;
    this.factoryId = options.factoryId ?? TESTNET_FACTORY_ID;
    this.busdId = options.busdId ?? TESTNET_BUSD_ID;
    this.rpcUrl = options.rpcUrl ?? TESTNET_RPC_URL;
    this.networkPassphrase = options.networkPassphrase ?? TESTNET_NETWORK_PASSPHRASE;
    this.server = new rpc.Server(this.rpcUrl);
    this.pollOptions = options.pollOptions;
  }

  /** Returns a new `BellGuardClient` bound to `accountId` while sharing network configuration. */
  withAccount(accountId: string): BellGuardClient {
    return new BellGuardClient({
      accountId,
      factoryId: this.factoryId,
      busdId: this.busdId,
      rpcUrl: this.rpcUrl,
      networkPassphrase: this.networkPassphrase,
      pollOptions: this.pollOptions,
    });
  }

  private resolveAccountId(accountId?: string): string {
    const resolved = accountId ?? this.accountId;
    if (!resolved) {
      throw new Error("BellGuard accountId is required; pass it to constructor or method options.");
    }
    return resolved;
  }

  private async simulateReadOnly(
    contractId: string,
    method: string,
    args: xdr.ScVal[],
    callerPublicKey?: string,
  ): Promise<xdr.ScVal> {
    const caller = callerPublicKey
      ? await this.server.getAccount(callerPublicKey)
      : new Account(ALL_ZEROS, "0");
    const contract = new Contract(contractId);
    const tx = new TransactionBuilder(
      new Account(caller.accountId(), caller.sequenceNumber()),
      { fee: BASE_FEE, networkPassphrase: this.networkPassphrase },
    )
      .addOperation(contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      const { decoded, rawError } = decodeSimulationError(sim);
      throw new BellGuardRpcError(
        `${method}() simulation failed: ${decoded.name}`,
        decoded,
        rawError,
      );
    }
    if (!sim.result?.retval) {
      throw new Error(`${method}() simulation returned no retval.`);
    }
    return sim.result.retval;
  }

  private async prepareAndSignAuthEntries(opts: {
    contractId: string;
    method: string;
    args: xdr.ScVal[];
    accountId: string;
    callerAccount: Account;
    validUntilLedgers?: number;
    signEntry: (
      entry: xdr.SorobanAuthorizationEntry,
      validUntilLedger: number,
    ) => xdr.SorobanAuthorizationEntry;
  }): Promise<{
    invokeOp: Operation.InvokeHostFunction;
    signedAuth: xdr.SorobanAuthorizationEntry[];
    validUntilLedger: number;
  }> {
    const contract = new Contract(opts.contractId);
    const recordTx = new TransactionBuilder(
      new Account(opts.callerAccount.accountId(), opts.callerAccount.sequenceNumber()),
      { fee: BASE_FEE, networkPassphrase: this.networkPassphrase },
    )
      .addOperation(contract.call(opts.method, ...opts.args))
      .setTimeout(60)
      .build();

    const simRecord = await this.server.simulateTransaction(recordTx);
    if (rpc.Api.isSimulationError(simRecord)) {
      const { decoded, rawError } = decodeSimulationError(simRecord);
      throw new BellGuardRpcError(
        `${opts.method}() record simulation failed: ${decoded.name}`,
        decoded,
        rawError,
      );
    }

    const recordedAuth = simRecord.result?.auth ?? [];
    const validUntilLedger = simRecord.latestLedger + (opts.validUntilLedgers ?? 100);
    let signedCount = 0;

    const signedAuth = recordedAuth.map((entry, idx) => {
      if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
        throw new Error(
          `${opts.method}() simulation recorded unexpected sorobanCredentialsSourceAccount authorization entry at index ${idx}.`,
        );
      }
      const info = inspectAuthEntry(entry);
      if (
        info.address !== opts.accountId ||
        info.signers.some((signer) => signer.address !== opts.accountId)
      ) {
        throw new Error(
          `${opts.method}() simulation recorded authorization entry at index ${idx} for unexpected address ${info.address ?? "unknown"} (expected ${opts.accountId}).`,
        );
      }
      signedCount += 1;
      return opts.signEntry(entry, validUntilLedger);
    });

    if (signedCount === 0) {
      throw new Error(
        `${opts.method}() simulation recorded no authorization entries for BellGuard account ${opts.accountId}.`,
      );
    }

    const invokeOp = recordTx.operations[0];
    if (!invokeOp || invokeOp.type !== "invokeHostFunction") {
      throw new Error("Expected invokeHostFunction operation.");
    }

    return { invokeOp, signedAuth, validUntilLedger };
  }

  private async invokeWithAuth(opts: {
    contractId: string;
    method: string;
    args: xdr.ScVal[];
    accountId: string;
    feePayerSecret: string;
    validUntilLedgers?: number;
    signEntry: (
      entry: xdr.SorobanAuthorizationEntry,
      validUntilLedger: number,
    ) => xdr.SorobanAuthorizationEntry;
  }): Promise<{ txHash: string; confirmed: rpc.Api.GetSuccessfulTransactionResponse }> {
    const feePayer = Keypair.fromSecret(opts.feePayerSecret);
    const caller = await this.server.getAccount(feePayer.publicKey());

    const { invokeOp, signedAuth } = await this.prepareAndSignAuthEntries({
      contractId: opts.contractId,
      method: opts.method,
      args: opts.args,
      accountId: opts.accountId,
      callerAccount: caller,
      validUntilLedgers: opts.validUntilLedgers,
      signEntry: opts.signEntry,
    });

    const enforceTx = new TransactionBuilder(
      new Account(caller.accountId(), caller.sequenceNumber()),
      { fee: BASE_FEE, networkPassphrase: this.networkPassphrase },
    )
      .addOperation(
        Operation.invokeHostFunction({
          source: invokeOp.source,
          func: invokeOp.func,
          auth: signedAuth,
        }),
      )
      .setTimeout(60)
      .build();

    const simEnforce = await this.server.simulateTransaction(enforceTx);
    if (rpc.Api.isSimulationError(simEnforce)) {
      const { decoded, rawError } = decodeSimulationError(simEnforce);
      throw new BellGuardRpcError(
        `${opts.method}() rejected during auth enforcement: ${decoded.name}${decoded.code !== null ? ` (#${decoded.code})` : ""} — ${decoded.summary}`,
        decoded,
        rawError,
      );
    }

    const preparedTx = rpc.assembleTransaction(enforceTx, simEnforce).build();
    preparedTx.sign(feePayer);
    return submitAndPollTransaction(this.server, preparedTx, this.pollOptions);
  }

  /**
   * Simulates and signs a Master ML-DSA-65 admin invocation in-browser without requiring
   * a funded fee-payer secret key, returning base64 XDR payloads for a gas relayer.
   */
  async prepareMasterSignedInvocation(opts: {
    method: "add_agent" | "revoke_agent" | "freeze" | "unfreeze" | "rotate_master";
    args?: xdr.ScVal[];
    masterKeys: MlDsa65SigningKeys;
    accountId?: string;
    validUntilLedgers?: number;
  }): Promise<{
    accountId: string;
    method: string;
    hostFunctionXdr: string;
    authEntriesXdr: string[];
    validUntilLedger: number;
  }> {
    const accountId = this.resolveAccountId(opts.accountId);
    const { invokeOp, signedAuth, validUntilLedger } = await this.prepareAndSignAuthEntries({
      contractId: accountId,
      method: opts.method,
      args: opts.args ?? [],
      accountId,
      callerAccount: new Account(ALL_ZEROS, "0"),
      validUntilLedgers: opts.validUntilLedgers,
      signEntry: (entry, ledger) =>
        signAuthEntryAsMaster(entry, this.networkPassphrase, ledger, opts.masterKeys),
    });

    return {
      accountId,
      method: opts.method,
      hostFunctionXdr: invokeOp.func.toXdr("base64"),
      authEntriesXdr: signedAuth.map((entry) => entry.toXdr("base64")),
      validUntilLedger,
    };
  }

  private async invokeAsMaster(
    method: string,
    args: xdr.ScVal[],
    opts: MasterActionOptions,
  ): Promise<{ txHash: string }> {
    const accountId = this.resolveAccountId(opts.accountId);
    const { txHash } = await this.invokeWithAuth({
      contractId: accountId,
      method,
      args,
      accountId,
      feePayerSecret: opts.feePayerSecret,
      validUntilLedgers: opts.validUntilLedgers,
      signEntry: (entry, validUntilLedger) =>
        signAuthEntryAsMaster(entry, this.networkPassphrase, validUntilLedger, opts.masterKeys),
    });
    return { txHash };
  }

  /** Atomically deploys and initializes a new `BellGuardAccount` via `bellguard-factory`. */
  async deployAccount(opts: DeployAccountOptions): Promise<{ accountId: string; txHash: string }> {
    if (opts.masterPkHash.length !== ML_DSA_PK_HASH_BYTES) {
      throw new Error(
        `Expected ${ML_DSA_PK_HASH_BYTES}-byte masterPkHash, got ${opts.masterPkHash.length}.`,
      );
    }
    const salt = opts.salt ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
    if (salt.length !== 32) {
      throw new Error(`Expected 32-byte deployment salt, got ${salt.length}.`);
    }

    const feePayer = Keypair.fromSecret(opts.feePayerSecret);
    const caller = await this.server.getAccount(feePayer.publicKey());
    const factory = new Contract(this.factoryId);

    const rawTx = new TransactionBuilder(caller, {
      fee: BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(
        factory.call(
          "deploy_account",
          nativeToScVal(Uint8Array.from(salt), { type: "bytes" }),
          nativeToScVal(Uint8Array.from(opts.masterPkHash), { type: "bytes" }),
        ),
      )
      .setTimeout(60)
      .build();

    const prepared = await this.server.prepareTransaction(rawTx);
    prepared.sign(feePayer);
    const { txHash, confirmed } = await submitAndPollTransaction(
      this.server,
      prepared,
      this.pollOptions,
    );

    if (!confirmed.returnValue) {
      throw new Error(`deploy_account(${txHash}) succeeded without returning account address.`);
    }
    const accountId = String(scValToNative(confirmed.returnValue));
    if (!accountId.startsWith("C")) {
      throw new Error(`Expected deployed contract C-address, got "${accountId}".`);
    }
    this.accountId ??= accountId;
    return { accountId, txHash };
  }

  /** Mints Testnet `bUSD` via the open rate-capped faucet (`<= 1,000 bUSD` per call). */
  async mintBusd(opts: {
    to: string;
    amount: bigint | number | string;
    feePayerSecret: string;
  }): Promise<{ txHash: string }> {
    const feePayer = Keypair.fromSecret(opts.feePayerSecret);
    const caller = await this.server.getAccount(feePayer.publicKey());
    const busd = new Contract(this.busdId);

    const rawTx = new TransactionBuilder(caller, {
      fee: BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(
        busd.call(
          "mint",
          new Address(opts.to).toScVal(),
          nativeToScVal(BigInt(opts.amount), { type: "i128" }),
        ),
      )
      .setTimeout(60)
      .build();

    const prepared = await this.server.prepareTransaction(rawTx);
    prepared.sign(feePayer);
    const { txHash } = await submitAndPollTransaction(this.server, prepared, this.pollOptions);
    return { txHash };
  }

  /** Reads the SEP-41 `bUSD` balance for `address` (defaults to `this.accountId`). */
  async getBusdBalance(address?: string, callerPublicKey?: string): Promise<bigint> {
    const target = this.resolveAccountId(address);
    const retval = await this.simulateReadOnly(
      this.busdId,
      "balance",
      [new Address(target).toScVal()],
      callerPublicKey,
    );
    return BigInt(scValToNative(retval) as bigint | number | string);
  }

  /** Queries `get_pq_status()` from `BellGuardAccount` via read-only simulation. */
  async getPqStatus(accountId?: string, callerPublicKey?: string): Promise<PqStatus> {
    const target = this.resolveAccountId(accountId);
    const retval = await this.simulateReadOnly(target, "get_pq_status", [], callerPublicKey);
    const decoded = scValToNative(retval) as Record<string, unknown>;
    return parsePqStatus(decoded);
  }

  /** Queries `get_agent(agent_pk)` from `BellGuardAccount`, returning `null` if unregistered. */
  async getAgent(
    agentPublicKey: Uint8Array | string,
    accountId?: string,
    callerPublicKey?: string,
  ): Promise<AgentRecord | null> {
    const target = this.resolveAccountId(accountId);
    const agentPkBytes = toAgentPublicKeyBytes(agentPublicKey);
    const retval = await this.simulateReadOnly(
      target,
      "get_agent",
      [nativeToScVal(agentPkBytes, { type: "bytes" })],
      callerPublicKey,
    );
    if (retval.type === "scvVoid") {
      return null;
    }
    const decoded = scValToNative(retval) as Record<string, unknown> | null | undefined;
    return decoded ? parseAgentRecord(decoded) : null;
  }

  /** Registers or updates a delegated Ed25519 agent policy, authorized by ML-DSA-65 Master. */
  async addAgent(opts: AddAgentOptions): Promise<{ txHash: string }> {
    const agentPkBytes = toAgentPublicKeyBytes(opts.agentPublicKey);
    return this.invokeAsMaster(
      "add_agent",
      [nativeToScVal(agentPkBytes, { type: "bytes" }), agentPolicyToScVal(opts.policy)],
      opts,
    );
  }

  /** Permanently revokes a delegated Ed25519 agent key, authorized by ML-DSA-65 Master. */
  async revokeAgent(opts: RevokeAgentOptions): Promise<{ txHash: string }> {
    const agentPkBytes = toAgentPublicKeyBytes(opts.agentPublicKey);
    return this.invokeAsMaster(
      "revoke_agent",
      [nativeToScVal(agentPkBytes, { type: "bytes" })],
      opts,
    );
  }

  /** Freezes all delegated agent spending while preserving Master ML-DSA-65 recovery. */
  async freeze(opts: MasterActionOptions): Promise<{ txHash: string }> {
    return this.invokeAsMaster("freeze", [], opts);
  }

  /** Unfreezes the account so active non-revoked agents can transact again. */
  async unfreeze(opts: MasterActionOptions): Promise<{ txHash: string }> {
    return this.invokeAsMaster("unfreeze", [], opts);
  }

  /** Rotates the 32-byte SHA-256 master ML-DSA-65 public key commitment on-chain. */
  async rotateMaster(opts: RotateMasterOptions): Promise<{ txHash: string }> {
    if (opts.newMasterPkHash.length !== ML_DSA_PK_HASH_BYTES) {
      throw new Error(
        `Expected ${ML_DSA_PK_HASH_BYTES}-byte newMasterPkHash, got ${opts.newMasterPkHash.length}.`,
      );
    }
    return this.invokeAsMaster(
      "rotate_master",
      [nativeToScVal(Uint8Array.from(opts.newMasterPkHash), { type: "bytes" })],
      opts,
    );
  }

  /** Executes a SEP-41 `transfer(from, to, amount)` signed by a delegated Ed25519 agent key. */
  async agentTransfer(opts: AgentTransferOptions): Promise<{ txHash: string }> {
    const accountId = this.resolveAccountId(opts.accountId);
    const tokenId = opts.tokenId ?? this.busdId;
    const amount = BigInt(opts.amount);

    const { txHash } = await this.invokeWithAuth({
      contractId: tokenId,
      method: "transfer",
      args: [
        new Address(accountId).toScVal(),
        new Address(opts.to).toScVal(),
        nativeToScVal(amount, { type: "i128" }),
      ],
      accountId,
      feePayerSecret: opts.feePayerSecret,
      validUntilLedgers: opts.validUntilLedgers,
      signEntry: (entry, validUntilLedger) =>
        signAuthEntryAsAgent(entry, this.networkPassphrase, validUntilLedger, opts.agentKeypair),
    });

    return { txHash };
  }
}
