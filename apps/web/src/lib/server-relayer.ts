import {
  BellGuardClient,
  BellGuardRpcError,
  MAX_BUSD_MINT_BASE_UNITS,
  ML_DSA_PK_HASH_BYTES,
  type PqStatus,
  TESTNET_DEPLOYMENTS,
  agentPolicyToScVal,
  decodeContractError,
  decodeSimulationError,
  hexToBytes,
  submitAndPollTransaction,
} from "@bellguard/sdk";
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
  hash,
  inspectAuthEntry,
  nativeToScVal,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";

export type MasterAuthMethod =
  | "add_agent"
  | "revoke_agent"
  | "freeze"
  | "unfreeze"
  | "rotate_master";

export interface PublicNetworkConfig {
  merchantAddress: string;
  factoryId: string;
  busdId: string;
  rpcUrl: string;
  networkPassphrase: string;
}

export interface RelayerStatusResponse extends PublicNetworkConfig {
  relayerAddress: string;
}

export interface SerializedPqStatus {
  scheme: string;
  masterPkHashHex: string;
  classicalAdmin: boolean;
  frozen: boolean;
  activeAgentCount: number;
  maxClassicalExposure: string;
}

export interface RelayerActionDeps {
  createClient?: (config: PublicNetworkConfig) => BellGuardClient;
  ensureFeePayerSecret?: (config: PublicNetworkConfig) => Promise<string>;
}

export class RelayerInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RelayerInputError";
  }
}

interface RelayerGlobalState {
  ephemeralKeypair?: Keypair;
  fundedAddresses?: Set<string>;
  fundingInFlight?: Map<string, Promise<string>>;
}

const globalRelayer = globalThis as typeof globalThis & {
  __bellguardRelayerState?: RelayerGlobalState;
};

function getRelayerState(): RelayerGlobalState {
  globalRelayer.__bellguardRelayerState ??= {};
  return globalRelayer.__bellguardRelayerState;
}

function resolveEnvOverride(
  keys: readonly string[],
  validator?: (value: string) => boolean,
): string | undefined {
  for (const key of keys) {
    const raw = process.env[key]?.trim();
    if (!raw || /^REPLACE_WITH_/i.test(raw)) {
      continue;
    }
    if (!validator || validator(raw)) {
      return raw;
    }
  }
  return undefined;
}

function deriveDeterministicTestnetAddress(label: string): string {
  const seed = Uint8Array.from(hash(Buffer.from(label, "utf8")));
  return Keypair.fromRawEd25519Seed(Buffer.from(seed)).publicKey();
}

export function isValidStellarAddress(address: string): boolean {
  return StrKey.isValidEd25519PublicKey(address) || StrKey.isValidContract(address);
}

export function getExplorerTxUrl(txHash: string): string {
  return `https://stellar.expert/explorer/testnet/tx/${txHash}`;
}

export function sanitizeSecretText(message: string): string {
  return message.replace(/\bS[A-Z2-7]{55}\b/g, "[REDACTED_SECRET]");
}

export function serializePqStatus(status: PqStatus): SerializedPqStatus {
  return {
    scheme: status.scheme,
    masterPkHashHex: status.masterPkHashHex,
    classicalAdmin: status.classicalAdmin,
    frozen: status.frozen,
    activeAgentCount: status.activeAgentCount,
    maxClassicalExposure: status.maxClassicalExposure.toString(),
  };
}

export function getPublicConfig(): PublicNetworkConfig {
  const merchantAddress =
    resolveEnvOverride(["MERCHANT_ADDRESS"], isValidStellarAddress) ??
    deriveDeterministicTestnetAddress("bellguard:testnet:merchant:v1");
  const factoryId =
    resolveEnvOverride(
      ["FACTORY_CONTRACT_ID", "NEXT_PUBLIC_FACTORY_CONTRACT_ID"],
      StrKey.isValidContract,
    ) ?? TESTNET_DEPLOYMENTS.factoryId;
  const busdId =
    resolveEnvOverride(
      ["BUSD_CONTRACT_ID", "NEXT_PUBLIC_BUSD_CONTRACT_ID"],
      StrKey.isValidContract,
    ) ?? TESTNET_DEPLOYMENTS.busdId;
  const rpcUrl =
    resolveEnvOverride(["STELLAR_RPC_URL", "NEXT_PUBLIC_STELLAR_RPC_URL"]) ??
    TESTNET_DEPLOYMENTS.rpcUrl;
  const networkPassphrase =
    resolveEnvOverride(["STELLAR_NETWORK_PASSPHRASE", "NEXT_PUBLIC_STELLAR_NETWORK_PASSPHRASE"]) ??
    TESTNET_DEPLOYMENTS.networkPassphrase;

  return {
    merchantAddress,
    factoryId,
    busdId,
    rpcUrl,
    networkPassphrase,
  };
}

function getRelayerKeypair(): Keypair {
  const envSecret = resolveEnvOverride(["RELAYER_SECRET_KEY"], StrKey.isValidEd25519SecretSeed);
  if (envSecret) {
    return Keypair.fromSecret(envSecret);
  }
  const state = getRelayerState();
  state.ephemeralKeypair ??= Keypair.random();
  return state.ephemeralKeypair;
}

export function getRelayerStatus(): RelayerStatusResponse {
  const config = getPublicConfig();
  return {
    relayerAddress: getRelayerKeypair().publicKey(),
    ...config,
  };
}

const DEFAULT_FUND_POLL_ATTEMPTS = 8;
const DEFAULT_FUND_POLL_DELAY_MS = 1_200;

export interface EnsureRelayerFundedOptions {
  maxAttempts?: number;
  retryDelayMs?: number;
  sleep?: (ms: number) => Promise<void>;
  createServer?: (rpcUrl: string) => Pick<rpc.Server, "getAccount" | "requestAirdrop">;
  keypair?: Keypair;
}

async function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) return;
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function fundViaFriendbot(
  server: Pick<rpc.Server, "requestAirdrop">,
  address: string,
): Promise<void> {
  try {
    await server.requestAirdrop(address);
    return;
  } catch {
    const res = await fetch(`https://friendbot.stellar.org/?addr=${encodeURIComponent(address)}`);
    if (!res.ok) {
      throw new Error(`Friendbot funding failed for ${address} with HTTP ${res.status}.`);
    }
  }
}

async function waitForFundedAccount(
  server: Pick<rpc.Server, "getAccount">,
  address: string,
  maxAttempts: number,
  retryDelayMs: number,
  sleep: (ms: number) => Promise<void>,
): Promise<void> {
  const attempts = Math.max(1, Math.floor(maxAttempts));
  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      await server.getAccount(address);
      return;
    } catch (err) {
      lastError = err;
      if (attempt < attempts) {
        await sleep(retryDelayMs);
      }
    }
  }
  const reason = lastError instanceof Error ? lastError.message : String(lastError);
  throw new Error(
    `Relayer account ${address} was funded via Friendbot, but RPC did not observe it after ${attempts} attempts: ${reason}`,
  );
}

export async function ensureRelayerFunded(
  config: PublicNetworkConfig = getPublicConfig(),
  options: EnsureRelayerFundedOptions = {},
): Promise<string> {
  const kp = options.keypair ?? getRelayerKeypair();
  const address = kp.publicKey();
  const state = getRelayerState();
  state.fundedAddresses ??= new Set();
  state.fundingInFlight ??= new Map();

  if (state.fundedAddresses.has(address)) {
    return kp.secret();
  }

  const existing = state.fundingInFlight.get(address);
  if (existing) {
    return existing;
  }

  const createServer = options.createServer ?? ((rpcUrl: string) => new rpc.Server(rpcUrl));
  const maxAttempts = options.maxAttempts ?? DEFAULT_FUND_POLL_ATTEMPTS;
  const retryDelayMs = options.retryDelayMs ?? DEFAULT_FUND_POLL_DELAY_MS;
  const sleep = options.sleep ?? defaultSleep;

  const promise = (async () => {
    const server = createServer(config.rpcUrl);
    try {
      await server.getAccount(address);
      state.fundedAddresses!.add(address);
      return kp.secret();
    } catch {
      await fundViaFriendbot(server, address);
      await waitForFundedAccount(server, address, maxAttempts, retryDelayMs, sleep);
      state.fundedAddresses!.add(address);
      return kp.secret();
    } finally {
      state.fundingInFlight!.delete(address);
    }
  })();

  state.fundingInFlight.set(address, promise);
  return promise;
}

function defaultCreateClient(config: PublicNetworkConfig): BellGuardClient {
  return new BellGuardClient({
    factoryId: config.factoryId,
    busdId: config.busdId,
    rpcUrl: config.rpcUrl,
    networkPassphrase: config.networkPassphrase,
  });
}

function decodeEd25519Key32(rawKey: unknown, fieldName: string): Uint8Array {
  if (typeof rawKey !== "string" || rawKey.trim().length === 0) {
    throw new RelayerInputError(`${fieldName} is required.`);
  }
  const trimmed = rawKey.trim();
  if (StrKey.isValidEd25519PublicKey(trimmed)) {
    return Uint8Array.from(StrKey.decodeEd25519PublicKey(trimmed));
  }
  try {
    const bytes = hexToBytes(trimmed);
    if (bytes.length === 32) {
      return bytes;
    }
  } catch {
    // Fall through to unified error below.
  }
  throw new RelayerInputError(`${fieldName} must be a valid Stellar G-address or 32-byte hex key.`);
}

function decodeHex32(rawHex: unknown, fieldName: string): Uint8Array {
  if (typeof rawHex !== "string" || rawHex.trim().length === 0) {
    throw new RelayerInputError(`${fieldName} is required.`);
  }
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(rawHex.trim());
  } catch {
    throw new RelayerInputError(`${fieldName} must be a valid 64-character hex string.`);
  }
  if (bytes.length !== ML_DSA_PK_HASH_BYTES) {
    throw new RelayerInputError(`${fieldName} must be exactly ${ML_DSA_PK_HASH_BYTES} bytes.`);
  }
  return bytes;
}

function parseMasterMethod(method: unknown): MasterAuthMethod {
  switch (method) {
    case "add_agent":
    case "revoke_agent":
    case "freeze":
    case "unfreeze":
    case "rotate_master":
      return method;
    default:
      throw new RelayerInputError(
        `Unsupported BellGuard master method "${String(method)}". Expected add_agent, revoke_agent, freeze, unfreeze, or rotate_master.`,
      );
  }
}

function parseAddAgentPolicy(rawPolicy: unknown) {
  if (!rawPolicy || typeof rawPolicy !== "object") {
    throw new RelayerInputError("args.policy object is required for add_agent.");
  }
  const p = rawPolicy as Record<string, unknown>;
  let maxPerTx: bigint;
  let windowLimit: bigint;
  try {
    if (p.maxPerTx === undefined || p.maxPerTx === null || p.windowLimit === undefined || p.windowLimit === null) {
      throw new Error("missing limits");
    }
    maxPerTx = BigInt(p.maxPerTx as string | number | bigint);
    windowLimit = BigInt(p.windowLimit as string | number | bigint);
  } catch {
    throw new RelayerInputError("args.policy.maxPerTx and windowLimit must be valid integers.");
  }
  const windowSecs = Number(p.windowSecs);
  const expiresAt = Number(p.expiresAt);
  if (maxPerTx <= 0n || windowLimit < maxPerTx || !Number.isFinite(windowSecs) || windowSecs <= 0) {
    throw new RelayerInputError("Invalid policy limits or windowSecs.");
  }
  if (!Number.isFinite(expiresAt) || expiresAt <= 0) {
    throw new RelayerInputError("args.policy.expiresAt must be a positive unix timestamp.");
  }
  if (!Array.isArray(p.allowedTokens) || p.allowedTokens.length === 0) {
    throw new RelayerInputError("args.policy.allowedTokens must be a non-empty array.");
  }
  const allowedTokens = p.allowedTokens.map((addr) => {
    if (typeof addr !== "string" || !isValidStellarAddress(addr)) {
      throw new RelayerInputError(`Invalid allowedTokens address "${String(addr)}".`);
    }
    return addr;
  });
  const allowedRecipients = Array.isArray(p.allowedRecipients)
    ? p.allowedRecipients.map((addr) => {
        if (typeof addr !== "string" || !isValidStellarAddress(addr)) {
          throw new RelayerInputError(`Invalid allowedRecipients address "${String(addr)}".`);
        }
        return addr;
      })
    : [];

  return {
    maxPerTx,
    windowLimit,
    windowSecs: Math.floor(windowSecs),
    expiresAt: Math.floor(expiresAt),
    allowedTokens,
    allowedRecipients,
  };
}

export function buildMasterScArgs(method: MasterAuthMethod, args: unknown): xdr.ScVal[] {
  if (method === "freeze" || method === "unfreeze") {
    return [];
  }

  if (method === "rotate_master") {
    const rawHash = Array.isArray(args)
      ? args[0]
      : args && typeof args === "object"
        ? ((args as Record<string, unknown>).newMasterPkHashHex ??
          (args as Record<string, unknown>).newMasterPkHash ??
          (args as Record<string, unknown>).pkHashHex)
        : undefined;
    const hashBytes = decodeHex32(rawHash, "args.newMasterPkHashHex");
    return [nativeToScVal(hashBytes, { type: "bytes" })];
  }

  if (method === "revoke_agent") {
    const rawAgent = Array.isArray(args)
      ? args[0]
      : args && typeof args === "object"
        ? ((args as Record<string, unknown>).agentPublicKey ??
          (args as Record<string, unknown>).agentPk)
        : undefined;
    const agentBytes = decodeEd25519Key32(rawAgent, "args.agentPublicKey");
    return [nativeToScVal(agentBytes, { type: "bytes" })];
  }

  // add_agent
  const rawAgent = Array.isArray(args)
    ? args[0]
    : args && typeof args === "object"
      ? ((args as Record<string, unknown>).agentPublicKey ??
        (args as Record<string, unknown>).agentPk)
      : undefined;
  const rawPolicy = Array.isArray(args)
    ? args[1]
    : args && typeof args === "object"
      ? (args as Record<string, unknown>).policy
      : undefined;

  const agentBytes = decodeEd25519Key32(rawAgent, "args.agentPublicKey");
  const policy = parseAddAgentPolicy(rawPolicy);
  return [nativeToScVal(agentBytes, { type: "bytes" }), agentPolicyToScVal(policy)];
}

function buildMasterInvokeOperation(
  accountId: string,
  method: MasterAuthMethod,
  scArgs: xdr.ScVal[],
): Operation.InvokeHostFunction {
  const contract = new Contract(accountId);
  const caller = new Account(ALL_ZEROS, "0");
  const tx = new TransactionBuilder(caller, {
    fee: BASE_FEE,
    networkPassphrase: getPublicConfig().networkPassphrase,
  })
    .addOperation(contract.call(method, ...scArgs))
    .setTimeout(60)
    .build();
  const op = tx.operations[0];
  if (!op || op.type !== "invokeHostFunction") {
    throw new Error("Expected invokeHostFunction operation.");
  }
  return op;
}

function parseAccountId(raw: unknown): string {
  if (typeof raw !== "string" || !StrKey.isValidContract(raw)) {
    throw new RelayerInputError("accountId must be a valid Stellar contract C-address.");
  }
  return raw;
}

function validateMasterAuthEntries(
  entries: xdr.SorobanAuthorizationEntry[],
  accountId: string,
  method: MasterAuthMethod,
  contextLabel: string,
): void {
  if (entries.length === 0) {
    throw new RelayerInputError(
      `${contextLabel}: expected at least one SorobanAuthorizationEntry for ${accountId}.${method}.`,
    );
  }

  for (let idx = 0; idx < entries.length; idx += 1) {
    const entry = entries[idx]!;
    if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
      throw new RelayerInputError(
        `${contextLabel}[${idx}] uses sorobanCredentialsSourceAccount, which is forbidden on the relayer.`,
      );
    }

    let info: ReturnType<typeof inspectAuthEntry>;
    try {
      info = inspectAuthEntry(entry);
    } catch {
      throw new RelayerInputError(
        `${contextLabel}[${idx}] has unsupported Soroban authorization credentials.`,
      );
    }

    if (info.credentialType === "sourceAccount") {
      throw new RelayerInputError(
        `${contextLabel}[${idx}] uses sourceAccount credentials, which is forbidden on the relayer.`,
      );
    }

    if (
      info.address !== accountId ||
      info.signers.some((signer) => signer.address !== accountId)
    ) {
      throw new RelayerInputError(
        `${contextLabel}[${idx}] authorizes ${info.address ?? "unknown"} instead of target account ${accountId}.`,
      );
    }

    const rootInvocation = entry.rootInvocation;
    if (rootInvocation.function.type !== "sorobanAuthorizedFunctionTypeContractFn") {
      throw new RelayerInputError(
        `${contextLabel}[${idx}] rootInvocation must be a contract function call.`,
      );
    }

    const contractFn = rootInvocation.function.contractFn;
    const targetAddress = Address.fromScAddress(contractFn.contractAddress).toString();
    const targetFn = contractFn.functionName.toString();
    if (targetAddress !== accountId || targetFn !== method) {
      throw new RelayerInputError(
        `${contextLabel}[${idx}] rootInvocation (${targetAddress}.${targetFn}) does not match ${accountId}.${method}.`,
      );
    }

    if (rootInvocation.subInvocations.length > 0) {
      throw new RelayerInputError(
        `${contextLabel}[${idx}] contains unexpected subInvocations (${rootInvocation.subInvocations.length}) for master method ${method}.`,
      );
    }
  }
}

function errorResponse(err: unknown): Response {
  if (err instanceof RelayerInputError) {
    return Response.json(
      {
        error: err.message,
        errorCode: null,
        errorName: "InvalidRequest",
        errorSummary: err.message,
      },
      { status: 400 },
    );
  }
  if (err instanceof BellGuardRpcError) {
    return Response.json(
      {
        error: sanitizeSecretText(err.message),
        errorCode: err.decoded.code,
        errorName: err.decoded.name,
        errorSummary: err.decoded.summary,
        txHash: err.txHash ?? null,
      },
      { status: 422 },
    );
  }
  const msg = sanitizeSecretText(err instanceof Error ? err.message : String(err));
  return Response.json(
    {
      error: msg,
      errorCode: null,
      errorName: "RelayerError",
      errorSummary: msg,
    },
    { status: 500 },
  );
}

export async function handleRelayerAction(
  body: Record<string, unknown>,
  deps: RelayerActionDeps = {},
): Promise<Response> {
  try {
    const action = body.action;
    if (typeof action !== "string" || action.length === 0) {
      throw new RelayerInputError("action is required.");
    }

    const config = getPublicConfig();

    if (action === "status") {
      return Response.json(getRelayerStatus());
    }

    const ensureSecret = deps.ensureFeePayerSecret ?? ensureRelayerFunded;
    const createClient = deps.createClient ?? defaultCreateClient;

    if (action === "fund-relayer") {
      await ensureSecret(config);
      return Response.json({
        ...getRelayerStatus(),
        funded: true,
      });
    }

    if (action === "deploy-account") {
      const masterPkHash = decodeHex32(body.masterPkHashHex, "masterPkHashHex");
      const salt =
        body.saltHex !== undefined ? decodeHex32(body.saltHex, "saltHex") : undefined;
      const feePayerSecret = await ensureSecret(config);
      const client = createClient(config);
      const result = await client.deployAccount({
        masterPkHash,
        feePayerSecret,
        salt,
      });
      return Response.json({
        accountId: result.accountId,
        txHash: result.txHash,
        explorerUrl: getExplorerTxUrl(result.txHash),
      });
    }

    if (action === "mint-busd") {
      const to = body.to;
      if (typeof to !== "string" || !isValidStellarAddress(to)) {
        throw new RelayerInputError("to must be a valid Stellar G-address or C-address.");
      }
      let amountStroops = 100_0000000n;
      if (body.amountStroops !== undefined && body.amountStroops !== null && body.amountStroops !== "") {
        try {
          amountStroops = BigInt(body.amountStroops as string | number | bigint);
        } catch {
          throw new RelayerInputError("amountStroops must be an integer base-unit value.");
        }
      }
      if (amountStroops <= 0n || amountStroops > MAX_BUSD_MINT_BASE_UNITS) {
        throw new RelayerInputError(
          `amountStroops must be between 1 and ${MAX_BUSD_MINT_BASE_UNITS.toString()} (1,000 bUSD).`,
        );
      }
      const feePayerSecret = await ensureSecret(config);
      const client = createClient(config);
      const { txHash } = await client.mintBusd({
        to,
        amount: amountStroops,
        feePayerSecret,
      });
      return Response.json({
        txHash,
        explorerUrl: getExplorerTxUrl(txHash),
      });
    }

    if (action === "prepare-auth") {
      const accountId = parseAccountId(body.accountId);
      const method = parseMasterMethod(body.method);
      const scArgs = buildMasterScArgs(method, body.args);
      const client = createClient(config);
      const contract = new Contract(accountId);

      const recordTx = new TransactionBuilder(new Account(ALL_ZEROS, "0"), {
        fee: BASE_FEE,
        networkPassphrase: client.networkPassphrase,
      })
        .addOperation(contract.call(method, ...scArgs))
        .setTimeout(60)
        .build();

      const simRecord = await client.server.simulateTransaction(recordTx);
      if (rpc.Api.isSimulationError(simRecord)) {
        const { decoded, rawError } = decodeSimulationError(simRecord);
        throw new BellGuardRpcError(
          `${method}() record simulation failed: ${decoded.name}`,
          decoded,
          rawError,
        );
      }

      const recordedAuth = simRecord.result?.auth ?? [];
      validateMasterAuthEntries(recordedAuth, accountId, method, "prepare-auth");

      const invokeOp = recordTx.operations[0];
      if (!invokeOp || invokeOp.type !== "invokeHostFunction") {
        throw new Error("Expected invokeHostFunction operation.");
      }

      return Response.json({
        accountId,
        method,
        authEntriesXdr: recordedAuth.map((entry) => entry.toXdr("base64")),
        hostFunctionXdr: invokeOp.func.toXdr("base64"),
        validUntilLedger: simRecord.latestLedger + 100,
      });
    }

    if (action === "submit-signed-auth") {
      const accountId = parseAccountId(body.accountId);
      const method = parseMasterMethod(body.method);

      if (!Array.isArray(body.signedAuthEntriesXdr) || body.signedAuthEntriesXdr.length === 0) {
        throw new RelayerInputError("signedAuthEntriesXdr must be a non-empty array of base64 XDR strings.");
      }

      const signedAuthEntries = body.signedAuthEntriesXdr.map((item, idx) => {
        if (typeof item !== "string" || item.length === 0) {
          throw new RelayerInputError(`signedAuthEntriesXdr[${idx}] must be a non-empty base64 string.`);
        }
        try {
          return xdr.SorobanAuthorizationEntry.fromXdr(item, "base64");
        } catch {
          throw new RelayerInputError(`signedAuthEntriesXdr[${idx}] is not valid SorobanAuthorizationEntry XDR.`);
        }
      });

      validateMasterAuthEntries(signedAuthEntries, accountId, method, "signedAuthEntriesXdr");

      let invokeFunc: xdr.HostFunction;
      if (body.args !== undefined || method === "freeze" || method === "unfreeze") {
        const scArgs = buildMasterScArgs(method, body.args);
        invokeFunc = buildMasterInvokeOperation(accountId, method, scArgs).func;
      } else if (typeof body.hostFunctionXdr === "string" && body.hostFunctionXdr.length > 0) {
        try {
          invokeFunc = xdr.HostFunction.fromXdr(body.hostFunctionXdr, "base64");
        } catch {
          throw new RelayerInputError("hostFunctionXdr is not valid HostFunction XDR.");
        }
        if (invokeFunc.type !== "hostFunctionTypeInvokeContract") {
          throw new RelayerInputError("hostFunctionXdr must invoke a contract function.");
        }
        const invokedAddress = Address.fromScAddress(
          invokeFunc.invokeContract.contractAddress,
        ).toString();
        const invokedFn = invokeFunc.invokeContract.functionName.toString();
        if (invokedAddress !== accountId || invokedFn !== method) {
          throw new RelayerInputError(
            `hostFunctionXdr target (${invokedAddress}.${invokedFn}) does not match ${accountId}.${method}.`,
          );
        }
      } else {
        throw new RelayerInputError("args (or hostFunctionXdr) is required for submit-signed-auth.");
      }

      const feePayerSecret = await ensureSecret(config);
      const feePayer = Keypair.fromSecret(feePayerSecret);
      const client = createClient(config);
      const caller = await client.server.getAccount(feePayer.publicKey());

      const enforceTx = new TransactionBuilder(
        new Account(caller.accountId(), caller.sequenceNumber()),
        { fee: BASE_FEE, networkPassphrase: client.networkPassphrase },
      )
        .addOperation(
          Operation.invokeHostFunction({
            func: invokeFunc,
            auth: signedAuthEntries,
          }),
        )
        .setTimeout(60)
        .build();

      const simEnforce = await client.server.simulateTransaction(enforceTx);
      if (rpc.Api.isSimulationError(simEnforce)) {
        const { decoded, rawError } = decodeSimulationError(simEnforce);
        throw new BellGuardRpcError(
          `${method}() rejected during auth enforcement: ${decoded.name}${decoded.code !== null ? ` (#${decoded.code})` : ""} — ${decoded.summary}`,
          decoded,
          rawError,
        );
      }

      const preparedTx = rpc.assembleTransaction(enforceTx, simEnforce).build();
      preparedTx.sign(feePayer);
      const { txHash } = await submitAndPollTransaction(client.server, preparedTx);
      const pqStatus = await client.getPqStatus(accountId);

      return Response.json({
        txHash,
        explorerUrl: getExplorerTxUrl(txHash),
        pqStatus: serializePqStatus(pqStatus),
      });
    }

    throw new RelayerInputError(`Unknown relayer action "${action}".`);
  } catch (err) {
    return errorResponse(err);
  }
}
