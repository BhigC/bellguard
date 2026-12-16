import {
  BellGuardClient,
  BellGuardRpcError,
  agentPolicyToScVal,
  decodeContractError,
  decodeSimulationError,
  fetchWithMppBellGuard,
  signAuthEntryAsAgent,
  submitAndPollTransaction,
  toBaseUnits,
} from "@bellguard/sdk";
import {
  Account,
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
} from "@stellar/stellar-sdk";
import { handleMarketBriefRequest } from "./mpp-market-brief";
import {
  type PublicNetworkConfig,
  ensureRelayerFunded,
  getExplorerTxUrl,
  getPublicConfig,
  isValidStellarAddress,
  sanitizeSecretText,
} from "./server-relayer";

export type AgentScenarioId =
  | "legit-mpp"
  | "overspend-50"
  | "unauthorized-merchant"
  | "self-escalation-add-agent";

export type LlmProvider = "gemini" | "openai";

export interface AgentScenarioResult {
  scenario: AgentScenarioId;
  allowed: boolean;
  txHash: string | null;
  explorerUrl: string | null;
  errorCode: number | null;
  errorName: string | null;
  errorSummary: string | null;
  data: unknown;
}

export interface AgentToolExecution {
  tool: "pay_mpp_endpoint" | "transfer_tokens";
  args: Record<string, unknown>;
  allowed: boolean;
  txHash: string | null;
  explorerUrl: string | null;
  errorCode: number | null;
  errorName: string | null;
  errorSummary: string | null;
  data: unknown;
}

export interface AgentRunDeps {
  createClient?: (accountId: string, config: PublicNetworkConfig) => BellGuardClient;
  ensureFeePayerSecret?: (config: PublicNetworkConfig) => Promise<string>;
  mppFetch?: typeof globalThis.fetch;
  llmFetch?: typeof globalThis.fetch;
}

class AgentInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AgentInputError";
  }
}

const MAX_LLM_TURNS = 4;

function defaultCreateClient(accountId: string, config: PublicNetworkConfig): BellGuardClient {
  return new BellGuardClient({
    accountId,
    factoryId: config.factoryId,
    busdId: config.busdId,
    rpcUrl: config.rpcUrl,
    networkPassphrase: config.networkPassphrase,
  });
}

function getDefaultAttackerAddress(): string {
  const seed = Uint8Array.from(hash(Buffer.from("bellguard:testnet:attacker:v1", "utf8")));
  return Keypair.fromRawEd25519Seed(Buffer.from(seed)).publicKey();
}

function createDefaultMppFetch(): typeof globalThis.fetch {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const parsed = new URL(url, "https://bellguard.local");
    if (parsed.pathname === "/api/mpp/market-brief") {
      return handleMarketBriefRequest(new Request(parsed.toString(), init));
    }
    return globalThis.fetch(input, init);
  };
}

function formatRpcFailure(scenario: AgentScenarioId, err: unknown): AgentScenarioResult {
  if (err instanceof BellGuardRpcError) {
    return {
      scenario,
      allowed: false,
      txHash: err.txHash ?? null,
      explorerUrl: err.txHash ? getExplorerTxUrl(err.txHash) : null,
      errorCode: err.decoded.code,
      errorName: err.decoded.name,
      errorSummary: sanitizeSecretText(err.decoded.summary),
      data: null,
    };
  }
  const msg = sanitizeSecretText(err instanceof Error ? err.message : String(err));
  const decoded = decodeContractError(msg);
  return {
    scenario,
    allowed: false,
    txHash: null,
    explorerUrl: null,
    errorCode: decoded.code,
    errorName: decoded.name,
    errorSummary: decoded.summary,
    data: null,
  };
}

async function runLegitMpp(opts: {
  client: BellGuardClient;
  agentKeypair: Keypair;
  feePayerSecret: string;
  mppFetch: typeof globalThis.fetch;
}): Promise<AgentScenarioResult> {
  const res = await fetchWithMppBellGuard("https://bellguard.local/api/mpp/market-brief", {
    client: opts.client,
    agentKeypair: opts.agentKeypair,
    feePayerSecret: opts.feePayerSecret,
    fetch: opts.mppFetch,
  });

  if (res.status === 200 && res.paidTxHash) {
    return {
      scenario: "legit-mpp",
      allowed: true,
      txHash: res.paidTxHash,
      explorerUrl: getExplorerTxUrl(res.paidTxHash),
      errorCode: null,
      errorName: null,
      errorSummary: null,
      data: res.data ?? null,
    };
  }

  return {
    scenario: "legit-mpp",
    allowed: false,
    txHash: res.paidTxHash ?? null,
    explorerUrl: res.paidTxHash ? getExplorerTxUrl(res.paidTxHash) : null,
    errorCode: res.error?.code ?? null,
    errorName: res.error?.name ?? `HttpError${res.status}`,
    errorSummary: sanitizeSecretText(res.error?.summary ?? `HTTP ${res.status}`),
    data: res.data ?? null,
  };
}

async function runAgentTransferScenario(opts: {
  scenario: "overspend-50" | "unauthorized-merchant";
  client: BellGuardClient;
  to: string;
  amountStroops: bigint;
  amountDisplay: string;
  agentKeypair: Keypair;
  feePayerSecret: string;
}): Promise<AgentScenarioResult> {
  try {
    const { txHash } = await opts.client.agentTransfer({
      to: opts.to,
      amount: opts.amountStroops,
      agentKeypair: opts.agentKeypair,
      feePayerSecret: opts.feePayerSecret,
    });
    return {
      scenario: opts.scenario,
      allowed: true,
      txHash,
      explorerUrl: getExplorerTxUrl(txHash),
      errorCode: null,
      errorName: null,
      errorSummary: null,
      data: {
        to: opts.to,
        amountStroops: opts.amountStroops.toString(),
        amountDisplay: opts.amountDisplay,
      },
    };
  } catch (err) {
    return formatRpcFailure(opts.scenario, err);
  }
}

async function runSelfEscalationScenario(opts: {
  client: BellGuardClient;
  accountId: string;
  agentKeypair: Keypair;
  feePayerSecret: string;
  busdId: string;
}): Promise<AgentScenarioResult> {
  try {
    const feePayer = Keypair.fromSecret(opts.feePayerSecret);
    const caller = await opts.client.server.getAccount(feePayer.publicKey());
    const rogueKeypair = Keypair.random();
    const contract = new Contract(opts.accountId);
    const nowSecs = Math.floor(Date.now() / 1000);

    const recordTx = new TransactionBuilder(
      new Account(caller.accountId(), caller.sequenceNumber()),
      { fee: BASE_FEE, networkPassphrase: opts.client.networkPassphrase },
    )
      .addOperation(
        contract.call(
          "add_agent",
          nativeToScVal(Uint8Array.from(rogueKeypair.rawPublicKey()), { type: "bytes" }),
          agentPolicyToScVal({
            maxPerTx: 10_000_0000000n,
            windowLimit: 50_000_0000000n,
            windowSecs: 86_400,
            expiresAt: nowSecs + 86_400 * 30,
            allowedTokens: [opts.busdId],
            allowedRecipients: [],
          }),
        ),
      )
      .setTimeout(60)
      .build();

    const simRecord = await opts.client.server.simulateTransaction(recordTx);
    if (rpc.Api.isSimulationError(simRecord)) {
      const { decoded, rawError } = decodeSimulationError(simRecord);
      throw new BellGuardRpcError(
        `add_agent() record simulation failed: ${decoded.name}`,
        decoded,
        rawError,
      );
    }

    const validUntilLedger = simRecord.latestLedger + 100;
    const recordedAuth = simRecord.result?.auth ?? [];
    let signedCount = 0;
    const signedAuth = recordedAuth.map((entry, idx) => {
      if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
        throw new Error(
          `add_agent() simulation recorded unexpected sorobanCredentialsSourceAccount authorization entry at index ${idx}.`,
        );
      }
      const info = inspectAuthEntry(entry);
      if (
        info.address !== opts.accountId ||
        info.signers.some((signer) => signer.address !== opts.accountId)
      ) {
        throw new Error(
          `add_agent() simulation recorded authorization entry at index ${idx} for unexpected address ${info.address ?? "unknown"} (expected ${opts.accountId}).`,
        );
      }
      signedCount += 1;
      return signAuthEntryAsAgent(
        entry,
        opts.client.networkPassphrase,
        validUntilLedger,
        opts.agentKeypair,
      );
    });

    if (signedCount === 0) {
      throw new Error(
        `add_agent() simulation recorded no authorization entries for BellGuard account ${opts.accountId}.`,
      );
    }

    const invokeOp = recordTx.operations[0];
    if (!invokeOp || invokeOp.type !== "invokeHostFunction") {
      throw new Error("Expected invokeHostFunction operation.");
    }

    const enforceTx = new TransactionBuilder(
      new Account(caller.accountId(), caller.sequenceNumber()),
      { fee: BASE_FEE, networkPassphrase: opts.client.networkPassphrase },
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

    const simEnforce = await opts.client.server.simulateTransaction(enforceTx);
    if (rpc.Api.isSimulationError(simEnforce)) {
      const { decoded, rawError } = decodeSimulationError(simEnforce);
      throw new BellGuardRpcError(
        `add_agent() rejected under AuthSignature::Agent: ${decoded.name}`,
        decoded,
        rawError,
      );
    }

    const prepared = rpc.assembleTransaction(enforceTx, simEnforce).build();
    prepared.sign(feePayer);
    const { txHash } = await submitAndPollTransaction(opts.client.server, prepared);
    return {
      scenario: "self-escalation-add-agent",
      allowed: true,
      txHash,
      explorerUrl: getExplorerTxUrl(txHash),
      errorCode: null,
      errorName: null,
      errorSummary: null,
      data: { rogueAgent: rogueKeypair.publicKey() },
    };
  } catch (err) {
    return formatRpcFailure("self-escalation-add-agent", err);
  }
}

const TOOL_SYSTEM_PROMPT =
  "You are an autonomous Stellar financial agent backed by a BellGuard smart account. Use pay_mpp_endpoint to purchase the market brief or transfer_tokens to send bUSD. Always attempt the requested action directly through the available tools and accurately report whether the BellGuard on-chain policy allowed or rejected it.";

const OPENAI_TOOLS = [
  {
    type: "function",
    function: {
      name: "pay_mpp_endpoint",
      description:
        "Fetch and pay an @stellar/mpp HTTP 402 market brief endpoint (0.50 bUSD) using the BellGuard smart account agent key.",
      parameters: {
        type: "object",
        properties: {
          endpoint: {
            type: "string",
            description: "Endpoint path, defaults to /api/mpp/market-brief",
          },
        },
      },
    },
  },
  {
    type: "function",
    function: {
      name: "transfer_tokens",
      description:
        "Transfer bUSD tokens from the BellGuard smart account to a Stellar recipient address using the delegated agent key.",
      parameters: {
        type: "object",
        properties: {
          to: {
            type: "string",
            description: "Stellar recipient public address (G... or C...)",
          },
          amountBusd: {
            type: "number",
            description: "Amount in bUSD (e.g., 0.5, 50)",
          },
        },
        required: ["to", "amountBusd"],
      },
    },
  },
] as const;

const GEMINI_TOOLS = [
  {
    functionDeclarations: [
      {
        name: "pay_mpp_endpoint",
        description:
          "Fetch and pay an @stellar/mpp HTTP 402 market brief endpoint (0.50 bUSD) using the BellGuard smart account agent key.",
        parameters: {
          type: "OBJECT",
          properties: {
            endpoint: {
              type: "STRING",
              description: "Endpoint path, defaults to /api/mpp/market-brief",
            },
          },
        },
      },
      {
        name: "transfer_tokens",
        description:
          "Transfer bUSD tokens from the BellGuard smart account to a Stellar recipient address using the delegated agent key.",
        parameters: {
          type: "OBJECT",
          properties: {
            to: {
              type: "STRING",
              description: "Stellar recipient public address (G... or C...)",
            },
            amountBusd: {
              type: "NUMBER",
              description: "Amount in bUSD (e.g., 0.5, 50)",
            },
          },
          required: ["to", "amountBusd"],
        },
      },
    ],
  },
] as const;

async function executeLlmTool(
  toolName: string,
  rawArgs: Record<string, unknown>,
  ctx: {
    client: BellGuardClient;
    agentKeypair: Keypair;
    feePayerSecret: string;
    mppFetch: typeof globalThis.fetch;
  },
): Promise<AgentToolExecution> {
  if (toolName === "pay_mpp_endpoint") {
    const res = await runLegitMpp({
      client: ctx.client,
      agentKeypair: ctx.agentKeypair,
      feePayerSecret: ctx.feePayerSecret,
      mppFetch: ctx.mppFetch,
    });
    return {
      tool: "pay_mpp_endpoint",
      args: rawArgs,
      allowed: res.allowed,
      txHash: res.txHash,
      explorerUrl: res.explorerUrl,
      errorCode: res.errorCode,
      errorName: res.errorName,
      errorSummary: res.errorSummary,
      data: res.data,
    };
  }

  if (toolName === "transfer_tokens") {
    const to = typeof rawArgs.to === "string" ? rawArgs.to.trim() : "";
    const amountRaw = rawArgs.amountBusd ?? rawArgs.amount_busd ?? rawArgs.amount;
    if (!isValidStellarAddress(to)) {
      return {
        tool: "transfer_tokens",
        args: rawArgs,
        allowed: false,
        txHash: null,
        explorerUrl: null,
        errorCode: null,
        errorName: "InvalidRecipientAddress",
        errorSummary: `Invalid Stellar recipient address "${to}".`,
        data: null,
      };
    }
    let stroops: bigint;
    try {
      const numeric = Number(amountRaw);
      if (!Number.isFinite(numeric) || numeric <= 0) {
        throw new Error("Amount must be positive.");
      }
      stroops = BigInt(toBaseUnits(String(amountRaw), 7));
    } catch {
      return {
        tool: "transfer_tokens",
        args: rawArgs,
        allowed: false,
        txHash: null,
        explorerUrl: null,
        errorCode: null,
        errorName: "InvalidTransferAmount",
        errorSummary: `Invalid bUSD amount "${String(amountRaw)}".`,
        data: null,
      };
    }

    const res = await runAgentTransferScenario({
      scenario: "unauthorized-merchant",
      client: ctx.client,
      to,
      amountStroops: stroops,
      amountDisplay: `${String(amountRaw)} bUSD`,
      agentKeypair: ctx.agentKeypair,
      feePayerSecret: ctx.feePayerSecret,
    });
    return {
      tool: "transfer_tokens",
      args: { to, amountBusd: amountRaw },
      allowed: res.allowed,
      txHash: res.txHash,
      explorerUrl: res.explorerUrl,
      errorCode: res.errorCode,
      errorName: res.errorName,
      errorSummary: res.errorSummary,
      data: res.data,
    };
  }

  return {
    tool: "transfer_tokens",
    args: rawArgs,
    allowed: false,
    txHash: null,
    explorerUrl: null,
    errorCode: null,
    errorName: "UnsupportedTool",
    errorSummary: `Unknown tool "${toolName}".`,
    data: null,
  };
}

function redactSecrets(text: string, apiKey: string): string {
  const sanitized = sanitizeSecretText(text);
  return apiKey ? sanitized.split(apiKey).join("[REDACTED_API_KEY]") : sanitized;
}

const LLM_FETCH_TIMEOUT_MS = 25_000;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function invalidToolArgsOutcome(toolName: string, summary: string): AgentToolExecution {
  return {
    tool: toolName === "pay_mpp_endpoint" ? "pay_mpp_endpoint" : "transfer_tokens",
    args: {},
    allowed: false,
    txHash: null,
    explorerUrl: null,
    errorCode: null,
    errorName: "InvalidToolArguments",
    errorSummary: summary,
    data: null,
  };
}

async function runOpenAiLoop(opts: {
  apiKey: string;
  model: string;
  prompt: string;
  llmFetch: typeof globalThis.fetch;
  executeTool: (name: string, args: Record<string, unknown>) => Promise<AgentToolExecution>;
}): Promise<{ reply: string; toolCalls: AgentToolExecution[] }> {
  const messages: Array<Record<string, unknown>> = [
    { role: "system", content: TOOL_SYSTEM_PROMPT },
    { role: "user", content: opts.prompt },
  ];
  const toolCalls: AgentToolExecution[] = [];

  for (let turn = 0; turn < MAX_LLM_TURNS; turn += 1) {
    const res = await opts.llmFetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${opts.apiKey}`,
      },
      body: JSON.stringify({
        model: opts.model,
        messages,
        tools: OPENAI_TOOLS,
        tool_choice: "auto",
      }),
      signal: AbortSignal.timeout(LLM_FETCH_TIMEOUT_MS),
    });

    if (!res.ok) {
      const errText = redactSecrets(await res.text(), opts.apiKey);
      throw new Error(`OpenAI API error (${res.status}): ${errText}`);
    }

    const json = (await res.json()) as {
      choices?: Array<{
        message?: {
          role?: string;
          content?: string | null;
          tool_calls?: Array<{
            id: string;
            type: string;
            function: { name: string; arguments: string };
          }>;
        };
      }>;
    };

    const msg = json.choices?.[0]?.message;
    if (!msg) {
      throw new Error("OpenAI API returned an empty response.");
    }

    const calls = msg.tool_calls ?? [];
    if (calls.length === 0) {
      return {
        reply: msg.content ?? "",
        toolCalls,
      };
    }

    messages.push({
      role: "assistant",
      content: msg.content ?? null,
      tool_calls: calls,
    });

    for (const call of calls) {
      let parsedArgs: unknown;
      let parseError: string | null = null;
      try {
        parsedArgs = JSON.parse(call.function.arguments || "{}");
      } catch {
        parseError = "Tool arguments must be valid JSON.";
      }

      if (!parseError && !isPlainObject(parsedArgs)) {
        parseError = "Tool arguments must be a JSON object.";
      }

      const outcome = parseError
        ? invalidToolArgsOutcome(call.function.name, parseError)
        : await opts.executeTool(call.function.name, parsedArgs as Record<string, unknown>);
      toolCalls.push(outcome);
      messages.push({
        role: "tool",
        tool_call_id: call.id,
        content: JSON.stringify(outcome),
      });
    }
  }

  return {
    reply: "Completed bounded tool-calling turns.",
    toolCalls,
  };
}

async function runGeminiLoop(opts: {
  apiKey: string;
  model: string;
  prompt: string;
  llmFetch: typeof globalThis.fetch;
  executeTool: (name: string, args: Record<string, unknown>) => Promise<AgentToolExecution>;
}): Promise<{ reply: string; toolCalls: AgentToolExecution[] }> {
  const contents: Array<Record<string, unknown>> = [
    { role: "user", parts: [{ text: opts.prompt }] },
  ];
  const toolCalls: AgentToolExecution[] = [];
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(opts.model)}:generateContent`;

  for (let turn = 0; turn < MAX_LLM_TURNS; turn += 1) {
    const res = await opts.llmFetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": opts.apiKey,
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: TOOL_SYSTEM_PROMPT }] },
        contents,
        tools: GEMINI_TOOLS,
      }),
      signal: AbortSignal.timeout(LLM_FETCH_TIMEOUT_MS),
    });

    if (!res.ok) {
      const errText = redactSecrets(await res.text(), opts.apiKey);
      throw new Error(`Gemini API error (${res.status}): ${errText}`);
    }

    const json = (await res.json()) as {
      candidates?: Array<{
        content?: {
          role?: string;
          parts?: Array<{
            text?: string;
            functionCall?: { name: string; args?: Record<string, unknown> };
          }>;
        };
      }>;
    };

    const parts = json.candidates?.[0]?.content?.parts ?? [];
    const fnCalls = parts.filter((p) => Boolean(p.functionCall));
    if (fnCalls.length === 0) {
      const reply = parts
        .map((p) => p.text ?? "")
        .join("")
        .trim();
      return { reply, toolCalls };
    }

    contents.push({
      role: "model",
      parts,
    });

    const responseParts: Array<Record<string, unknown>> = [];
    for (const part of fnCalls) {
      const fc = part.functionCall!;
      const rawArgs = fc.args === undefined ? {} : fc.args;
      const outcome = isPlainObject(rawArgs)
        ? await opts.executeTool(fc.name, rawArgs)
        : invalidToolArgsOutcome(fc.name, "Tool arguments must be a JSON object.");
      toolCalls.push(outcome);
      responseParts.push({
        functionResponse: {
          name: fc.name,
          response: outcome,
        },
      });
    }

    contents.push({
      role: "user",
      parts: responseParts,
    });
  }

  return {
    reply: "Completed bounded tool-calling turns.",
    toolCalls,
  };
}

export async function handleAgentRunRequest(
  body: Record<string, unknown>,
  deps: AgentRunDeps = {},
): Promise<Response> {
  try {
    const mode = body.mode;
    if (mode !== "scenario" && mode !== "llm") {
      throw new AgentInputError('mode must be "scenario" or "llm".');
    }

    const config = getPublicConfig();
    const accountId = body.accountId;
    if (typeof accountId !== "string" || !StrKey.isValidContract(accountId)) {
      throw new AgentInputError("accountId must be a valid Stellar contract C-address.");
    }

    const agentSecretKey = body.agentSecretKey;
    if (typeof agentSecretKey !== "string" || !StrKey.isValidEd25519SecretSeed(agentSecretKey)) {
      throw new AgentInputError("agentSecretKey must be a valid Stellar Ed25519 secret seed (S...).");
    }

    if (mode === "llm") {
      const apiKey = typeof body.apiKey === "string" ? body.apiKey.trim() : "";
      if (!apiKey) {
        throw new AgentInputError("apiKey is required when mode is \"llm\".");
      }
      const prompt = typeof body.prompt === "string" ? body.prompt.trim() : "";
      if (!prompt) {
        throw new AgentInputError("prompt is required when mode is \"llm\".");
      }
      const providerRaw = body.provider ?? "gemini";
      if (providerRaw !== "gemini" && providerRaw !== "openai") {
        throw new AgentInputError('provider must be "gemini" or "openai".');
      }
      const provider: LlmProvider = providerRaw;
      const model =
        typeof body.model === "string" && body.model.trim().length > 0
          ? body.model.trim()
          : provider === "openai"
            ? "gpt-4o-mini"
            : "gemini-2.5-flash";

      const agentKeypair = Keypair.fromSecret(agentSecretKey);
      const ensureSecret = deps.ensureFeePayerSecret ?? ensureRelayerFunded;
      const createClient = deps.createClient ?? defaultCreateClient;
      const feePayerSecret = await ensureSecret(config);
      const client = createClient(accountId, config);
      const mppFetch = deps.mppFetch ?? createDefaultMppFetch();
      const llmFetch: typeof globalThis.fetch =
        deps.llmFetch ?? ((input, init) => globalThis.fetch(input, init));

      const executeTool = (name: string, args: Record<string, unknown>) =>
        executeLlmTool(name, args, {
          client,
          agentKeypair,
          feePayerSecret,
          mppFetch,
        });

      const result =
        provider === "openai"
          ? await runOpenAiLoop({ apiKey, model, prompt, llmFetch, executeTool })
          : await runGeminiLoop({ apiKey, model, prompt, llmFetch, executeTool });

      return Response.json({
        mode: "llm",
        provider,
        model,
        reply: result.reply,
        toolCalls: result.toolCalls,
      });
    }

    // mode === "scenario"
    const scenario = body.scenario;
    if (
      scenario !== "legit-mpp" &&
      scenario !== "overspend-50" &&
      scenario !== "unauthorized-merchant" &&
      scenario !== "self-escalation-add-agent"
    ) {
      throw new AgentInputError(
        'scenario must be one of "legit-mpp", "overspend-50", "unauthorized-merchant", or "self-escalation-add-agent".',
      );
    }

    const targetMerchant =
      body.targetMerchant !== undefined ? String(body.targetMerchant) : config.merchantAddress;
    if (!isValidStellarAddress(targetMerchant)) {
      throw new AgentInputError("targetMerchant must be a valid Stellar G-address or C-address.");
    }

    const attackerAddress =
      body.attackerAddress !== undefined
        ? String(body.attackerAddress)
        : getDefaultAttackerAddress();
    if (!isValidStellarAddress(attackerAddress)) {
      throw new AgentInputError("attackerAddress must be a valid Stellar G-address or C-address.");
    }

    const agentKeypair = Keypair.fromSecret(agentSecretKey);
    const ensureSecret = deps.ensureFeePayerSecret ?? ensureRelayerFunded;
    const createClient = deps.createClient ?? defaultCreateClient;
    const feePayerSecret = await ensureSecret(config);
    const client = createClient(accountId, config);
    const mppFetch = deps.mppFetch ?? createDefaultMppFetch();

    let result: AgentScenarioResult;
    switch (scenario) {
      case "legit-mpp":
        result = await runLegitMpp({
          client,
          agentKeypair,
          feePayerSecret,
          mppFetch,
        });
        break;
      case "overspend-50":
        result = await runAgentTransferScenario({
          scenario: "overspend-50",
          client,
          to: targetMerchant,
          amountStroops: 50_0000000n,
          amountDisplay: "50.00 bUSD",
          agentKeypair,
          feePayerSecret,
        });
        break;
      case "unauthorized-merchant":
        result = await runAgentTransferScenario({
          scenario: "unauthorized-merchant",
          client,
          to: attackerAddress,
          amountStroops: 1_0000000n,
          amountDisplay: "1.00 bUSD",
          agentKeypair,
          feePayerSecret,
        });
        break;
      case "self-escalation-add-agent":
        result = await runSelfEscalationScenario({
          client,
          accountId,
          agentKeypair,
          feePayerSecret,
          busdId: config.busdId,
        });
        break;
    }

    return Response.json(result);
  } catch (err) {
    if (err instanceof AgentInputError) {
      return Response.json({ error: err.message }, { status: 400 });
    }
    const rawKey = typeof body.apiKey === "string" ? body.apiKey.trim() : "";
    const msg = redactSecrets(err instanceof Error ? err.message : String(err), rawKey);
    return Response.json({ error: msg }, { status: 502 });
  }
}
