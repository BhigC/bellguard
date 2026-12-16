import { type FeeBumpTransaction, type Transaction, rpc, xdr } from "@stellar/stellar-sdk";
import { BELLGUARD_ERRORS } from "./constants.js";

export interface DecodedError {
  code: number | null;
  name: string;
  summary: string;
}

export interface PollTransactionOptions {
  timeoutMs?: number;
  intervalMs?: number;
}

export class BellGuardRpcError extends Error {
  readonly decoded: DecodedError;
  readonly rawError: string;
  readonly txHash?: string;

  constructor(message: string, decoded: DecodedError, rawError: string, txHash?: string) {
    super(message);
    this.name = "BellGuardRpcError";
    this.decoded = decoded;
    this.rawError = rawError;
    this.txHash = txHash;
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function decodeByCode(code: number, fallbackRaw: string): DecodedError {
  const meta = BELLGUARD_ERRORS[code];
  if (meta) {
    return { code, name: meta.name, summary: meta.summary };
  }
  return {
    code,
    name: `UnknownContractError#${code}`,
    summary: fallbackRaw,
  };
}

/** Decodes a Soroban RPC host/contract error string into a structured BellGuard error. */
export function decodeContractError(rawError: string): DecodedError {
  const trimmed = rawError.trim();

  const contractMatch =
    trimmed.match(/Error\(\s*Contract\s*,\s*#(\d+)\s*\)/i) ??
    trimmed.match(/ContractError\(\s*#?(\d+)\s*\)/i);
  if (contractMatch?.[1]) {
    return decodeByCode(Number.parseInt(contractMatch[1], 10), trimmed);
  }

  if (/Error\(\s*Auth\s*,\s*InvalidAction\s*\)/i.test(trimmed)) {
    return {
      code: null,
      name: "InvalidAction",
      summary:
        "Authorization rejected by Soroban host (invalid signature, FIPS 204 context mismatch, or expired ledger).",
    };
  }

  const hostDomainMatch = trimmed.match(/Error\(\s*([A-Za-z]+)\s*,\s*([A-Za-z0-9_]+)\s*\)/);
  if (hostDomainMatch?.[1] && hostDomainMatch[2]) {
    return {
      code: null,
      name: `${hostDomainMatch[1]}${hostDomainMatch[2]}`,
      summary: trimmed,
    };
  }

  return {
    code: null,
    name: "UnknownError",
    summary: trimmed || "Unknown Soroban error.",
  };
}

function formatScError(error: xdr.ScError): string {
  if (error.type === "sceContract") {
    return `Error(Contract, #${error.contractCode})`;
  }
  const domain = error.type.replace(/^sce/, "");
  const code = error.value.name.replace(/^scec/, "");
  return `Error(${domain}, ${code})`;
}

function collectErrorCandidates(val: xdr.ScVal, out: xdr.ScError[]): void {
  if (val.type === "scvError") {
    out.push(val.error);
    return;
  }
  if (val.type === "scvVec" && Array.isArray(val.vec)) {
    for (const item of val.vec) {
      if (item.type === "scvError") {
        out.push(item.error);
      }
    }
  }
}

function extractErrorFromDiagnosticEvents(events?: xdr.DiagnosticEvent[]): string | null {
  if (!events?.length) {
    return null;
  }
  let fallbackError: string | null = null;
  for (const diag of events) {
    try {
      const ev = diag.event;
      if (ev.body.type !== "v0") {
        continue;
      }
      const { topics, data } = ev.body.v0;
      const errors: xdr.ScError[] = [];
      for (const topic of topics) {
        collectErrorCandidates(topic, errors);
      }
      collectErrorCandidates(data, errors);
      for (const err of errors) {
        const formatted = formatScError(err);
        if (err.type === "sceContract") {
          return formatted;
        }
        fallbackError ??= formatted;
      }
    } catch {
      // Ignore malformed/mocked diagnostic entries and fall back to string extraction.
    }
  }
  return fallbackError;
}

/**
 * Decodes a failed `simulateTransaction` response, inspecting diagnostic `events`
 * to recover custom-account `__check_auth` `Error(Contract, #N)` codes wrapped by
 * Soroban host `Error(Auth, InvalidAction)`.
 */
export function decodeSimulationError(sim: {
  error: string;
  events?: xdr.DiagnosticEvent[];
}): { decoded: DecodedError; rawError: string } {
  const fromMessage = decodeContractError(sim.error);
  if (fromMessage.code !== null) {
    return { decoded: fromMessage, rawError: sim.error };
  }
  const fromDiag = extractErrorFromDiagnosticEvents(sim.events);
  if (fromDiag) {
    const diagDecoded = decodeContractError(fromDiag);
    if (diagDecoded.code !== null || fromMessage.name === "UnknownError") {
      return {
        decoded: diagDecoded,
        rawError: `${sim.error} (${fromDiag})`,
      };
    }
  }
  return { decoded: fromMessage, rawError: sim.error };
}

function extractFailedTransactionError(res: rpc.Api.GetFailedTransactionResponse): string {
  const maybeExtra = res as unknown as {
    error?: unknown;
    diagnosticEvents?: xdr.DiagnosticEvent[];
  };
  if (typeof maybeExtra.error === "string" && maybeExtra.error.length > 0) {
    return maybeExtra.error;
  }
  const fromDiag = extractErrorFromDiagnosticEvents(
    res.diagnosticEventsXdr ?? maybeExtra.diagnosticEvents,
  );
  if (fromDiag) {
    return fromDiag;
  }
  try {
    if (res.resultXdr) {
      return `Transaction failed (resultXdr=${res.resultXdr.toXdr("base64")})`;
    }
  } catch {
    // Mocked resultXdr may not implement toXdr.
  }
  return `Transaction ${res.txHash ?? ""} failed on Soroban RPC.`;
}

function extractSendError(sendResp: rpc.Api.SendTransactionResponse): string {
  const fromErrorResult = (() => {
    try {
      return sendResp.errorResult?.toXdr("base64");
    } catch {
      return undefined;
    }
  })();
  const fromDiag = extractErrorFromDiagnosticEvents(sendResp.diagnosticEvents);
  if (fromDiag) {
    return fromDiag;
  }
  if (fromErrorResult) {
    return `sendTransaction status=${sendResp.status} errorResult=${fromErrorResult}`;
  }
  return `sendTransaction status=${sendResp.status}`;
}

/** Polls Soroban RPC until a transaction reaches `SUCCESS`, throws on `FAILED`, or bounds out at `timeoutMs`. */
export async function pollTransaction(
  server: rpc.Server,
  hash: string,
  opts?: PollTransactionOptions,
): Promise<rpc.Api.GetSuccessfulTransactionResponse> {
  const timeoutMs = opts?.timeoutMs ?? 45_000;
  const intervalMs = opts?.intervalMs ?? Math.min(1_500, Math.max(5, Math.floor(timeoutMs / 5)));
  const deadline = Date.now() + timeoutMs;

  while (true) {
    const res = await server.getTransaction(hash);
    if (res.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return res;
    }
    if (res.status === rpc.Api.GetTransactionStatus.FAILED) {
      const rawError = extractFailedTransactionError(res);
      const decoded = decodeContractError(rawError);
      throw new BellGuardRpcError(
        `Transaction ${hash} failed: ${decoded.name}${decoded.code !== null ? ` (#${decoded.code})` : ""} — ${decoded.summary}`,
        decoded,
        rawError,
        hash,
      );
    }

    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error(`Timed out after ${timeoutMs}ms waiting for transaction ${hash}`);
    }
    await sleep(Math.min(intervalMs, remaining));
  }
}

/** Submits a signed Soroban transaction (retrying `TRY_AGAIN_LATER`) and polls until confirmed. */
export async function submitAndPollTransaction(
  server: rpc.Server,
  tx: Transaction | FeeBumpTransaction,
  opts?: PollTransactionOptions & { maxTryAgainAttempts?: number },
): Promise<{ txHash: string; confirmed: rpc.Api.GetSuccessfulTransactionResponse }> {
  const maxRetries = opts?.maxTryAgainAttempts ?? 5;
  let sendResp = await server.sendTransaction(tx);
  let attempts = 0;

  while (sendResp.status === "TRY_AGAIN_LATER" && attempts < maxRetries) {
    attempts += 1;
    await sleep(2_000);
    sendResp = await server.sendTransaction(tx);
  }

  if (sendResp.status !== "PENDING") {
    const rawError = extractSendError(sendResp);
    const decoded = decodeContractError(rawError);
    throw new BellGuardRpcError(
      `Transaction submission failed (${sendResp.status}): ${decoded.name}`,
      decoded,
      rawError,
      sendResp.hash,
    );
  }

  const confirmed = await pollTransaction(server, sendResp.hash, opts);
  return { txHash: sendResp.hash, confirmed };
}
