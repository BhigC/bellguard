import type { AgentPolicy, MlDsa65Keypair, PolicyPresetId, PqStatus } from "@bellguard/sdk";

export interface RelayerPublicConfig {
  relayerAddress: string;
  merchantAddress: string;
  factoryId: string;
  busdId: string;
  rpcUrl: string;
  networkPassphrase: string;
}

export interface VaultSession {
  accountId: string;
  masterKeys: MlDsa65Keypair;
  masterPkHashHex: string;
  deployTxHash: string | null;
  faucetTxHash: string | null;
  keystoreDownloaded: boolean;
}

export interface ManagedAgent {
  id: string;
  label: string;
  publicKey: string;
  secretKey: string;
  presetId: PolicyPresetId | "custom";
  policy: AgentPolicy;
  windowStart: number;
  spentInWindow: bigint;
  revoked: boolean;
  authTxHash: string | null;
  revokeTxHash: string | null;
}

export type ReceiptCategory = "vault" | "policy" | "scenario" | "llm" | "security";

export interface WorkbenchReceipt {
  id: string;
  timestamp: string;
  category: ReceiptCategory;
  title: string;
  allowed: boolean;
  txHash: string | null;
  explorerUrl: string | null;
  errorCode: number | null;
  errorName: string | null;
  errorSummary: string | null;
  payload?: unknown;
}

export type ScenarioId =
  | "legit-mpp"
  | "overspend-50"
  | "unauthorized-merchant"
  | "self-escalation-add-agent";

export interface ScenarioOutcome {
  scenario: ScenarioId;
  allowed: boolean;
  txHash: string | null;
  explorerUrl: string | null;
  errorCode: number | null;
  errorName: string | null;
  errorSummary: string | null;
  data: unknown;
}

export interface LlmToolCallOutcome {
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

export type MasterSignMethod = "add_agent" | "revoke_agent" | "freeze" | "unfreeze";

export interface MasterSignResult {
  txHash: string;
  explorerUrl: string;
  pqStatus: PqStatus;
}

export function formatBusd(stroops: bigint | number | string | null | undefined): string {
  if (stroops === null || stroops === undefined) {
    return "0.00";
  }
  const value = typeof stroops === "bigint" ? stroops : BigInt(stroops);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const whole = abs / 10_000_000n;
  const frac = abs % 10_000_000n;
  const fracStr = frac.toString().padStart(7, "0");
  const trimmed = fracStr.replace(/0+$/, "");
  const displayFrac = trimmed.length <= 2 ? fracStr.slice(0, 2) : trimmed;
  return `${negative ? "-" : ""}${whole.toLocaleString("en-US")}.${displayFrac}`;
}

export function truncateAddress(value: string, head = 6, tail = 6): string {
  if (value.length <= head + tail + 3) {
    return value;
  }
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

export function parseBusdToStroops(raw: string): bigint | null {
  const cleaned = raw.trim();
  if (!/^\d+(\.\d{1,7})?$/.test(cleaned)) {
    return null;
  }
  const [wholePart, fracPart = ""] = cleaned.split(".");
  if (!wholePart) {
    return null;
  }
  const paddedFrac = fracPart.padEnd(7, "0").slice(0, 7);
  return BigInt(wholePart) * 10_000_000n + BigInt(paddedFrac);
}

export function formatTimeShort(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}
