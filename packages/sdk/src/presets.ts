export type PolicyPresetId = "api-researcher" | "strict-single-call" | "daily-ops";

export interface PolicyPreset {
  id: PolicyPresetId;
  label: string;
  description: string;
  maxPerTx: bigint;
  windowLimit: bigint;
  windowSecs: number;
  ttlSecs: number;
  maxPerTxDisplay: string;
  windowLimitDisplay: string;
  windowLabel: string;
}

export interface AgentPolicyInput {
  maxPerTx: bigint | number | string;
  windowLimit: bigint | number | string;
  windowSecs: number;
  expiresAt: number;
  allowedTokens: string[];
  allowedRecipients?: string[];
}

/** Curated 6-rule spending policy presets for delegated Ed25519 AI agent keys. */
export const POLICY_PRESETS: Record<PolicyPresetId, PolicyPreset> = {
  "api-researcher": {
    id: "api-researcher",
    label: "API Researcher",
    description: "Built for @stellar/mpp API calls: $5 max per call, $10 per 24h rolling window.",
    maxPerTx: 5_0000000n,
    windowLimit: 10_0000000n,
    windowSecs: 86_400,
    ttlSecs: 86_400 * 7,
    maxPerTxDisplay: "5.00 bUSD",
    windowLimitDisplay: "10.00 bUSD",
    windowLabel: "24 hours",
  },
  "strict-single-call": {
    id: "strict-single-call",
    label: "Strict Single-Call",
    description: "Minimal blast radius: $1 max per transaction, $2 hourly rolling cap.",
    maxPerTx: 1_0000000n,
    windowLimit: 2_0000000n,
    windowSecs: 3_600,
    ttlSecs: 86_400,
    maxPerTxDisplay: "1.00 bUSD",
    windowLimitDisplay: "2.00 bUSD",
    windowLabel: "1 hour",
  },
  "daily-ops": {
    id: "daily-ops",
    label: "Daily Ops",
    description: "Higher autonomous throughput: $25 max per transaction, $100 per 24h window.",
    maxPerTx: 25_0000000n,
    windowLimit: 100_0000000n,
    windowSecs: 86_400,
    ttlSecs: 86_400 * 30,
    maxPerTxDisplay: "25.00 bUSD",
    windowLimitDisplay: "100.00 bUSD",
    windowLabel: "24 hours",
  },
};

/** Materializes an `AgentPolicyInput` from a named preset relative to `nowSecs`. */
export function buildPolicyFromPreset(
  presetId: PolicyPresetId,
  opts: {
    allowedTokens: string[];
    allowedRecipients?: string[];
    expiresAt?: number;
    nowSecs?: number;
  },
): AgentPolicyInput {
  const preset = POLICY_PRESETS[presetId];
  const now = opts.nowSecs ?? Math.floor(Date.now() / 1000);
  return {
    maxPerTx: preset.maxPerTx,
    windowLimit: preset.windowLimit,
    windowSecs: preset.windowSecs,
    expiresAt: opts.expiresAt ?? now + preset.ttlSecs,
    allowedTokens: opts.allowedTokens,
    allowedRecipients: opts.allowedRecipients ?? [],
  };
}
