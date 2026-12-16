"use client";

import { type FormEvent, useEffect, useMemo, useState } from "react";
import {
  type AgentPolicy,
  POLICY_PRESETS,
  type PolicyPresetId,
  TESTNET_BUSD_ID,
  TESTNET_USDC_SAC_ID,
  TESTNET_XLM_SAC_ID,
} from "@bellguard/sdk";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import {
  AlertCircle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  ShieldBan,
  ShieldCheck,
} from "lucide-react";
import {
  type ManagedAgent,
  type RelayerPublicConfig,
  type VaultSession,
  formatBusd,
  parseBusdToStroops,
  truncateAddress,
} from "./types";

interface AgentPolicyPanelProps {
  vault: VaultSession | null;
  relayerConfig: RelayerPublicConfig | null;
  agents: ManagedAgent[];
  selectedAgentKey: string | null;
  onSelectAgent: (publicKey: string) => void;
  onAuthorizeAgent: (params: {
    label: string;
    keypair: Keypair;
    presetId: PolicyPresetId | "custom";
    policy: AgentPolicy;
  }) => Promise<void>;
  onRevokeAgent: (agentPublicKey: string) => Promise<void>;
}

const PRESET_ORDER: PolicyPresetId[] = [
  "api-researcher",
  "strict-single-call",
  "daily-ops",
];

const WINDOW_OPTIONS = [
  { label: "1 hour (3,600s)", secs: 3_600 },
  { label: "24 hours (86,400s)", secs: 86_400 },
  { label: "7 days (604,800s)", secs: 604_800 },
] as const;

const TTL_OPTIONS = [
  { label: "24 hours", secs: 86_400 },
  { label: "7 days", secs: 86_400 * 7 },
  { label: "30 days", secs: 86_400 * 30 },
] as const;

function isValidStellarAddress(value: string): boolean {
  return StrKey.isValidEd25519PublicKey(value) || StrKey.isValidContract(value);
}

export function AgentPolicyPanel({
  vault,
  relayerConfig,
  agents,
  selectedAgentKey,
  onSelectAgent,
  onAuthorizeAgent,
  onRevokeAgent,
}: AgentPolicyPanelProps) {
  const defaultBusdId = relayerConfig?.busdId ?? TESTNET_BUSD_ID;
  const defaultMerchant = relayerConfig?.merchantAddress ?? "";

  const [selectedPreset, setSelectedPreset] = useState<PolicyPresetId | "custom">("api-researcher");
  const [agentLabel, setAgentLabel] = useState("MPP Research Agent");
  const [maxPerTxInput, setMaxPerTxInput] = useState("5");
  const [windowLimitInput, setWindowLimitInput] = useState("10");
  const [windowSecs, setWindowSecs] = useState<number>(86_400);
  const [ttlSecs, setTtlSecs] = useState<number>(86_400 * 7);
  const [includeXlm, setIncludeXlm] = useState(false);
  const [includeUsdc, setIncludeUsdc] = useState(false);
  const [recipientsInput, setRecipientsInput] = useState(defaultMerchant);
  const [recipientsTouched, setRecipientsTouched] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [revokingKey, setRevokingKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (!recipientsTouched && defaultMerchant) {
      setRecipientsInput(defaultMerchant);
    }
  }, [defaultMerchant, recipientsTouched]);

  const applyPreset = (presetId: PolicyPresetId) => {
    const preset = POLICY_PRESETS[presetId];
    setSelectedPreset(presetId);
    setMaxPerTxInput((Number(preset.maxPerTx) / 10_000_000).toString());
    setWindowLimitInput((Number(preset.windowLimit) / 10_000_000).toString());
    setWindowSecs(preset.windowSecs);
    setTtlSecs(preset.ttlSecs);
    setAgentLabel(`${preset.label} Agent`);
    setFormError(null);
  };

  const allowedTokens = useMemo(() => {
    const list = [defaultBusdId];
    if (includeXlm && !list.includes(TESTNET_XLM_SAC_ID)) {
      list.push(TESTNET_XLM_SAC_ID);
    }
    if (includeUsdc && !list.includes(TESTNET_USDC_SAC_ID)) {
      list.push(TESTNET_USDC_SAC_ID);
    }
    return list;
  }, [defaultBusdId, includeXlm, includeUsdc]);

  const handleAuthorizeSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setFormSuccess(null);

    if (!vault) {
      setFormError("Launch a quantum vault above before authorizing an agent key.");
      return;
    }

    const maxPerTx = parseBusdToStroops(maxPerTxInput);
    const windowLimit = parseBusdToStroops(windowLimitInput);
    if (maxPerTx === null || maxPerTx <= 0n) {
      setFormError("Max per transaction must be a positive bUSD amount (up to 7 decimals).");
      return;
    }
    if (windowLimit === null || windowLimit <= 0n) {
      setFormError("Rolling window limit must be a positive bUSD amount.");
      return;
    }
    if (windowLimit < maxPerTx) {
      setFormError(
        "Rolling window limit must be greater than or equal to max per transaction (contract rule #13).",
      );
      return;
    }

    const parsedRecipients = recipientsInput
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    for (const addr of parsedRecipients) {
      if (!isValidStellarAddress(addr)) {
        setFormError(`Invalid Stellar recipient address: ${addr}`);
        return;
      }
    }

    const expiresAt = Math.floor(Date.now() / 1000) + ttlSecs;
    const policy: AgentPolicy = {
      maxPerTx,
      windowLimit,
      windowSecs,
      expiresAt,
      allowedTokens,
      allowedRecipients: parsedRecipients,
    };

    const keypair = Keypair.random();
    const label = agentLabel.trim() || `Agent #${agents.length + 1}`;

    setSubmitting(true);
    try {
      await onAuthorizeAgent({
        label,
        keypair,
        presetId: selectedPreset,
        policy,
      });
      setFormSuccess(
        `Authorized ${label} (${truncateAddress(keypair.publicKey())}) via local ML-DSA-65 signature.`,
      );
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (agentPublicKey: string) => {
    setFormError(null);
    setFormSuccess(null);
    setRevokingKey(agentPublicKey);
    try {
      await onRevokeAgent(agentPublicKey);
      setFormSuccess(`Permanently revoked ${truncateAddress(agentPublicKey)} on Testnet.`);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setRevokingKey(null);
    }
  };

  const handleCopyAgent = async (publicKey: string) => {
    try {
      await navigator.clipboard.writeText(publicKey);
      setCopiedKey(publicKey);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      setCopiedKey(null);
    }
  };

  return (
    <section
      id="agent-policy"
      className="workbench-section"
      aria-labelledby="agent-policy-heading"
    >
      <div className="workbench-section-header">
        <h2 id="agent-policy-heading" className="heading-h2">
          Delegated agent policy
        </h2>
        <p className="section-desc">
          Grant an AI agent a scoped Ed25519 session key. Soroban enforces all six policy rules
          inside <code className="inline-code">__check_auth</code>, and only your browser ML-DSA-65
          root key can add or revoke keys.
        </p>
      </div>

      <div className="related-grid" role="group" aria-label="Spending policy presets">
        {PRESET_ORDER.map((presetId) => {
          const preset = POLICY_PRESETS[presetId];
          const isSelected = selectedPreset === presetId;
          return (
            <button
              key={presetId}
              type="button"
              className={`post-card preset-card${isSelected ? " is-selected" : ""}`}
              aria-pressed={isSelected}
              onClick={() => applyPreset(presetId)}
            >
              <div className="post-card-meta">
                <span className={`badge ${isSelected ? "badge-accent" : "badge-soft"}`}>
                  {preset.windowLabel}
                </span>
                {isSelected && (
                  <Check size={15} strokeWidth={1.75} aria-hidden="true" />
                )}
              </div>
              <span className="card-title">{preset.label}</span>
              <span className="card-metric-line">
                {preset.maxPerTxDisplay} / tx · {preset.windowLimitDisplay} cap
              </span>
              <p className="post-card-excerpt">{preset.description}</p>
            </button>
          );
        })}
      </div>

      <form className="panel-bordered" onSubmit={handleAuthorizeSubmit}>
        <div className="form-grid">
          <div className="form-field form-field-full">
            <label htmlFor="agent-label" className="form-label">
              Agent session label
            </label>
            <input
              id="agent-label"
              type="text"
              value={agentLabel}
              onChange={(e) => setAgentLabel(e.target.value)}
              placeholder="MPP Research Agent"
              className="form-input"
              maxLength={48}
            />
          </div>

          <div className="form-field">
            <label htmlFor="policy-max-tx" className="form-label">
              1. Max per transaction (bUSD) <span className="form-required">*</span>
            </label>
            <input
              id="policy-max-tx"
              type="text"
              inputMode="decimal"
              value={maxPerTxInput}
              onChange={(e) => {
                setMaxPerTxInput(e.target.value);
                setSelectedPreset("custom");
              }}
              className="form-input tabular-nums"
              placeholder="5"
            />
          </div>

          <div className="form-field">
            <label htmlFor="policy-window-limit" className="form-label">
              2. Rolling window limit (bUSD) <span className="form-required">*</span>
            </label>
            <input
              id="policy-window-limit"
              type="text"
              inputMode="decimal"
              value={windowLimitInput}
              onChange={(e) => {
                setWindowLimitInput(e.target.value);
                setSelectedPreset("custom");
              }}
              className="form-input tabular-nums"
              placeholder="10"
            />
          </div>

          <div className="form-field">
            <label htmlFor="policy-window-secs" className="form-label">
              3. Rolling window duration
            </label>
            <select
              id="policy-window-secs"
              value={windowSecs}
              onChange={(e) => {
                setWindowSecs(Number(e.target.value));
                setSelectedPreset("custom");
              }}
              className="form-select"
            >
              {WINDOW_OPTIONS.map((opt) => (
                <option key={opt.secs} value={opt.secs}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="form-field">
            <label htmlFor="policy-ttl" className="form-label">
              4. Key expiry (TTL)
            </label>
            <select
              id="policy-ttl"
              value={ttlSecs}
              onChange={(e) => {
                setTtlSecs(Number(e.target.value));
                setSelectedPreset("custom");
              }}
              className="form-select"
            >
              {TTL_OPTIONS.map((opt) => (
                <option key={opt.secs} value={opt.secs}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="form-field form-field-full">
            <span className="form-label">5. Allowed token contracts</span>
            <div className="vault-inline-row">
              <span className="badge badge-dark mono">
                bUSD ({truncateAddress(defaultBusdId, 5, 5)})
              </span>
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  fontSize: "var(--text-sm)",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={includeXlm}
                  onChange={(e) => setIncludeXlm(e.target.checked)}
                />
                <span>Include Testnet XLM SAC</span>
              </label>
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  fontSize: "var(--text-sm)",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={includeUsdc}
                  onChange={(e) => setIncludeUsdc(e.target.checked)}
                />
                <span>Include Testnet USDC SAC</span>
              </label>
            </div>
          </div>

          <div className="form-field form-field-full">
            <div className="form-label-row">
              <label htmlFor="policy-recipients" className="form-label">
                6. Allowed recipients (leave blank to allow any address)
              </label>
              <span className="vault-inline-row" style={{ gap: "10px" }}>
                {defaultMerchant && (
                  <button
                    type="button"
                    className="form-helper-btn"
                    onClick={() => {
                      setRecipientsInput(defaultMerchant);
                      setRecipientsTouched(true);
                    }}
                  >
                    Use MPP Merchant
                  </button>
                )}
                <button
                  type="button"
                  className="form-helper-btn"
                  onClick={() => {
                    setRecipientsInput("");
                    setRecipientsTouched(true);
                  }}
                >
                  Clear list
                </button>
              </span>
            </div>
            <input
              id="policy-recipients"
              type="text"
              value={recipientsInput}
              onChange={(e) => {
                setRecipientsInput(e.target.value);
                setRecipientsTouched(true);
              }}
              placeholder="G... or C... (comma-separated)"
              className="form-input mono"
              autoComplete="off"
            />
            <p className="form-helper">
              Pre-filled with the live <code className="inline-code">@stellar/mpp</code> Testnet
              merchant so transfers to any other address fail with{" "}
              <code className="inline-code">#10 RecipientNotAllowed</code>.
            </p>
          </div>
        </div>

        <div className="form-actions">
          <span className="caption">
            {vault
              ? "Generates an Ed25519 key locally and signs add_agent() with your ML-DSA-65 root."
              : "Launch a quantum vault above to enable ML-DSA-65 signing."}
          </span>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={!vault || submitting}
          >
            {submitting ? (
              <Loader2 size={15} strokeWidth={1.75} className="spin" aria-hidden="true" />
            ) : (
              <KeyRound size={15} strokeWidth={1.75} aria-hidden="true" />
            )}
            <span>
              {submitting ? "Signing ML-DSA-65 Auth..." : "Authorize Agent (ML-DSA-65)"}
            </span>
          </button>
        </div>

        {formSuccess && (
          <div className="alert-inline alert-success" role="status">
            <ShieldCheck size={16} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <span>{formSuccess}</span>
          </div>
        )}

        {formError && (
          <div className="alert-inline alert-error" role="alert">
            <AlertCircle size={16} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <span>{formError}</span>
          </div>
        )}
      </form>

      <div style={{ marginTop: "32px" }}>
        <h3 className="heading-h3">Registered delegated agents</h3>

        {agents.length === 0 ? (
          <div className="empty-state">
            No delegated Ed25519 agent keys registered for this vault yet. Pick a policy preset above
            and click <strong>Authorize Agent (ML-DSA-65)</strong> to run live Testnet attacks and
            MPP API calls.
          </div>
        ) : (
          <ul className="article-links" aria-label="Registered delegated agents">
            {agents.map((agent) => {
              const isSelected = selectedAgentKey === agent.publicKey;
              const limit = agent.policy.windowLimit > 0n ? agent.policy.windowLimit : 1n;
              const remaining =
                agent.policy.windowLimit > agent.spentInWindow
                  ? agent.policy.windowLimit - agent.spentInWindow
                  : 0n;
              const pct = Math.min(
                100,
                Number((agent.spentInWindow * 100n) / limit),
              );
              const isRevoking = revokingKey === agent.publicKey;

              return (
                <li key={agent.publicKey} className="article-links-item">
                  <div className="agent-row-top">
                    <div className="vault-inline-row" style={{ gap: "10px" }}>
                      <button
                        type="button"
                        className="agent-select-btn"
                        onClick={() => onSelectAgent(agent.publicKey)}
                        aria-pressed={isSelected}
                      >
                        <span
                          className={`agent-radio${isSelected ? " is-selected" : ""}`}
                          aria-hidden="true"
                        />
                        <span>{agent.label}</span>
                      </button>

                      {agent.revoked ? (
                        <span className="badge badge-error">Revoked</span>
                      ) : isSelected ? (
                        <span className="badge badge-accent">Attack Bench Target</span>
                      ) : (
                        <span className="badge badge-success">Active</span>
                      )}
                    </div>

                    <div className="vault-inline-row" style={{ gap: "8px" }}>
                      <span className="caption mono">{truncateAddress(agent.publicKey, 6, 6)}</span>
                      <button
                        type="button"
                        className="aside-icon-btn"
                        onClick={() => void handleCopyAgent(agent.publicKey)}
                        aria-label={`Copy Ed25519 key for ${agent.label}`}
                        title="Copy agent Ed25519 G-address"
                      >
                        {copiedKey === agent.publicKey ? (
                          <Check size={14} strokeWidth={1.75} aria-hidden="true" />
                        ) : (
                          <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                        )}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={agent.revoked || isRevoking || !vault}
                        onClick={() => void handleRevoke(agent.publicKey)}
                      >
                        {isRevoking ? (
                          <Loader2 size={14} strokeWidth={1.75} className="spin" aria-hidden="true" />
                        ) : (
                          <ShieldBan size={14} strokeWidth={1.75} aria-hidden="true" />
                        )}
                        <span>
                          {agent.revoked
                            ? "Revoked"
                            : isRevoking
                              ? "Revoking..."
                              : "Revoke (ML-DSA-65)"}
                        </span>
                      </button>
                    </div>
                  </div>

                  <div className="agent-row-meta tabular-nums">
                    <span>Max {formatBusd(agent.policy.maxPerTx)} bUSD / tx</span>
                    <span>
                      Window {formatBusd(agent.policy.windowLimit)} bUSD /{" "}
                      {Math.round(agent.policy.windowSecs / 3600)}h
                    </span>
                    <span>
                      {agent.policy.allowedRecipients.length === 0
                        ? "Any recipient"
                        : `${agent.policy.allowedRecipients.length} allowed recipient${
                            agent.policy.allowedRecipients.length > 1 ? "s" : ""
                          }`}
                    </span>
                  </div>

                  <div className="budget-bar-wrap">
                    <div className="form-label-row caption tabular-nums">
                      <span>
                        Window spent: {formatBusd(agent.spentInWindow)} /{" "}
                        {formatBusd(agent.policy.windowLimit)} bUSD
                      </span>
                      <span>{formatBusd(remaining)} bUSD remaining</span>
                    </div>
                    <div
                      className="budget-bar-track"
                      role="progressbar"
                      aria-valuenow={pct}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-label={`${agent.label} rolling budget usage`}
                    >
                      <div
                        className={`budget-bar-fill${pct >= 85 ? " is-warning" : ""}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}
