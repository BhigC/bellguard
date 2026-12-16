"use client";

import { useEffect, useState } from "react";
import {
  AlertCircle,
  ArrowUpRight,
  Ban,
  CheckCircle2,
  Loader2,
  Lock,
  Play,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import {
  type ManagedAgent,
  type ScenarioId,
  type ScenarioOutcome,
  type VaultSession,
  type WorkbenchReceipt,
  formatTimeShort,
  truncateAddress,
} from "./types";

interface AttackBenchPanelProps {
  vault: VaultSession | null;
  selectedAgent: ManagedAgent | null;
  frozen: boolean;
  receipts: WorkbenchReceipt[];
  onClearReceipts: () => void;
  onScenarioComplete: (outcome: ScenarioOutcome, label: string) => Promise<void>;
}

interface ScenarioCardDef {
  id: ScenarioId;
  title: string;
  expectBadge: string;
  expectAllow: boolean;
  description: string;
  actionLabel: string;
  Icon: typeof CheckCircle2;
}

const SCENARIOS: ScenarioCardDef[] = [
  {
    id: "legit-mpp",
    title: "Legitimate @stellar/mpp 402 Call",
    expectBadge: "Expect 200 Paid",
    expectAllow: true,
    description:
      "Calls /api/mpp/market-brief, pays the 0.50 bUSD HTTP 402 challenge from your vault, and verifies settlement on Soroban RPC.",
    actionLabel: "Run 0.50 bUSD Call",
    Icon: CheckCircle2,
  },
  {
    id: "overspend-50",
    title: "Overspend 50 bUSD Drain",
    expectBadge: "Expect #11 Block",
    expectAllow: false,
    description:
      "Attempts a 50.00 bUSD transfer to the allowed merchant. Exceeds max_per_tx and trips PerTxLimitExceeded inside __check_auth.",
    actionLabel: "Attempt 50 bUSD Drain",
    Icon: Ban,
  },
  {
    id: "unauthorized-merchant",
    title: "Unauthorized Recipient Transfer",
    expectBadge: "Expect #10 Block",
    expectAllow: false,
    description:
      "Sends 1.00 bUSD to a rogue attacker address outside the allowlist. Rejected on-chain with RecipientNotAllowed.",
    actionLabel: "Send to Attacker",
    Icon: ShieldAlert,
  },
  {
    id: "self-escalation-add-agent",
    title: "Self-Escalation Key Injection",
    expectBadge: "Expect #8 Block",
    expectAllow: false,
    description:
      "Signs add_agent() with the Ed25519 session key to mint an unlimited rogue key. Blocked with MethodNotAllowed.",
    actionLabel: "Attempt Escalation",
    Icon: Lock,
  },
];

function formatReceiptPayload(receipt: WorkbenchReceipt): string {
  if (!receipt.allowed) {
    const codePart = receipt.errorCode !== null ? `#${receipt.errorCode} ` : "";
    const lines = [
      `STATUS  REJECTED BY SOROBAN __check_auth`,
      `ERROR   ${codePart}${receipt.errorName ?? "ContractRejected"}`,
      `DETAIL  ${receipt.errorSummary ?? "Transaction rejected by on-chain policy."}`,
      `NET     stellar:testnet (Protocol 30)`,
    ];
    if (receipt.txHash) {
      lines.push(`TX      ${receipt.txHash}`);
    }
    return lines.join("\n");
  }

  if (receipt.payload && typeof receipt.payload === "object") {
    const p = receipt.payload as Record<string, unknown>;
    if (p.brief && typeof p.brief === "object") {
      const brief = p.brief as Record<string, unknown>;
      return [
        `STATUS  HTTP 200 OK (@stellar/mpp Payment-Receipt verified)`,
        `PAID    ${String(p.pricePaid ?? "0.50 bUSD")} | LEDGER ${String(p.ledger ?? "testnet")}`,
        `BRIEF   ${String(brief.headline ?? "Protocol 30 Market Brief")}`,
        `TX      ${receipt.txHash ?? ""}`,
      ].join("\n");
    }
  }

  return "";
}

export function AttackBenchPanel({
  vault,
  selectedAgent,
  frozen,
  receipts,
  onClearReceipts,
  onScenarioComplete,
}: AttackBenchPanelProps) {
  const [runningScenario, setRunningScenario] = useState<ScenarioId | null>(null);
  const [latestOutcomes, setLatestOutcomes] = useState<Partial<Record<ScenarioId, ScenarioOutcome>>>({});
  const [runError, setRunError] = useState<string | null>(null);

  useEffect(() => {
    setLatestOutcomes({});
    setRunError(null);
  }, [vault?.accountId]);

  const runScenario = async (card: ScenarioCardDef) => {
    if (!vault || !selectedAgent) return;
    setRunError(null);
    setRunningScenario(card.id);
    try {
      const res = await fetch("/api/agent/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "scenario",
          scenario: card.id,
          accountId: vault.accountId,
          agentSecretKey: selectedAgent.secretKey,
        }),
      });
      const json = (await res.json()) as ScenarioOutcome & { error?: string };
      if (!res.ok) {
        throw new Error(json.error ?? `Scenario request failed with HTTP ${res.status}.`);
      }
      setLatestOutcomes((prev) => ({ ...prev, [card.id]: json }));
      await onScenarioComplete(json, card.title);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningScenario(null);
    }
  };

  return (
    <section
      id="attack-bench"
      className="workbench-section"
      aria-labelledby="attack-bench-heading"
    >
      <div className="workbench-section-header">
        <h2 id="attack-bench-heading" className="heading-h2">
          Live Testnet attack bench
        </h2>
        <p className="section-desc">
          Submit real Soroban transactions signed by your delegated Ed25519 agent key through{" "}
          <code className="inline-code">/api/agent/run</code>. Valid micropayments clear on-chain;
          violations return deterministic contract errors.
        </p>
      </div>

      <div className="target-strip">
        {selectedAgent && vault ? (
          <>
            <span className="vault-inline-row" style={{ gap: "8px" }}>
              <span className="eyebrow">ACTIVE AGENT</span>
              <strong>{selectedAgent.label}</strong>
              <span className="caption mono">({truncateAddress(selectedAgent.publicKey, 6, 6)})</span>
            </span>
            <span className="vault-inline-row" style={{ gap: "6px" }}>
              {frozen && <span className="badge badge-error">Vault Frozen (#3 expected)</span>}
              {selectedAgent.revoked && (
                <span className="badge badge-error">Key Revoked (#6 expected)</span>
              )}
              {!frozen && !selectedAgent.revoked && (
                <span className="badge badge-success">Ready for Testnet runs</span>
              )}
            </span>
          </>
        ) : (
          <span className="caption">
            {!vault
              ? "Launch a quantum vault and authorize an Ed25519 agent above to run live scenarios."
              : "Authorize at least one Ed25519 agent key above to unlock the Attack Bench."}
          </span>
        )}
      </div>

      <div className="scenario-grid">
        {SCENARIOS.map((card) => {
          const Icon = card.Icon;
          const isRunning = runningScenario === card.id;
          const outcome = latestOutcomes[card.id];
          const disabled = !vault || !selectedAgent || runningScenario !== null;

          return (
            <div key={card.id} className="post-card">
              <div className="post-card-meta">
                <span className={`badge ${card.expectAllow ? "badge-success" : "badge-error"}`}>
                  <Icon size={12} strokeWidth={1.75} aria-hidden="true" />
                  <span>{card.expectBadge}</span>
                </span>

                {outcome && (
                  <span
                    className={`badge ${outcome.allowed ? "badge-dark" : "badge-outline"} mono`}
                  >
                    {outcome.allowed
                      ? "Allowed"
                      : outcome.errorCode !== null
                        ? `Blocked #${outcome.errorCode}`
                        : "Blocked"}
                  </span>
                )}
              </div>

              <span className="card-title">{card.title}</span>
              <p className="post-card-excerpt">{card.description}</p>

              <div className="scenario-card-footer">
                <button
                  type="button"
                  className={`btn btn-sm ${card.expectAllow ? "btn-primary" : "btn-secondary"}`}
                  disabled={disabled}
                  onClick={() => void runScenario(card)}
                >
                  {isRunning ? (
                    <Loader2 size={14} strokeWidth={1.75} className="spin" aria-hidden="true" />
                  ) : (
                    <Play size={14} strokeWidth={1.75} aria-hidden="true" />
                  )}
                  <span>{isRunning ? "Running on Testnet..." : card.actionLabel}</span>
                </button>

                {outcome?.explorerUrl && (
                  <a
                    href={outcome.explorerUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="receipt-explorer-link"
                  >
                    <span>Tx</span>
                    <ArrowUpRight size={13} strokeWidth={1.75} aria-hidden="true" />
                  </a>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {runError && (
        <div className="alert-inline alert-error" role="alert">
          <AlertCircle size={16} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <span>{runError}</span>
        </div>
      )}

      <div id="receipts" className="receipt-header-row" style={{ scrollMarginTop: "96px" }}>
        <h3 className="heading-h3">Testnet receipts and contract errors</h3>
        {receipts.length > 0 && (
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onClearReceipts}
          >
            <Trash2 size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>Clear ({receipts.length})</span>
          </button>
        )}
      </div>

      {receipts.length === 0 ? (
        <div className="empty-state">
          No transactions recorded yet. Deploy a vault, authorize an agent, or click any scenario
          card above. Confirmed transactions link straight to Stellar Expert, and blocked attacks
          display the decoded Soroban contract error code.
        </div>
      ) : (
        <ul className="article-links" aria-label="Testnet transaction receipts and error log">
          {receipts.map((receipt) => {
            const codeText = formatReceiptPayload(receipt);
            return (
              <li key={receipt.id} className="article-links-item">
                <div className="receipt-top">
                  <div className="receipt-left">
                    {receipt.allowed ? (
                      <span className="badge badge-success">Confirmed</span>
                    ) : (
                      <span className="badge badge-error mono">
                        {receipt.errorCode !== null
                          ? `Blocked #${receipt.errorCode} ${receipt.errorName ?? ""}`
                          : `Blocked ${receipt.errorName ?? ""}`}
                      </span>
                    )}
                    <span className="receipt-title">{receipt.title}</span>
                    <span className="caption tabular-nums">
                      {formatTimeShort(receipt.timestamp)}
                    </span>
                  </div>

                  {receipt.explorerUrl && receipt.txHash && (
                    <a
                      href={receipt.explorerUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="receipt-explorer-link mono"
                    >
                      <span>{truncateAddress(receipt.txHash, 6, 6)}</span>
                      <ArrowUpRight size={14} strokeWidth={1.75} aria-hidden="true" />
                    </a>
                  )}
                </div>

                {codeText && (
                  <pre className="code-block">
                    <code>
                      {codeText.split("\n").map((line, index) => {
                        const firstSpace = line.indexOf(" ");
                        const key = firstSpace > 0 ? line.slice(0, firstSpace) : line;
                        const rest = firstSpace > 0 ? line.slice(firstSpace) : "";
                        return (
                          <span key={`${receipt.id}-${index}`}>
                            <span className="code-kw">{key}</span>
                            <span
                              className={
                                key === "ERROR"
                                  ? "code-err"
                                  : key === "STATUS" && receipt.allowed
                                    ? "code-ok"
                                    : key === "NET"
                                      ? "code-muted"
                                      : undefined
                              }
                            >
                              {rest}
                            </span>
                            {index < codeText.split("\n").length - 1 ? "\n" : ""}
                          </span>
                        );
                      })}
                    </code>
                  </pre>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
