"use client";

import { useState } from "react";
import { ML_DSA_CONTEXT_STR, type PqStatus } from "@bellguard/sdk";
import {
  AlertCircle,
  Check,
  Copy,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Snowflake,
} from "lucide-react";
import {
  type MasterSignMethod,
  type MasterSignResult,
  type VaultSession,
  formatBusd,
  truncateAddress,
} from "./types";

interface PqStatusAsideProps {
  vault: VaultSession | null;
  pqStatus: PqStatus | null;
  busdBalance: bigint | null;
  loading: boolean;
  pollError: string | null;
  onRefresh: () => Promise<void>;
  onMasterAction: (method: MasterSignMethod, args?: unknown) => Promise<MasterSignResult>;
}

export function PqStatusAside({
  vault,
  pqStatus,
  busdBalance,
  loading,
  pollError,
  onRefresh,
  onMasterAction,
}: PqStatusAsideProps) {
  const [copiedHash, setCopiedHash] = useState(false);
  const [freezing, setFreezing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const pkHashHex = pqStatus?.masterPkHashHex ?? vault?.masterPkHashHex ?? null;

  const handleCopyHash = async () => {
    if (!pkHashHex) return;
    try {
      await navigator.clipboard.writeText(pkHashHex);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      setCopiedHash(false);
    }
  };

  const handleToggleFreeze = async () => {
    if (!vault || !pqStatus) return;
    setActionError(null);
    setFreezing(true);
    try {
      const method: MasterSignMethod = pqStatus.frozen ? "unfreeze" : "freeze";
      await onMasterAction(method, {});
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setFreezing(false);
    }
  };

  const schemeLabel =
    pqStatus?.scheme === "ML_DSA_65" || !pqStatus
      ? "ML-DSA-65 (FIPS 204)"
      : pqStatus.scheme;

  return (
    <aside id="pq-status" className="article-aside" aria-label="On-chain post-quantum vault status">
      <div className="aside-card">
        <div className="aside-top-row">
          {!vault ? (
            <span className="badge badge-outline">Awaiting Vault</span>
          ) : pqStatus?.frozen ? (
            <span className="badge badge-error">
              <Snowflake size={12} strokeWidth={1.75} aria-hidden="true" />
              Account Frozen
            </span>
          ) : (
            <span className="badge badge-success">
              <ShieldCheck size={12} strokeWidth={1.75} aria-hidden="true" />
              Active on Testnet
            </span>
          )}

          <button
            type="button"
            className="aside-icon-btn"
            onClick={() => void onRefresh()}
            disabled={!vault || loading}
            aria-label="Refresh on-chain PQ status"
            title="Poll get_pq_status() from Soroban RPC"
          >
            <RefreshCw
              size={15}
              strokeWidth={1.75}
              className={loading ? "spin" : undefined}
              aria-hidden="true"
            />
          </button>
        </div>

        <div className="aside-item">
          <span className="eyebrow">PQ SCHEME</span>
          <span className="aside-value" style={{ fontWeight: 500 }}>
            {schemeLabel}
          </span>
          <span className="caption mono">{ML_DSA_CONTEXT_STR}</span>
        </div>

        <div className="aside-item">
          <span className="eyebrow">32-BYTE PK HASH</span>
          {loading && !pkHashHex ? (
            <div className="skeleton-line" aria-hidden="true" />
          ) : pkHashHex ? (
            <div className="aside-hash-row">
              <span className="aside-value mono" style={{ fontSize: "var(--text-sm)" }}>
                0x{truncateAddress(pkHashHex, 8, 8)}
              </span>
              <button
                type="button"
                className="aside-icon-btn"
                onClick={handleCopyHash}
                aria-label={copiedHash ? "Public key hash copied" : "Copy 32-byte public key hash"}
                title={copiedHash ? "Copied" : "Copy SHA-256 public key hash"}
              >
                {copiedHash ? (
                  <Check size={15} strokeWidth={1.75} aria-hidden="true" />
                ) : (
                  <Copy size={15} strokeWidth={1.75} aria-hidden="true" />
                )}
              </button>
            </div>
          ) : (
            <span className="caption">Generated on vault launch</span>
          )}
        </div>

        <div className="aside-item-row">
          <div className="aside-item">
            <span className="eyebrow">CLASSICAL ADMIN</span>
            {loading && vault && !pqStatus ? (
              <div className="skeleton-line skeleton-line-sm" aria-hidden="true" />
            ) : (
              <div>
                <span
                  className={`badge ${pqStatus?.classicalAdmin ? "badge-error" : "badge-success"} mono`}
                >
                  {pqStatus?.classicalAdmin ? "TRUE" : "FALSE"}
                </span>
              </div>
            )}
          </div>

          <div className="aside-item">
            <span className="eyebrow">ACCOUNT STATE</span>
            {loading && vault && !pqStatus ? (
              <div className="skeleton-line skeleton-line-sm" aria-hidden="true" />
            ) : (
              <span
                className="aside-value"
                style={{
                  fontWeight: 500,
                  color: pqStatus?.frozen ? "var(--text-error)" : "var(--text-default)",
                }}
              >
                {!vault ? "Not deployed" : pqStatus?.frozen ? "Frozen" : "Active"}
              </span>
            )}
          </div>
        </div>

        <hr className="aside-divider" />

        <div className="aside-item-row">
          <div className="aside-item">
            <span className="eyebrow">ACTIVE AGENTS</span>
            {loading && vault && !pqStatus ? (
              <div className="skeleton-line skeleton-line-sm" aria-hidden="true" />
            ) : (
              <span className="aside-value-strong tabular-nums">
                {pqStatus ? pqStatus.activeAgentCount : 0}
              </span>
            )}
          </div>

          <div className="aside-item">
            <span className="eyebrow">VAULT BUSD</span>
            {loading && vault && busdBalance === null ? (
              <div className="skeleton-line skeleton-line-sm" aria-hidden="true" />
            ) : (
              <span className="aside-value-strong tabular-nums">
                {busdBalance !== null ? formatBusd(busdBalance) : "0.00"}
              </span>
            )}
          </div>
        </div>

        <div className="aside-item">
          <span className="eyebrow">MAX CLASSICAL EXPOSURE</span>
          {loading && vault && !pqStatus ? (
            <div className="skeleton-line skeleton-line-sm" aria-hidden="true" />
          ) : (
            <span className="aside-value-strong tabular-nums">
              {pqStatus ? `${formatBusd(pqStatus.maxClassicalExposure)} bUSD` : "0.00 bUSD"}
            </span>
          )}
          <span className="caption">
            Sum of active Ed25519 rolling window limits. Root treasury remains ML-DSA-65 only.
          </span>
        </div>

        <hr className="aside-divider" />

        {!vault ? (
          <div className="aside-item">
            <a href="#vault-setup" className="btn btn-primary btn-full">
              Launch Quantum Vault
            </a>
            <span className="caption">
              Live data polls <code className="inline-code">get_pq_status()</code> directly from
              Stellar Protocol 30 Testnet.
            </span>
          </div>
        ) : (
          <div className="aside-item">
            <button
              type="button"
              className={`btn btn-full ${pqStatus?.frozen ? "btn-primary" : "btn-danger-solid"}`}
              disabled={freezing || !pqStatus}
              onClick={handleToggleFreeze}
            >
              {freezing ? (
                <Loader2 size={15} strokeWidth={1.75} className="spin" aria-hidden="true" />
              ) : pqStatus?.frozen ? (
                <ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
              ) : (
                <ShieldAlert size={15} strokeWidth={1.75} aria-hidden="true" />
              )}
              <span>
                {freezing
                  ? "Signing ML-DSA-65 Auth..."
                  : pqStatus?.frozen
                    ? "Unfreeze Vault (ML-DSA-65)"
                    : "Emergency Freeze (ML-DSA-65)"}
              </span>
            </button>
            <span className="caption">
              {pqStatus?.frozen
                ? "All delegated Ed25519 agents currently fail with #3 AccountFrozen."
                : "Halts all delegated Ed25519 keys immediately while preserving ML-DSA-65 recovery."}
            </span>
          </div>
        )}

        {(actionError || pollError) && (
          <div className="alert-inline alert-error" role="alert" style={{ marginTop: 0 }}>
            <AlertCircle size={15} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <span>{actionError ?? pollError}</span>
          </div>
        )}
      </div>
    </aside>
  );
}
