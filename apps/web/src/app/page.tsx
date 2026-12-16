"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  type AgentPolicy,
  BellGuardClient,
  type PolicyPresetId,
  type PqStatus,
  TESTNET_DEPLOYMENTS,
  hexToBytes,
  signAuthEntryAsMaster,
} from "@bellguard/sdk";
import { type Keypair, inspectAuthEntry, xdr } from "@stellar/stellar-sdk";
import { ArrowUpRight } from "lucide-react";
import { AgentPolicyPanel } from "@/components/AgentPolicyPanel";
import { AttackBenchPanel } from "@/components/AttackBenchPanel";
import { Footer } from "@/components/Footer";
import { LlmDrawer } from "@/components/LlmDrawer";
import { Navbar } from "@/components/Navbar";
import { PqStatusAside } from "@/components/PqStatusAside";
import { VaultSetupBanner } from "@/components/VaultSetupBanner";
import {
  type LlmToolCallOutcome,
  type ManagedAgent,
  type MasterSignMethod,
  type MasterSignResult,
  type RelayerPublicConfig,
  type ScenarioOutcome,
  type VaultSession,
  type WorkbenchReceipt,
  truncateAddress,
} from "@/components/types";

interface SerializedPqStatusPayload {
  scheme: string;
  masterPkHashHex: string;
  classicalAdmin: boolean;
  frozen: boolean;
  activeAgentCount: number;
  maxClassicalExposure: string;
}

function hydratePqStatus(raw: SerializedPqStatusPayload): PqStatus {
  return {
    scheme: raw.scheme,
    masterPkHash: hexToBytes(raw.masterPkHashHex),
    masterPkHashHex: raw.masterPkHashHex,
    classicalAdmin: raw.classicalAdmin,
    frozen: raw.frozen,
    activeAgentCount: raw.activeAgentCount,
    maxClassicalExposure: BigInt(raw.maxClassicalExposure),
  };
}

export default function HomePage() {
  const [relayerConfig, setRelayerConfig] = useState<RelayerPublicConfig | null>(null);
  const [vault, setVault] = useState<VaultSession | null>(null);
  const [pqStatus, setPqStatus] = useState<PqStatus | null>(null);
  const [busdBalance, setBusdBalance] = useState<bigint | null>(null);
  const [polling, setPolling] = useState(false);
  const [pollError, setPollError] = useState<string | null>(null);

  const [agents, setAgents] = useState<ManagedAgent[]>([]);
  const [selectedAgentKey, setSelectedAgentKey] = useState<string | null>(null);
  const [receipts, setReceipts] = useState<WorkbenchReceipt[]>([]);

  const agentsRef = useRef<ManagedAgent[]>([]);
  agentsRef.current = agents;
  const activeAccountIdRef = useRef<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch("/api/relayer")
      .then((res) => (res.ok ? res.json() : null))
      .then((json: RelayerPublicConfig | null) => {
        if (active && json) {
          setRelayerConfig(json);
        }
      })
      .catch(() => {
        // Fallback constants remain available if initial status fetch is slow.
      });
    return () => {
      active = false;
    };
  }, []);

  const appendReceipt = useCallback((receipt: WorkbenchReceipt) => {
    setReceipts((prev) => [receipt, ...prev].slice(0, 40));
  }, []);

  const makeClient = useCallback(
    (accountId?: string) =>
      new BellGuardClient({
        accountId,
        factoryId: relayerConfig?.factoryId ?? TESTNET_DEPLOYMENTS.factoryId,
        busdId: relayerConfig?.busdId ?? TESTNET_DEPLOYMENTS.busdId,
        rpcUrl: relayerConfig?.rpcUrl ?? TESTNET_DEPLOYMENTS.rpcUrl,
        networkPassphrase:
          relayerConfig?.networkPassphrase ?? TESTNET_DEPLOYMENTS.networkPassphrase,
      }),
    [relayerConfig],
  );

  const refreshOnChainState = useCallback(
    async (explicitAccountId?: string) => {
      const targetAccountId = explicitAccountId ?? activeAccountIdRef.current;
      if (!targetAccountId || activeAccountIdRef.current !== targetAccountId) return;

      setPolling(true);
      setPollError(null);
      try {
        const client = makeClient(targetAccountId);
        const [status, balance] = await Promise.all([
          client.getPqStatus(targetAccountId),
          client.getBusdBalance(targetAccountId),
        ]);
        if (activeAccountIdRef.current !== targetAccountId) return;
        setPqStatus(status);
        setBusdBalance(balance);

        const currentAgents = agentsRef.current;
        if (currentAgents.length > 0) {
          const updatedRecords = await Promise.all(
            currentAgents.map(async (agent) => {
              try {
                const record = await client.getAgent(agent.publicKey, targetAccountId);
                return { publicKey: agent.publicKey, record };
              } catch {
                return { publicKey: agent.publicKey, record: null };
              }
            }),
          );
          if (activeAccountIdRef.current !== targetAccountId) return;
          setAgents((prev) =>
            prev.map((agent) => {
              const match = updatedRecords.find((item) => item.publicKey === agent.publicKey);
              if (!match?.record) return agent;
              return {
                ...agent,
                policy: match.record.policy,
                windowStart: match.record.windowStart,
                spentInWindow: match.record.spentInWindow,
                revoked: match.record.revoked,
              };
            }),
          );
        }
      } catch (err) {
        if (activeAccountIdRef.current !== targetAccountId) return;
        setPollError(
          err instanceof Error
            ? `RPC poll failed: ${err.message}`
            : "Could not refresh on-chain status.",
        );
      } finally {
        if (activeAccountIdRef.current === targetAccountId) {
          setPolling(false);
        }
      }
    },
    [makeClient],
  );

  useEffect(() => {
    if (!vault?.accountId) return;
    const interval = setInterval(() => {
      void refreshOnChainState(vault.accountId);
    }, 12_000);
    return () => clearInterval(interval);
  }, [vault?.accountId, refreshOnChainState]);

  const executeMasterAction = useCallback(
    async (method: MasterSignMethod, args?: unknown): Promise<MasterSignResult> => {
      if (!vault) {
        throw new Error("No active quantum vault in browser memory.");
      }
      const networkPassphrase =
        relayerConfig?.networkPassphrase ?? TESTNET_DEPLOYMENTS.networkPassphrase;

      // Step 1: Ask relayer to simulate record-mode auth entries (master private key stays in browser)
      const prepRes = await fetch("/api/relayer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "prepare-auth",
          accountId: vault.accountId,
          method,
          args,
        }),
      });
      const prepJson = (await prepRes.json()) as {
        authEntriesXdr?: string[];
        hostFunctionXdr?: string;
        validUntilLedger?: number;
        error?: string;
        errorSummary?: string;
      };
      if (
        !prepRes.ok ||
        !prepJson.authEntriesXdr ||
        !prepJson.hostFunctionXdr ||
        typeof prepJson.validUntilLedger !== "number"
      ) {
        throw new Error(
          prepJson.errorSummary ?? prepJson.error ?? `Failed to prepare ${method}() auth entry.`,
        );
      }

      // Step 2: Sign Soroban authorization entry locally in browser with FIPS 204 ML-DSA-65
      let signedCount = 0;
      const signedAuthEntriesXdr = prepJson.authEntriesXdr.map((entryB64, idx) => {
        const entry = xdr.SorobanAuthorizationEntry.fromXdr(entryB64, "base64");
        if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
          throw new Error(
            `Refusing to sign unexpected source-account authorization entry at index ${idx}.`,
          );
        }
        const info = inspectAuthEntry(entry);
        if (
          info.address !== vault.accountId ||
          info.signers.some((signer) => signer.address !== vault.accountId)
        ) {
          throw new Error(
            `Refusing to sign authorization entry for unexpected address ${info.address ?? "unknown"}.`,
          );
        }
        signedCount += 1;
        const signed = signAuthEntryAsMaster(
          entry,
          networkPassphrase,
          prepJson.validUntilLedger!,
          vault.masterKeys,
        );
        return signed.toXdr("base64");
      });
      if (signedCount === 0) {
        throw new Error(`No authorization entry found for vault ${vault.accountId}.`);
      }

      // Step 3: Submit signed authorization through the Testnet gas sponsor
      const submitRes = await fetch("/api/relayer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "submit-signed-auth",
          accountId: vault.accountId,
          method,
          args,
          hostFunctionXdr: prepJson.hostFunctionXdr,
          signedAuthEntriesXdr,
        }),
      });
      const submitJson = (await submitRes.json()) as {
        txHash?: string;
        explorerUrl?: string;
        pqStatus?: SerializedPqStatusPayload;
        error?: string;
        errorCode?: number | null;
        errorName?: string;
        errorSummary?: string;
      };
      if (!submitRes.ok || !submitJson.txHash || !submitJson.pqStatus) {
        appendReceipt({
          id: `master_err_${Date.now()}`,
          timestamp: new Date().toISOString(),
          category: "security",
          title: `Master ${method}() Rejected`,
          allowed: false,
          txHash: submitJson.txHash ?? null,
          explorerUrl: submitJson.explorerUrl ?? null,
          errorCode: submitJson.errorCode ?? null,
          errorName: submitJson.errorName ?? "MasterActionFailed",
          errorSummary: submitJson.errorSummary ?? submitJson.error ?? "Transaction rejected.",
        });
        throw new Error(
          submitJson.errorSummary ?? submitJson.error ?? `${method}() submission failed.`,
        );
      }

      const nextStatus = hydratePqStatus(submitJson.pqStatus);
      if (activeAccountIdRef.current === vault.accountId) {
        setPqStatus(nextStatus);
      }

      const actionTitleMap: Record<MasterSignMethod, string> = {
        add_agent: "Authorize Delegated Agent (ML-DSA-65)",
        revoke_agent: "Revoke Delegated Agent (ML-DSA-65)",
        freeze: "Emergency Freeze Vault (ML-DSA-65)",
        unfreeze: "Unfreeze Vault (ML-DSA-65)",
      };
      appendReceipt({
        id: `master_${method}_${Date.now()}`,
        timestamp: new Date().toISOString(),
        category: method === "freeze" || method === "unfreeze" ? "security" : "policy",
        title: actionTitleMap[method],
        allowed: true,
        txHash: submitJson.txHash,
        explorerUrl:
          submitJson.explorerUrl ??
          `https://stellar.expert/explorer/testnet/tx/${submitJson.txHash}`,
        errorCode: null,
        errorName: null,
        errorSummary: null,
      });

      return {
        txHash: submitJson.txHash,
        explorerUrl:
          submitJson.explorerUrl ??
          `https://stellar.expert/explorer/testnet/tx/${submitJson.txHash}`,
        pqStatus: nextStatus,
      };
    },
    [appendReceipt, relayerConfig?.networkPassphrase, vault],
  );

  const handleAuthorizeAgent = useCallback(
    async (params: {
      label: string;
      keypair: Keypair;
      presetId: PolicyPresetId | "custom";
      policy: AgentPolicy;
    }) => {
      const publicKey = params.keypair.publicKey();
      const result = await executeMasterAction("add_agent", {
        agentPublicKey: publicKey,
        policy: {
          maxPerTx: params.policy.maxPerTx.toString(),
          windowLimit: params.policy.windowLimit.toString(),
          windowSecs: params.policy.windowSecs,
          expiresAt: params.policy.expiresAt,
          allowedTokens: params.policy.allowedTokens,
          allowedRecipients: params.policy.allowedRecipients,
        },
      });

      const newAgent: ManagedAgent = {
        id: `agent_${Date.now()}`,
        label: params.label,
        publicKey,
        secretKey: params.keypair.secret(),
        presetId: params.presetId,
        policy: params.policy,
        windowStart: Math.floor(Date.now() / 1000),
        spentInWindow: 0n,
        revoked: false,
        authTxHash: result.txHash,
        revokeTxHash: null,
      };
      setAgents((prev) => [newAgent, ...prev]);
      setSelectedAgentKey(publicKey);
      await refreshOnChainState();
    },
    [executeMasterAction, refreshOnChainState],
  );

  const handleRevokeAgent = useCallback(
    async (agentPublicKey: string) => {
      const result = await executeMasterAction("revoke_agent", {
        agentPublicKey,
      });
      setAgents((prev) =>
        prev.map((agent) =>
          agent.publicKey === agentPublicKey
            ? { ...agent, revoked: true, revokeTxHash: result.txHash }
            : agent,
        ),
      );
      await refreshOnChainState();
    },
    [executeMasterAction, refreshOnChainState],
  );

  const handleScenarioComplete = useCallback(
    async (outcome: ScenarioOutcome, label: string) => {
      appendReceipt({
        id: `scenario_${outcome.scenario}_${Date.now()}`,
        timestamp: new Date().toISOString(),
        category: "scenario",
        title: label,
        allowed: outcome.allowed,
        txHash: outcome.txHash,
        explorerUrl: outcome.explorerUrl,
        errorCode: outcome.errorCode,
        errorName: outcome.errorName,
        errorSummary: outcome.errorSummary,
        payload: outcome.data,
      });
      await refreshOnChainState();
    },
    [appendReceipt, refreshOnChainState],
  );

  const handleLlmToolCallsRecorded = useCallback(
    async (providerLabel: string, calls: LlmToolCallOutcome[]) => {
      for (const call of calls) {
        appendReceipt({
          id: `llm_${call.tool}_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString(),
          category: "llm",
          title: `LLM (${providerLabel}) -> ${call.tool}`,
          allowed: call.allowed,
          txHash: call.txHash,
          explorerUrl: call.explorerUrl,
          errorCode: call.errorCode,
          errorName: call.errorName,
          errorSummary: call.errorSummary,
          payload: call.data,
        });
      }
      await refreshOnChainState();
    },
    [appendReceipt, refreshOnChainState],
  );

  const selectedAgent = useMemo(
    () => agents.find((a) => a.publicKey === selectedAgentKey) ?? agents[0] ?? null,
    [agents, selectedAgentKey],
  );

  const factoryId = relayerConfig?.factoryId ?? TESTNET_DEPLOYMENTS.factoryId;

  return (
    <div id="top">
      <Navbar hasVault={Boolean(vault)} frozen={Boolean(pqStatus?.frozen)} />

      <main>
        <div className="section-plain article-grid">
          <div className="article-main">
            <header className="article-header">
              <h1 className="heading-h1">Post-quantum smart accounts for AI agents</h1>
              <p className="lead-text">
                Own your Stellar vault with a FIPS 204 ML-DSA-65 key in your browser, delegate
                spending-capped Ed25519 keys for <code className="inline-code">@stellar/mpp</code>{" "}
                payments, and test live contract rejection on Protocol 30 Testnet.
              </p>
              <div className="article-meta">
                <span className="badge badge-soft">Protocol 30 Testnet</span>
                <span className="badge badge-outline mono">FIPS 204 ML-DSA-65</span>
                <a
                  href={`https://stellar.expert/explorer/testnet/contract/${factoryId}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="receipt-explorer-link caption mono"
                >
                  <span>Factory {truncateAddress(factoryId, 5, 5)}</span>
                  <ArrowUpRight size={13} strokeWidth={1.75} aria-hidden="true" />
                </a>
              </div>
            </header>

            <VaultSetupBanner
              relayerConfig={relayerConfig}
              vault={vault}
              busdBalance={busdBalance}
              onVaultReady={(session) => {
                const previousAccountId = activeAccountIdRef.current;
                activeAccountIdRef.current = session.accountId;
                if (previousAccountId !== session.accountId) {
                  agentsRef.current = [];
                  setPqStatus(null);
                  setBusdBalance(null);
                  setAgents([]);
                  setSelectedAgentKey(null);
                  setPollError(null);
                }
                setVault(session);
              }}
              onVaultReset={() => {
                activeAccountIdRef.current = null;
                agentsRef.current = [];
                setVault(null);
                setPqStatus(null);
                setBusdBalance(null);
                setAgents([]);
                setSelectedAgentKey(null);
                setPollError(null);
                setPolling(false);
              }}
              onBackupDownloaded={() => {
                setVault((prev) => (prev ? { ...prev, keystoreDownloaded: true } : prev));
              }}
              onRefreshState={refreshOnChainState}
              onReceipt={appendReceipt}
            />

            <AgentPolicyPanel
              vault={vault}
              relayerConfig={relayerConfig}
              agents={agents}
              selectedAgentKey={selectedAgent?.publicKey ?? null}
              onSelectAgent={setSelectedAgentKey}
              onAuthorizeAgent={handleAuthorizeAgent}
              onRevokeAgent={handleRevokeAgent}
            />

            <AttackBenchPanel
              vault={vault}
              selectedAgent={selectedAgent}
              frozen={Boolean(pqStatus?.frozen)}
              receipts={receipts}
              onClearReceipts={() => setReceipts([])}
              onScenarioComplete={handleScenarioComplete}
            />

            <LlmDrawer
              vault={vault}
              selectedAgent={selectedAgent}
              onToolCallsRecorded={handleLlmToolCallsRecorded}
            />
          </div>

          <PqStatusAside
            vault={vault}
            pqStatus={pqStatus}
            busdBalance={busdBalance}
            loading={polling}
            pollError={pollError}
            onRefresh={() => refreshOnChainState()}
            onMasterAction={executeMasterAction}
          />
        </div>
      </main>

      <Footer />
    </div>
  );
}
