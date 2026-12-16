"use client";

import {
  type ChangeEvent,
  type FormEvent,
  useRef,
  useState,
} from "react";
import {
  BellGuardClient,
  type EncryptedKeystoreJson,
  ML_DSA_PUBLIC_KEY_BYTES,
  ML_DSA_SIGNATURE_BYTES,
  bytesToHex,
  decryptKeystore,
  encryptKeystore,
  generateMlDsa65Keypair,
} from "@bellguard/sdk";
import { StrKey } from "@stellar/stellar-sdk";
import {
  AlertCircle,
  ArrowUpRight,
  Check,
  Coins,
  Copy,
  Download,
  KeyRound,
  Loader2,
  RefreshCw,
  Upload,
  Wallet,
} from "lucide-react";
import {
  type RelayerPublicConfig,
  type VaultSession,
  type WorkbenchReceipt,
  formatBusd,
  truncateAddress,
} from "./types";

interface VaultSetupBannerProps {
  relayerConfig: RelayerPublicConfig | null;
  vault: VaultSession | null;
  busdBalance: bigint | null;
  onVaultReady: (session: VaultSession) => void;
  onVaultReset: () => void;
  onBackupDownloaded: () => void;
  onRefreshState: (accountId?: string) => Promise<void>;
  onReceipt: (receipt: WorkbenchReceipt) => void;
}

interface StoredKeystoreFile extends EncryptedKeystoreJson {
  accountId?: string;
}

export function VaultSetupBanner({
  relayerConfig,
  vault,
  busdBalance,
  onVaultReady,
  onVaultReset,
  onBackupDownloaded,
  onRefreshState,
  onReceipt,
}: VaultSetupBannerProps) {
  const [mode, setMode] = useState<"create" | "restore">("create");
  const [launching, setLaunching] = useState(false);
  const [launchStep, setLaunchStep] = useState<string | null>(null);
  const [minting, setMinting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  // Encrypted backup state
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [encrypting, setEncrypting] = useState(false);

  // Restore keystore state
  const [restoreJsonText, setRestoreJsonText] = useState<string>("");
  const [restoreFileName, setRestoreFileName] = useState<string>("");
  const [restoreAccountId, setRestoreAccountId] = useState<string>("");
  const [restorePassphrase, setRestorePassphrase] = useState<string>("");
  const [restoring, setRestoring] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Copy & reset confirmation
  const [copiedAccount, setCopiedAccount] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);

  // Optional Varial / Freighter wallet state
  const [walletAddress, setWalletAddress] = useState<string | null>(null);
  const [walletConnecting, setWalletConnecting] = useState(false);
  const [walletStatus, setWalletStatus] = useState<string | null>(null);

  const handleLaunchVault = async () => {
    setErrorMsg(null);
    setStatusMsg(null);
    setLaunching(true);
    try {
      setLaunchStep("1/3 Generating FIPS 204 ML-DSA-65 keypair in browser...");
      await new Promise((resolve) => setTimeout(resolve, 25));
      const masterKeys = generateMlDsa65Keypair();
      const masterPkHashHex = bytesToHex(masterKeys.pkHash);

      setLaunchStep("2/3 Deploying BellGuard smart account on Testnet...");
      const deployRes = await fetch("/api/relayer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "deploy-account",
          masterPkHashHex,
        }),
      });
      const deployJson = (await deployRes.json()) as {
        accountId?: string;
        txHash?: string;
        explorerUrl?: string;
        error?: string;
        errorSummary?: string;
      };
      if (!deployRes.ok || !deployJson.accountId) {
        throw new Error(
          deployJson.errorSummary ?? deployJson.error ?? "Smart account deployment failed.",
        );
      }

      onReceipt({
        id: `deploy_${Date.now()}`,
        timestamp: new Date().toISOString(),
        category: "vault",
        title: `Deploy BellGuard Vault (${truncateAddress(deployJson.accountId)})`,
        allowed: true,
        txHash: deployJson.txHash ?? null,
        explorerUrl: deployJson.explorerUrl ?? null,
        errorCode: null,
        errorName: null,
        errorSummary: null,
        payload: {
          accountId: deployJson.accountId,
          masterPkHashHex,
          scheme: "ML-DSA-65 (FIPS 204)",
        },
      });

      const baseSession: VaultSession = {
        accountId: deployJson.accountId,
        masterKeys,
        masterPkHashHex,
        deployTxHash: deployJson.txHash ?? null,
        faucetTxHash: null,
        keystoreDownloaded: false,
      };

      let faucetTxHash: string | null = null;
      setLaunchStep("3/3 Minting 100 bUSD from Testnet faucet...");
      try {
        const mintRes = await fetch("/api/relayer", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action: "mint-busd",
            to: deployJson.accountId,
            amountStroops: "1000000000",
          }),
        });
        const mintJson = (await mintRes.json()) as {
          txHash?: string;
          explorerUrl?: string;
          error?: string;
          errorSummary?: string;
        };
        if (!mintRes.ok) {
          throw new Error(
            mintJson.errorSummary ??
              mintJson.error ??
              "Initial 100 bUSD faucet mint failed. Use Mint +100 bUSD to retry.",
          );
        }

        faucetTxHash = mintJson.txHash ?? null;
        onReceipt({
          id: `mint_${Date.now()}`,
          timestamp: new Date().toISOString(),
          category: "vault",
          title: "Faucet Mint 100.00 bUSD",
          allowed: true,
          txHash: faucetTxHash,
          explorerUrl: mintJson.explorerUrl ?? null,
          errorCode: null,
          errorName: null,
          errorSummary: null,
          payload: {
            to: deployJson.accountId,
            amount: "100.00 bUSD",
          },
        });

        setStatusMsg(
          "Vault deployed and funded with 100.00 bUSD. Download your encrypted backup below.",
        );
      } catch (mintErr) {
        setErrorMsg(
          mintErr instanceof Error
            ? `Vault deployed, but faucet mint failed: ${mintErr.message}`
            : "Vault deployed, but initial faucet mint failed. Click Mint +100 bUSD to retry.",
        );
      }

      onVaultReady({
        ...baseSession,
        faucetTxHash,
      });

      await onRefreshState(deployJson.accountId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLaunching(false);
      setLaunchStep(null);
    }
  };

  const handleTopUpBusd = async () => {
    if (!vault) return;
    setErrorMsg(null);
    setStatusMsg(null);
    setMinting(true);
    try {
      const res = await fetch("/api/relayer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "mint-busd",
          to: vault.accountId,
          amountStroops: "1000000000",
        }),
      });
      const json = (await res.json()) as {
        txHash?: string;
        explorerUrl?: string;
        error?: string;
        errorSummary?: string;
      };
      if (!res.ok) {
        throw new Error(json.errorSummary ?? json.error ?? "Faucet mint failed.");
      }
      onReceipt({
        id: `mint_topup_${Date.now()}`,
        timestamp: new Date().toISOString(),
        category: "vault",
        title: "Faucet Top-Up +100.00 bUSD",
        allowed: true,
        txHash: json.txHash ?? null,
        explorerUrl: json.explorerUrl ?? null,
        errorCode: null,
        errorName: null,
        errorSummary: null,
      });
      setStatusMsg("Minted 100.00 bUSD to your vault on Testnet.");
      await onRefreshState(vault.accountId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setMinting(false);
    }
  };

  const handleDownloadBackup = async (e: FormEvent) => {
    e.preventDefault();
    if (!vault) return;
    setErrorMsg(null);
    setStatusMsg(null);
    if (backupPassphrase.trim().length < 6) {
      setErrorMsg("Enter a passphrase of at least 6 characters to encrypt your keystore.");
      return;
    }
    setEncrypting(true);
    try {
      const encrypted = await encryptKeystore(vault.masterKeys, backupPassphrase);
      const bundle: StoredKeystoreFile = {
        ...encrypted,
        accountId: vault.accountId,
      };
      const blob = new Blob([JSON.stringify(bundle, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `bellguard-vault-${vault.accountId.slice(0, 8).toLowerCase()}.keystore.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setBackupPassphrase("");
      onBackupDownloaded();
      setStatusMsg("Encrypted AES-256-GCM keystore downloaded.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setEncrypting(false);
    }
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    setErrorMsg(null);
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setRestoreJsonText(text);
      setRestoreFileName(file.name);
      try {
        const parsed = JSON.parse(text) as StoredKeystoreFile;
        if (typeof parsed.accountId === "string" && StrKey.isValidContract(parsed.accountId)) {
          setRestoreAccountId(parsed.accountId);
        }
      } catch {
        // Defer JSON validation error to submit so user sees exact feedback
      }
    } catch {
      setErrorMsg("Could not read the selected file.");
    }
  };

  const handleRestoreKeystore = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    if (!restoreJsonText) {
      setErrorMsg("Select an encrypted BellGuard keystore JSON file first.");
      return;
    }
    if (!restorePassphrase) {
      setErrorMsg("Enter the passphrase used when encrypting this keystore.");
      return;
    }
    const trimmedAccount = restoreAccountId.trim();
    if (!StrKey.isValidContract(trimmedAccount)) {
      setErrorMsg("Enter a valid Stellar smart account contract ID (starts with C).");
      return;
    }

    setRestoring(true);
    try {
      const masterKeys = await decryptKeystore(restoreJsonText, restorePassphrase);
      const masterPkHashHex = bytesToHex(masterKeys.pkHash);

      const client = new BellGuardClient({
        accountId: trimmedAccount,
        factoryId: relayerConfig?.factoryId,
        busdId: relayerConfig?.busdId,
        rpcUrl: relayerConfig?.rpcUrl,
        networkPassphrase: relayerConfig?.networkPassphrase,
      });
      const onChain = await client.getPqStatus(trimmedAccount);
      if (onChain.masterPkHashHex.toLowerCase() !== masterPkHashHex.toLowerCase()) {
        throw new Error(
          "Decrypted ML-DSA-65 public key hash does not match this on-chain smart account.",
        );
      }

      onVaultReady({
        accountId: trimmedAccount,
        masterKeys,
        masterPkHashHex,
        deployTxHash: null,
        faucetTxHash: null,
        keystoreDownloaded: true,
      });
      setRestorePassphrase("");
      setRestoreJsonText("");
      setRestoreFileName("");
      setMode("create");
      setStatusMsg("Keystore decrypted locally and verified against Testnet state.");
      await onRefreshState(trimmedAccount);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setRestoring(false);
    }
  };

  const handleConnectWallet = async () => {
    setWalletStatus(null);
    setWalletConnecting(true);
    try {
      const freighter = await import("@stellar/freighter-api");
      const conn = await freighter.isConnected();
      if (!conn.isConnected) {
        setWalletStatus(
          "Freighter or Varial extension was not detected. The Testnet gas relayer still works without a browser wallet.",
        );
        return;
      }
      const access = await freighter.requestAccess();
      if (access.error || !access.address) {
        setWalletStatus("Wallet access request was declined or unavailable.");
        return;
      }
      setWalletAddress(access.address);
      setWalletStatus("Browser wallet connected on Stellar Testnet.");
    } catch {
      setWalletStatus(
        "Browser wallet unavailable. Continue with the built-in Testnet relayer.",
      );
    } finally {
      setWalletConnecting(false);
    }
  };

  const handleAddBusdToWallet = async () => {
    if (!relayerConfig) return;
    try {
      const freighter = await import("@stellar/freighter-api");
      const res = await freighter.addToken({
        contractId: relayerConfig.busdId,
        networkPassphrase: relayerConfig.networkPassphrase,
      });
      if (res.error) {
        setWalletStatus("Could not register bUSD in wallet extension.");
      } else {
        setWalletStatus("Registered bUSD token contract in your wallet.");
      }
    } catch {
      setWalletStatus("Wallet extension rejected the token registration request.");
    }
  };

  const handleCopyAccount = async () => {
    if (!vault) return;
    try {
      await navigator.clipboard.writeText(vault.accountId);
      setCopiedAccount(true);
      setTimeout(() => setCopiedAccount(false), 1800);
    } catch {
      setCopiedAccount(false);
    }
  };

  return (
    <section
      id="vault-setup"
      className="workbench-section-tight"
      aria-labelledby="vault-setup-heading"
    >
      <div className="newsletter-banner">
        <div className="newsletter-copy">
          <h2 id="vault-setup-heading" className="heading-h2">
            {vault ? "Quantum vault active on Testnet" : "Launch a quantum vault in 60 seconds"}
          </h2>
          <p className="newsletter-lead">
            {vault
              ? "Your browser holds the FIPS 204 ML-DSA-65 root keypair. Every admin authorization is signed locally before submission through the Testnet relayer."
              : "Generates a FIPS 204 ML-DSA-65 keypair in browser memory, deploys a BellGuard smart account through the factory contract, and mints 100 bUSD."}
          </p>
        </div>

        <div className="glass-card">
          {!vault ? (
            <>
              <div className="vault-tabs" role="tablist" aria-label="Vault initialization mode">
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "create"}
                  className={`vault-tab${mode === "create" ? " is-active" : ""}`}
                  onClick={() => {
                    setMode("create");
                    setErrorMsg(null);
                  }}
                >
                  Create New Vault
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "restore"}
                  className={`vault-tab${mode === "restore" ? " is-active" : ""}`}
                  onClick={() => {
                    setMode("restore");
                    setErrorMsg(null);
                  }}
                >
                  Restore Encrypted Backup
                </button>
              </div>

              {mode === "create" ? (
                <div>
                  <div className="vault-inline-row">
                    <button
                      type="button"
                      className="btn btn-secondary"
                      disabled={launching}
                      onClick={handleLaunchVault}
                    >
                      {launching ? (
                        <Loader2 size={16} strokeWidth={1.75} className="spin" aria-hidden="true" />
                      ) : (
                        <KeyRound size={16} strokeWidth={1.75} aria-hidden="true" />
                      )}
                      <span>{launching ? "Deploying Vault..." : "Launch Quantum Vault"}</span>
                    </button>

                    <button
                      type="button"
                      className="btn btn-ghost"
                      disabled={walletConnecting || launching}
                      onClick={handleConnectWallet}
                    >
                      <Wallet size={15} strokeWidth={1.75} aria-hidden="true" />
                      <span>
                        {walletAddress
                          ? truncateAddress(walletAddress, 5, 5)
                          : walletConnecting
                            ? "Connecting..."
                            : "Connect Varial / Freighter"}
                      </span>
                    </button>
                  </div>

                  {launchStep && (
                    <p className="vault-disclosure mono" aria-live="polite">
                      {launchStep}
                    </p>
                  )}

                  <div className="vault-meta-grid" style={{ marginTop: "18px", marginBottom: 0 }}>
                    <div className="aside-item">
                      <span className="eyebrow">ROOT SIGNATURE</span>
                      <span className="aside-value mono">
                        ML-DSA-65 ({ML_DSA_PUBLIC_KEY_BYTES.toLocaleString()} B pk /{" "}
                        {ML_DSA_SIGNATURE_BYTES.toLocaleString()} B sig)
                      </span>
                    </div>
                    <div className="aside-item">
                      <span className="eyebrow">GAS &amp; FUNDING</span>
                      <span className="aside-value">
                        Testnet relayer sponsors XLM + mints 100 bUSD
                      </span>
                    </div>
                  </div>
                </div>
              ) : (
                <form onSubmit={handleRestoreKeystore}>
                  <div className="form-grid">
                    <div className="form-field form-field-full">
                      <label htmlFor="keystore-file" className="form-label">
                        Encrypted Keystore JSON <span className="form-required">*</span>
                      </label>
                      <div className="vault-inline-row">
                        <input
                          ref={fileInputRef}
                          id="keystore-file"
                          type="file"
                          accept=".json,application/json"
                          className="sr-only"
                          onChange={handleFileChange}
                        />
                        <button
                          type="button"
                          className="btn btn-ghost"
                          onClick={() => fileInputRef.current?.click()}
                        >
                          <Upload size={15} strokeWidth={1.75} aria-hidden="true" />
                          <span>{restoreFileName || "Choose .keystore.json file"}</span>
                        </button>
                        {restoreFileName && (
                          <span className="caption mono">{restoreFileName}</span>
                        )}
                      </div>
                    </div>

                    <div className="form-field">
                      <label htmlFor="restore-account-id" className="form-label">
                        Smart Account ID (C...) <span className="form-required">*</span>
                      </label>
                      <input
                        id="restore-account-id"
                        type="text"
                        value={restoreAccountId}
                        onChange={(e) => setRestoreAccountId(e.target.value)}
                        placeholder="CD7N...VDN7"
                        className="form-input mono"
                        autoComplete="off"
                      />
                    </div>

                    <div className="form-field">
                      <label htmlFor="restore-passphrase" className="form-label">
                        Keystore Passphrase <span className="form-required">*</span>
                      </label>
                      <input
                        id="restore-passphrase"
                        type="password"
                        value={restorePassphrase}
                        onChange={(e) => setRestorePassphrase(e.target.value)}
                        placeholder="Passphrase used on export"
                        className="form-input"
                        autoComplete="off"
                      />
                    </div>
                  </div>

                  <div className="form-actions">
                    <span className="caption">Decrypted in browser with WebCrypto AES-256-GCM.</span>
                    <button type="submit" className="btn btn-secondary" disabled={restoring}>
                      {restoring ? (
                        <Loader2 size={15} strokeWidth={1.75} className="spin" aria-hidden="true" />
                      ) : (
                        <KeyRound size={15} strokeWidth={1.75} aria-hidden="true" />
                      )}
                      <span>{restoring ? "Decrypting..." : "Decrypt & Restore Vault"}</span>
                    </button>
                  </div>
                </form>
              )}
            </>
          ) : (
            <div>
              <div className="vault-meta-grid" style={{ borderTop: "none", paddingTop: 0 }}>
                <div className="aside-item">
                  <span className="eyebrow">SMART ACCOUNT (C-ADDRESS)</span>
                  <div className="aside-hash-row">
                    <a
                      href={`https://stellar.expert/explorer/testnet/contract/${vault.accountId}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="receipt-explorer-link mono"
                    >
                      <span>{truncateAddress(vault.accountId, 8, 8)}</span>
                      <ArrowUpRight size={14} strokeWidth={1.75} aria-hidden="true" />
                    </a>
                    <button
                      type="button"
                      className="aside-icon-btn"
                      onClick={handleCopyAccount}
                      aria-label={copiedAccount ? "Account ID copied" : "Copy account ID"}
                      title={copiedAccount ? "Copied" : "Copy smart account ID"}
                    >
                      {copiedAccount ? (
                        <Check size={15} strokeWidth={1.75} aria-hidden="true" />
                      ) : (
                        <Copy size={15} strokeWidth={1.75} aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>

                <div className="aside-item">
                  <span className="eyebrow">LIVE BUSD BALANCE</span>
                  <span className="aside-value-strong tabular-nums">
                    {busdBalance !== null ? `${formatBusd(busdBalance)} bUSD` : "Loading..."}
                  </span>
                </div>
              </div>

              <form onSubmit={handleDownloadBackup} className="vault-backup-row">
                <div className="form-field">
                  <label htmlFor="backup-passphrase" className="form-label">
                    Encrypt ML-DSA-65 backup (PBKDF2 + AES-256-GCM)
                  </label>
                  <input
                    id="backup-passphrase"
                    type="password"
                    value={backupPassphrase}
                    onChange={(e) => setBackupPassphrase(e.target.value)}
                    placeholder="Choose a passphrase (min 6 chars)"
                    className="form-input"
                    autoComplete="new-password"
                  />
                </div>
                <button type="submit" className="btn btn-secondary" disabled={encrypting}>
                  {encrypting ? (
                    <Loader2 size={15} strokeWidth={1.75} className="spin" aria-hidden="true" />
                  ) : (
                    <Download size={15} strokeWidth={1.75} aria-hidden="true" />
                  )}
                  <span>
                    {vault.keystoreDownloaded ? "Download Backup Again" : "Download Encrypted Backup"}
                  </span>
                </button>
              </form>

              <div className="vault-inline-row" style={{ marginTop: "16px" }}>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={minting}
                  onClick={handleTopUpBusd}
                >
                  {minting ? (
                    <Loader2 size={14} strokeWidth={1.75} className="spin" aria-hidden="true" />
                  ) : (
                    <Coins size={14} strokeWidth={1.75} aria-hidden="true" />
                  )}
                  <span>{minting ? "Minting..." : "Mint +100 bUSD"}</span>
                </button>

                {walletAddress ? (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={handleAddBusdToWallet}
                  >
                    <Wallet size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>Add bUSD to {truncateAddress(walletAddress, 4, 4)}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={walletConnecting}
                    onClick={handleConnectWallet}
                  >
                    <Wallet size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>{walletConnecting ? "Connecting..." : "Connect Varial / Freighter"}</span>
                  </button>
                )}

                {!confirmReset ? (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setConfirmReset(true)}
                  >
                    <RefreshCw size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>Switch Vault</span>
                  </button>
                ) : (
                  <span className="vault-inline-row">
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => {
                        setConfirmReset(false);
                        setStatusMsg(null);
                        setErrorMsg(null);
                        onVaultReset();
                      }}
                    >
                      Confirm Clear Session
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setConfirmReset(false)}
                    >
                      Cancel
                    </button>
                  </span>
                )}

                {vault.keystoreDownloaded && (
                  <span className="badge badge-success">
                    <Check size={12} strokeWidth={1.75} aria-hidden="true" />
                    Backup saved
                  </span>
                )}
              </div>
            </div>
          )}

          {walletStatus && (
            <div className="alert-inline alert-neutral" role="status">
              <Wallet size={16} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
              <span>{walletStatus}</span>
            </div>
          )}

          {statusMsg && (
            <div className="alert-inline alert-success" role="status">
              <Check size={16} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
              <span>{statusMsg}</span>
            </div>
          )}

          {errorMsg && (
            <div className="alert-inline alert-error" role="alert">
              <AlertCircle size={16} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
              <span>{errorMsg}</span>
            </div>
          )}

          <p className="vault-disclosure">
            Testnet demo keystore: ML-DSA-65 private keys remain strictly in browser memory and are
            never transmitted to any server. Download an encrypted backup before closing this tab.
            Do not use this demo keystore with Mainnet assets.
          </p>
        </div>
      </div>
    </section>
  );
}
