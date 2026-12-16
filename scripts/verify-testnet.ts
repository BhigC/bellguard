import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Account,
  BASE_FEE,
  Contract,
  Keypair,
  Operation,
  TransactionBuilder,
  inspectAuthEntry,
  nativeToScVal,
  rpc,
} from "@stellar/stellar-sdk";
import {
  BUSD_DECIMALS,
  BellGuardClient,
  BellGuardRpcError,
  ML_DSA_CONTEXT_STR,
  ML_DSA_PUBLIC_KEY_BYTES,
  ML_DSA_SIGNATURE_BYTES,
  TESTNET_DEPLOYMENTS,
  agentPolicyToScVal,
  bytesToHex,
  decodeContractError,
  decodeSimulationError,
  fromBaseUnits,
  generateMlDsa65Keypair,
  signAuthEntryAsAgent,
  toBaseUnits,
} from "../packages/sdk/src/index.ts";

interface TestnetDeploymentConfig {
  rpcUrl: string;
  networkPassphrase: string;
  factoryId: string;
  busdId: string;
}

interface VerificationRow {
  step: string;
  expected: string;
  actual: string;
  proof: string;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");
const DEPLOYMENT_PATH = path.join(ROOT_DIR, "deployments", "testnet.json");

function explorerTxUrl(txHash: string): string {
  return `https://stellar.expert/explorer/testnet/tx/${txHash}`;
}

function explorerContractUrl(contractId: string): string {
  return `https://stellar.expert/explorer/testnet/contract/${contractId}`;
}

function sanitizeSecretText(message: string): string {
  return message.replace(/\bS[A-Z2-7]{55}\b/g, "[REDACTED_SECRET]");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function loadDeploymentConfig(): TestnetDeploymentConfig {
  if (fs.existsSync(DEPLOYMENT_PATH)) {
    const raw = JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, "utf8")) as Partial<TestnetDeploymentConfig>;
    if (raw.factoryId && raw.busdId && raw.rpcUrl && raw.networkPassphrase) {
      return {
        rpcUrl: raw.rpcUrl,
        networkPassphrase: raw.networkPassphrase,
        factoryId: raw.factoryId,
        busdId: raw.busdId,
      };
    }
  }
  return {
    rpcUrl: TESTNET_DEPLOYMENTS.rpcUrl,
    networkPassphrase: TESTNET_DEPLOYMENTS.networkPassphrase,
    factoryId: TESTNET_DEPLOYMENTS.factoryId,
    busdId: TESTNET_DEPLOYMENTS.busdId,
  };
}

async function fundEphemeralFeePayer(server: rpc.Server, address: string): Promise<void> {
  try {
    await server.requestAirdrop(address);
  } catch {
    const res = await fetch(`https://friendbot.stellar.org/?addr=${encodeURIComponent(address)}`);
    if (!res.ok) {
      throw new Error(`Friendbot funding failed for ${address} (HTTP ${res.status}).`);
    }
  }

  for (let attempt = 0; attempt < 8; attempt += 1) {
    try {
      await server.getAccount(address);
      return;
    } catch {
      await sleep(1_200);
    }
  }
  throw new Error(`Funded fee-payer ${address} did not appear on Soroban RPC in time.`);
}

async function expectContractRejection(
  label: string,
  expectedCode: number,
  expectedName: string,
  action: () => Promise<unknown>,
): Promise<{ code: number; name: string; summary: string }> {
  try {
    await action();
  } catch (err) {
    const decoded =
      err instanceof BellGuardRpcError
        ? err.decoded
        : decodeContractError(err instanceof Error ? err.message : String(err));

    assert.equal(
      decoded.code,
      expectedCode,
      `${label}: expected Error(Contract, #${expectedCode}) (${expectedName}), got code=${decoded.code} name=${decoded.name} (${sanitizeSecretText(decoded.summary)})`,
    );
    assert.equal(
      decoded.name,
      expectedName,
      `${label}: expected error name ${expectedName}, got ${decoded.name}`,
    );

    return {
      code: decoded.code,
      name: decoded.name,
      summary: decoded.summary,
    };
  }

  assert.fail(`${label}: expected Error(Contract, #${expectedCode}) (${expectedName}), but transaction succeeded.`);
}

async function attemptAgentAddAgentEscalation(opts: {
  client: BellGuardClient;
  accountId: string;
  agentKeypair: Keypair;
  feePayerPublicKey: string;
  busdId: string;
}): Promise<void> {
  const caller = await opts.client.server.getAccount(opts.feePayerPublicKey);
  const rogueAgent = Keypair.random();
  const contract = new Contract(opts.accountId);
  const nowSecs = Math.floor(Date.now() / 1000);

  const recordTx = new TransactionBuilder(
    new Account(caller.accountId(), caller.sequenceNumber()),
    { fee: BASE_FEE, networkPassphrase: opts.client.networkPassphrase },
  )
    .addOperation(
      contract.call(
        "add_agent",
        nativeToScVal(Uint8Array.from(rogueAgent.rawPublicKey()), { type: "bytes" }),
        agentPolicyToScVal({
          maxPerTx: BigInt(toBaseUnits("1000", BUSD_DECIMALS)),
          windowLimit: BigInt(toBaseUnits("5000", BUSD_DECIMALS)),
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

  const signedAuth = recordedAuth.map((entry) => {
    if (inspectAuthEntry(entry).address === opts.accountId) {
      signedCount += 1;
      return signAuthEntryAsAgent(
        entry,
        opts.client.networkPassphrase,
        validUntilLedger,
        opts.agentKeypair,
      );
    }
    return entry;
  });

  assert.ok(signedCount > 0, "Expected at least one auth entry for BellGuard account.");

  const invokeOp = recordTx.operations[0];
  assert.ok(invokeOp && invokeOp.type === "invokeHostFunction", "Expected invokeHostFunction op.");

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

  throw new Error("SECURITY FAILURE: Agent Ed25519 key passed auth enforcement for add_agent().");
}

async function main(): Promise<void> {
  const config = loadDeploymentConfig();
  const rows: VerificationRow[] = [];

  console.log("=== BellGuard Protocol 30 Live Testnet Verification ===");
  console.log(`RPC URL:     ${config.rpcUrl}`);
  console.log(`Factory ID:  ${config.factoryId}`);
  console.log(`bUSD ID:     ${config.busdId}`);
  console.log(`PQ Context:  ${ML_DSA_CONTEXT_STR} (pk=${ML_DSA_PUBLIC_KEY_BYTES}B, sig=${ML_DSA_SIGNATURE_BYTES}B)`);

  // 1. Fresh cryptographic identities (secrets remain strictly in memory and are never logged).
  const masterKeys = generateMlDsa65Keypair();
  const masterPkHashHex = bytesToHex(masterKeys.pkHash);
  const agentKeypair = Keypair.random();
  const feePayer = Keypair.random();
  const merchantAddress = Keypair.random().publicKey();
  const unauthorizedAddress = Keypair.random().publicKey();

  const client = new BellGuardClient({
    factoryId: config.factoryId,
    busdId: config.busdId,
    rpcUrl: config.rpcUrl,
    networkPassphrase: config.networkPassphrase,
  });

  console.log("\n[1/7] Funding ephemeral Testnet fee-payer via Friendbot...");
  await fundEphemeralFeePayer(client.server, feePayer.publicKey());
  console.log(`      Fee-payer funded: ${feePayer.publicKey()}`);

  // 2. Deploy isolated BellGuard account via live bellguard-factory.
  console.log("\n[2/7] Deploying isolated BellGuard smart account via bellguard-factory...");
  const { accountId, txHash: deployTxHash } = await client.deployAccount({
    masterPkHash: masterKeys.pkHash,
    feePayerSecret: feePayer.secret(),
  });
  console.log(`      Account ID: ${accountId}`);
  console.log(`      Deploy TX:  ${explorerTxUrl(deployTxHash)}`);
  rows.push({
    step: "Deploy BellGuard Account",
    expected: "Atomic factory deploy with 32-byte ML-DSA-65 hash commitment",
    actual: `PASS (${accountId})`,
    proof: `[${deployTxHash.slice(0, 12)}...](${explorerTxUrl(deployTxHash)})`,
  });

  // 3. Mint 100 bUSD via live bellguard-usd.
  console.log("\n[3/7] Minting 100.00 bUSD to BellGuard account...");
  const mintAmount = BigInt(toBaseUnits("100", BUSD_DECIMALS));
  const { txHash: mintTxHash } = await client.mintBusd({
    to: accountId,
    amount: mintAmount,
    feePayerSecret: feePayer.secret(),
  });
  const initialBalance = await client.getBusdBalance(accountId, feePayer.publicKey());
  assert.equal(initialBalance, mintAmount, `Expected 100 bUSD balance, got ${initialBalance}`);
  console.log(`      Balance:    ${fromBaseUnits(initialBalance.toString(), BUSD_DECIMALS)} bUSD`);
  console.log(`      Mint TX:    ${explorerTxUrl(mintTxHash)}`);
  rows.push({
    step: "Mint 100 bUSD",
    expected: "100.00 bUSD funded to BellGuard account",
    actual: `PASS (${fromBaseUnits(initialBalance.toString(), BUSD_DECIMALS)} bUSD)`,
    proof: `[${mintTxHash.slice(0, 12)}...](${explorerTxUrl(mintTxHash)})`,
  });

  // 4. Register delegated Ed25519 agent policy via ML-DSA-65 Master signature.
  console.log("\n[4/7] Authorizing Ed25519 agent policy with FIPS 204 ML-DSA-65 Master signature...");
  const maxPerTx = BigInt(toBaseUnits("5", BUSD_DECIMALS));
  const windowLimit = BigInt(toBaseUnits("10", BUSD_DECIMALS));
  const expiresAt = Math.floor(Date.now() / 1000) + 86_400 * 7;

  const { txHash: addAgentTxHash } = await client.addAgent({
    agentPublicKey: agentKeypair.publicKey(),
    policy: {
      maxPerTx,
      windowLimit,
      windowSecs: 86_400,
      expiresAt,
      allowedTokens: [config.busdId],
      allowedRecipients: [merchantAddress],
    },
    masterKeys,
    feePayerSecret: feePayer.secret(),
  });

  const activeStatus = await client.getPqStatus(accountId, feePayer.publicKey());
  assert.equal(activeStatus.scheme, "ML_DSA_65");
  assert.equal(activeStatus.classicalAdmin, false);
  assert.equal(activeStatus.frozen, false);
  assert.equal(activeStatus.activeAgentCount, 1);
  assert.equal(activeStatus.maxClassicalExposure, windowLimit);
  assert.equal(activeStatus.masterPkHashHex, masterPkHashHex);
  console.log(`      Agent Key:  ${agentKeypair.publicKey()}`);
  console.log(`      Merchant:   ${merchantAddress}`);
  console.log(`      Policy:     max_per_tx=5 bUSD, window_limit=10 bUSD / 24h`);
  console.log(`      Add TX:     ${explorerTxUrl(addAgentTxHash)}`);
  rows.push({
    step: "ML-DSA-65 add_agent",
    expected: "On-chain Protocol 30 ml_dsa_65_verify succeeds (5 bUSD/tx, 10 bUSD/24h)",
    actual: "PASS (active_agent_count=1)",
    proof: `[${addAgentTxHash.slice(0, 12)}...](${explorerTxUrl(addAgentTxHash)})`,
  });

  // 5. Scenario 1: Legit 0.50 bUSD transfer to allowlisted merchant.
  console.log("\n[5/7] Scenario 1: Legit 0.50 bUSD transfer to allowlisted merchant...");
  const legitAmount = BigInt(toBaseUnits("0.50", BUSD_DECIMALS));
  const { txHash: legitTxHash } = await client.agentTransfer({
    to: merchantAddress,
    amount: legitAmount,
    agentKeypair,
    feePayerSecret: feePayer.secret(),
  });
  const merchantBalance = await client.getBusdBalance(merchantAddress, feePayer.publicKey());
  const remainingBalance = await client.getBusdBalance(accountId, feePayer.publicKey());
  assert.equal(merchantBalance, legitAmount, "Merchant should receive exactly 0.50 bUSD.");
  assert.equal(remainingBalance, mintAmount - legitAmount, "Account balance should be 99.50 bUSD.");
  console.log(`      PASS: 0.50 bUSD settled on Testnet`);
  console.log(`      TX URL: ${explorerTxUrl(legitTxHash)}`);
  rows.push({
    step: "Scenario 1: Legit 0.50 bUSD Transfer",
    expected: "SUCCESS (merchant receives 0.50 bUSD)",
    actual: `PASS (merchant=${fromBaseUnits(merchantBalance.toString(), BUSD_DECIMALS)} bUSD)`,
    proof: `[${legitTxHash.slice(0, 12)}...](${explorerTxUrl(legitTxHash)})`,
  });

  // 6. Scenario 2 & Scenario 3: On-chain policy rejections (#11, #10, #8).
  console.log("\n[6/7] Scenarios 2 & 3: Verifying on-chain __check_auth policy rejections...");

  const overspend = await expectContractRejection(
    "Scenario 2 (Overspend 50 bUSD)",
    11,
    "PerTxLimitExceeded",
    () =>
      client.agentTransfer({
        to: merchantAddress,
        amount: BigInt(toBaseUnits("50", BUSD_DECIMALS)),
        agentKeypair,
        feePayerSecret: feePayer.secret(),
      }),
  );
  console.log(`      Scenario 2 PASS: 50 bUSD rejected -> Error(Contract, #${overspend.code}) ${overspend.name}`);
  rows.push({
    step: "Scenario 2: Overspend 50 bUSD (> 5 bUSD cap)",
    expected: "Error(Contract, #11) PerTxLimitExceeded",
    actual: `PASS (Error(Contract, #${overspend.code}) ${overspend.name})`,
    proof: "Rejected in __check_auth",
  });

  const unauthorized = await expectContractRejection(
    "Scenario 3a (Unauthorized recipient)",
    10,
    "RecipientNotAllowed",
    () =>
      client.agentTransfer({
        to: unauthorizedAddress,
        amount: legitAmount,
        agentKeypair,
        feePayerSecret: feePayer.secret(),
      }),
  );
  console.log(`      Scenario 3a PASS: Unauthorized recipient rejected -> Error(Contract, #${unauthorized.code}) ${unauthorized.name}`);
  rows.push({
    step: "Scenario 3a: Unauthorized Recipient Transfer",
    expected: "Error(Contract, #10) RecipientNotAllowed",
    actual: `PASS (Error(Contract, #${unauthorized.code}) ${unauthorized.name})`,
    proof: "Rejected in __check_auth",
  });

  const escalation = await expectContractRejection(
    "Scenario 3b (Agent add_agent self-escalation)",
    8,
    "MethodNotAllowed",
    () =>
      attemptAgentAddAgentEscalation({
        client,
        accountId,
        agentKeypair,
        feePayerPublicKey: feePayer.publicKey(),
        busdId: config.busdId,
      }),
  );
  console.log(`      Scenario 3b PASS: Agent add_agent rejected -> Error(Contract, #${escalation.code}) ${escalation.name}`);
  rows.push({
    step: "Scenario 3b: Agent Self-Escalation (add_agent)",
    expected: "Error(Contract, #8) MethodNotAllowed",
    actual: `PASS (Error(Contract, #${escalation.code}) ${escalation.name})`,
    proof: "Rejected in __check_auth",
  });

  // 7. Scenario 4: ML-DSA-65 revoke_agent + replay block (#6) + final get_pq_status() check.
  console.log("\n[7/7] Scenario 4: ML-DSA-65 revoke_agent kill switch + replay block + PQ status...");
  const { txHash: revokeTxHash } = await client.revokeAgent({
    agentPublicKey: agentKeypair.publicKey(),
    masterKeys,
    feePayerSecret: feePayer.secret(),
  });
  console.log(`      Revoke TX: ${explorerTxUrl(revokeTxHash)}`);
  rows.push({
    step: "Scenario 4a: ML-DSA-65 revoke_agent",
    expected: "SUCCESS (Protocol 30 ML-DSA-65 signature revokes Ed25519 agent)",
    actual: "PASS (agent revoked)",
    proof: `[${revokeTxHash.slice(0, 12)}...](${explorerTxUrl(revokeTxHash)})`,
  });

  const revokedReplay = await expectContractRejection(
    "Scenario 4b (Revoked agent replay)",
    6,
    "AgentRevoked",
    () =>
      client.agentTransfer({
        to: merchantAddress,
        amount: legitAmount,
        agentKeypair,
        feePayerSecret: feePayer.secret(),
      }),
  );
  console.log(`      Scenario 4b PASS: Replayed 0.50 bUSD rejected -> Error(Contract, #${revokedReplay.code}) ${revokedReplay.name}`);
  rows.push({
    step: "Scenario 4b: Replay 0.50 bUSD After Revoke",
    expected: "Error(Contract, #6) AgentRevoked",
    actual: `PASS (Error(Contract, #${revokedReplay.code}) ${revokedReplay.name})`,
    proof: "Rejected in __check_auth",
  });

  const finalStatus = await client.getPqStatus(accountId, feePayer.publicKey());
  assert.equal(finalStatus.scheme, "ML_DSA_65", `Expected scheme=ML_DSA_65, got ${finalStatus.scheme}`);
  assert.equal(finalStatus.classicalAdmin, false, "Expected classical_admin=false");
  assert.equal(finalStatus.frozen, false, "Expected frozen=false");
  assert.equal(finalStatus.activeAgentCount, 0, "Expected active_agent_count=0 after revocation");
  assert.equal(finalStatus.maxClassicalExposure, 0n, "Expected max_classical_exposure=0 after revocation");
  assert.equal(finalStatus.masterPkHashHex, masterPkHashHex, "Master key commitment mismatch");

  rows.push({
    step: "Post-Quantum Status Check (get_pq_status)",
    expected: "scheme=ML_DSA_65, classical_admin=false, frozen=false, active_agent_count=0",
    actual: `PASS (scheme=${finalStatus.scheme}, classical_admin=${finalStatus.classicalAdmin}, frozen=${finalStatus.frozen}, active_agent_count=${finalStatus.activeAgentCount})`,
    proof: `[Account](${explorerContractUrl(accountId)})`,
  });

  // Summary output in clean Markdown.
  console.log("\n### Live Stellar Protocol 30 Testnet Verification Summary\n");
  console.log("| Artifact | Value | Explorer |");
  console.log("| --- | --- | --- |");
  console.log(`| \`bellguard-factory\` | \`${config.factoryId}\` | [Stellar Expert](${explorerContractUrl(config.factoryId)}) |`);
  console.log(`| \`bellguard-usd\` (\`bUSD\`) | \`${config.busdId}\` | [Stellar Expert](${explorerContractUrl(config.busdId)}) |`);
  console.log(`| Verified \`bellguard-account\` | \`${accountId}\` | [Stellar Expert](${explorerContractUrl(accountId)}) |`);
  console.log(`| Master \`sha256(ml_dsa_pk)\` | \`${masterPkHashHex}\` | FIPS 204 ML-DSA-65 |`);
  console.log(`| Deploy Account TX | \`${deployTxHash}\` | [Stellar Expert](${explorerTxUrl(deployTxHash)}) |`);
  console.log(`| Mint 100 bUSD TX | \`${mintTxHash}\` | [Stellar Expert](${explorerTxUrl(mintTxHash)}) |`);
  console.log(`| ML-DSA-65 \`add_agent\` TX | \`${addAgentTxHash}\` | [Stellar Expert](${explorerTxUrl(addAgentTxHash)}) |`);
  console.log(`| Scenario 1 Legit 0.50 bUSD TX | \`${legitTxHash}\` | [Stellar Expert](${explorerTxUrl(legitTxHash)}) |`);
  console.log(`| Scenario 4 ML-DSA-65 \`revoke_agent\` TX | \`${revokeTxHash}\` | [Stellar Expert](${explorerTxUrl(revokeTxHash)}) |`);

  console.log("\n| Step / Scenario | Expected | Result | Proof |");
  console.log("| --- | --- | --- | --- |");
  for (const row of rows) {
    console.log(`| ${row.step} | ${row.expected} | ${row.actual} | ${row.proof} |`);
  }

  console.log("\nALL 4 LIVE TESTNET SCENARIOS AND PQ INTROSPECTION CHECKS PASSED.");
}

main().catch((err) => {
  const message = err instanceof Error ? err.stack ?? err.message : String(err);
  console.error(`\nVERIFICATION FAILED:\n${sanitizeSecretText(message)}`);
  process.exit(1);
});
