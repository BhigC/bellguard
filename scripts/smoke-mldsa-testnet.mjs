import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  Account,
  authorizeEntry,
  BASE_FEE,
  Contract,
  Keypair,
  nativeToScVal,
  Operation,
  rpc,
  scValToNative,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";

const ML_DSA_CONTEXT_STR = "bellguard:v1:ml-dsa-65";
const ML_DSA_CONTEXT = Buffer.from(ML_DSA_CONTEXT_STR, "utf8");
const WRONG_CONTEXT = Buffer.from("wrong-context", "utf8");

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");
const DEPLOYMENT_PATH = path.join(ROOT_DIR, "deployments", "testnet.json");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function pollTransaction(server, txHash, timeoutMs = 45_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await server.getTransaction(txHash);
    if (res.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return res;
    }
    if (res.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(
        `Transaction ${txHash} FAILED on Testnet (resultXdr=${res.resultXdr?.toXdr("base64") ?? "unknown"})`
      );
    }
    await sleep(1500);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for transaction ${txHash}`);
}

async function submitAndConfirm(server, tx, feePayer, label) {
  tx.sign(feePayer);
  let sendResp = await server.sendTransaction(tx);
  let attempts = 0;
  while (sendResp.status === "TRY_AGAIN_LATER" && attempts < 5) {
    attempts += 1;
    await sleep(2000);
    sendResp = await server.sendTransaction(tx);
  }
  if (sendResp.status !== "PENDING" && sendResp.status !== "SUCCESS") {
    const diag = (sendResp.diagnosticEvents ?? [])
      .map((e) => e.toXdr("base64"))
      .join(", ");
    throw new Error(
      `${label} sendTransaction returned status=${sendResp.status} hash=${sendResp.hash ?? ""} diag=[${diag}]`
    );
  }
  const confirmed = await pollTransaction(server, sendResp.hash);
  return { hash: sendResp.hash, confirmed };
}

async function queryPqStatus(server, callerPublicKey, accountId, networkPassphrase) {
  const caller = await server.getAccount(callerPublicKey);
  const contract = new Contract(accountId);
  const tx = new TransactionBuilder(
    new Account(caller.accountId(), caller.sequenceNumber()),
    { fee: BASE_FEE, networkPassphrase }
  )
    .addOperation(contract.call("get_pq_status"))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`get_pq_status simulation failed: ${sim.error}`);
  }
  if (!sim.result?.retval) {
    throw new Error("get_pq_status simulation returned no retval");
  }
  return scValToNative(sim.result.retval);
}

async function buildAndSimulateMasterAuth({
  server,
  feePayer,
  accountId,
  method,
  contextBytes,
  networkPassphrase,
  publicKey,
  secretKey,
}) {
  const caller = await server.getAccount(feePayer.publicKey());
  const contract = new Contract(accountId);
  const recordTx = new TransactionBuilder(
    new Account(caller.accountId(), caller.sequenceNumber()),
    { fee: BASE_FEE, networkPassphrase }
  )
    .addOperation(contract.call(method))
    .setTimeout(60)
    .build();

  const simRecord = await server.simulateTransaction(recordTx);
  if (rpc.Api.isSimulationError(simRecord)) {
    throw new Error(`Record simulation for ${method}() failed: ${simRecord.error}`);
  }

  const recordedAuth = simRecord.result?.auth ?? [];
  assert.equal(recordedAuth.length, 1, `Expected 1 auth entry for ${method}()`);

  const validUntilLedger = simRecord.latestLedger + 100;
  let signatureBytes = 0;

  const signedAuthEntry = await authorizeEntry(
    recordedAuth[0],
    (_preimage, payload32) => {
      assert.equal(payload32.length, 32, "Authorization payload hash must be 32 bytes");
      const sig = ml_dsa65.sign(payload32, secretKey, { context: contextBytes });
      assert.equal(sig.length, 3309, "ML-DSA-65 signature must be 3309 bytes");
      signatureBytes = sig.length;
      return {
        signatureScVal: xdr.ScVal.scvVec([
          xdr.ScVal.scvSymbol("Master"),
          xdr.ScVal.scvBytes(Buffer.from(publicKey)),
          xdr.ScVal.scvBytes(Buffer.from(sig)),
        ]),
      };
    },
    validUntilLedger,
    networkPassphrase,
    accountId
  );

  const invokeOp = recordTx.operations[0];
  const enforceTx = new TransactionBuilder(
    new Account(caller.accountId(), caller.sequenceNumber()),
    { fee: BASE_FEE, networkPassphrase }
  )
    .addOperation(
      Operation.invokeHostFunction({
        source: invokeOp.source,
        func: invokeOp.func,
        auth: [signedAuthEntry],
      })
    )
    .setTimeout(60)
    .build();

  const simEnforce = await server.simulateTransaction(enforceTx);
  return {
    enforceTx,
    simEnforce,
    signedAuthEntryBytes: signedAuthEntry.toXdr().length,
    rawCryptoBytes: publicKey.length + signatureBytes,
  };
}

function extractResources(simSuccess, txEnvelopeBytes) {
  const data = simSuccess.transactionData.build();
  const res = data.resources;
  return {
    cpuInstructions: Number(res.instructions),
    diskReadBytes: Number(res.diskReadBytes),
    writeBytes: Number(res.writeBytes),
    resourceFeeStroops: Number(data.resourceFee),
    minResourceFeeStroops: Number(simSuccess.minResourceFee),
    txEnvelopeBytes,
  };
}

async function test_mldsa65_context_mismatch_rejected_on_testnet() {
  assert.ok(fs.existsSync(DEPLOYMENT_PATH), `Missing ${DEPLOYMENT_PATH}`);
  const deployment = JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, "utf8"));
  const { factoryId, rpcUrl, networkPassphrase } = deployment;
  assert.ok(factoryId?.startsWith("C"), "Invalid factoryId in deployments/testnet.json");

  const server = new rpc.Server(rpcUrl);
  const latestLedger = await server.getLatestLedger();
  console.log(
    `==> Connected to Testnet RPC (${rpcUrl}), ledger=${latestLedger.sequence}, protocolVersion=${latestLedger.protocolVersion}`
  );

  const feePayer = Keypair.random();
  console.log(`==> Funding ephemeral Testnet fee-payer (${feePayer.publicKey()}) via Friendbot...`);
  await server.requestAirdrop(feePayer.publicKey());

  const { publicKey, secretKey } = ml_dsa65.keygen();
  assert.equal(publicKey.length, 1952, "ML-DSA-65 publicKey must be 1952 bytes");
  const masterPkHash = createHash("sha256").update(publicKey).digest();
  const masterPkHashHex = masterPkHash.toString("hex");
  const salt = randomBytes(32);
  console.log(`==> Generated FIPS 204 ML-DSA-65 keypair (pk=1952B, sha256=${masterPkHashHex})`);

  console.log(`==> Deploying isolated BellGuard account via factory ${factoryId}...`);
  const caller = await server.getAccount(feePayer.publicKey());
  const factory = new Contract(factoryId);
  const rawDeployTx = new TransactionBuilder(caller, {
    fee: BASE_FEE,
    networkPassphrase,
  })
    .addOperation(
      factory.call(
        "deploy_account",
        nativeToScVal(salt, { type: "bytes" }),
        nativeToScVal(masterPkHash, { type: "bytes" })
      )
    )
    .setTimeout(60)
    .build();

  const preparedDeploy = await server.prepareTransaction(rawDeployTx);
  const deployResult = await submitAndConfirm(server, preparedDeploy, feePayer, "deploy_account");
  assert.ok(deployResult.confirmed.returnValue, "deploy_account did not return account address");
  const smokeAccountId = scValToNative(deployResult.confirmed.returnValue);
  assert.equal(typeof smokeAccountId, "string");
  assert.ok(smokeAccountId.startsWith("C"), `Expected C-address, got ${smokeAccountId}`);
  console.log(`    Deployed smokeAccountId: ${smokeAccountId} (tx: ${deployResult.hash})`);

  const initialStatus = await queryPqStatus(
    server,
    feePayer.publicKey(),
    smokeAccountId,
    networkPassphrase
  );
  assert.equal(initialStatus.scheme, "ML_DSA_65");
  assert.equal(initialStatus.classical_admin, false);
  assert.equal(initialStatus.frozen, false);
  assert.equal(initialStatus.active_agent_count, 0);
  assert.equal(BigInt(initialStatus.max_classical_exposure), 0n);
  assert.ok(Buffer.from(initialStatus.master_pk_hash).equals(masterPkHash));

  console.log("==> Gate 1: Testing freeze() signed with WRONG FIPS 204 context (\"wrong-context\")...");
  const wrongAttempt = await buildAndSimulateMasterAuth({
    server,
    feePayer,
    accountId: smokeAccountId,
    method: "freeze",
    contextBytes: WRONG_CONTEXT,
    networkPassphrase,
    publicKey,
    secretKey,
  });

  assert.ok(
    rpc.Api.isSimulationError(wrongAttempt.simEnforce),
    "Expected wrong-context ML-DSA-65 freeze() simulation to trap cleanly, but it succeeded!"
  );
  const contextMismatchError = wrongAttempt.simEnforce.error;
  assert.ok(
    typeof contextMismatchError === "string" && contextMismatchError.length > 0,
    "Expected non-empty Soroban host trap message for wrong context"
  );
  console.log(`    [PASS] Wrong-context ML-DSA-65 auth trapped cleanly: ${contextMismatchError}`);

  const statusAfterWrong = await queryPqStatus(
    server,
    feePayer.publicKey(),
    smokeAccountId,
    networkPassphrase
  );
  assert.equal(statusAfterWrong.frozen, false, "Account must remain unfrozen after rejected auth");

  console.log(
    `==> Gate 2: Submitting freeze() signed with valid ML-DSA-65 (${wrongAttempt.rawCryptoBytes}B key+sig, context="${ML_DSA_CONTEXT_STR}")...`
  );
  const freezeAttempt = await buildAndSimulateMasterAuth({
    server,
    feePayer,
    accountId: smokeAccountId,
    method: "freeze",
    contextBytes: ML_DSA_CONTEXT,
    networkPassphrase,
    publicKey,
    secretKey,
  });
  assert.ok(
    rpc.Api.isSimulationSuccess(freezeAttempt.simEnforce),
    `Valid freeze() enforce simulation failed: ${freezeAttempt.simEnforce.error ?? "unknown"}`
  );
  const preparedFreeze = rpc
    .assembleTransaction(freezeAttempt.enforceTx, freezeAttempt.simEnforce)
    .build();
  const freezeEnvelopeBytes = preparedFreeze.toEnvelope().toXdr().length;
  const freezeResources = extractResources(freezeAttempt.simEnforce, freezeEnvelopeBytes);
  const freezeRes = await submitAndConfirm(server, preparedFreeze, feePayer, "freeze");
  console.log(
    `    [PASS] freeze() SUCCESS on Testnet: tx=${freezeRes.hash}, ledger=${freezeRes.confirmed.ledger}, cpu=${freezeResources.cpuInstructions}, txBytes=${freezeEnvelopeBytes}`
  );

  const frozenStatus = await queryPqStatus(
    server,
    feePayer.publicKey(),
    smokeAccountId,
    networkPassphrase
  );
  assert.equal(frozenStatus.frozen, true, "Expected get_pq_status().frozen === true after freeze()");

  console.log(
    `==> Gate 3: Submitting unfreeze() signed with valid ML-DSA-65 (context="${ML_DSA_CONTEXT_STR}")...`
  );
  const unfreezeAttempt = await buildAndSimulateMasterAuth({
    server,
    feePayer,
    accountId: smokeAccountId,
    method: "unfreeze",
    contextBytes: ML_DSA_CONTEXT,
    networkPassphrase,
    publicKey,
    secretKey,
  });
  assert.ok(
    rpc.Api.isSimulationSuccess(unfreezeAttempt.simEnforce),
    `Valid unfreeze() enforce simulation failed: ${unfreezeAttempt.simEnforce.error ?? "unknown"}`
  );
  const preparedUnfreeze = rpc
    .assembleTransaction(unfreezeAttempt.enforceTx, unfreezeAttempt.simEnforce)
    .build();
  const unfreezeEnvelopeBytes = preparedUnfreeze.toEnvelope().toXdr().length;
  const unfreezeResources = extractResources(unfreezeAttempt.simEnforce, unfreezeEnvelopeBytes);
  const unfreezeRes = await submitAndConfirm(server, preparedUnfreeze, feePayer, "unfreeze");
  console.log(
    `    [PASS] unfreeze() SUCCESS on Testnet: tx=${unfreezeRes.hash}, ledger=${unfreezeRes.confirmed.ledger}, cpu=${unfreezeResources.cpuInstructions}, txBytes=${unfreezeEnvelopeBytes}`
  );

  const finalStatus = await queryPqStatus(
    server,
    feePayer.publicKey(),
    smokeAccountId,
    networkPassphrase
  );
  assert.equal(finalStatus.frozen, false, "Expected get_pq_status().frozen === false after unfreeze()");
  assert.equal(finalStatus.scheme, "ML_DSA_65");
  assert.equal(finalStatus.classical_admin, false);

  const updatedDeployment = {
    ...deployment,
    protocolVersion: latestLedger.protocolVersion ?? deployment.protocolVersion ?? 30,
    smokeAccountId,
    freezeTxHash: freezeRes.hash,
    unfreezeTxHash: unfreezeRes.hash,
    smoke: {
      verifiedAt: new Date().toISOString(),
      smokeAccountId,
      deployTxHash: deployResult.hash,
      masterPkHashHex,
      mlDsaContext: ML_DSA_CONTEXT_STR,
      publicKeyBytes: 1952,
      signatureBytes: 3309,
      rawCryptoBytes: freezeAttempt.rawCryptoBytes,
      signedAuthEntryBytes: freezeAttempt.signedAuthEntryBytes,
      contextMismatchRejected: true,
      contextMismatchError,
      freezeTxHash: freezeRes.hash,
      freezeLedger: freezeRes.confirmed.ledger,
      freezeResources,
      unfreezeTxHash: unfreezeRes.hash,
      unfreezeLedger: unfreezeRes.confirmed.ledger,
      unfreezeResources,
      finalPqStatus: {
        scheme: finalStatus.scheme,
        masterPkHashHex: Buffer.from(finalStatus.master_pk_hash).toString("hex"),
        classicalAdmin: finalStatus.classical_admin,
        frozen: finalStatus.frozen,
        activeAgentCount: finalStatus.active_agent_count,
        maxClassicalExposure: finalStatus.max_classical_exposure.toString(),
      },
    },
  };

  fs.writeFileSync(DEPLOYMENT_PATH, `${JSON.stringify(updatedDeployment, null, 2)}\n`, "utf8");
  console.log(`==> Updated ${DEPLOYMENT_PATH} with live Testnet verification proof.`);
}

test_mldsa65_context_mismatch_rejected_on_testnet().catch((err) => {
  console.error("Smoke test failed:", err);
  process.exit(1);
});
