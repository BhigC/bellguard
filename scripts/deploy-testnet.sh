#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

NETWORK="${STELLAR_NETWORK:-testnet}"
RPC_URL="${STELLAR_RPC_URL:-https://soroban-testnet.stellar.org}"
NETWORK_PASSPHRASE="${STELLAR_NETWORK_PASSPHRASE:-Test SDF Network ; September 2015}"
DEPLOYER_ALIAS="${BELLGUARD_DEPLOYER_ALIAS:-bellguard-deployer}"

if ! command -v stellar >/dev/null 2>&1; then
  echo "error: stellar CLI not found in PATH" >&2
  exit 1
fi

if ! command -v node >/dev/null 2>&1; then
  echo "error: node not found in PATH" >&2
  exit 1
fi

echo "==> Checking Testnet deployer identity ($DEPLOYER_ALIAS)..."
if ! stellar keys address "$DEPLOYER_ALIAS" >/dev/null 2>&1; then
  echo "==> Generating and funding Testnet identity ($DEPLOYER_ALIAS)..."
  stellar keys generate "$DEPLOYER_ALIAS" --network "$NETWORK" --fund >/dev/null
else
  echo "==> Identity exists; ensuring Friendbot funding..."
  stellar keys fund "$DEPLOYER_ALIAS" --network "$NETWORK" >/dev/null 2>&1 || true
fi

DEPLOYER_ADDRESS="$(stellar keys address "$DEPLOYER_ALIAS" | tr -d '[:space:]')"
if [[ ! "$DEPLOYER_ADDRESS" =~ ^G[A-Z2-7]{55}$ ]]; then
  echo "error: invalid deployer public address: $DEPLOYER_ADDRESS" >&2
  exit 1
fi
echo "    Deployer public address: $DEPLOYER_ADDRESS"

echo "==> Building optimized Soroban contracts..."
stellar contract build

ACCOUNT_WASM="target/wasm32v1-none/release/bellguard_account.wasm"
FACTORY_WASM="target/wasm32v1-none/release/bellguard_factory.wasm"
BUSD_WASM="target/wasm32v1-none/release/bellguard_usd.wasm"

for wasm_path in "$ACCOUNT_WASM" "$FACTORY_WASM" "$BUSD_WASM"; do
  if [[ ! -f "$wasm_path" ]]; then
    echo "error: missing built WASM at $wasm_path" >&2
    exit 1
  fi
done

echo "==> Uploading bellguard_account.wasm to $NETWORK..."
ACCOUNT_WASM_HASH="$(
  stellar contract upload \
    --wasm "$ACCOUNT_WASM" \
    --source-account "$DEPLOYER_ALIAS" \
    --network "$NETWORK" \
    --optimize=false | tail -n 1 | tr -d '[:space:]'
)"
if [[ ! "$ACCOUNT_WASM_HASH" =~ ^[0-9a-f]{64}$ ]]; then
  echo "error: unexpected accountWasmHash: $ACCOUNT_WASM_HASH" >&2
  exit 1
fi
echo "    accountWasmHash: $ACCOUNT_WASM_HASH"

echo "==> Deploying bellguard_factory.wasm..."
FACTORY_ID="$(
  stellar contract deploy \
    --wasm "$FACTORY_WASM" \
    --source-account "$DEPLOYER_ALIAS" \
    --network "$NETWORK" \
    --optimize=false \
    -- \
    --account_wasm_hash "$ACCOUNT_WASM_HASH" | tail -n 1 | tr -d '[:space:]'
)"
if [[ ! "$FACTORY_ID" =~ ^C[A-Z2-7]{55}$ ]]; then
  echo "error: unexpected factoryId: $FACTORY_ID" >&2
  exit 1
fi
echo "    factoryId: $FACTORY_ID"

echo "==> Deploying bellguard_usd.wasm (BellGuard USD / bUSD, 7 decimals)..."
BUSD_ID="$(
  stellar contract deploy \
    --wasm "$BUSD_WASM" \
    --source-account "$DEPLOYER_ALIAS" \
    --network "$NETWORK" \
    --optimize=false \
    -- \
    --name "BellGuard USD" \
    --symbol "bUSD" \
    --decimals 7 | tail -n 1 | tr -d '[:space:]'
)"
if [[ ! "$BUSD_ID" =~ ^C[A-Z2-7]{55}$ ]]; then
  echo "error: unexpected busdId: $BUSD_ID" >&2
  exit 1
fi
echo "    busdId: $BUSD_ID"

mkdir -p "$ROOT_DIR/deployments"
DEPLOYMENT_FILE="$ROOT_DIR/deployments/testnet.json"

DEPLOYED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
NETWORK_NAME="$NETWORK" \
RPC_URL_VAL="$RPC_URL" \
PASSPHRASE_VAL="$NETWORK_PASSPHRASE" \
DEPLOYER_VAL="$DEPLOYER_ADDRESS" \
WASM_HASH_VAL="$ACCOUNT_WASM_HASH" \
FACTORY_VAL="$FACTORY_ID" \
BUSD_VAL="$BUSD_ID" \
DEPLOYMENT_PATH="$DEPLOYMENT_FILE" \
node -e '
const fs = require("node:fs");
const outPath = process.env.DEPLOYMENT_PATH;
let existing = {};
if (fs.existsSync(outPath)) {
  try {
    existing = JSON.parse(fs.readFileSync(outPath, "utf8"));
  } catch {
    existing = {};
  }
}
const data = {
  ...existing,
  network: process.env.NETWORK_NAME,
  rpcUrl: process.env.RPC_URL_VAL,
  networkPassphrase: process.env.PASSPHRASE_VAL,
  protocolVersion: 30,
  deployedAt: process.env.DEPLOYED_AT,
  deployerAddress: process.env.DEPLOYER_VAL,
  accountWasmHash: process.env.WASM_HASH_VAL,
  factoryId: process.env.FACTORY_VAL,
  busdId: process.env.BUSD_VAL,
  busdMetadata: {
    name: "BellGuard USD",
    symbol: "bUSD",
    decimals: 7,
  },
};
fs.writeFileSync(outPath, JSON.stringify(data, null, 2) + "\n", "utf8");
'

echo "==> Wrote $DEPLOYMENT_FILE"
cat "$DEPLOYMENT_FILE"
