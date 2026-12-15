import {
  type Keypair,
  buildAuthorizationEntryPreimage,
  hash,
  xdr,
} from "@stellar/stellar-sdk";
import { ED25519_PUBLIC_KEY_BYTES, ED25519_SIGNATURE_BYTES } from "./constants.js";
import { type MlDsa65SigningKeys, signMlDsa65 } from "./ml-dsa.js";

function rebuildSignedEntry(
  entry: xdr.SorobanAuthorizationEntry,
  validUntilLedger: number,
  signatureScVal: xdr.ScVal,
): xdr.SorobanAuthorizationEntry {
  const credentials = entry.credentials;
  let signedCredentials: xdr.SorobanCredentials;

  switch (credentials.type) {
    case "sorobanCredentialsAddress": {
      const addr = credentials.address;
      signedCredentials = xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: addr.address,
          nonce: addr.nonce,
          signatureExpirationLedger: validUntilLedger,
          signature: signatureScVal,
        }),
      );
      break;
    }
    case "sorobanCredentialsAddressV2": {
      const addr = credentials.addressV2;
      signedCredentials = xdr.SorobanCredentials.sorobanCredentialsAddressV2(
        new xdr.SorobanAddressCredentials({
          address: addr.address,
          nonce: addr.nonce,
          signatureExpirationLedger: validUntilLedger,
          signature: signatureScVal,
        }),
      );
      break;
    }
    case "sorobanCredentialsAddressWithDelegates": {
      const withDelegates = credentials.addressWithDelegates;
      const addr = withDelegates.addressCredentials;
      signedCredentials = xdr.SorobanCredentials.sorobanCredentialsAddressWithDelegates(
        new xdr.SorobanAddressCredentialsWithDelegates({
          addressCredentials: new xdr.SorobanAddressCredentials({
            address: addr.address,
            nonce: addr.nonce,
            signatureExpirationLedger: validUntilLedger,
            signature: signatureScVal,
          }),
          delegates: withDelegates.delegates,
        }),
      );
      break;
    }
    default:
      throw new Error(
        `Cannot attach BellGuard smart-account signature to credential type "${credentials.type}".`,
      );
  }

  return new xdr.SorobanAuthorizationEntry({
    credentials: signedCredentials,
    rootInvocation: entry.rootInvocation,
  });
}

function computeAuthPayload32(
  entry: xdr.SorobanAuthorizationEntry,
  networkPassphrase: string,
  validUntilLedger: number,
): Uint8Array {
  if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
    throw new Error("Cannot sign sorobanCredentialsSourceAccount entry as a BellGuard smart account.");
  }
  const preimage = buildAuthorizationEntryPreimage(entry, validUntilLedger, networkPassphrase);
  return Uint8Array.from(hash(preimage.toXdr()));
}

/** Signs a Soroban authorization entry as `AuthSignature::Master(pk1952, sig3309)`. */
export function signAuthEntryAsMaster(
  entry: xdr.SorobanAuthorizationEntry,
  networkPassphrase: string,
  validUntilLedger: number,
  masterKeys: MlDsa65SigningKeys,
): xdr.SorobanAuthorizationEntry {
  const payload32 = computeAuthPayload32(entry, networkPassphrase, validUntilLedger);
  const sig = signMlDsa65(payload32, masterKeys.secretKey);
  const signatureScVal = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("Master"),
    xdr.ScVal.scvBytes(Uint8Array.from(masterKeys.publicKey)),
    xdr.ScVal.scvBytes(Uint8Array.from(sig)),
  ]);
  return rebuildSignedEntry(entry, validUntilLedger, signatureScVal);
}

/** Signs a Soroban authorization entry as `AuthSignature::Agent(pk32, sig64)`. */
export function signAuthEntryAsAgent(
  entry: xdr.SorobanAuthorizationEntry,
  networkPassphrase: string,
  validUntilLedger: number,
  agentKeypair: Keypair,
): xdr.SorobanAuthorizationEntry {
  const payload32 = computeAuthPayload32(entry, networkPassphrase, validUntilLedger);
  const publicKey = Uint8Array.from(agentKeypair.rawPublicKey());
  const signature = Uint8Array.from(agentKeypair.sign(payload32));

  if (publicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new Error(`Expected ${ED25519_PUBLIC_KEY_BYTES}-byte Ed25519 public key.`);
  }
  if (signature.length !== ED25519_SIGNATURE_BYTES) {
    throw new Error(`Expected ${ED25519_SIGNATURE_BYTES}-byte Ed25519 signature.`);
  }

  const signatureScVal = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("Agent"),
    xdr.ScVal.scvBytes(publicKey),
    xdr.ScVal.scvBytes(signature),
  ]);
  return rebuildSignedEntry(entry, validUntilLedger, signatureScVal);
}
