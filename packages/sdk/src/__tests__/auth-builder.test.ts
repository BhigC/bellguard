import {
  Address,
  Keypair,
  Networks,
  StrKey,
  buildAuthorizationEntryPreimage,
  hash,
  xdr,
} from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import {
  POLICY_PRESETS,
  TESTNET_BUSD_ID,
  agentPolicyToScVal,
  buildPolicyFromPreset,
  generateMlDsa65Keypair,
  signAuthEntryAsAgent,
  signAuthEntryAsMaster,
  verifyMlDsa65,
} from "../index.js";

function makeUnsignedEntry(accountId: string, useV2: boolean): xdr.SorobanAuthorizationEntry {
  const invocation = new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new xdr.InvokeContractArgs({
        contractAddress: new Address(accountId).toScAddress(),
        functionName: "freeze",
        args: [],
      }),
    ),
    subInvocations: [],
  });
  const addrCreds = new xdr.SorobanAddressCredentials({
    address: new Address(accountId).toScAddress(),
    nonce: 42n,
    signatureExpirationLedger: 0,
    signature: xdr.ScVal.scvVoid(),
  });
  return new xdr.SorobanAuthorizationEntry({
    credentials: useV2
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(addrCreds)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(addrCreds),
    rootInvocation: invocation,
  });
}

describe("Soroban Authorization Entry Builders", () => {
  const accountId = StrKey.encodeContract(new Uint8Array(32).fill(7));
  const validUntilLedger = 6_500_000;

  it.each([false, true])(
    "builds AuthSignature::Master (1952B + 3309B ScVal bytes) (v2=%s)",
    (useV2) => {
      const masterKeys = generateMlDsa65Keypair();
      const entry = makeUnsignedEntry(accountId, useV2);

      const signed = signAuthEntryAsMaster(
        entry,
        Networks.TESTNET,
        validUntilLedger,
        masterKeys,
      );

      expect(signed).toBeInstanceOf(xdr.SorobanAuthorizationEntry);
      const creds = signed.credentials;
      expect(creds.type).toBe(
        useV2 ? "sorobanCredentialsAddressV2" : "sorobanCredentialsAddress",
      );
      const addrCreds =
        creds.type === "sorobanCredentialsAddressV2"
          ? creds.addressV2
          : creds.type === "sorobanCredentialsAddress"
            ? creds.address
            : null;
      expect(addrCreds).not.toBeNull();
      expect(addrCreds!.signatureExpirationLedger).toBe(validUntilLedger);

      const sigScVal = addrCreds!.signature;
      expect(sigScVal.type).toBe("scvVec");
      if (sigScVal.type !== "scvVec" || !sigScVal.vec) {
        throw new Error("Expected scvVec signature");
      }
      expect(sigScVal.vec.length).toBe(3);

      const [variant, pkVal, sigVal] = sigScVal.vec;
      expect(variant?.type).toBe("scvSymbol");
      if (variant?.type === "scvSymbol") {
        expect(variant.value).toBe("Master");
      }
      expect(pkVal?.type).toBe("scvBytes");
      expect(sigVal?.type).toBe("scvBytes");
      if (pkVal?.type !== "scvBytes" || sigVal?.type !== "scvBytes") {
        throw new Error("Expected scvBytes for Master key and signature");
      }
      expect(pkVal.bytes.value.length).toBe(1952);
      expect(sigVal.bytes.value.length).toBe(3309);
      expect(Uint8Array.from(pkVal.bytes.value)).toEqual(masterKeys.publicKey);

      const preimage = buildAuthorizationEntryPreimage(
        signed,
        validUntilLedger,
        Networks.TESTNET,
      );
      const payload32 = hash(preimage.toXdr());
      expect(
        verifyMlDsa65(
          payload32,
          Uint8Array.from(sigVal.bytes.value),
          Uint8Array.from(pkVal.bytes.value),
        ),
      ).toBe(true);
    },
  );

  it.each([false, true])(
    "builds AuthSignature::Agent (32B + 64B ScVal bytes) (v2=%s)",
    (useV2) => {
      const agentKeypair = Keypair.random();
      const entry = makeUnsignedEntry(accountId, useV2);

      const signed = signAuthEntryAsAgent(
        entry,
        Networks.TESTNET,
        validUntilLedger,
        agentKeypair,
      );

      expect(signed).toBeInstanceOf(xdr.SorobanAuthorizationEntry);
      const creds = signed.credentials;
      const addrCreds =
        creds.type === "sorobanCredentialsAddressV2"
          ? creds.addressV2
          : creds.type === "sorobanCredentialsAddress"
            ? creds.address
            : null;
      expect(addrCreds).not.toBeNull();
      expect(addrCreds!.signatureExpirationLedger).toBe(validUntilLedger);

      const sigScVal = addrCreds!.signature;
      expect(sigScVal.type).toBe("scvVec");
      if (sigScVal.type !== "scvVec" || !sigScVal.vec) {
        throw new Error("Expected scvVec signature");
      }
      expect(sigScVal.vec.length).toBe(3);

      const [variant, pkVal, sigVal] = sigScVal.vec;
      expect(variant?.type).toBe("scvSymbol");
      if (variant?.type === "scvSymbol") {
        expect(variant.value).toBe("Agent");
      }
      expect(pkVal?.type).toBe("scvBytes");
      expect(sigVal?.type).toBe("scvBytes");
      if (pkVal?.type !== "scvBytes" || sigVal?.type !== "scvBytes") {
        throw new Error("Expected scvBytes for Agent key and signature");
      }
      expect(pkVal.bytes.value.length).toBe(32);
      expect(sigVal.bytes.value.length).toBe(64);
      expect(Uint8Array.from(pkVal.bytes.value)).toEqual(
        Uint8Array.from(agentKeypair.rawPublicKey()),
      );

      const preimage = buildAuthorizationEntryPreimage(
        signed,
        validUntilLedger,
        Networks.TESTNET,
      );
      const payload32 = hash(preimage.toXdr());
      expect(
        agentKeypair.verify(
          Uint8Array.from(payload32),
          Uint8Array.from(sigVal.bytes.value),
        ),
      ).toBe(true);
    },
  );

  it("rejects source-account credentials", () => {
    const entry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: makeUnsignedEntry(accountId, true).rootInvocation,
    });
    const agentKeypair = Keypair.random();
    expect(() =>
      signAuthEntryAsAgent(entry, Networks.TESTNET, validUntilLedger, agentKeypair),
    ).toThrow();
  });

  it("encodes POLICY_PRESETS into sorted Soroban AgentPolicy ScMap", () => {
    expect(Object.keys(POLICY_PRESETS)).toEqual([
      "api-researcher",
      "strict-single-call",
      "daily-ops",
    ]);

    const merchant = Keypair.random().publicKey();
    const policy = buildPolicyFromPreset("api-researcher", {
      allowedTokens: [TESTNET_BUSD_ID],
      allowedRecipients: [merchant],
      nowSecs: 1_700_000_000,
    });
    const scval = agentPolicyToScVal(policy);
    expect(scval.type).toBe("scvMap");
    if (scval.type !== "scvMap" || !scval.map) {
      throw new Error("Expected scvMap for AgentPolicy");
    }
    const keys = scval.map.map((entry) =>
      entry.key.type === "scvSymbol" ? entry.key.value : "",
    );
    expect(keys).toEqual([
      "allowed_recipients",
      "allowed_tokens",
      "expires_at",
      "max_per_tx",
      "window_limit",
      "window_secs",
    ]);
  });
});
