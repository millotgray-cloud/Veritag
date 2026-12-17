import { sign, type KeyObject } from "node:crypto";
import { base64UrlEncode, sha256 } from "@veritag/sdk";

export interface WebAuthnAssertionOptions {
  privateKey: KeyObject;
  challengeHashHex: string;
  rpId: string;
  origin: string;
  flags?: number;
  signCount?: number;
  clientDataType?: string;
  challengeValue?: string;
  rawClientDataJson?: string;
}

export interface WebAuthnAssertionPayload {
  authenticatorDataHex: string;
  clientDataJsonBase64: string;
  signatureHex: string;
}

export function buildWebAuthnAssertion(options: WebAuthnAssertionOptions): WebAuthnAssertionPayload {
  const challenge =
    options.challengeValue ?? base64UrlEncode(Buffer.from(options.challengeHashHex, "hex"));
  const clientDataJson =
    options.rawClientDataJson ??
    JSON.stringify({
      type: options.clientDataType ?? "webauthn.get",
      challenge,
      origin: options.origin,
      crossOrigin: false,
    });
  const clientDataBytes = Buffer.from(clientDataJson, "utf8");

  const rpIdHash = sha256(Buffer.from(options.rpId, "utf8"));
  const authenticatorData = Buffer.alloc(37);
  rpIdHash.copy(authenticatorData, 0);
  authenticatorData[32] = options.flags ?? 0x05;
  authenticatorData.writeUInt32BE(options.signCount ?? 0, 33);

  const clientDataHash = sha256(clientDataBytes);
  const signedPayload = Buffer.concat([authenticatorData, clientDataHash]);
  const signature = sign("sha256", signedPayload, {
    key: options.privateKey,
    dsaEncoding: "ieee-p1363",
  });

  return {
    authenticatorDataHex: authenticatorData.toString("hex"),
    clientDataJsonBase64: clientDataBytes.toString("base64"),
    signatureHex: signature.toString("hex"),
  };
}
