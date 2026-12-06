/**
 * Cryptographic primitives and JWS compact serialization for AgentID.
 *
 * Implements compact EdDSA JWS with RFC 8785 canonical payloads.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  KeyObject,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";

import canonicalize from "canonicalize";

import { AgentIDError, ErrorCode } from "./errors.js";

export const ALG = "EdDSA";

/** Encode bytes as base64url without padding (RFC 4648 §5). */
export function b64urlEncode(data: Buffer | Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

/** Decode base64url text, tolerating missing padding. */
export function b64urlDecode(data: string): Buffer {
  try {
    return Buffer.from(data, "base64url");
  } catch (err) {
    throw new AgentIDError(ErrorCode.MALFORMED, "invalid base64url");
  }
}

/** Serialize JSON data to RFC 8785 JCS UTF-8 bytes. */
export function canonicalJson(value: unknown): Buffer {
  try {
    assertJsonData(value, new Set());
    const result = canonicalize(value);
    if (result === undefined) throw new Error("not JSON data");
    return Buffer.from(result, "utf-8");
  } catch {
    throw new AgentIDError(ErrorCode.MALFORMED, "unsupported canonical JSON value");
  }
}

function assertJsonData(value: unknown, seen: Set<object>): void {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (Number.isFinite(value) && (!Number.isInteger(value) || Number.isSafeInteger(value))) return;
    throw new Error("number outside supported JSON range");
  }
  if (typeof value !== "object" || seen.has(value)) throw new Error("not JSON data");
  if (!Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
    throw new Error("not a plain JSON object");
  }
  seen.add(value);
  if (Array.isArray(value) && Object.getOwnPropertySymbols(value).length) {
    throw new Error("hidden properties");
  }
  if (!Array.isArray(value) && (Object.getOwnPropertySymbols(value).length ||
    Object.getOwnPropertyNames(value).some((key) =>
      !Object.prototype.propertyIsEnumerable.call(value, key)))) {
    throw new Error("hidden properties");
  }
  for (const key of Object.keys(value)) {
    if (!Array.isArray(value)) assertJsonData(key, seen);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !("value" in descriptor)) throw new Error("accessor property");
    assertJsonData(descriptor.value, seen);
  }
  seen.delete(value);
}

/** Generate a fresh Ed25519 key pair. */
export function generateKeyPair(): { privateKey: KeyObject; publicKey: KeyObject } {
  return generateKeyPairSync("ed25519");
}

/** Import a raw 32-byte Ed25519 private key (seed) as a KeyObject. */
export function privateKeyFromRaw(raw: Buffer): KeyObject {
  const der = Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    raw,
  ]);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

/** Import a raw 32-byte Ed25519 public key as a KeyObject. */
export function publicKeyFromRaw(raw: Buffer): KeyObject {
  const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

/** Return the raw 32-byte public key bytes. */
export function rawPublicKey(key: KeyObject): Buffer {
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  const der = publicKey.export({ format: "der", type: "spki" });
  return Buffer.from(der.subarray(der.length - 32));
}

/** Return the base64url SHA-256 thumbprint of a public key (the `cnf.jkt`). */
export function thumbprint(key: KeyObject): string {
  return b64urlEncode(createHash("sha256").update(rawPublicKey(key)).digest());
}

/** Sign a payload and return a compact JWS string (`header.payload.sig`). */
export function signJws(payload: Record<string, unknown>, privateKey: KeyObject): string {
  const header = { alg: ALG, typ: "JWT" };
  const headerB64 = b64urlEncode(canonicalJson(header));
  const payloadB64 = b64urlEncode(canonicalJson(payload));
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const signature = cryptoSign(null, signingInput, privateKey);
  return `${headerB64}.${payloadB64}.${b64urlEncode(signature)}`;
}

function splitJws(token: string): [string, string, string] {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AgentIDError(ErrorCode.MALFORMED, "JWS must have three segments");
  }
  return [parts[0], parts[1], parts[2]];
}

/** Decode a JWS payload without verifying. For inspection/debugging only. */
export function decodeJwsUnverified(token: string): Record<string, unknown> {
  const [, payloadB64] = splitJws(token);
  try {
    return JSON.parse(b64urlDecode(payloadB64).toString("utf-8"));
  } catch {
    throw new AgentIDError(ErrorCode.MALFORMED, "payload is not valid JSON");
  }
}

/** Verify a compact JWS and return its decoded payload. */
export function verifyJws(token: string, publicKey: KeyObject): Record<string, unknown> {
  const [headerB64, payloadB64, signatureB64] = splitJws(token);

  let header: Record<string, unknown>;
  try {
    header = JSON.parse(b64urlDecode(headerB64).toString("utf-8"));
  } catch {
    throw new AgentIDError(ErrorCode.MALFORMED, "header is not valid JSON");
  }

  if (header.alg !== ALG) {
    throw new AgentIDError(ErrorCode.MALFORMED, `unsupported alg: ${String(header.alg)}`);
  }

  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const signature = b64urlDecode(signatureB64);

  if (!cryptoVerify(null, signingInput, publicKey, signature)) {
    throw new AgentIDError(ErrorCode.BAD_SIGNATURE, "signature verification failed");
  }

  try {
    return JSON.parse(b64urlDecode(payloadB64).toString("utf-8"));
  } catch {
    throw new AgentIDError(ErrorCode.MALFORMED, "payload is not valid JSON");
  }
}
