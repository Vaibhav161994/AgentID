/** Tests for passport issuance and verification (SPEC.md §4). */

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  AgentIDError,
  ErrorCode,
  Passport,
  generateKeyPair,
  thumbprint,
  signJws,
} from "../src/index.js";

const AUDIENCE = "mcp://tools.acme.internal";

function makePassport(overrides: Record<string, unknown> = {}) {
  const { privateKey } = generateKeyPair();
  const passport = Passport.issue({
    issuer: "did:agentid:org:acme",
    subject: "did:agentid:agent:orchestrator-01",
    audience: AUDIENCE,
    capabilities: ["tool:sql_read", "tool:http_get"],
    privateKey,
    ttlSeconds: 3600,
    ...overrides,
  });
  return { passport, privateKey };
}

test("issue and verify roundtrip", () => {
  const { passport, privateKey } = makePassport();
  const verified = Passport.verify(passport.token!, privateKey, { audience: AUDIENCE });
  assert.equal(verified.sub, "did:agentid:agent:orchestrator-01");
  assert.deepEqual(verified.cap, ["tool:http_get", "tool:sql_read"]);
  assert.ok(verified.hasCapability("tool:sql_read"));
});

test("capabilities are sorted and deduped", () => {
  const { passport } = makePassport({ capabilities: ["tool:b", "tool:a", "tool:b"] });
  assert.deepEqual(passport.cap, ["tool:a", "tool:b"]);
});

test("cnf binds the public key", () => {
  const { passport, privateKey } = makePassport();
  assert.equal(passport.cnf.jkt, thumbprint(privateKey));
});

test("tampered payload fails signature", () => {
  const { passport, privateKey } = makePassport();
  const [header, payload, sig] = passport.token!.split(".");
  const tampered = `${header}.${payload.slice(0, -2)}AA.${sig}`;
  assert.throws(
    () => Passport.verify(tampered, privateKey),
    (err: unknown) =>
      err instanceof AgentIDError &&
      [ErrorCode.BAD_SIGNATURE, ErrorCode.MALFORMED].includes(err.code),
  );
});

test("wrong key fails signature", () => {
  const { passport } = makePassport();
  const { privateKey: other } = generateKeyPair();
  assert.throws(
    () => Passport.verify(passport.token!, other),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.BAD_SIGNATURE,
  );
});

test("expired passport rejected", () => {
  const { passport, privateKey } = makePassport({ ttlSeconds: 10, now: 1_000_000_000 });
  assert.throws(
    () => Passport.verify(passport.token!, privateKey, { now: 1_000_000_000 + 3_600 }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.EXPIRED,
  );
});

test("not-yet-valid rejected", () => {
  const { passport, privateKey } = makePassport({
    ttlSeconds: 3600,
    notBefore: 2_000_000_000,
    now: 1_000_000_000,
  });
  assert.throws(
    () => Passport.verify(passport.token!, privateKey, { now: 1_000_000_000 }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.NOT_YET_VALID,
  );
});

test("audience mismatch rejected", () => {
  const { passport, privateKey } = makePassport();
  assert.throws(
    () => Passport.verify(passport.token!, privateKey, { audience: "mcp://other" }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.AUDIENCE_MISMATCH,
  );
});

test("malformed token rejected", () => {
  const { privateKey } = makePassport();
  assert.throws(
    () => Passport.verify("not-a-jws", privateKey),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.MALFORMED,
  );
});

test("signed malformed claims and time ordering are denied", () => {
  const { passport, privateKey } = makePassport();
  const claims = passport.toClaims();
  for (const change of [
    { cap: "tool:sql_read" }, { aud: [] }, { iat: "0" }, { exp: true },
    { cnf: { jkt: "wrong" } }, { sub: null }, { ctx: [] }, { exp: claims.iat },
  ]) {
    const token = signJws({ ...claims, ...change }, privateKey);
    assert.throws(() => Passport.verify(token, privateKey),
      (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.MALFORMED);
  }
  const token = signJws({ ...claims, iat: claims.iat + 500, exp: claims.exp + 500 }, privateKey);
  assert.throws(() => Passport.verify(token, privateKey, { now: claims.iat }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.NOT_YET_VALID);
});

test("inspect does not verify", () => {
  const { passport } = makePassport();
  assert.equal(Passport.inspect(passport.token!).jti, passport.jti);
});
