/** Tests for v2 features: revocation, replay/PoP, argument caveats, subset check. */

import assert from "node:assert/strict";
import { KeyObject } from "node:crypto";
import { test } from "node:test";

import {
  AgentIDError,
  DelegationChain,
  ErrorCode,
  NonceStore,
  Passport,
  RevocationList,
  RevocationStore,
  evaluateCaveats,
  generateKeyPair,
  verifyRequest,
} from "../src/index.js";

const AUDIENCE = "mcp://tools.acme.internal";

function setup() {
  const issuer = generateKeyPair();
  const orchestrator = generateKeyPair();
  const passport = Passport.issue({
    issuer: "did:agentid:org:acme",
    subject: "did:agentid:agent:orchestrator-01",
    audience: AUDIENCE,
    capabilities: ["tool:sql_read", "tool:http_get"],
    privateKey: issuer.privateKey,
    ttlSeconds: 3600,
  });
  const keyring: Record<string, KeyObject> = {
    "did:agentid:org:acme": issuer.publicKey,
    "did:agentid:agent:orchestrator-01": orchestrator.publicKey,
  };
  return { passport, issuer, orchestrator, resolveKey: (iss: string) => keyring[iss] };
}

function assertCode(fn: () => unknown, code: string) {
  assert.throws(fn, (err: unknown) => err instanceof AgentIDError && err.code === code);
}

// -- revocation (A1) ------------------------------------------------------

test("revocation list roundtrip", () => {
  const { issuer } = setup();
  const rl = RevocationList.issue({
    issuer: "did:agentid:org:acme",
    revoked: ["jti-1", "jti-2"],
    privateKey: issuer.privateKey,
  });
  const verified = RevocationList.verify(rl.token!, issuer.publicKey);
  assert.ok(verified.isRevoked("jti-1"));
  assert.ok(!verified.isRevoked("jti-3"));
});

test("revocation list rejects tampering", () => {
  const { issuer, orchestrator } = setup();
  const rl = RevocationList.issue({
    issuer: "did:agentid:org:acme",
    revoked: ["jti-1"],
    privateKey: issuer.privateKey,
  });
  assertCode(() => RevocationList.verify(rl.token!, orchestrator.publicKey), ErrorCode.BAD_SIGNATURE);
});

test("revocation list staleness", () => {
  const { issuer } = setup();
  const rl = RevocationList.issue({
    issuer: "did:agentid:org:acme",
    revoked: ["jti-1"],
    privateKey: issuer.privateKey,
    now: 1000,
  });
  assertCode(() => RevocationList.verify(rl.token!, issuer.publicKey, { now: 2000, maxAge: 100 }), ErrorCode.REVOKED);
});

test("revoked passport denied", () => {
  const { passport, resolveKey } = setup();
  const store = new RevocationStore();
  store.add(passport.jti);
  assertCode(
    () =>
      verifyRequest({
        passportToken: passport.token!,
        resolveKey,
        audience: AUDIENCE,
        requiredCapability: "tool:sql_read",
        revocationStore: store,
      }),
    ErrorCode.REVOKED,
  );
});

test("revoked hop denied", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:worker-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  });
  const store = new RevocationStore();
  store.add(chain.hops[0].jti);
  assertCode(
    () =>
      verifyRequest({
        passportToken: passport.token!,
        resolveKey,
        chainHeader: chain.toHeader(),
        audience: AUDIENCE,
        requiredCapability: "tool:sql_read",
        revocationStore: store,
      }),
    ErrorCode.REVOKED,
  );
});

test("revocation store update", () => {
  const { issuer } = setup();
  const store = new RevocationStore();
  const rl = RevocationList.issue({
    issuer: "did:agentid:org:acme",
    revoked: ["a", "b"],
    privateKey: issuer.privateKey,
  });
  store.update(rl);
  assert.ok(store.isRevoked("a") && store.isRevoked("b"));
  assert.equal(store.size, 2);
});

// -- replay / nonce (A3) --------------------------------------------------

test("nonce store blocks replay", () => {
  const store = new NonceStore();
  store.checkAndRecord("nonce-1");
  assertCode(() => store.checkAndRecord("nonce-1"), ErrorCode.REPLAY_DETECTED);
});

test("nonce store revoke", () => {
  const store = new NonceStore();
  store.revoke("nonce-1");
  assertCode(() => store.checkAndRecord("nonce-1"), ErrorCode.REPLAY_DETECTED);
});

test("verifyRequest rejects replayed nonce", () => {
  const { passport, resolveKey } = setup();
  const store = new NonceStore();
  const options = {
    passportToken: passport.token!,
    resolveKey,
    audience: AUDIENCE,
    requiredCapability: "tool:sql_read",
    requestContext: { tool: "sql_read", nonce: "n-1" },
    nonceStore: store,
  };
  verifyRequest(options);
  assertCode(() => verifyRequest(options), ErrorCode.REPLAY_DETECTED);
});

test("verifyRequest requires nonce when store present", () => {
  const { passport, resolveKey } = setup();
  assertCode(
    () =>
      verifyRequest({
        passportToken: passport.token!,
        resolveKey,
        audience: AUDIENCE,
        requiredCapability: "tool:sql_read",
        requestContext: { tool: "sql_read" },
        nonceStore: new NonceStore(),
      }),
    ErrorCode.MALFORMED,
  );
});

// -- proof of possession (A3) ---------------------------------------------

test("proof of possession required", () => {
  const { passport, resolveKey } = setup();
  assertCode(
    () =>
      verifyRequest({
        passportToken: passport.token!,
        resolveKey,
        audience: AUDIENCE,
        requiredCapability: "tool:sql_read",
        requireProofOfPossession: true,
        proofOfPossession: () => false,
      }),
    ErrorCode.PROOF_OF_POSSESSION_INVALID,
  );
});

test("proof of possession accepted", () => {
  const { passport, resolveKey } = setup();
  const result = verifyRequest({
    passportToken: passport.token!,
    resolveKey,
    audience: AUDIENCE,
    requiredCapability: "tool:sql_read",
    requireProofOfPossession: true,
    proofOfPossession: () => true,
  });
  assert.equal(result.subject, "did:agentid:agent:orchestrator-01");
});

// -- argument-level caveats (A2) ------------------------------------------

test("allowed_tables blocks undeclared table", () => {
  assertCode(
    () =>
      evaluateCaveats([{ type: "allowed_tables", value: ["invoices"] }], {
        request: { tool: "sql_read", tables: ["invoices", "secrets"] },
      }),
    ErrorCode.CAVEAT_UNSATISFIED,
  );
});

test("allowed_tables permits declared table", () => {
  evaluateCaveats([{ type: "allowed_tables", value: ["invoices"] }], {
    request: { tool: "sql_read", tables: ["invoices"] },
  });
});

test("allowed_tables requires declaration", () => {
  assertCode(
    () => evaluateCaveats([{ type: "allowed_tables", value: ["invoices"] }], { request: { tool: "sql_read" } }),
    ErrorCode.CAVEAT_UNSATISFIED,
  );
});

test("max_rows caps result", () => {
  assertCode(() => evaluateCaveats([{ type: "max_rows", value: 10 }], { request: { rows: 11 } }), ErrorCode.CAVEAT_UNSATISFIED);
  evaluateCaveats([{ type: "max_rows", value: 10 }], { request: { rows: 10 } });
});

test("record_scope binds customer", () => {
  assertCode(
    () => evaluateCaveats([{ type: "record_scope", value: { customer: "c-1" } }], { request: { scope: { customer: "c-2" } } }),
    ErrorCode.CAVEAT_UNSATISFIED,
  );
  evaluateCaveats([{ type: "record_scope", value: { customer: "c-1" } }], { request: { scope: { customer: "c-1" } } });
});

// -- egress / data-class caveats (A5) -------------------------------------

test("data_class blocks disallowed class", () => {
  assertCode(
    () => evaluateCaveats([{ type: "data_class", value: ["public"] }], { request: { data_classes: ["public", "pii"] } }),
    ErrorCode.CAVEAT_UNSATISFIED,
  );
  evaluateCaveats([{ type: "data_class", value: ["public"] }], { request: { data_classes: ["public"] } });
});

test("egress_allow blocks unauthorized sink", () => {
  assertCode(
    () => evaluateCaveats([{ type: "egress_allow", value: ["mcp://tools.acme.internal"] }], { request: { destination: "http://evil.example" } }),
    ErrorCode.CAVEAT_UNSATISFIED,
  );
  evaluateCaveats([{ type: "egress_allow", value: ["mcp://tools.acme.internal"] }], {
    request: { destination: "mcp://tools.acme.internal" },
  });
});

// -- strict-subset caveat check (A8) --------------------------------------

test("hop cannot drop parent caveat", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:orchestrator-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [{ type: "tool_allowlist", value: ["sql_read"] }],
  });
  const child = chain.delegate({
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [],
  });
  assertCode(
    () =>
      verifyRequest({
        passportToken: passport.token!,
        resolveKey,
        chainHeader: child.toHeader(),
        audience: AUDIENCE,
        requiredCapability: "tool:sql_read",
        requestContext: { tool: "sql_read" },
      }),
    ErrorCode.ATTENUATION_VIOLATION,
  );
});

test("hop may add caveat", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:orchestrator-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [{ type: "tool_allowlist", value: ["sql_read"] }],
  });
  const child = chain.delegate({
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [
      { type: "tool_allowlist", value: ["sql_read"] },
      { type: "max_rows", value: 5 },
    ],
  });
  const result = verifyRequest({
    passportToken: passport.token!,
    resolveKey,
    chainHeader: child.toHeader(),
    audience: AUDIENCE,
    requiredCapability: "tool:sql_read",
    requestContext: { tool: "sql_read", rows: 3 },
  });
  assert.equal(result.subject, "did:agentid:agent:subagent-01");
});
