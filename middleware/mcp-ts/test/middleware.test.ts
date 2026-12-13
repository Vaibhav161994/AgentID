/** Tests for the MCP TypeScript middleware. */

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  Caveat,
  DelegationChain,
  ErrorCode,
  NonceStore,
  Passport,
  RevocationStore,
  generateKeyPair,
} from "agentid-core";
import { AgentIDMiddleware, AuditRecord, ToolPolicy, extractCredentials } from "../src/index.js";

const AUDIENCE = "mcp://tools.acme.internal";

function setup() {
  const issuer = generateKeyPair();
  const orchestrator = generateKeyPair();
  const keyring: Record<string, import("node:crypto").KeyObject> = {
    "did:agentid:org:acme": issuer.publicKey,
    "did:agentid:agent:orchestrator-01": orchestrator.publicKey,
  };
  const passport = Passport.issue({
    issuer: "did:agentid:org:acme",
    subject: "did:agentid:agent:orchestrator-01",
    audience: AUDIENCE,
    capabilities: ["tool:sql_read", "tool:sql_write"],
    privateKey: issuer.privateKey,
    ttlSeconds: 3600,
  });
  return { passport, issuer, orchestrator, keyring };
}

function makeMiddleware(
  keyring: Record<string, import("node:crypto").KeyObject>,
  approveRequest?: (subject: string, tool: string) => boolean,
) {
  const policies: Record<string, ToolPolicy> = {
    sql_read: { capability: "tool:sql_read" },
    sql_write: { capability: "tool:sql_write", requireHumanApproval: true },
  };
  return new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies,
    approveRequest,
  });
}

test("extract from headers", () => {
  const creds = extractCredentials({
    headers: { "X-Agent-Passport": "p", "X-Delegation-Chain": "c" },
  });
  assert.equal(creds.passport, "p");
  assert.equal(creds.chain, "c");
});

test("extract from meta", () => {
  const creds = extractCredentials({ meta: { "agentid.passport": "p", "agentid.chain": "c" } });
  assert.equal(creds.passport, "p");
  assert.equal(creds.chain, "c");
});

test("headers take precedence", () => {
  const creds = extractCredentials({
    headers: { "X-Agent-Passport": "h" },
    meta: { "agentid.passport": "m" },
  });
  assert.equal(creds.passport, "h");
});

test("authorize allows valid call", () => {
  const { passport, keyring } = setup();
  const mw = makeMiddleware(keyring);
  const decision = mw.authorize({
    tool: "sql_read",
    headers: { "X-Agent-Passport": passport.token! },
  });
  assert.ok(decision.allowed);
  assert.equal(decision.subject, "did:agentid:agent:orchestrator-01");
});

test("authorize denies missing passport", () => {
  const { keyring } = setup();
  const mw = makeMiddleware(keyring);
  const decision = mw.authorize({ tool: "sql_read" });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, ErrorCode.MALFORMED);
});

test("authorize denies unknown tool", () => {
  const { passport, keyring } = setup();
  const mw = makeMiddleware(keyring);
  const decision = mw.authorize({
    tool: "rm_rf",
    headers: { "X-Agent-Passport": passport.token! },
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, ErrorCode.CAPABILITY_DENIED);
});

test("authorize denies missing capability", () => {
  const { issuer, keyring } = setup();
  const limited = Passport.issue({
    issuer: "did:agentid:org:acme",
    subject: "did:agentid:agent:orchestrator-01",
    audience: AUDIENCE,
    capabilities: ["tool:sql_read"],
    privateKey: issuer.privateKey,
  });
  const mw = makeMiddleware(keyring);
  const decision = mw.authorize({
    tool: "sql_write",
    headers: { "X-Agent-Passport": limited.token! },
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, ErrorCode.CAPABILITY_DENIED);
});

test("human approval required", () => {
  const { passport, keyring } = setup();
  const mw = makeMiddleware(keyring);
  const denied = mw.authorize({
    tool: "sql_write",
    headers: { "X-Agent-Passport": passport.token! },
  });
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, ErrorCode.CAVEAT_UNSATISFIED);

  const spoofed = mw.authorize({
    tool: "sql_write",
    headers: { "X-Agent-Passport": passport.token! },
    context: { human_approved: true },
  });
  assert.equal(spoofed.allowed, false);

  const approved = makeMiddleware(keyring, (subject, tool) =>
    subject === passport.sub && tool === "sql_write");
  const allowed = approved.authorize({
    tool: "sql_write",
    headers: { "X-Agent-Passport": passport.token! },
  });
  assert.ok(allowed.allowed);
});

test("chain caveat enforced", () => {
  const { passport, orchestrator, keyring } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:orchestrator-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [{ type: "tool_allowlist", value: ["sql_read"] } as Caveat],
  });
  const mw = makeMiddleware(keyring);
  const decision = mw.authorize({
    tool: "sql_read",
    headers: {
      "X-Agent-Passport": passport.token!,
      "X-Delegation-Chain": chain.toHeader(),
    },
  });
  assert.ok(decision.allowed);
});

test("caller cannot override tool or omit required region", () => {
  const { passport, orchestrator, keyring } = setup();
  const mw = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_write: { capability: "tool:sql_write", allowedRegions: ["us-east"] } },
  });
  assert.equal(mw.authorize({ tool: "sql_write", headers: { "X-Agent-Passport": passport.token! } }).code,
    ErrorCode.CAVEAT_UNSATISFIED);
  assert.equal(mw.authorize({ tool: "sql_write", headers: { "X-Agent-Passport": passport.token! },
    context: { region: "other" } }).allowed, false);
  assert.ok(mw.authorize({ tool: "sql_write", headers: { "X-Agent-Passport": passport.token! },
    context: { region: "us-east" } }).allowed);

  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:orchestrator-01",
    capabilities: ["tool:sql_read", "tool:sql_write"],
    privateKey: orchestrator.privateKey,
    caveats: [{ type: "tool_allowlist", value: ["sql_read"] }],
  });
  const guarded = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_write: { capability: "tool:sql_write" } },
  });
  const denied = guarded.authorize({ tool: "sql_write", headers: {
    "X-Agent-Passport": passport.token!, "X-Delegation-Chain": chain.toHeader(),
  }, context: { tool: "sql_read" } });
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, ErrorCode.CAVEAT_UNSATISFIED);
});

test("resolver failures return a denial", () => {
  const { passport } = setup();
  const mw = new AgentIDMiddleware({
    resolveKey: () => { throw new Error("unavailable"); },
    policies: { sql_read: { capability: "tool:sql_read" } },
  });
  const decision = mw.authorize({ tool: "sql_read", headers: { "X-Agent-Passport": passport.token! } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, ErrorCode.BAD_SIGNATURE);
});

test("guard wrapper authorizes before handler", () => {
  const { passport, keyring } = setup();
  const mw = makeMiddleware(keyring);
  const handler = mw.guard("sql_read", (args) => args.decision.subject);

  const subject = handler({ headers: { "X-Agent-Passport": passport.token! } });
  assert.equal(subject, "did:agentid:agent:orchestrator-01");

  assert.throws(() => handler({}));
});

// -- v2 enforcement -------------------------------------------------------

test("middleware denies revoked passport", () => {
  const { passport, keyring } = setup();
  const revocationStore = new RevocationStore();
  revocationStore.add(passport.jti);
  const mw = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_read: { capability: "tool:sql_read" } },
    revocationStore,
  });
  const decision = mw.authorize({ tool: "sql_read", headers: { "X-Agent-Passport": passport.token! } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, ErrorCode.REVOKED);
});

test("middleware blocks replayed nonce", () => {
  const { passport, keyring } = setup();
  const mw = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_read: { capability: "tool:sql_read" } },
    nonceStore: new NonceStore(),
  });
  const headers = { "X-Agent-Passport": passport.token! };
  assert.ok(mw.authorize({ tool: "sql_read", headers, context: { nonce: "n-1" } }).allowed);
  const replay = mw.authorize({ tool: "sql_read", headers, context: { nonce: "n-1" } });
  assert.equal(replay.allowed, false);
  assert.equal(replay.code, ErrorCode.REPLAY_DETECTED);
});

test("middleware requires nonce when store present", () => {
  const { passport, keyring } = setup();
  const mw = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_read: { capability: "tool:sql_read" } },
    nonceStore: new NonceStore(),
  });
  const decision = mw.authorize({ tool: "sql_read", headers: { "X-Agent-Passport": passport.token! } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, ErrorCode.MALFORMED);
});

test("middleware enforces argument caveats", () => {
  const { passport, orchestrator, keyring } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:orchestrator-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [{ type: "allowed_tables", value: ["invoices"] }],
  });
  const mw = makeMiddleware(keyring);
  const headers = { "X-Agent-Passport": passport.token!, "X-Delegation-Chain": chain.toHeader() };

  assert.ok(mw.authorize({ tool: "sql_read", headers, context: { tables: ["invoices"] } }).allowed);
  const denied = mw.authorize({ tool: "sql_read", headers, context: { tables: ["invoices", "secrets"] } });
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, ErrorCode.CAVEAT_UNSATISFIED);
});

test("middleware proof of possession", () => {
  const { passport, keyring } = setup();
  const mw = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_read: { capability: "tool:sql_read", requireProofOfPossession: true } },
    proofOfPossession: () => false,
  });
  const decision = mw.authorize({ tool: "sql_read", headers: { "X-Agent-Passport": passport.token! } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, ErrorCode.PROOF_OF_POSSESSION_INVALID);
});

test("middleware audit trail", () => {
  const { passport, keyring } = setup();
  const records: AuditRecord[] = [];
  const mw = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_read: { capability: "tool:sql_read" } },
    auditSink: (record) => records.push(record),
  });

  mw.authorize({ tool: "sql_read", headers: { "X-Agent-Passport": passport.token! } });
  mw.authorize({ tool: "sql_read" });

  assert.equal(records.length, 2);
  assert.ok(records[0].allowed);
  assert.equal(records[0].subject, "did:agentid:agent:orchestrator-01");
  assert.equal(records[1].allowed, false);
  assert.equal(records[1].code, ErrorCode.MALFORMED);
});

test("middleware audit sink errors are ignored", () => {
  const { passport, keyring } = setup();
  const mw = new AgentIDMiddleware({
    resolveKey: (iss) => keyring[iss],
    audience: AUDIENCE,
    policies: { sql_read: { capability: "tool:sql_read" } },
    auditSink: () => { throw new Error("sink down"); },
  });
  assert.ok(mw.authorize({ tool: "sql_read", headers: { "X-Agent-Passport": passport.token! } }).allowed);
});
