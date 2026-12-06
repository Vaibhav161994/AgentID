/** Tests for delegation chain attenuation (SPEC.md §5). */

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  AgentIDError,
  Caveat,
  DelegationChain,
  ErrorCode,
  Passport,
  generateKeyPair,
  signJws,
} from "../src/index.js";

const AUDIENCE = "mcp://tools.acme.internal";

function setup() {
  const issuer = generateKeyPair();
  const orchestrator = generateKeyPair();
  const subagent = generateKeyPair();

  const passport = Passport.issue({
    issuer: "did:agentid:org:acme",
    subject: "did:agentid:agent:orchestrator-01",
    audience: AUDIENCE,
    capabilities: ["tool:sql_read", "tool:http_get"],
    privateKey: issuer.privateKey,
    ttlSeconds: 3600,
  });

  const keyring: Record<string, import("node:crypto").KeyObject> = {
    "did:agentid:org:acme": issuer.publicKey,
    "did:agentid:agent:orchestrator-01": orchestrator.publicKey,
    "did:agentid:agent:subagent-01": subagent.publicKey,
  };
  const resolveKey = (iss: string) => keyring[iss];

  return { passport, orchestrator, subagent, resolveKey };
}

test("single hop attenuation", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  });
  const final = chain.verify({ passport, resolveKey, audience: AUDIENCE });
  assert.deepEqual(final.cap, ["tool:sql_read"]);
  assert.equal(final.hop, 0);
});

test("multi hop narrowing", () => {
  const { passport, orchestrator, subagent, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read", "tool:http_get"],
    privateKey: orchestrator.privateKey,
  }).delegate({
    delegatee: "did:agentid:agent:worker-01",
    capabilities: ["tool:sql_read"],
    privateKey: subagent.privateKey,
  });
  assert.equal(chain.length, 2);
  const final = chain.verify({ passport, resolveKey, audience: AUDIENCE });
  assert.deepEqual(final.cap, ["tool:sql_read"]);
  assert.equal(final.hop, 1);
});

test("capability expansion rejected at construction", () => {
  const { passport, orchestrator } = setup();
  assert.throws(
    () =>
      DelegationChain.start(passport, {
        delegatee: "did:agentid:agent:subagent-01",
        capabilities: ["tool:sql_write"],
        privateKey: orchestrator.privateKey,
      }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.ATTENUATION_VIOLATION,
  );
});

test("capability expansion rejected at verification", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  });
  const forged = { ...chain.hops[0], cap: ["tool:sql_read", "tool:sql_write"] };
  const token = signJws(forged as unknown as Record<string, unknown>, orchestrator.privateKey);
  const forgedChain = DelegationChain.fromHeader(
    Buffer.from(JSON.stringify([token]), "utf-8").toString("base64url"),
  );
  assert.throws(
    () => forgedChain.verify({ passport, resolveKey }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.ATTENUATION_VIOLATION,
  );
});

test("broken continuity rejected", () => {
  const { passport, orchestrator, subagent, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  }).delegate({
    delegatee: "did:agentid:agent:worker-01",
    capabilities: ["tool:sql_read"],
    privateKey: subagent.privateKey,
  });
  const forged = { ...chain.hops[1], parent_jti: "00000000-0000-0000-0000-000000000000" };
  const forgedToken = signJws(forged as unknown as Record<string, unknown>, subagent.privateKey);
  const tokens = [chain.hops[0], forged].map((hop, i) =>
    i === 0
      ? signJws(hop as unknown as Record<string, unknown>, orchestrator.privateKey)
      : forgedToken,
  );
  const forgedChain = DelegationChain.fromHeader(
    Buffer.from(JSON.stringify(tokens), "utf-8").toString("base64url"),
  );
  assert.throws(
    () => forgedChain.verify({ passport, resolveKey }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.CHAIN_BROKEN,
  );
});

test("header roundtrip", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  });
  const decoded = DelegationChain.fromHeader(chain.toHeader());
  assert.equal(decoded.length, 1);
  const final = decoded.verify({ passport, resolveKey });
  assert.deepEqual(final.cap, ["tool:sql_read"]);
});

test("trusted rogue issuer cannot substitute for parent subject", () => {
  const { passport, orchestrator, subagent, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01", capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  });
  for (const [claims, key] of [
    [{ ...chain.hops[0], iss: "did:agentid:agent:subagent-01" }, subagent.privateKey],
    [{ ...chain.hops[0], iss: passport.iss }, orchestrator.privateKey],
  ] as const) {
    const token = signJws(claims as unknown as Record<string, unknown>, key);
    const forged = DelegationChain.fromHeader(Buffer.from(JSON.stringify([token])).toString("base64url"));
    assert.throws(() => forged.verify({ passport, resolveKey }),
      (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.CHAIN_BROKEN);
  }
});

test("signed malformed hops and future issuance are denied", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01", capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  });
  for (const change of [
    { cap: "tool:sql_read" }, { iat: "0" }, { exp: true },
    { cav: [null] }, { hop: 0.5 }, { aud: {} },
  ]) {
    const token = signJws({ ...chain.hops[0], ...change }, orchestrator.privateKey);
    assert.throws(() => {
      const forged = DelegationChain.fromHeader(Buffer.from(JSON.stringify([token])).toString("base64url"));
      forged.verify({ passport, resolveKey });
    }, (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.MALFORMED);
  }
  const token = signJws({ ...chain.hops[0], iat: passport.iat + 500 }, orchestrator.privateKey);
  const forged = DelegationChain.fromHeader(Buffer.from(JSON.stringify([token])).toString("base64url"));
  assert.throws(() => forged.verify({ passport, resolveKey, now: passport.iat }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.NOT_YET_VALID);
});

test("effective caveats accumulate", () => {
  const { passport, orchestrator, subagent } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:subagent-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [{ type: "region", value: "us-east-1" }],
  }).delegate({
    delegatee: "did:agentid:agent:worker-01",
    capabilities: ["tool:sql_read"],
    privateKey: subagent.privateKey,
    caveats: [{ type: "max_calls", value: 3 }],
  });
  const types = new Set(chain.effectiveCaveats().map((c: Caveat) => c.type));
  assert.deepEqual(types, new Set(["region", "max_calls"]));
});
