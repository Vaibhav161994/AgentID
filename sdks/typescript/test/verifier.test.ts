/** Tests for caveat evaluation and end-to-end request verification. */

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  AgentIDError,
  DelegationChain,
  ErrorCode,
  Passport,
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
  const keyring: Record<string, import("node:crypto").KeyObject> = {
    "did:agentid:org:acme": issuer.publicKey,
    "did:agentid:agent:orchestrator-01": orchestrator.publicKey,
  };
  return { passport, orchestrator, resolveKey: (iss: string) => keyring[iss] };
}

test("tool allowlist blocks disallowed tool", () => {
  assert.throws(
    () => evaluateCaveats([{ type: "tool_allowlist", value: ["sql_read"] }], { request: { tool: "sql_write" } }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.CAVEAT_UNSATISFIED,
  );
});

test("tool allowlist permits allowed tool", () => {
  evaluateCaveats([{ type: "tool_allowlist", value: ["sql_read"] }], { request: { tool: "sql_read" } });
});

test("max calls budget", () => {
  assert.throws(() => evaluateCaveats([{ type: "max_calls", value: 2 }], { request: { calls: 2 } }));
  evaluateCaveats([{ type: "max_calls", value: 2 }], { request: { calls: 1 } });
});

test("time window", () => {
  assert.throws(() =>
    evaluateCaveats([{ type: "time_window", value: { start: 100, end: 200 } }], { now: 500_000 }),
  );
  evaluateCaveats([{ type: "time_window", value: { start: 100, end: 200 } }], { now: 150_000 });
});

test("region mismatch", () => {
  assert.throws(() =>
    evaluateCaveats([{ type: "region", value: "us-east-1" }], { request: { region: "eu-west-1" } }),
  );
});

function assertCaveatDenied(type: string, value: unknown, request?: Record<string, unknown>, now = 150_000) {
  assert.throws(
    () => evaluateCaveats([{ type, value }], { request, now }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.CAVEAT_UNSATISFIED,
  );
}

test("tool allowlist requires a tool and valid list", () => {
  for (const request of [undefined, {}, { tool: null }, { tool: "" }]) {
    assertCaveatDenied("tool_allowlist", ["sql_read"], request);
  }
  for (const value of [null, "sql_read", ["sql_read", 4], { sql_read: true }]) {
    assertCaveatDenied("tool_allowlist", value, { tool: "sql_read" });
  }
});

test("region requires a matching context and valid value", () => {
  for (const request of [undefined, {}, { region: null }, { region: "" }]) {
    assertCaveatDenied("region", "us-east-1", request);
  }
  for (const value of [null, "", 1, ["us-east-1"]]) {
    assertCaveatDenied("region", value, { region: "us-east-1" });
  }
  evaluateCaveats([{ type: "region", value: "us-east-1" }], { request: { region: "us-east-1" } });
});

test("max calls requires trusted count and valid limit", () => {
  for (const request of [undefined, {}, { calls: null }, { calls: "0" }, { calls: -1 }, { calls: 0.5 }, { calls: true }]) {
    assertCaveatDenied("max_calls", 2, request);
  }
  for (const value of [null, 0, -1, "2", 2.5, true]) {
    assertCaveatDenied("max_calls", value, { calls: 0 });
  }
  evaluateCaveats([{ type: "max_calls", value: 2 }], { request: { calls: 0 } });
});

test("time window rejects malformed shape", () => {
  for (const value of [null, {}, { start: 100 }, { end: 200 },
    { start: 200, end: 100 }, { start: "100", end: 200 },
    { start: 100, end: 200.5 }, { start: true, end: 200 },
    { start: -1, end: 200 }, { start: 100, end: 200, other: 1 }, [100, 200]]) {
    assertCaveatDenied("time_window", value);
  }
});

test("unknown caveat fails closed by default", () => {
  assert.throws(
    () => evaluateCaveats([{ type: "mystery", value: 1 }]),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.CAVEAT_UNSATISFIED,
  );
});

test("unknown caveat can be ignored", () => {
  evaluateCaveats([{ type: "mystery", value: 1 }], { ignoreUnknown: true });
});

test("verifyRequest happy path", () => {
  const { passport, resolveKey } = setup();
  const result = verifyRequest({
    passportToken: passport.token!,
    resolveKey,
    audience: AUDIENCE,
    requiredCapability: "tool:sql_read",
  });
  assert.equal(result.subject, "did:agentid:agent:orchestrator-01");
  assert.ok(result.capabilities.includes("tool:sql_read"));
});

test("verifyRequest denies missing capability", () => {
  const { passport, resolveKey } = setup();
  assert.throws(
    () =>
      verifyRequest({
        passportToken: passport.token!,
        resolveKey,
        audience: AUDIENCE,
        requiredCapability: "tool:sql_write",
      }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.CAPABILITY_DENIED,
  );
});

test("empty chain headers are denied", () => {
  const { passport, resolveKey } = setup();
  for (const chainHeader of ["", Buffer.from("[]").toString("base64url")]) {
    assert.throws(() => verifyRequest({ passportToken: passport.token!, resolveKey, chainHeader }),
      (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.MALFORMED);
  }
});

test("unknown passport and hop keys are denied deterministically", () => {
  const { passport, orchestrator, resolveKey } = setup();
  assert.throws(() => verifyRequest({ passportToken: passport.token!, resolveKey: () => undefined! }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.BAD_SIGNATURE);
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:worker-01", capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
  });
  assert.throws(() => verifyRequest({ passportToken: passport.token!,
    resolveKey: (iss) => iss === passport.iss ? resolveKey(iss) : undefined!,
    chainHeader: chain.toHeader() }),
  (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.BAD_SIGNATURE);
});

test("verifyRequest with chain and caveat", () => {
  const { passport, orchestrator, resolveKey } = setup();
  const chain = DelegationChain.start(passport, {
    delegatee: "did:agentid:agent:orchestrator-01",
    capabilities: ["tool:sql_read"],
    privateKey: orchestrator.privateKey,
    caveats: [{ type: "tool_allowlist", value: ["sql_read"] }],
  });

  const result = verifyRequest({
    passportToken: passport.token!,
    resolveKey,
    chainHeader: chain.toHeader(),
    audience: AUDIENCE,
    requiredCapability: "tool:sql_read",
    requestContext: { tool: "sql_read" },
  });
  assert.deepEqual(result.capabilities, ["tool:sql_read"]);

  assert.throws(
    () =>
      verifyRequest({
        passportToken: passport.token!,
        resolveKey,
        chainHeader: chain.toHeader(),
        audience: AUDIENCE,
        requiredCapability: "tool:sql_read",
        requestContext: { tool: "sql_write" },
      }),
    (err: unknown) => err instanceof AgentIDError && err.code === ErrorCode.CAVEAT_UNSATISFIED,
  );
});
