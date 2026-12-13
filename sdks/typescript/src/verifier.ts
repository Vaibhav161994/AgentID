/** Top-level verification entry point (SPEC.md §6.2). */

import { KeyObject } from "node:crypto";

import { CaveatContext, evaluateCaveats } from "./caveats.js";
import { DelegationChain, HopClaims } from "./chain.js";
import { AgentIDError, ErrorCode } from "./errors.js";
import { Passport } from "./passport.js";
import { NonceStore, RevocationStore } from "./revocation.js";

/** Maps an issuer id to its Ed25519 public key. */
export type KeyResolver = (issuer: string) => KeyObject;

export interface VerifyRequestOptions {
  passportToken: string;
  resolveKey: KeyResolver;
  chainHeader?: string;
  audience?: string;
  requiredCapability?: string;
  requestContext?: CaveatContext;
  now?: number;
  clockSkew?: number;
  ignoreUnknownCaveats?: boolean;
  /** Optional local cache of revoked ids (SPEC.md §9). */
  revocationStore?: RevocationStore;
  /** Optional replay guard; records the request nonce and rejects repeats. */
  nonceStore?: NonceStore;
  /** If true, the caller must prove possession of the passport holder key. */
  requireProofOfPossession?: boolean;
  /** Returns true when the caller proves possession of the holder key. */
  proofOfPossession?: (passportToken: string) => boolean;
}

/** The outcome of a successful verification. */
export interface VerificationResult {
  passport: Passport;
  chain?: DelegationChain;
  finalHop?: HopClaims;
  capabilities: string[];
  subject: string;
}

/**
 * Verify a passport (and optional delegation chain) for a request.
 *
 * Performs the full SPEC.md §6.2 verification order and throws AgentIDError on
 * failure. This is the single entry point middleware should call.
 */
export function verifyRequest(options: VerifyRequestOptions): VerificationResult {
  const current = options.now ?? Math.floor(Date.now() / 1000);
  if (typeof options.passportToken !== "string") {
    throw new AgentIDError(ErrorCode.MALFORMED, "invalid passport token");
  }

  // 1-3. Passport signature, audience, and time validity.
  const issuer = Passport.inspect(options.passportToken).iss;
  let key: KeyObject;
  try {
    key = options.resolveKey(issuer);
  } catch {
    throw new AgentIDError(ErrorCode.BAD_SIGNATURE, "unknown issuer key");
  }
  if (!(key instanceof KeyObject) || key.asymmetricKeyType !== "ed25519") {
    throw new AgentIDError(ErrorCode.BAD_SIGNATURE, "unknown issuer key");
  }
  const passport = Passport.verify(options.passportToken, key, {
    audience: options.audience,
    now: current,
    clockSkew: options.clockSkew,
  });

  // 3b. Revocation: reject a revoked passport before doing more work.
  if (options.revocationStore?.isRevoked(passport.jti)) {
    throw new AgentIDError(ErrorCode.REVOKED, "passport has been revoked");
  }

  // 3c. Proof of possession: a signed passport alone is a bearer credential.
  if (options.requireProofOfPossession) {
    if (options.proofOfPossession?.(options.passportToken) !== true) {
      throw new AgentIDError(
        ErrorCode.PROOF_OF_POSSESSION_INVALID,
        "caller did not prove possession of the holder key",
      );
    }
  }

  let chain: DelegationChain | undefined;
  let finalHop: HopClaims | undefined;
  let capabilities = [...passport.cap];

  // 4. Delegation chain validation.
  if (options.chainHeader !== undefined) {
    chain = DelegationChain.fromHeader(options.chainHeader);
    finalHop = chain.verify({
      passport,
      resolveKey: options.resolveKey,
      audience: options.audience,
      now: current,
      clockSkew: options.clockSkew,
    });
    capabilities = [...finalHop.cap];

    // 4b. Revocation: reject a revoked hop.
    if (options.revocationStore) {
      for (const hop of chain.hops) {
        if (options.revocationStore.isRevoked(hop.jti)) {
          throw new AgentIDError(ErrorCode.REVOKED, "delegation hop has been revoked");
        }
      }
    }

    // 5. Caveat evaluation across all hops.
    evaluateCaveats(chain.effectiveCaveats(), {
      request: options.requestContext,
      now: current,
      ignoreUnknown: options.ignoreUnknownCaveats,
    });
  }

  // 5b. Replay guard: record the request nonce and reject a repeat.
  if (options.nonceStore) {
    const nonce = options.requestContext?.nonce;
    if (typeof nonce !== "string" || nonce.length === 0) {
      throw new AgentIDError(ErrorCode.MALFORMED, "request is missing a nonce");
    }
    options.nonceStore.checkAndRecord(nonce, { now: current });
  }

  // 6. Capability check.
  if (
    options.requiredCapability !== undefined &&
    !capabilities.includes(options.requiredCapability)
  ) {
    throw new AgentIDError(
      ErrorCode.CAPABILITY_DENIED,
      `capability ${options.requiredCapability} not granted`,
    );
  }

  return {
    passport,
    chain,
    finalHop,
    capabilities,
    subject: finalHop?.sub ?? passport.sub,
  };
}
