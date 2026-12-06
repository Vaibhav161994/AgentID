/** Top-level verification entry point (SPEC.md §6.2). */

import { KeyObject } from "node:crypto";

import { CaveatContext, evaluateCaveats } from "./caveats.js";
import { DelegationChain, HopClaims } from "./chain.js";
import { AgentIDError, ErrorCode } from "./errors.js";
import { Passport } from "./passport.js";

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

    // 5. Caveat evaluation across all hops.
    evaluateCaveats(chain.effectiveCaveats(), {
      request: options.requestContext,
      now: current,
      ignoreUnknown: options.ignoreUnknownCaveats,
    });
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
