/**
 * AgentID: vendor-neutral cryptographic identity and delegation for AI agents.
 *
 * @example
 * ```ts
 * import { Passport, verifyRequest, generateKeyPair } from "agentid-core";
 *
 * const { privateKey } = generateKeyPair();
 * const passport = Passport.issue({
 *   issuer: "did:agentid:org:acme",
 *   subject: "did:agentid:agent:orchestrator-01",
 *   audience: "mcp://tools.acme.internal",
 *   capabilities: ["tool:sql_read"],
 *   privateKey,
 * });
 *
 * const result = verifyRequest({
 *   passportToken: passport.token!,
 *   resolveKey: () => privateKey,
 *   audience: "mcp://tools.acme.internal",
 *   requiredCapability: "tool:sql_read",
 * });
 * ```
 */

export { KNOWN_CAVEAT_TYPES, evaluateCaveats } from "./caveats.js";
export type { CaveatContext, EvaluateOptions } from "./caveats.js";
export { DelegationChain } from "./chain.js";
export type { Caveat, DelegateOptions, HopClaims } from "./chain.js";
export {
  ALG,
  b64urlDecode,
  b64urlEncode,
  canonicalJson,
  decodeJwsUnverified,
  generateKeyPair,
  privateKeyFromRaw,
  publicKeyFromRaw,
  rawPublicKey,
  signJws,
  thumbprint,
  verifyJws,
} from "./crypto.js";
export { AgentIDError, ErrorCode } from "./errors.js";
export { Passport, audienceList } from "./passport.js";
export type { Audience, IssueOptions, PassportClaims, VerifyOptions } from "./passport.js";
export {
  DEFAULT_TTL_SECONDS,
  NonceStore,
  RevocationList,
  RevocationStore,
  recommendedTtl,
} from "./revocation.js";
export type { RevocationListClaims } from "./revocation.js";
export { verifyRequest } from "./verifier.js";
export type { KeyResolver, VerificationResult, VerifyRequestOptions } from "./verifier.js";

export const VERSION = "0.2.0-alpha.1";
