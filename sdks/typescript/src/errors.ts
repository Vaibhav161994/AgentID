/**
 * Deterministic error codes for AgentID verification failures (SPEC.md §7).
 *
 * All verification failures are fail-closed and surface one of these codes so
 * callers (and middleware) can react predictably.
 */

export enum ErrorCode {
  MALFORMED = "AGENTID_MALFORMED",
  BAD_SIGNATURE = "AGENTID_BAD_SIGNATURE",
  EXPIRED = "AGENTID_EXPIRED",
  NOT_YET_VALID = "AGENTID_NOT_YET_VALID",
  AUDIENCE_MISMATCH = "AGENTID_AUDIENCE_MISMATCH",
  CHAIN_BROKEN = "AGENTID_CHAIN_BROKEN",
  ATTENUATION_VIOLATION = "AGENTID_ATTENUATION_VIOLATION",
  CAVEAT_UNSATISFIED = "AGENTID_CAVEAT_UNSATISFIED",
  CAPABILITY_DENIED = "AGENTID_CAPABILITY_DENIED",
  REVOKED = "AGENTID_REVOKED",
  REPLAY_DETECTED = "AGENTID_REPLAY_DETECTED",
  PROOF_OF_POSSESSION_REQUIRED = "AGENTID_PROOF_OF_POSSESSION_REQUIRED",
  PROOF_OF_POSSESSION_INVALID = "AGENTID_PROOF_OF_POSSESSION_INVALID",
}

/** Raised when a passport or delegation chain fails verification. */
export class AgentIDError extends Error {
  readonly code: ErrorCode;
  readonly detail: string;

  constructor(code: ErrorCode, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "AgentIDError";
    this.code = code;
    this.detail = detail;
  }

  /** JSON-serializable representation safe to return to callers. */
  toJSON(): { error: ErrorCode; detail: string } {
    return { error: this.code, detail: this.detail };
  }
}
