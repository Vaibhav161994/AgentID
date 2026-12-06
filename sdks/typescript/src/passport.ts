/** Agent Passport: signed identity documents for agents (SPEC.md §4). */

import { KeyObject } from "node:crypto";
import { randomUUID } from "node:crypto";

import { decodeJwsUnverified, signJws, thumbprint, verifyJws } from "./crypto.js";
import { AgentIDError, ErrorCode } from "./errors.js";

export type Audience = string | string[];

export interface PassportClaims {
  iss: string;
  sub: string;
  aud: Audience;
  iat: number;
  exp: number;
  jti: string;
  cap: string[];
  cnf: { jkt: string };
  ctx?: Record<string, unknown>;
  nbf?: number;
  parent_jti?: string;
}

const REQUIRED_CLAIMS = ["iss", "sub", "aud", "iat", "exp", "jti", "cap", "cnf"] as const;

export function audienceList(aud: Audience): string[] {
  return Array.isArray(aud) ? [...aud] : [aud];
}

export function nonemptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

export function timestampValid(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

export function commonClaimsValid(claims: Record<string, unknown>): boolean {
  const aud = claims.aud;
  return (
    [claims.iss, claims.sub, claims.jti].every(nonemptyString) &&
    (nonemptyString(aud) || (Array.isArray(aud) && aud.length > 0 && aud.every(nonemptyString))) &&
    Array.isArray(claims.cap) && claims.cap.every(nonemptyString) &&
    timestampValid(claims.iat) && timestampValid(claims.exp) && claims.exp > claims.iat
  );
}

export interface IssueOptions {
  issuer: string;
  subject: string;
  audience: Audience;
  capabilities: string[];
  privateKey: KeyObject;
  ttlSeconds?: number;
  context?: Record<string, unknown>;
  parentJti?: string;
  notBefore?: number;
  jti?: string;
  now?: number;
}

export interface VerifyOptions {
  audience?: string;
  now?: number;
  clockSkew?: number;
}

/** An Agent Passport: a signed, self-contained identity document. */
export class Passport {
  readonly iss: string;
  readonly sub: string;
  readonly aud: Audience;
  readonly cap: string[];
  readonly iat: number;
  readonly exp: number;
  readonly jti: string;
  readonly cnf: { jkt: string };
  readonly ctx?: Record<string, unknown>;
  readonly nbf?: number;
  readonly parent_jti?: string;
  readonly token?: string;

  private constructor(claims: PassportClaims, token?: string) {
    this.iss = claims.iss;
    this.sub = claims.sub;
    this.aud = claims.aud;
    this.cap = [...claims.cap];
    this.iat = claims.iat;
    this.exp = claims.exp;
    this.jti = claims.jti;
    this.cnf = { ...claims.cnf };
    this.ctx = claims.ctx;
    this.nbf = claims.nbf;
    this.parent_jti = claims.parent_jti;
    this.token = token;
  }

  /** Create and sign a new passport. */
  static issue(options: IssueOptions): Passport {
    const issuedAt = options.now ?? Math.floor(Date.now() / 1000);
    const claims: PassportClaims = {
      iss: options.issuer,
      sub: options.subject,
      aud: options.audience,
      cap: [...new Set(options.capabilities)].sort(),
      iat: issuedAt,
      exp: issuedAt + (options.ttlSeconds ?? 3600),
      jti: options.jti ?? randomUUID(),
      cnf: { jkt: thumbprint(options.privateKey) },
    };
    if (options.context !== undefined) claims.ctx = options.context;
    if (options.notBefore !== undefined) claims.nbf = options.notBefore;
    if (options.parentJti !== undefined) claims.parent_jti = options.parentJti;

    const token = signJws(claims as unknown as Record<string, unknown>, options.privateKey);
    return new Passport(claims, token);
  }

  /** Return the JWT claim set, omitting unset optional claims. */
  toClaims(): PassportClaims {
    const claims: PassportClaims = {
      iss: this.iss,
      sub: this.sub,
      aud: this.aud,
      iat: this.iat,
      exp: this.exp,
      jti: this.jti,
      cap: this.cap,
      cnf: this.cnf,
    };
    if (this.ctx !== undefined) claims.ctx = this.ctx;
    if (this.nbf !== undefined) claims.nbf = this.nbf;
    if (this.parent_jti !== undefined) claims.parent_jti = this.parent_jti;
    return claims;
  }

  /** Build a passport from a decoded claim set, validating required fields. */
  static fromClaims(claims: Record<string, unknown>, token?: string): Passport {
    if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
      throw new AgentIDError(ErrorCode.MALFORMED, "passport claims must be an object");
    }
    const missing = REQUIRED_CLAIMS.filter((c) => !(c in claims));
    if (missing.length > 0) {
      throw new AgentIDError(ErrorCode.MALFORMED, `missing claims: ${missing.join(", ")}`);
    }
    const cnf = claims.cnf;
    if (!commonClaimsValid(claims) || cnf === null || typeof cnf !== "object" ||
      Array.isArray(cnf) || typeof (cnf as Record<string, unknown>).jkt !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test((cnf as { jkt: string }).jkt) ||
      ("nbf" in claims && !timestampValid(claims.nbf)) ||
      ("parent_jti" in claims && !nonemptyString(claims.parent_jti)) ||
      ("ctx" in claims && (claims.ctx === null || typeof claims.ctx !== "object" || Array.isArray(claims.ctx)))) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid passport claims");
    }
    return new Passport(claims as unknown as PassportClaims, token);
  }

  /** Verify a passport token and return the parsed passport. */
  static verify(token: string, publicKey: KeyObject, options: VerifyOptions = {}): Passport {
    if (typeof token !== "string") {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid passport token");
    }
    const claims = verifyJws(token, publicKey);
    const passport = Passport.fromClaims(claims, token);
    const current = options.now ?? Math.floor(Date.now() / 1000);
    const skew = options.clockSkew ?? 60;
    if (!timestampValid(skew) || skew < 0 || skew > 300) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid clock skew");
    }
    if (passport.iat > current + skew) {
      throw new AgentIDError(ErrorCode.NOT_YET_VALID, "passport issued in the future");
    }

    if (passport.exp < current - skew) {
      throw new AgentIDError(ErrorCode.EXPIRED, "passport has expired");
    }
    if (passport.nbf !== undefined && passport.nbf > current + skew) {
      throw new AgentIDError(ErrorCode.NOT_YET_VALID, "passport is not yet valid");
    }
    // The signed confirmation identifies a holder key; caller possession needs external proof.
    if (options.audience !== undefined && !audienceList(passport.aud).includes(options.audience)) {
      throw new AgentIDError(
        ErrorCode.AUDIENCE_MISMATCH,
        `audience ${options.audience} not permitted`,
      );
    }
    return passport;
  }

  /** Decode a passport without verifying it. For debugging only. */
  static inspect(token: string): Passport {
    if (typeof token !== "string") {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid passport token");
    }
    return Passport.fromClaims(decodeJwsUnverified(token), token);
  }

  /** Return true if `capability` is granted by this passport. */
  hasCapability(capability: string): boolean {
    return this.cap.includes(capability);
  }

  /** Return the audience list, normalizing a scalar `aud`. */
  audiences(): string[] {
    return audienceList(this.aud);
  }
}
