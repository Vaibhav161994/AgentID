/**
 * Revocation of passports and delegation hops (SPEC.md §9).
 *
 * v0.1 had no revocation: a stolen or misbehaving credential stayed valid until
 * it expired. v2 adds a local-first revocation model so a verifier can honor a
 * revocation without a per-request cloud round-trip:
 *
 * - Short TTLs keep the exposure window small (`recommendedTtl`).
 * - Signed revocation lists are pulled periodically and cached locally.
 * - Per-chain nonces act as a cheap kill switch for a single compromised hop.
 */

import { KeyObject } from "node:crypto";

import { signJws, verifyJws } from "./crypto.js";
import { AgentIDError, ErrorCode } from "./errors.js";

/** Default recommended credential lifetime, in seconds (minutes, not hours). */
export const DEFAULT_TTL_SECONDS = 300;

/** Return a short, revocation-friendly credential lifetime. */
export function recommendedTtl(seconds: number = DEFAULT_TTL_SECONDS): number {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) {
    throw new Error("ttl must be a positive integer");
  }
  return seconds;
}

export interface RevocationListClaims {
  iss: string;
  iat: number;
  revoked: string[];
}

/** A signed list of revoked credential ids (`jti` values). */
export class RevocationList {
  readonly issuer: string;
  readonly issuedAt: number;
  readonly revoked: Set<string>;
  readonly token?: string;

  private constructor(issuer: string, issuedAt: number, revoked: Set<string>, token?: string) {
    this.issuer = issuer;
    this.issuedAt = issuedAt;
    this.revoked = revoked;
    this.token = token;
  }

  toClaims(): RevocationListClaims {
    return { iss: this.issuer, iat: this.issuedAt, revoked: [...this.revoked].sort() };
  }

  static fromClaims(claims: Record<string, unknown>, token?: string): RevocationList {
    if (
      claims === null || typeof claims !== "object" || Array.isArray(claims) ||
      typeof claims.iss !== "string" || claims.iss.length === 0 ||
      !Number.isSafeInteger(claims.iat) ||
      !Array.isArray(claims.revoked) ||
      !claims.revoked.every((j) => typeof j === "string" && j.length > 0)
    ) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid revocation list");
    }
    return new RevocationList(
      claims.iss,
      claims.iat as number,
      new Set(claims.revoked as string[]),
      token,
    );
  }

  /** Create and sign a revocation list. */
  static issue(options: {
    issuer: string;
    revoked: Iterable<string>;
    privateKey: KeyObject;
    now?: number;
  }): RevocationList {
    const issuedAt = options.now ?? Math.floor(Date.now() / 1000);
    const revoked = new Set(options.revoked);
    const claims: RevocationListClaims = {
      iss: options.issuer,
      iat: issuedAt,
      revoked: [...revoked].sort(),
    };
    const token = signJws(claims as unknown as Record<string, unknown>, options.privateKey);
    return new RevocationList(options.issuer, issuedAt, revoked, token);
  }

  /** Verify a signed revocation list and return it. */
  static verify(
    token: string,
    publicKey: KeyObject,
    options: { now?: number; maxAge?: number } = {},
  ): RevocationList {
    if (typeof token !== "string") {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid revocation list token");
    }
    const claims = verifyJws(token, publicKey);
    const rl = RevocationList.fromClaims(claims, token);
    if (options.maxAge !== undefined) {
      const current = options.now ?? Math.floor(Date.now() / 1000);
      if (!Number.isSafeInteger(options.maxAge) || options.maxAge < 0) {
        throw new AgentIDError(ErrorCode.MALFORMED, "invalid maxAge");
      }
      if (rl.issuedAt < current - options.maxAge) {
        throw new AgentIDError(ErrorCode.REVOKED, "revocation list is stale");
      }
    }
    return rl;
  }

  isRevoked(jti: string): boolean {
    return this.revoked.has(jti);
  }
}

/** A local cache of revocation lists, checked on every verification. */
export class RevocationStore {
  private revoked = new Set<string>();
  private updatedAt?: number;

  update(revocationList: RevocationList, options: { now?: number } = {}): void {
    if (!(revocationList instanceof RevocationList)) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid revocation list");
    }
    this.revoked = new Set(revocationList.revoked);
    this.updatedAt = options.now ?? Math.floor(Date.now() / 1000);
  }

  add(jti: string): void {
    if (typeof jti !== "string" || jti.length === 0) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid jti");
    }
    this.revoked.add(jti);
  }

  isRevoked(jti: string): boolean {
    return this.revoked.has(jti);
  }

  get lastUpdatedAt(): number | undefined {
    return this.updatedAt;
  }

  get size(): number {
    return this.revoked.size;
  }
}

/** Tracks seen per-request nonces to block replay inside the expiry window. */
export class NonceStore {
  private readonly seen = new Map<string, number>();
  private readonly maxEntries: number;

  constructor(options: { maxEntries?: number } = {}) {
    const maxEntries = options.maxEntries ?? 100_000;
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) {
      throw new Error("maxEntries must be a positive integer");
    }
    this.maxEntries = maxEntries;
  }

  /** Record `nonce`; throw if it has already been seen (replay). */
  checkAndRecord(nonce: string, options: { now?: number } = {}): void {
    if (typeof nonce !== "string" || nonce.length === 0) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid nonce");
    }
    if (this.seen.has(nonce)) {
      throw new AgentIDError(ErrorCode.REPLAY_DETECTED, "nonce has already been used");
    }
    this.seen.set(nonce, options.now ?? Math.floor(Date.now() / 1000));
    this.evictIfNeeded();
  }

  /** Mark a nonce as used so any future presentation is rejected. */
  revoke(nonce: string): void {
    if (typeof nonce !== "string" || nonce.length === 0) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid nonce");
    }
    this.seen.set(nonce, Math.floor(Date.now() / 1000));
  }

  private evictIfNeeded(): void {
    if (this.seen.size <= this.maxEntries) return;
    const ordered = [...this.seen.entries()].sort((a, b) => a[1] - b[1]);
    for (const [nonce] of ordered.slice(0, Math.floor(ordered.length / 2))) {
      this.seen.delete(nonce);
    }
  }

  get size(): number {
    return this.seen.size;
  }
}
