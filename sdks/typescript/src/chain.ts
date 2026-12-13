/** Delegation chains with capability attenuation (SPEC.md §5). */

import { KeyObject, randomUUID } from "node:crypto";

import { b64urlDecode, b64urlEncode, decodeJwsUnverified, signJws, verifyJws } from "./crypto.js";
import { AgentIDError, ErrorCode } from "./errors.js";
import { Audience, Passport, audienceList, commonClaimsValid, nonemptyString, timestampValid } from "./passport.js";

export interface Caveat {
  type: string;
  value: unknown;
}

export interface HopClaims {
  iss: string;
  sub: string;
  aud: Audience;
  iat: number;
  exp: number;
  jti: string;
  parent_jti: string;
  cap: string[];
  hop: number;
  cav: Caveat[];
}

const HOP_REQUIRED = ["iss", "sub", "aud", "iat", "exp", "jti", "parent_jti", "cap", "hop"] as const;

export interface DelegateOptions {
  delegatee: string;
  capabilities: string[];
  privateKey: KeyObject;
  audience?: Audience;
  caveats?: Caveat[];
  ttlSeconds?: number;
  now?: number;
}

export interface ChainVerifyOptions {
  passport: Passport;
  resolveKey: (issuer: string) => KeyObject;
  audience?: string;
  now?: number;
  clockSkew?: number;
  /** Caveats attached to the root passport, if any (SPEC.md §5.2, v2). */
  passportCaveats?: Caveat[];
}

/** An ordered list of hops, from the root grant to the latest delegation. */
export class DelegationChain {
  readonly hops: HopClaims[];
  private readonly tokens: string[];

  private constructor(hops: HopClaims[], tokens: string[]) {
    this.hops = hops;
    this.tokens = tokens;
  }

  /** Begin a chain by delegating from a passport to a first delegatee. */
  static start(parent: Passport, options: DelegateOptions): DelegationChain {
    const current = options.now ?? Math.floor(Date.now() / 1000);
    const caps = [...new Set(options.capabilities)].sort();
    if (!caps.every((c) => parent.cap.includes(c))) {
      throw new AgentIDError(
        ErrorCode.ATTENUATION_VIOLATION,
        "delegated capabilities exceed parent capabilities",
      );
    }
    const exp =
      options.ttlSeconds === undefined
        ? parent.exp
        : Math.min(parent.exp, current + options.ttlSeconds);

    const hop: HopClaims = {
      iss: parent.sub,
      sub: options.delegatee,
      aud: options.audience ?? parent.aud,
      iat: current,
      exp,
      jti: randomUUID(),
      parent_jti: parent.jti,
      cap: caps,
      hop: 0,
      cav: options.caveats ?? [],
    };
    const token = signJws(hop as unknown as Record<string, unknown>, options.privateKey);
    return new DelegationChain([hop], [token]);
  }

  /** Append a hop that further narrows authority. Returns a new chain. */
  delegate(options: DelegateOptions): DelegationChain {
    if (this.hops.length === 0) {
      throw new AgentIDError(ErrorCode.CHAIN_BROKEN, "cannot delegate from an empty chain");
    }
    const parent = this.hops[this.hops.length - 1];
    const current = options.now ?? Math.floor(Date.now() / 1000);
    const caps = [...new Set(options.capabilities)].sort();
    if (!caps.every((c) => parent.cap.includes(c))) {
      throw new AgentIDError(
        ErrorCode.ATTENUATION_VIOLATION,
        "delegated capabilities exceed parent capabilities",
      );
    }
    const exp =
      options.ttlSeconds === undefined
        ? parent.exp
        : Math.min(parent.exp, current + options.ttlSeconds);

    const hop: HopClaims = {
      iss: parent.sub,
      sub: options.delegatee,
      aud: options.audience ?? parent.aud,
      iat: current,
      exp,
      jti: randomUUID(),
      parent_jti: parent.jti,
      cap: caps,
      hop: parent.hop + 1,
      cav: options.caveats ?? [],
    };
    const token = signJws(hop as unknown as Record<string, unknown>, options.privateKey);
    return new DelegationChain([...this.hops, hop], [...this.tokens, token]);
  }

  /** Encode the chain as a base64url JSON array of compact JWS strings. */
  toHeader(): string {
    return b64urlEncode(Buffer.from(JSON.stringify(this.tokens), "utf-8"));
  }

  private static parseHop(claims: Record<string, unknown>): HopClaims {
    if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
      throw new AgentIDError(ErrorCode.MALFORMED, "hop claims must be an object");
    }
    const missing = HOP_REQUIRED.filter((c) => !(c in claims));
    if (missing.length > 0) {
      throw new AgentIDError(ErrorCode.MALFORMED, `hop missing claims: ${missing.join(", ")}`);
    }
    const cav = claims.cav ?? [];
    if (!commonClaimsValid(claims) || !nonemptyString(claims.parent_jti) ||
      !timestampValid(claims.hop) || claims.hop < 0 || !Array.isArray(cav) ||
      !cav.every((c) => c !== null && typeof c === "object" && !Array.isArray(c) &&
        nonemptyString(c.type) && Object.hasOwn(c, "value"))) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid hop claims");
    }
    return { ...claims, cav } as unknown as HopClaims;
  }

  /** Decode a chain from its transport header value. */
  static fromHeader(header: string): DelegationChain {
    if (typeof header !== "string" || !header) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid delegation chain header");
    }
    let tokens: unknown;
    try {
      tokens = JSON.parse(b64urlDecode(header).toString("utf-8"));
    } catch {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid delegation chain header");
    }
    if (!Array.isArray(tokens) || tokens.length === 0 || !tokens.every((t) => typeof t === "string")) {
      throw new AgentIDError(ErrorCode.MALFORMED, "delegation chain must be a nonempty list of tokens");
    }
    const hops = tokens.map((t) => DelegationChain.parseHop(decodeJwsUnverified(t)));
    return new DelegationChain(hops, tokens);
  }

  /** Verify the whole chain against a root passport. Returns the final hop. */
  verify(options: ChainVerifyOptions): HopClaims {
    if (this.hops.length === 0) {
      throw new AgentIDError(ErrorCode.CHAIN_BROKEN, "empty delegation chain");
    }
    const current = options.now ?? Math.floor(Date.now() / 1000);
    const skew = options.clockSkew ?? 60;

    let parentCap = new Set(options.passport.cap);
    let parentExp = options.passport.exp;
    let parentJti = options.passport.jti;
    let parentSub = options.passport.sub;
    let parentIat = options.passport.iat;
    let parentCaveats: Caveat[] = options.passportCaveats ?? [];
    let finalHop: HopClaims | undefined;
    if (!timestampValid(skew) || skew < 0 || skew > 300) {
      throw new AgentIDError(ErrorCode.MALFORMED, "invalid clock skew");
    }

    for (let index = 0; index < this.hops.length; index++) {
      const token = this.tokens[index];
      const unverified = decodeJwsUnverified(token);
      if (unverified === null || typeof unverified !== "object" ||
        Array.isArray(unverified) || !nonemptyString(unverified.iss)) {
        throw new AgentIDError(ErrorCode.MALFORMED, "invalid hop issuer");
      }
      if (unverified.iss !== parentSub) {
        throw new AgentIDError(ErrorCode.CHAIN_BROKEN, "hop issuer is not parent subject");
      }
      let key: KeyObject;
      try {
        key = options.resolveKey(unverified.iss);
      } catch {
        throw new AgentIDError(ErrorCode.BAD_SIGNATURE, "unknown issuer key");
      }
      if (!(key instanceof KeyObject) || key.asymmetricKeyType !== "ed25519") {
        throw new AgentIDError(ErrorCode.BAD_SIGNATURE, "unknown issuer key");
      }
      const hop = DelegationChain.parseHop(verifyJws(token, key));

      if (hop.iss !== parentSub) {
        throw new AgentIDError(ErrorCode.CHAIN_BROKEN, "hop issuer is not parent subject");
      }
      if (hop.hop !== index) {
        throw new AgentIDError(ErrorCode.CHAIN_BROKEN, `hop index ${hop.hop} != ${index}`);
      }
      if (hop.parent_jti !== parentJti) {
        throw new AgentIDError(ErrorCode.CHAIN_BROKEN, "parent_jti does not link to parent");
      }
      if (!hop.cap.every((c) => parentCap.has(c))) {
        throw new AgentIDError(
          ErrorCode.ATTENUATION_VIOLATION,
          "capabilities expand across hops",
        );
      }
      // v2: caveats are additive. A hop MUST NOT remove or weaken a parent caveat.
      checkCaveatSubset(parentCaveats, hop.cav, index);
      if (hop.iat < parentIat - skew) {
        throw new AgentIDError(ErrorCode.CHAIN_BROKEN, "hop predates its parent");
      }
      if (hop.iat > current + skew) {
        throw new AgentIDError(ErrorCode.NOT_YET_VALID, `hop ${index} issued in the future`);
      }
      if (hop.exp > parentExp) {
        throw new AgentIDError(ErrorCode.ATTENUATION_VIOLATION, "expiry expands across hops");
      }
      if (hop.exp < current - skew) {
        throw new AgentIDError(ErrorCode.EXPIRED, `hop ${index} has expired`);
      }
      if (options.audience !== undefined && !audienceList(hop.aud).includes(options.audience)) {
        throw new AgentIDError(ErrorCode.AUDIENCE_MISMATCH, `hop ${index} audience mismatch`);
      }

      parentCap = new Set(hop.cap);
      parentExp = hop.exp;
      parentJti = hop.jti;
      parentSub = hop.sub;
      parentIat = hop.iat;
      parentCaveats = hop.cav;
      finalHop = hop;
      this.hops[index] = hop;
    }

    return finalHop!;
  }

  /** Return the capabilities of the final hop (the effective grant). */
  effectiveCapabilities(): string[] {
    return this.hops.length > 0 ? [...this.hops[this.hops.length - 1].cap] : [];
  }

  /** Return all caveats accumulated across every hop. */
  effectiveCaveats(): Caveat[] {
    return this.hops.flatMap((hop) => hop.cav);
  }

  get length(): number {
    return this.hops.length;
  }
}

function caveatKey(caveat: Caveat): string {
  return JSON.stringify(caveat, Object.keys(caveat).sort());
}

/**
 * Enforce that a hop's caveats are a superset of its parent's (SPEC.md §5.2).
 *
 * Caveats are additive: a hop may add caveats but must not drop or weaken an
 * inherited one. Comparison is by canonical form, so a re-encoded but identical
 * caveat still counts as present.
 */
function checkCaveatSubset(parent: Caveat[], child: Caveat[], index: number): void {
  const childKeys = new Set(child.map(caveatKey));
  for (const caveat of parent) {
    if (!childKeys.has(caveatKey(caveat))) {
      throw new AgentIDError(
        ErrorCode.ATTENUATION_VIOLATION,
        `hop ${index} drops or weakens an inherited caveat`,
      );
    }
  }
}
