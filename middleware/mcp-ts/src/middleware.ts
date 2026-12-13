/** Core middleware: verify passports and enforce tool-level policy. */

import {
  AgentIDError,
  CaveatContext,
  ErrorCode,
  KeyResolver,
  NonceStore,
  RevocationStore,
  VerificationResult,
  verifyRequest,
} from "agentid-core";

import { extractCredentials } from "./transport.js";

/** Authorization policy for a single MCP tool. */
export interface ToolPolicy {
  /** Capability the caller must hold, e.g. `tool:sql_read`. */
  capability: string;
  /** If true, require approval from the server-owned approveRequest callback. */
  requireHumanApproval?: boolean;
  /** Optional region allowlist checked against the context. */
  allowedRegions?: string[];
  /** If true, the caller must prove possession of the passport holder key. */
  requireProofOfPossession?: boolean;
}

/** A single authorization decision, for the delegation audit trail (A7). */
export interface AuditRecord {
  tool: string;
  allowed: boolean;
  subject?: string;
  capabilities: string[];
  code?: string;
  error?: string;
  now?: number;
}

/** The outcome of an authorization check. */
export interface Decision {
  allowed: boolean;
  subject?: string;
  capabilities: string[];
  error?: string;
  code?: string;
}

export interface AuthorizeOptions {
  tool: string;
  headers?: Record<string, unknown>;
  meta?: Record<string, unknown>;
  context?: CaveatContext;
  now?: number;
}

export interface MiddlewareOptions {
  resolveKey: KeyResolver;
  audience?: string;
  policies?: Record<string, ToolPolicy>;
  defaultPolicy?: ToolPolicy;
  /** Server-owned approval check for the verified subject and requested tool. */
  approveRequest?: (subject: string, tool: string) => boolean;
  clockSkew?: number;
  ignoreUnknownCaveats?: boolean;
  /** Optional local cache of revoked ids (SPEC.md §9). */
  revocationStore?: RevocationStore;
  /** Optional replay guard; when set, every request must carry a fresh nonce. */
  nonceStore?: NonceStore;
  /** Returns true when the caller proves possession of the holder key. */
  proofOfPossession?: (passportToken: string) => boolean;
  /** Invoked once per authorization decision. */
  auditSink?: (record: AuditRecord) => void;
}

function deny(code: ErrorCode, detail: string): Decision {
  return { allowed: false, capabilities: [], error: detail, code };
}

/** Verifies AgentID credentials and enforces per-tool policy locally. */
export class AgentIDMiddleware {
  private readonly resolveKey: KeyResolver;
  private readonly audience?: string;
  private readonly policies: Record<string, ToolPolicy>;
  private readonly defaultPolicy?: ToolPolicy;
  private readonly approveRequest?: (subject: string, tool: string) => boolean;
  private readonly clockSkew: number;
  private readonly ignoreUnknownCaveats: boolean;
  private readonly revocationStore?: RevocationStore;
  private readonly nonceStore?: NonceStore;
  private readonly proofOfPossession?: (passportToken: string) => boolean;
  private readonly auditSink?: (record: AuditRecord) => void;

  constructor(options: MiddlewareOptions) {
    this.resolveKey = options.resolveKey;
    this.audience = options.audience;
    this.policies = options.policies ?? {};
    this.defaultPolicy = options.defaultPolicy;
    this.approveRequest = options.approveRequest;
    this.clockSkew = options.clockSkew ?? 60;
    this.ignoreUnknownCaveats = options.ignoreUnknownCaveats ?? false;
    this.revocationStore = options.revocationStore;
    this.nonceStore = options.nonceStore;
    this.proofOfPossession = options.proofOfPossession;
    this.auditSink = options.auditSink;
  }

  private record(record: AuditRecord): void {
    try {
      this.auditSink?.(record);
    } catch {
      // An audit sink must never break authorization.
    }
  }

  private deny(tool: string, code: ErrorCode, detail: string, now?: number): Decision {
    this.record({ tool, allowed: false, capabilities: [], code, error: detail, now });
    return deny(code, detail);
  }

  /** Authorize a tool call. Never throws; returns a Decision. */
  authorize(options: AuthorizeOptions): Decision {
    const policy = this.policies[options.tool] ?? this.defaultPolicy;
    if (policy === undefined) {
      return this.deny(options.tool, ErrorCode.CAPABILITY_DENIED, `no policy for tool ${options.tool}`, options.now);
    }

    const credentials = extractCredentials({ headers: options.headers, meta: options.meta });
    if (credentials.passport === undefined) {
      return this.deny(options.tool, ErrorCode.MALFORMED, "missing X-Agent-Passport", options.now);
    }

    const requestContext: CaveatContext = { ...(options.context ?? {}), tool: options.tool };

    let result: VerificationResult;
    try {
      result = verifyRequest({
        passportToken: credentials.passport,
        resolveKey: this.resolveKey,
        chainHeader: credentials.chain,
        audience: this.audience,
        requiredCapability: policy.capability,
        requestContext,
        now: options.now,
        clockSkew: this.clockSkew,
        ignoreUnknownCaveats: this.ignoreUnknownCaveats,
        revocationStore: this.revocationStore,
        nonceStore: this.nonceStore,
        requireProofOfPossession: policy.requireProofOfPossession,
        proofOfPossession: this.proofOfPossession,
      });
    } catch (err) {
      if (err instanceof AgentIDError) return this.deny(options.tool, err.code, err.detail, options.now);
      return this.deny(options.tool, ErrorCode.BAD_SIGNATURE, "credential verification failed", options.now);
    }

    if (policy.requireHumanApproval) {
      let approved = false;
      try {
        approved = this.approveRequest?.(result.subject, options.tool) === true;
      } catch {
        approved = false;
      }
      if (!approved) {
        return this.deny(options.tool, ErrorCode.CAVEAT_UNSATISFIED, "human approval required for this tool", options.now);
      }
    }

    if (policy.allowedRegions !== undefined) {
      const region = requestContext.region;
      if (typeof region !== "string" || !policy.allowedRegions.includes(region)) {
        return this.deny(options.tool, ErrorCode.CAVEAT_UNSATISFIED, "region not permitted", options.now);
      }
    }

    this.record({
      tool: options.tool,
      allowed: true,
      subject: result.subject,
      capabilities: [...result.capabilities],
      now: options.now,
    });
    return { allowed: true, subject: result.subject, capabilities: result.capabilities };
  }

  /**
   * Wrap a tool handler so it is authorized before it runs.
   *
   * The wrapped handler receives the original arguments plus a `decision` field.
   */
  guard<T extends Record<string, unknown>, R>(
    tool: string,
    handler: (args: T & { decision: Decision }) => R,
  ): (args: T & { headers?: Record<string, unknown>; meta?: Record<string, unknown>; context?: CaveatContext }) => R {
    return (args) => {
      const { headers, meta, context, ...rest } = args;
      const decision = this.authorize({ tool, headers, meta, context });
      if (!decision.allowed) {
        throw new Error(`${decision.code}: ${decision.error}`);
      }
      return handler({ ...(rest as T), decision });
    };
  }
}
