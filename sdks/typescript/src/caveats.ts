/** Caveat evaluation (SPEC.md §5.3). */

import { Caveat } from "./chain.js";
import { AgentIDError, ErrorCode } from "./errors.js";

/** Caveat types understood by this implementation. */
export const KNOWN_CAVEAT_TYPES = new Set([
  "tool_allowlist",
  "max_calls",
  "time_window",
  "region",
  // v2: argument-level attenuation (bind the call, not just the tool name).
  "allowed_tables",
  "max_rows",
  "record_scope",
  // v2: egress / data-class restriction (block exfiltration via another tool).
  "data_class",
  "egress_allow",
  // v2: replay protection (per-request nonce).
  "nonce",
]);

export interface CaveatContext {
  tool?: string;
  calls?: number;
  region?: string;
  tables?: string[];
  rows?: number;
  scope?: Record<string, string>;
  data_classes?: string[];
  destination?: string;
  nonce?: string;
  [key: string]: unknown;
}

export interface EvaluateOptions {
  request?: CaveatContext;
  now?: number;
  ignoreUnknown?: boolean;
}

function nonemptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function nonnegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/**
 * Evaluate every caveat against the request context.
 *
 * Unknown caveat types fail closed unless `ignoreUnknown` is set (SPEC.md §5.3).
 */
export function evaluateCaveats(caveats: Caveat[], options: EvaluateOptions = {}): void {
  const ctx = options.request ?? {};
  const current = Math.floor((options.now ?? Date.now()) / 1000);

  for (const caveat of caveats) {
    if (!KNOWN_CAVEAT_TYPES.has(caveat.type)) {
      if (options.ignoreUnknown) continue;
      throw new AgentIDError(
        ErrorCode.CAVEAT_UNSATISFIED,
        `unknown caveat type: ${caveat.type}`,
      );
    }

    switch (caveat.type) {
      case "tool_allowlist": {
        const allowed = caveat.value;
        if (!Array.isArray(allowed) || !allowed.every(nonemptyString)) {
          throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid tool allowlist");
        }
        if (!nonemptyString(ctx.tool) || !allowed.includes(ctx.tool)) {
          throw new AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED,
            `tool ${String(ctx.tool)} not in allowlist`,
          );
        }
        break;
      }
      case "max_calls": {
        const limit = caveat.value;
        const used = ctx.calls;
        if (!nonnegativeInteger(limit) || limit === 0) {
          throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid call budget");
        }
        if (!nonnegativeInteger(used) || used >= limit) {
          throw new AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED,
            `call budget ${limit} exhausted or unavailable`,
          );
        }
        break;
      }
      case "time_window": {
        const window = caveat.value;
        if (
          window === null || typeof window !== "object" || Array.isArray(window) ||
          Object.keys(window).length !== 2 ||
          !Object.hasOwn(window, "start") || !Object.hasOwn(window, "end")
        ) {
          throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid time window");
        }
        const { start, end } = window as { start: unknown; end: unknown };
        if (!nonnegativeInteger(start) || !nonnegativeInteger(end) || start > end) {
          throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid time window");
        }
        if (!(start <= current && current <= end)) {
          throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "outside permitted time window");
        }
        break;
      }
      case "region": {
        if (!nonemptyString(caveat.value) || !nonemptyString(ctx.region) || ctx.region !== caveat.value) {
          throw new AgentIDError(
            ErrorCode.CAVEAT_UNSATISFIED,
            `region ${String(ctx.region)} != required ${String(caveat.value)}`,
          );
        }
        break;
      }
      case "allowed_tables": {
        evaluateAllowedTables(caveat.value, ctx);
        break;
      }
      case "max_rows": {
        evaluateMaxRows(caveat.value, ctx);
        break;
      }
      case "record_scope": {
        evaluateRecordScope(caveat.value, ctx);
        break;
      }
      case "data_class": {
        evaluateDataClass(caveat.value, ctx);
        break;
      }
      case "egress_allow": {
        evaluateEgressAllow(caveat.value, ctx);
        break;
      }
      case "nonce": {
        evaluateNonce(caveat.value, ctx);
        break;
      }
    }
  }
}

function stringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.every(nonemptyString);
}

/** Bind a read to a set of tables (SPEC.md §5.3, argument-level). */
function evaluateAllowedTables(value: unknown, ctx: CaveatContext): void {
  if (!stringArray(value)) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid allowed_tables");
  }
  if (!stringArray(ctx.tables)) {
    throw new AgentIDError(
      ErrorCode.CAVEAT_UNSATISFIED,
      "request does not declare tables it touches",
    );
  }
  const allowed = new Set(value);
  for (const table of ctx.tables) {
    if (!allowed.has(table)) {
      throw new AgentIDError(
        ErrorCode.CAVEAT_UNSATISFIED,
        `table ${table} not in allowed_tables`,
      );
    }
  }
}

/** Cap the number of rows a read may return (SPEC.md §5.3). */
function evaluateMaxRows(value: unknown, ctx: CaveatContext): void {
  if (!nonnegativeInteger(value) || value === 0) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid max_rows");
  }
  if (!nonnegativeInteger(ctx.rows)) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "request does not declare a row count");
  }
  if (ctx.rows > value) {
    throw new AgentIDError(
      ErrorCode.CAVEAT_UNSATISFIED,
      `requested ${ctx.rows} rows exceeds max_rows ${value}`,
    );
  }
}

/** Bind a read to a record scope, e.g. a single customer id (SPEC.md §5.3). */
function evaluateRecordScope(value: unknown, ctx: CaveatContext): void {
  if (value === null || typeof value !== "object" || Array.isArray(value) ||
    Object.keys(value).length === 0) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid record_scope");
  }
  const scope = ctx.scope;
  if (scope === null || typeof scope !== "object" || Array.isArray(scope)) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "request does not declare a record scope");
  }
  for (const [key, allowed] of Object.entries(value as Record<string, unknown>)) {
    if (!nonemptyString(key)) {
      throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid record_scope key");
    }
    const allowedValues = Array.isArray(allowed) ? allowed : [allowed];
    if (!stringArray(allowedValues)) {
      throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid record_scope value");
    }
    const actual = (scope as Record<string, unknown>)[key];
    if (!nonemptyString(actual) || !allowedValues.includes(actual)) {
      throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, `record scope ${key} out of bounds`);
    }
  }
}

/** Restrict the data classes a capability may return (SPEC.md §5.3). */
function evaluateDataClass(value: unknown, ctx: CaveatContext): void {
  if (!stringArray(value)) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid data_class");
  }
  if (!stringArray(ctx.data_classes)) {
    throw new AgentIDError(
      ErrorCode.CAVEAT_UNSATISFIED,
      "request does not declare emitted data classes",
    );
  }
  const permitted = new Set(value);
  for (const dataClass of ctx.data_classes) {
    if (!permitted.has(dataClass)) {
      throw new AgentIDError(
        ErrorCode.CAVEAT_UNSATISFIED,
        `data class ${dataClass} not permitted`,
      );
    }
  }
}

/** Restrict where a capability's results may flow (SPEC.md §5.3). */
function evaluateEgressAllow(value: unknown, ctx: CaveatContext): void {
  if (!stringArray(value)) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid egress_allow");
  }
  if (!nonemptyString(ctx.destination)) {
    throw new AgentIDError(
      ErrorCode.CAVEAT_UNSATISFIED,
      "request does not declare an egress destination",
    );
  }
  if (!value.includes(ctx.destination)) {
    throw new AgentIDError(
      ErrorCode.CAVEAT_UNSATISFIED,
      `egress destination ${ctx.destination} not permitted`,
    );
  }
}

/** Require a per-request nonce and reject a replay (SPEC.md §5.3). */
function evaluateNonce(value: unknown, ctx: CaveatContext): void {
  if (!nonemptyString(value)) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "invalid nonce caveat");
  }
  if (!nonemptyString(ctx.nonce) || ctx.nonce !== value) {
    throw new AgentIDError(ErrorCode.CAVEAT_UNSATISFIED, "nonce mismatch");
  }
}
