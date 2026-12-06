/** Caveat evaluation (SPEC.md §5.3). */

import { Caveat } from "./chain.js";
import { AgentIDError, ErrorCode } from "./errors.js";

/** Caveat types understood by this implementation. */
export const KNOWN_CAVEAT_TYPES = new Set([
  "tool_allowlist",
  "max_calls",
  "time_window",
  "region",
]);

export interface CaveatContext {
  tool?: string;
  calls?: number;
  region?: string;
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
    }
  }
}
