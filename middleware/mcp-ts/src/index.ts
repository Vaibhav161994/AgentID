/**
 * Drop-in MCP middleware for AgentID passport verification and tool authorization.
 *
 * @example
 * ```ts
 * import { AgentIDMiddleware } from "agentid-mcp";
 *
 * const middleware = new AgentIDMiddleware({
 *   resolveKey: (iss) => publicKeys[iss],
 *   audience: "mcp://tools.acme.internal",
 *   policies: {
 *     sql_read: { capability: "tool:sql_read" },
 *     sql_write: { capability: "tool:sql_write", requireHumanApproval: true },
 *   },
 * });
 *
 * const decision = middleware.authorize({
 *   tool: "sql_read",
 *   headers: { "X-Agent-Passport": passportToken },
 * });
 * if (!decision.allowed) throw new Error(decision.error);
 * ```
 */

export { AgentIDMiddleware } from "./middleware.js";
export type {
  AuditRecord,
  AuthorizeOptions,
  Decision,
  MiddlewareOptions,
  ToolPolicy,
} from "./middleware.js";
export {
  CHAIN_HEADER,
  CHAIN_META_KEY,
  PASSPORT_HEADER,
  PASSPORT_META_KEY,
  extractCredentials,
} from "./transport.js";
export type { Credentials, ExtractOptions } from "./transport.js";

export const VERSION = "0.2.0-alpha.1";
