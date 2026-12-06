/** Credential extraction from MCP transports (SPEC.md §6.1). */

export const PASSPORT_HEADER = "x-agent-passport";
export const CHAIN_HEADER = "x-delegation-chain";
export const PASSPORT_META_KEY = "agentid.passport";
export const CHAIN_META_KEY = "agentid.chain";

export interface Credentials {
  passport?: string;
  chain?: string;
}

export interface ExtractOptions {
  headers?: Record<string, unknown>;
  meta?: Record<string, unknown>;
}

function getHeader(headers: Record<string, unknown>, name: string): string | undefined {
  if (name in headers) return headers[name] as string;
  const lowered = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowered) return value as string;
  }
  return undefined;
}

/**
 * Extract AgentID credentials from headers and/or MCP `_meta`.
 *
 * Headers take precedence over `_meta` when both are present.
 */
export function extractCredentials(options: ExtractOptions = {}): Credentials {
  let passport: string | undefined;
  let chain: string | undefined;

  if (options.headers) {
    passport = getHeader(options.headers, PASSPORT_HEADER);
    chain = getHeader(options.headers, CHAIN_HEADER);
  }
  if (options.meta) {
    if (passport === undefined) passport = options.meta[PASSPORT_META_KEY] as string | undefined;
    if (chain === undefined) chain = options.meta[CHAIN_META_KEY] as string | undefined;
  }

  return { passport, chain };
}
