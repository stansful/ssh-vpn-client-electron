import { isIP } from "node:net";
import { lookup } from "node:dns/promises";
import { validateDohUrl } from "../shared/validation.js";

/**
 * The DNS-over-HTTPS endpoint a session uses, with the addresses its host
 * resolves to.
 *
 * The addresses are resolved here, before the TUN adapter owns the default
 * route: the helper cannot resolve the name itself - its own lookups would go
 * straight back into the adapter it just captured - and a name that resolves to
 * several addresses must contribute all of them, or a DoH request would leave
 * through one the routes do not keep off the adapter.
 */
export interface DoHEndpoint {
  /** The endpoint exactly as it is sent to Xray and to the helper. */
  url: string;
  /** Every address the endpoint's host resolves to; never empty. */
  addresses: string[];
}

export type HostResolver = (host: string) => Promise<string[]>;

async function resolveHostAddresses(host: string): Promise<string[]> {
  const answers = await lookup(host, { all: true, verbatim: true });
  return answers.map((answer) => answer.address);
}

/**
 * The endpoint a connect request asks for, or undefined when DoH is off, the
 * URL is not a valid endpoint, or its host could not be resolved. Every one of
 * those falls back to the network's own resolver rather than failing the
 * session: DoH that cannot be reached must cost privacy for a moment, not the
 * connection.
 */
export async function resolveDohEndpoint(
  enabled: boolean | undefined,
  url: string | undefined,
  resolveHost: HostResolver = resolveHostAddresses
): Promise<DoHEndpoint | undefined> {
  if (enabled !== true || typeof url !== "string") {
    return undefined;
  }
  const endpoint = url.trim();
  if (!validateDohUrl(endpoint).ok) {
    return undefined;
  }
  const host = dohHost(endpoint);
  if (!host) {
    return undefined;
  }
  if (isIP(host)) {
    return { url: endpoint, addresses: [host] };
  }
  try {
    const addresses = [...new Set((await resolveHost(host)).filter((address) => isIP(address) !== 0))];
    return addresses.length > 0 ? { url: endpoint, addresses } : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The endpoint to put in Xray's own `dns` section, or undefined when DoH is
 * off or the URL is not a valid endpoint. Xray resolves the host itself, so
 * nothing is looked up here.
 */
export function dohConfigUrl(enabled: boolean | undefined, url: string | undefined): string | undefined {
  if (enabled !== true || typeof url !== "string") {
    return undefined;
  }
  const endpoint = url.trim();
  return validateDohUrl(endpoint).ok ? endpoint : undefined;
}

/** The host of an endpoint URL, without the brackets an IPv6 literal carries. */
export function dohHost(url: string): string | undefined {
  try {
    const parsed = new URL(url);
    const hostname = parsed.hostname;
    const host = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
    return host || undefined;
  } catch {
    return undefined;
  }
}
