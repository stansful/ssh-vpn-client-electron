import { describe, expect, it } from "vitest";
import { buildXrayConfig } from "../src/core/proxy/xray-config.js";
import { dohConfigUrl, dohHost, resolveDohEndpoint } from "../src/service/doh.js";
import { DEFAULT_DOH_URL, DEFAULT_SETTINGS } from "../src/shared/defaults.js";
import { validateDohUrl } from "../src/shared/validation.js";

const VLESS = "vless://id@proxy.example.com:443?type=tcp&security=tls#a";

describe("DNS-over-HTTPS defaults", () => {
  it("is on, with the Cloudflare endpoint", () => {
    expect(DEFAULT_SETTINGS.dohEnabled).toBe(true);
    expect(DEFAULT_SETTINGS.dohUrl).toBe(DEFAULT_DOH_URL);
    expect(validateDohUrl(DEFAULT_DOH_URL).ok).toBe(true);
  });
});

describe("validateDohUrl", () => {
  it("accepts https endpoints, with and without a path and a port", () => {
    for (const url of ["https://1.1.1.1/dns-query", "https://dns.example.com/dns-query", "https://dns.example.com", "https://dns.example.com:8443/dns-query", " https://1.1.1.1/dns-query "]) {
      expect(validateDohUrl(url)).toEqual({ ok: true });
    }
  });

  it("refuses anything Xray and the helper could not use", () => {
    for (const url of ["", "   ", "http://1.1.1.1/dns-query", "1.1.1.1", "dns.example.com/dns-query", "https://", "ftp://dns.example.com", "https://user:pass@dns.example.com/dns-query", "https://dns.example.com/dns-query#x"]) {
      expect(validateDohUrl(url).ok, url).toBe(false);
    }
  });

  it("refuses an endpoint longer than the limit", () => {
    expect(validateDohUrl(`https://dns.example.com/${"a".repeat(600)}`).ok).toBe(false);
  });
});

describe("dohHost", () => {
  it("reads the host, without the brackets of an IPv6 literal", () => {
    expect(dohHost("https://1.1.1.1/dns-query")).toBe("1.1.1.1");
    expect(dohHost("https://[2606:4700:4700::1111]/dns-query")).toBe("2606:4700:4700::1111");
    expect(dohHost("not a url")).toBeUndefined();
  });
});

describe("resolveDohEndpoint", () => {
  it("is off unless the setting is on", async () => {
    const resolve = async () => {
      throw new Error("must not look anything up");
    };
    await expect(resolveDohEndpoint(false, DEFAULT_DOH_URL, resolve)).resolves.toBeUndefined();
    await expect(resolveDohEndpoint(undefined, DEFAULT_DOH_URL, resolve)).resolves.toBeUndefined();
    await expect(resolveDohEndpoint(true, undefined, resolve)).resolves.toBeUndefined();
  });

  it("uses an address literal as it is, without a lookup", async () => {
    await expect(resolveDohEndpoint(true, "https://1.1.1.1/dns-query", async () => {
      throw new Error("must not look anything up");
    })).resolves.toEqual({ url: "https://1.1.1.1/dns-query", addresses: ["1.1.1.1"] });
  });

  it("resolves a host name to every address it answers with, once each", async () => {
    const asked: string[] = [];
    const endpoint = await resolveDohEndpoint(true, " https://dns.example.com/dns-query ", async (host) => {
      asked.push(host);
      return ["203.0.113.9", "203.0.113.9", "2001:db8::9", "not-an-address"];
    });
    expect(asked).toEqual(["dns.example.com"]);
    expect(endpoint).toEqual({ url: "https://dns.example.com/dns-query", addresses: ["203.0.113.9", "2001:db8::9"] });
  });

  it("falls back to the network resolver rather than failing", async () => {
    await expect(resolveDohEndpoint(true, "https://dns.example.com/dns-query", async () => {
      throw new Error("ENOTFOUND");
    })).resolves.toBeUndefined();
    await expect(resolveDohEndpoint(true, "https://dns.example.com/dns-query", async () => [])).resolves.toBeUndefined();
    await expect(resolveDohEndpoint(true, "http://dns.example.com/dns-query", async () => ["203.0.113.9"])).resolves.toBeUndefined();
  });
});

describe("dohConfigUrl", () => {
  it("is the trimmed endpoint while DoH is on, and nothing otherwise", () => {
    expect(dohConfigUrl(true, " https://1.1.1.1/dns-query ")).toBe("https://1.1.1.1/dns-query");
    expect(dohConfigUrl(false, "https://1.1.1.1/dns-query")).toBeUndefined();
    expect(dohConfigUrl(undefined, "https://1.1.1.1/dns-query")).toBeUndefined();
    expect(dohConfigUrl(true, "http://1.1.1.1/dns-query")).toBeUndefined();
  });
});

describe("buildXrayConfig", () => {
  const config = (dohUrl?: string): Record<string, unknown> =>
    JSON.parse(buildXrayConfig({ rawUri: VLESS, socksHost: "127.0.0.1", socksPort: 10808, dohUrl })) as Record<string, unknown>;

  it("resolves through the endpoint, with the system resolver behind it", () => {
    expect(config("https://1.1.1.1/dns-query").dns).toEqual({
      servers: ["https://1.1.1.1/dns-query", "localhost"],
      queryStrategy: "UseIP"
    });
  });

  it("leaves DNS to the machine when DoH is off", () => {
    expect(config().dns).toBeUndefined();
  });
});
