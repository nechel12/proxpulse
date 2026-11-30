import { afterEach, describe, expect, it, vi } from "vitest";
import { GeoCacheStore, geoKey, stripProxyCredentials } from "./geo-store.ts";
import type { ProxyResult } from "./types.ts";

const result = {
  proxy: "u:p@1.2.3.4:8080",
  url: "http://u:p@1.2.3.4:8080",
  alive: true,
  transport_reachable: true,
  target_response_valid: true,
  target_confirmed: true,
  judge_status: "not_configured",
  ip: "5.6.7.8",
  country: "Testland",
  country_code: "TL",
  city: "Testville",
  isp: "ISP",
  org: "ORG",
  asn: "AS1",
  ip_type: "residential",
} as ProxyResult;

function memoryStorage(initial: Record<string, string> = {}) {
  const data = new Map(Object.entries(initial));
  return {
    data,
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => void data.set(k, v),
    removeItem: (k: string) => void data.delete(k),
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("stripProxyCredentials", () => {
  it("removes userinfo and keeps the scheme", () => {
    expect(stripProxyCredentials("http://user:pass@1.2.3.4:8080")).toBe("http://1.2.3.4:8080");
    expect(stripProxyCredentials("socks5://u:p@h:1080")).toBe("socks5://h:1080");
  });
  it("works without a scheme", () => {
    expect(stripProxyCredentials("user:pass@1.2.3.4:8080")).toBe("1.2.3.4:8080");
    expect(stripProxyCredentials("u:p@ss@host:80")).toBe("host:80");
  });
  it("leaves credentials-free values alone", () => {
    expect(stripProxyCredentials("1.2.3.4:8080")).toBe("1.2.3.4:8080");
    expect(stripProxyCredentials("http://1.2.3.4:8080")).toBe("http://1.2.3.4:8080");
  });
});

describe("GeoCacheStore", () => {
  it("learns credential-free keys and returns fresh entries", () => {
    const store = new GeoCacheStore();
    store.learn([result]);
    const entries = store.fresh();
    expect(entries).toHaveLength(1);
    // No password; the login only as a hash.
    expect(entries[0].proxy).toBe("http://1.2.3.4:8080#uf00c3c10");
    expect(entries[0].country).toBe("Testland");
  });

  it("keeps entries that were seen again when evicting", () => {
    const store = new GeoCacheStore();
    const at = (n: number) => ({ ...result, proxy: `10.0.${Math.floor(n / 250)}.${n % 250}:80`, url: `http://10.0.${Math.floor(n / 250)}.${n % 250}:80` });
    store.learn(Array.from({ length: 2000 }, (_, n) => at(n)));
    // The oldest entry is confirmed again, then one more pushes the size over.
    store.learn([at(0)]);
    store.learn([at(2000)]);
    const keys = store.fresh().map((e) => e.proxy);
    expect(keys).toHaveLength(2000);
    expect(keys).toContain("http://10.0.0.0:80");
    expect(keys).not.toContain("http://10.0.0.1:80");
  });

  it("ignores unconfirmed, unsigned and invalid results", () => {
    const store = new GeoCacheStore();
    store.learn([
      { ...result, alive: false, target_confirmed: null, judge_status: "unavailable" },
      { ...result, target_confirmed: null, judge_status: "unverified" },
      { ...result, target_confirmed: false, judge_status: "invalid" },
    ]);
    expect(store.fresh()).toHaveLength(0);
  });

  it("never keys by a raw column line with a password", () => {
    // `host:port:user:pass` has no `@`; the normalized URL does.
    expect(geoKey({ proxy: "1.2.3.4:8080:user:secret", url: "http://user:secret@1.2.3.4:8080" }))
      .toBe("http://1.2.3.4:8080#u60785ef2");
    expect(geoKey({ proxy: "1.2.3.4:8080:user:secret", url: "" })).toBeNull();
  });

  it("tells gateway logins apart, as the backend does", () => {
    // Same values as geo_keys_tell_logins_apart_without_passwords in Rust.
    expect(geoKey({ proxy: "", url: "http://user-country-de:pw@gw.example:8000" }))
      .toBe("http://gw.example:8000#ue40cd397");
    expect(geoKey({ proxy: "", url: "http://user-country-us:pw@gw.example:8000" }))
      .toBe("http://gw.example:8000#uf1e685c8");
    expect(geoKey({ proxy: "", url: "socks5://gw.example:1080" })).toBe("socks5://gw.example:1080");
  });

  it("drops legacy raw keys from storage on load", () => {
    const legacy = JSON.stringify([
      ["1.2.3.4:8080:user:secret", { ip: "5.6.7.8", ts: Date.now() }],
      ["socks5://9.9.9.9:1080", { ip: "9.9.9.9", ts: Date.now() }],
    ]);
    const storage = memoryStorage({ "pp-geocache": legacy });
    vi.stubGlobal("localStorage", storage);
    const store = new GeoCacheStore();
    store.load();
    expect(store.fresh().map((e) => e.proxy)).toEqual(["socks5://9.9.9.9:1080"]);
    expect(storage.data.get("pp-geocache")).not.toContain("secret");
  });
});
