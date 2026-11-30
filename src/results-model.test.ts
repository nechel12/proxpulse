import { describe, expect, it } from "vitest";
import { deadStub } from "./check-client.ts";
import {
  NO_FILTERS,
  defaultOrder,
  exitIpCounts,
  filterOptions,
  filterResults,
  mergeResults,
  nextSort,
  onePerGroup,
  sortResults,
  visibleRange,
} from "./results-model.ts";
import type { ProxyResult } from "./types.ts";

function alive(proxy: string, extra: Partial<ProxyResult> = {}): ProxyResult {
  return { ...deadStub(proxy, ""), proto: "HTTP", transport_reachable: true, target_response_valid: true, target_confirmed: true, judge_status: "not_configured", alive: true, error: null, success_rate: 1, ...extra };
}

function failed(proxy: string, error: string): ProxyResult {
  return { ...deadStub(proxy, error), transport_reachable: false };
}

const de = alive("1.1.1.1:80", { latency_ms: 300, country: "Germany", anonymity: "elite", proto: "HTTP" });
const us = alive("2.2.2.2:1080", { latency_ms: 100, country: "United States", anonymity: "transparent", proto: "SOCKS5" });
const unknown = alive("3.3.3.3:80", { latency_ms: null, anonymity: null });
const dead = failed("4.4.4.4:80", "connection refused");
const timeout = deadStub("5.5.5.5:80", "timeout");
const all = [de, us, unknown, dead, timeout];

describe("filterResults", () => {
  it("combines status, protocol, anonymity, country and text", () => {
    expect(filterResults(all, NO_FILTERS)).toHaveLength(5);
    expect(filterResults(all, { ...NO_FILTERS, status: "dead" })).toEqual([dead]);
    expect(filterResults(all, { ...NO_FILTERS, status: "unknown" })).toEqual([timeout]);
    expect(filterResults(all, { ...NO_FILTERS, proto: "SOCKS5" })).toEqual([us]);
    expect(filterResults(all, { ...NO_FILTERS, anon: "unknown", status: "alive" })).toEqual([unknown]);
    expect(filterResults(all, { ...NO_FILTERS, country: "Germany" })).toEqual([de]);
    expect(filterResults(all, { ...NO_FILTERS, query: " TIMEOUT " })).toEqual([timeout]);
  });

  it("filters by answer integrity", () => {
    const ok = alive("5.5.5.5:80", { tamper: "ok" });
    const mod = alive("6.6.6.6:80", { tamper: "modified" });
    const tls = alive("7.7.7.7:80", { tamper: "ok", tls: "modified" });
    const unv = alive("8.8.8.8:80", { tamper: "unverified" });
    const rows = [ok, mod, tls, unv];
    expect(filterResults(rows, { ...NO_FILTERS, tamper: "clean" })).toEqual([ok, unv]);
    expect(filterResults(rows, { ...NO_FILTERS, tamper: "modified" })).toEqual([mod, tls]);
    expect(filterResults(rows, { ...NO_FILTERS, tamper: "unverified" })).toEqual([unv]);
  });
});

describe("sortResults", () => {
  it("sorts both ways and keeps empty values last", () => {
    const ping = sortResults(all, { key: "ping", dir: "asc" }).map((r) => r.proxy);
    expect(ping).toEqual([us.proxy, de.proxy, unknown.proxy, dead.proxy, timeout.proxy]);
    const desc = sortResults(all, { key: "ping", dir: "desc" }).map((r) => r.proxy);
    expect(desc).toEqual([de.proxy, us.proxy, unknown.proxy, dead.proxy, timeout.proxy]);
  });

  it("orders anonymity by strength and keeps ties stable", () => {
    const anon = sortResults(all, { key: "anon", dir: "asc" }).map((r) => r.proxy);
    expect(anon).toEqual([de.proxy, us.proxy, unknown.proxy, dead.proxy, timeout.proxy]);
    const status = sortResults(all, { key: "status", dir: "asc" }).map((r) => r.proxy);
    expect(status).toEqual([de.proxy, us.proxy, unknown.proxy, timeout.proxy, dead.proxy]);
  });

  it("compares numbers inside text naturally", () => {
    const rows = [alive("10.0.0.1:8080"), alive("9.0.0.1:8080")];
    expect(sortResults(rows, { key: "proxy", dir: "asc" })[0].proxy).toBe("9.0.0.1:8080");
  });

  it("cycles a header through ascending, descending and off", () => {
    expect(nextSort(null, "ping")).toEqual({ key: "ping", dir: "asc" });
    expect(nextSort({ key: "ping", dir: "asc" }, "ping")).toEqual({ key: "ping", dir: "desc" });
    expect(nextSort({ key: "ping", dir: "desc" }, "ping")).toBeNull();
    expect(nextSort({ key: "ping", dir: "desc" }, "geo")).toEqual({ key: "geo", dir: "asc" });
  });
});

describe("re-check merging", () => {
  it("replaces re-checked entries in place", () => {
    const revived = alive(dead.proxy, { latency_ms: 50 });
    const merged = mergeResults(all, [revived]);
    expect(merged).toHaveLength(5);
    expect(merged[3]).toBe(revived);
    expect(defaultOrder(merged)[0]).toBe(revived);
  });
});

describe("filterOptions", () => {
  it("lists protocols and countries present in the results", () => {
    const o = filterOptions(all);
    expect(o.proto).toEqual(["ERR", "HTTP", "SOCKS5"]);
    expect(o.country.map(([c]) => c)).toEqual(["Germany", "United States"]);
  });
});

describe("visibleRange", () => {
  it("covers the viewport plus overscan within bounds", () => {
    expect(visibleRange(0, 300, 30, 1000, 5)).toEqual([0, 15]);
    expect(visibleRange(3000, 300, 30, 1000, 5)).toEqual([95, 115]);
    expect(visibleRange(29_990, 300, 30, 1000, 5)).toEqual([994, 1000]);
    expect(visibleRange(0, 0, 30, 3, 5)).toEqual([0, 3]);
    expect(visibleRange(0, 300, 30, 0, 5)).toEqual([0, 0]);
  });
});

describe("exit IP and ASN grouping", () => {
  const a = alive("1.0.0.1:80", { ip: "9.9.9.9", asn: "AS100 Host", latency_ms: 300 });
  const b = alive("1.0.0.2:80", { ip: "9.9.9.9", asn: "AS100 Host", latency_ms: 100 });
  const c = alive("1.0.0.3:80", { ip: "8.8.8.8", asn: "100", latency_ms: 200 });
  const rows = [a, b, c, dead];

  it("keeps the fastest alive proxy per group in the original order", () => {
    expect(filterResults(rows, { ...NO_FILTERS, dedupe: "ip" })).toEqual([b, c]);
    expect(filterResults(rows, { ...NO_FILTERS, dedupe: "asn" })).toEqual([b]);
  });

  it("counts alive proxies per exit IP", () => {
    expect(exitIpCounts(rows)).toEqual(new Map([["9.9.9.9", 2], ["8.8.8.8", 1]]));
  });
});

describe("DNSBL filter", () => {
  it("skips unchecked and inconclusive results when filtering for clean proxies", () => {
    const listed = alive("1.0.0.9:80", { dnsbl: { listed: ["Spamhaus"], unknown: [] } });
    const clean = alive("1.0.0.8:80", { dnsbl: { listed: [], unknown: [] } });
    const unknown = alive("1.0.0.7:80", { dnsbl: { listed: [], unknown: ["Spamhaus"] } });
    const rows = [listed, clean, unknown, de];
    expect(filterResults(rows, { ...NO_FILTERS, dnsbl: "listed" })).toEqual([listed]);
    expect(filterResults(rows, { ...NO_FILTERS, dnsbl: "clean" })).toEqual([clean]);
    expect(filterResults(rows, NO_FILTERS)).toHaveLength(4);
  });
});

describe("one per group keeps what has no group", () => {
  it("keeps an alive proxy whose ASN is unknown", () => {
    const base = alive("a", { proto: "HTTP" });
    const rows = [
      { ...base, proxy: "a", asn: "AS1 X", latency_ms: 50 },
      { ...base, proxy: "b", asn: "AS1 X", latency_ms: 20 },
      { ...base, proxy: "c", asn: null, latency_ms: 10 },
    ];
    expect(onePerGroup(rows, "asn").map((r) => r.proxy)).toEqual(["b", "c"]);
  });
});
