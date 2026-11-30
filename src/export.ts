import { csvCell } from "./csv.ts";
import type { ProxyResult } from "./types.ts";
import { compatibilityAlive, normalizeProxyResult } from "./result-state.ts";

export function buildTxt(list: ProxyResult[]): string {
  return list.map((r) => r.url || r.proxy).join("\n");
}

export function buildJson(list: ProxyResult[]): string {
  return JSON.stringify(list.map(normalizeProxyResult), null, 2);
}

const triState = (v: boolean | null): number | "" => v == null ? "" : Number(v);

export function buildCsv(list: ProxyResult[]): string {
  const head = ["proxy", "url", "proto", "alive", "latency_ms", "jitter_ms", "success_rate", "attempts", "ip", "country_code", "country", "city", "isp", "org", "asn", "ip_type", "anonymity", "tamper", "tls", "tls_info", "error", "sites", "speed_mbps", "dnsbl", "transport_reachable", "target_response_valid", "target_confirmed", "judge_status", "legacy_alive"];
  const lines = [head.join(",")];
  for (const raw of list) {
    const r = normalizeProxyResult(raw);
    lines.push([
      r.proxy, r.url, r.proto, compatibilityAlive(r) ? 1 : 0, r.latency_ms ?? "", r.jitter_ms ?? "",
      Math.round((r.success_rate ?? 0) * 100), r.attempts ?? "", r.ip ?? "",
      r.country_code ?? "", r.country ?? "", r.city ?? "", r.isp ?? "", r.org ?? "",
      r.asn ?? "", r.ip_type ?? "", r.anonymity ?? "", r.tamper ?? "",
      r.tls ?? "", r.tls_info ?? "", r.error ?? "",
      (r.sites ?? []).map((s) => `${s.url} ${s.ok ? "ok" : "fail"}`).join("; "),
      r.speed?.ok && r.speed.mbps != null ? r.speed.mbps : "",
      r.dnsbl ? (r.dnsbl.listed.join("; ") || "clean") : "",
      triState(r.transport_reachable), triState(r.target_response_valid),
      triState(r.target_confirmed), r.judge_status, triState(r.legacy_alive ?? null),
    ].map(csvCell).join(","));
  }
  return lines.join("\n");
}
