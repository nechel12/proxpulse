// Pure display formatting helpers.
import type { ProxyResult } from "./types.ts";
import { targetUsable } from "./result-state.ts";

export function pingClass(ms: number | null): string {
  if (ms == null) return "";
  if (ms < 800) return "ping-fast";
  if (ms < 2500) return "ping-mid";
  return "ping-slow";
}

export function anonShort(a: string | null): { txt: string; cls: string } {
  if (!a) return { txt: "—", cls: "" };
  if (a === "elite") return { txt: "elite", cls: "anon-elite" };
  if (a === "anonymous") return { txt: "anon", cls: "anon-anon" };
  if (a === "transparent") return { txt: "transp", cls: "anon-trans" };
  return { txt: a, cls: "" };
}

export function tlsShort(v: string | null): { txt: string; cls: string } {
  if (v === "ok") return { txt: "ok", cls: "anon-elite" };
  if (v === "modified") return { txt: "mod", cls: "anon-trans" };
  if (v === "unverified") return { txt: "n/v", cls: "" };
  return { txt: "—", cls: "" };
}

export function geoShort(r: ProxyResult): string {
  if (r.country_code && r.city) return `${r.country_code} ${r.city}`;
  if (r.country_code) return r.country_code;
  if (r.country) return r.country;
  return "—";
}

export function stabilityShort(r: ProxyResult): string {
  if (!targetUsable(r)) return "—";
  if ((r.attempts ?? 1) <= 1) return "—";
  const j = r.jitter_ms == null ? "?" : `±${r.jitter_ms}`;
  const sr = `${Math.round((r.success_rate ?? 1) * 100)}%`;
  return `${j} ${sr}`;
}

const triState = (v: boolean | null): string => v == null ? "unknown" : String(v);

export function rowTitle(r: ProxyResult): string {
  const parts: string[] = [
    `transport ${triState(r.transport_reachable)}`,
    `response ${triState(r.target_response_valid)}`,
    `target ${triState(r.target_confirmed)}`,
    `judge ${r.judge_status}`,
  ];
  if (typeof r.legacy_alive === "boolean") parts.push(`legacy alive=${r.legacy_alive} (unverified)`);
  if (r.ip) parts.push(`IP ${r.ip}`);
  if (r.country || r.city) parts.push(`geo ${[r.country, r.city].filter(Boolean).join(", ")}`);
  if (r.isp) parts.push(`isp ${r.isp}`);
  if (r.org) parts.push(`org ${r.org}`);
  if (r.asn) parts.push(r.asn);
  if (r.ip_type) parts.push(`type ${r.ip_type}`);
  if (r.anonymity) parts.push(`anon ${r.anonymity}`);
  if (r.tamper) parts.push(`tamper ${r.tamper}`);
  if (r.tls) parts.push(`tls ${r.tls}${r.tls_info ? ` (${r.tls_info})` : ""}`);
  else if (r.tls_info) parts.push(`tls ? (${r.tls_info})`);
  if (r.dnsbl) {
    const unknown = r.dnsbl.unknown.length ? ` (no answer: ${r.dnsbl.unknown.join(", ")})` : "";
    parts.push(`dnsbl ${r.dnsbl.listed.length ? `listed: ${r.dnsbl.listed.join(", ")}` : "clean"}${unknown}`);
  }
  if (r.skipped?.length) parts.push(`skipped ${r.skipped.join(", ")}`);
  if (r.error) parts.push(r.error);
  return parts.join(" | ");
}

/** The backend's short error words and the keys that translate them. */
const ERROR_KEYS: Record<string, string> = {
  "timeout": "err_timeout",
  "connection refused": "err_refused",
  "connection reset": "err_reset",
  "connection closed": "err_closed",
  "proxy auth required": "err_proxy_auth",
  "proxy error": "err_proxy",
  "socks error": "err_socks",
  "dns error": "err_dns",
  "tls error": "err_tls",
  "network unreachable": "err_unreachable",
  "incomplete response": "err_incomplete",
  "unexpected answer": "err_unexpected",
  "bad format": "err_bad_format",
  "rate limited": "err_rate_limited",
};

/**
 * A backend error in the interface's language: the backend speaks short
 * English words ("timeout", "http 502"); unknown text stays as it is.
 */
export function errorText(e: string, t: (key: string, params?: Record<string, string | number>) => string): string {
  // "http: … / socks5: …" from the http+socks5 mode: each part on its own.
  const both = /^http: (.*) \/ socks5: (.*)$/.exec(e);
  if (both) return `http: ${errorText(both[1], t)} / socks5: ${errorText(both[2], t)}`;
  const key = ERROR_KEYS[e.trim()];
  if (key) return t(key);
  const http = /^http (\d{3})$/.exec(e.trim());
  if (http) return t("err_http", { code: http[1] });
  const unexpected = /^unexpected answer \(http (\d{3})\)$/.exec(e.trim());
  if (unexpected) return t("err_unexpected_http", { code: unexpected[1] });
  return e;
}

/** Seconds as "45 s", "3 min 20 s" or "1 h 05 min", in the given units. */
export function formatDuration(secs: number, u = { s: "s", min: "min", h: "h" }): string {
  const s = Math.max(0, Math.round(secs));
  if (s < 60) return `${s} ${u.s}`;
  if (s < 3600) return `${Math.floor(s / 60)} ${u.min} ${String(s % 60).padStart(2, "0")} ${u.s}`;
  return `${Math.floor(s / 3600)} ${u.h} ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")} ${u.min}`;
}

export function poolCountry(r: ProxyResult): string | null {
  return r.country_code ?? r.country ?? null;
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] as string));
}
/**
 * Display form of a proxy with the login and password hidden. The normalized
 * URL shows where the credentials are; column formats such as
 * `host:port:user:pass` carry them without an `@`.
 */
export function maskProxy(raw: string, url?: string | null): string {
  const m = /^([a-z][a-z0-9+.-]*:\/\/)[^@\s/]*@(.+)$/i.exec(url ?? "");
  if (m) return `${m[1]}•••@${m[2]}`;
  if (url) return raw;
  const at = raw.lastIndexOf("@");
  if (at < 0) return raw;
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(raw)?.[0] ?? "";
  return `${scheme}•••@${raw.slice(at + 1)}`;
}
