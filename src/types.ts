import type { HistSummary } from "./history.ts";

export type JudgeStatus = "verified" | "unverified" | "invalid" | "busy" | "unavailable" | "not_configured" | "not_checked";

export type ProxyResult = {
  proxy: string;
  url: string;
  proto: string;
  /** @deprecated Compatibility output only; decisions use the evidence fields. */
  alive: boolean;
  transport_reachable: boolean | null;
  target_response_valid: boolean | null;
  target_confirmed: boolean | null;
  judge_status: JudgeStatus;
  /** Original pre-evidence `alive`; a boolean value marks unverified legacy. */
  legacy_alive?: boolean | null;
  latency_ms: number | null;
  jitter_ms: number | null;
  success_rate: number;
  attempts: number;
  ip: string | null;
  country: string | null;
  country_code: string | null;
  city: string | null;
  isp: string | null;
  org: string | null;
  asn: string | null;
  ip_type: string | null;
  anonymity: string | null;
  tamper: string | null;
  tls: string | null;
  tls_info: string | null;
  error: string | null;
  /** Deep checks skipped at their concurrency limit: "geo", "anon", "tamper", "tls". */
  skipped?: string[];
  /** Sites requested through the proxy (`SiteProbe` in lib.rs). */
  sites?: SiteProbe[];
  /** Filled by a speed test after the check. */
  speed?: SpeedResult;
  /** Results of earlier checks of this proxy. */
  history?: HistSummary;
  /** Exit IP in DNS blocklists; absent when not checked. */
  dnsbl?: DnsblResult | null;
};

/** `DnsblResult` in dnsbl.rs. */
export type DnsblResult = { listed: string[]; unknown: string[] };

export type SiteProbe = { url: string; ok: boolean; ms: number | null; status: number | null; error: string | null };

/** `SpeedResult` in speed.rs. */
export type SpeedResult = {
  proxy: string;
  ok: boolean;
  connectMs: number | null;
  tlsMs: number | null;
  ttfbMs: number | null;
  mbps: number | null;
  bytes: number;
  error: string | null;
};

/** Messages on the check channel (`CheckEvent` in check.rs). */
export type CheckEvent =
  | (ProxyResult & { kind: "result" })
  | { kind: "keyOverHttp" }
  | { kind: "keyUntrusted" }
  | { kind: "unreachable" }
  | { kind: "done" };
