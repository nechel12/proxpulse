import { invoke } from "@tauri-apps/api/core";
import type { Translate } from "./ui-types.ts";

/** `HistSummary` in history.rs. Optional evidence fields need a current backend. */
export type HistSummary = {
  /** @deprecated Compatibility aggregate; not target uptime. */
  checks: number;
  /** @deprecated Compatibility aggregate; not target uptime. */
  alive: number;
  /** @deprecated Compatibility ratio; includes unknown checks in its denominator. */
  uptime: number;
  /** @deprecated Compatibility score; use targetScore for ordering. */
  score: number;
  targetChecks?: number;
  targetAlive?: number;
  targetUptime?: number | null;
  targetScore?: number | null;
  transportChecks?: number;
  transportAlive?: number;
  transportUptime?: number | null;
  legacyChecks?: number;
  lastAlive: number | null;
  lastCheck: number;
  avgMs: number | null;
};
/** History of the given proxy URLs; empty outside the desktop app. */
export async function fetchHistory(urls: string[]): Promise<Record<string, HistSummary>> {
  if (urls.length === 0) return {};
  try {
    return await invoke<Record<string, HistSummary>>("proxy_history", { urls: [...new Set(urls)] });
  } catch {
    return {};
  }
}

export function uptimeLabel(h: HistSummary | undefined): string {
  return h?.targetUptime == null ? "—" : `${Math.round(h.targetUptime * 100)}%`;
}

export function uptimeClass(h: HistSummary | undefined): string {
  const uptime = h?.targetUptime;
  if (uptime == null) return "";
  return uptime >= 0.9 ? "ping-fast" : uptime >= 0.5 ? "ping-mid" : "ping-slow";
}

export function historyTitle(h: HistSummary | undefined, t: Translate, locale: string): string {
  if (!h) return t("hist_none");
  if (h.targetUptime == null || h.targetChecks == null) {
    return t("hist_legacy_t", { n: h.checks, when: new Date(h.lastCheck * 1000).toLocaleString(locale) });
  }
  const when = h.lastAlive ? new Date(h.lastAlive * 1000).toLocaleString(locale) : t("hist_never");
  return t("hist_evidence_t", {
    a: h.targetAlive ?? 0,
    n: h.targetChecks,
    ta: h.transportAlive ?? 0,
    tn: h.transportChecks ?? 0,
    legacy: h.legacyChecks ?? 0,
    when,
    ms: h.avgMs ?? "—",
  });
}
