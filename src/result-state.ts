import type { JudgeStatus, ProxyResult } from "./types.ts";

export type ResultStatus = "alive" | "dead" | "unknown" | "legacy" | "invalid" | "busy" | "unverified";

const JUDGE_STATUSES = new Set<JudgeStatus>([
  "verified",
  "unverified",
  "invalid",
  "busy",
  "unavailable",
  "not_configured",
  "not_checked",
]);

export function isLegacyResult(r: ProxyResult): boolean {
  return typeof r.legacy_alive === "boolean";
}

export function targetUsable(r: ProxyResult): boolean {
  return !isLegacyResult(r) && r.target_confirmed === true && r.judge_status !== "invalid";
}

export function confirmedFailure(r: ProxyResult): boolean {
  return !isLegacyResult(r) && !targetUsable(r) &&
    (r.target_confirmed === false || r.transport_reachable === false);
}

export function geoEvidenceAllowed(r: ProxyResult): boolean {
  return targetUsable(r);
}

export function compatibilityAlive(r: ProxyResult): boolean {
  return targetUsable(r);
}

export function resultStatus(r: ProxyResult): ResultStatus {
  if (isLegacyResult(r)) return "legacy";
  if (r.judge_status === "invalid") return "invalid";
  if (targetUsable(r)) return "alive";
  if (r.judge_status === "busy") return "busy";
  if (r.judge_status === "unverified") return "unverified";
  if (confirmedFailure(r)) return "dead";
  return "unknown";
}

export function resultReasonKey(r: ProxyResult): string {
  if (isLegacyResult(r)) return "state_legacy";
  if (r.judge_status === "invalid") return "state_invalid";
  if (r.judge_status === "busy") return "state_busy";
  if (r.judge_status === "unverified" && !targetUsable(r)) return "state_unverified";
  if (r.target_response_valid === false || r.target_confirmed === false) return "state_target_failed";
  if (r.transport_reachable === false) return "state_transport_failed";
  if (r.judge_status === "unavailable") return "state_unavailable";
  return "state_unknown";
}

/** Normalize current and pre-evidence IPC without inventing missing evidence. */
export function normalizeProxyResult(r: ProxyResult): ProxyResult {
  const legacy = typeof r.legacy_alive === "boolean"
    ? r.legacy_alive
    : r.judge_status == null &&
        r.transport_reachable == null &&
        r.target_response_valid == null &&
        r.target_confirmed == null &&
        typeof r.alive === "boolean"
      ? r.alive
      : null;
  if (legacy != null) {
    return {
      ...r,
      alive: false,
      transport_reachable: null,
      target_response_valid: null,
      target_confirmed: null,
      judge_status: "not_checked",
      legacy_alive: legacy,
    };
  }
  const triState = (v: unknown): boolean | null => typeof v === "boolean" ? v : null;
  const judgeStatus = JUDGE_STATUSES.has(r.judge_status) ? r.judge_status : "invalid";
  const normalized: ProxyResult = {
    ...r,
    transport_reachable: triState(r.transport_reachable),
    target_response_valid: triState(r.target_response_valid),
    target_confirmed: judgeStatus === "invalid" ? false : triState(r.target_confirmed),
    judge_status: judgeStatus,
    legacy_alive: null,
  };
  normalized.alive = compatibilityAlive(normalized);
  return normalized;
}
