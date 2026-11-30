import { describe, expect, it } from "vitest";
import { deadStub } from "./check-client.ts";
import { confirmedFailure, geoEvidenceAllowed, normalizeProxyResult, resultStatus, targetUsable } from "./result-state.ts";
import type { ProxyResult } from "./types.ts";

const confirmed = (): ProxyResult => ({
  ...deadStub("http://1.2.3.4:8080", ""),
  url: "http://1.2.3.4:8080",
  proto: "HTTP",
  alive: true,
  transport_reachable: true,
  target_response_valid: true,
  target_confirmed: true,
  judge_status: "verified",
});

describe("result evidence", () => {
  it("does not turn pre-evidence alive=true into a confirmed target", () => {
    const old = confirmed() as Partial<ProxyResult>;
    delete old.transport_reachable;
    delete old.target_response_valid;
    delete old.target_confirmed;
    delete old.judge_status;
    const r = normalizeProxyResult(old as ProxyResult);
    expect(r).toMatchObject({
      alive: false,
      legacy_alive: true,
      transport_reachable: null,
      target_response_valid: null,
      target_confirmed: null,
      judge_status: "not_checked",
    });
    expect(resultStatus(r)).toBe("legacy");
    expect(targetUsable(r)).toBe(false);
  });

  it("keeps timeouts, busy and unavailable out of proven failures and uptime", () => {
    for (const [error, judge_status] of [["timeout", "unavailable"], ["rate limited", "busy"], ["timeout", "not_checked"]] as const) {
      const r = { ...deadStub("http://1.2.3.4:8080", error), judge_status };
      expect(targetUsable(r)).toBe(false);
      expect(confirmedFailure(r)).toBe(false);
      expect(geoEvidenceAllowed(r)).toBe(false);
    }
  });

  it("lets an invalid signature dominate independent HTTPS evidence", () => {
    const r = normalizeProxyResult({ ...confirmed(), judge_status: "invalid" });
    expect(r.target_confirmed).toBe(false);
    expect(r.alive).toBe(false);
    expect(confirmedFailure(r)).toBe(true);
    expect(geoEvidenceAllowed(r)).toBe(false);
  });

  it("keeps independently confirmed HTTPS alive during an optional HTTP failure", () => {
    for (const judge_status of ["unverified", "busy", "unavailable"] as const) {
      const r = normalizeProxyResult({ ...confirmed(), judge_status });
      expect(targetUsable(r)).toBe(true);
      expect(r.alive).toBe(true);
    }
  });

  it("requires verified signatures for HTTP-only target confirmation", () => {
    const r = normalizeProxyResult({ ...confirmed(), target_confirmed: null, judge_status: "unverified" });
    expect(r.target_response_valid).toBe(true);
    expect(r.alive).toBe(false);
    expect(resultStatus(r)).toBe("unverified");
  });
});
