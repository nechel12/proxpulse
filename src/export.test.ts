import { describe, expect, it } from "vitest";
import { buildCsv, buildJson, buildTxt } from "./export.ts";
import type { ProxyResult } from "./types.ts";

const base: ProxyResult = {
  proxy: "user:pass@1.2.3.4:8080",
  url: "http://user:pass@1.2.3.4:8080",
  proto: "HTTP",
  alive: true,
  transport_reachable: true,
  target_response_valid: true,
  target_confirmed: true,
  judge_status: "not_configured",
  legacy_alive: null,
  latency_ms: 120,
  jitter_ms: 0,
  success_rate: 1,
  attempts: 1,
  ip: "1.2.3.4",
  country: "Testland",
  country_code: "TL",
  city: "Testville",
  isp: "ISP",
  org: "ORG",
  asn: "AS1",
  ip_type: "residential/isp",
  anonymity: "elite",
  tamper: "ok",
  tls: "ok",
  tls_info: "TLS 1.3",
  error: null,
};

describe("export", () => {
  it("writes the normalized URL for TXT", () => {
    expect(buildTxt([base])).toBe("http://user:pass@1.2.3.4:8080");
  });

  it("includes both raw and normalized values in CSV", () => {
    const csv = buildCsv([base]);
    expect(csv.split("\n")[0]).toContain("proxy,url,proto");
    expect(csv.split("\n")[1]).toContain("user:pass@1.2.3.4:8080");
    expect(csv.split("\n")[1]).toContain("http://user:pass@1.2.3.4:8080");
  });

  it("guards CSV formula characters", () => {
    const csv = buildCsv([{ ...base, proxy: "=cmd", url: "+1", error: "@x" }]);
    const row = csv.split("\n")[1];
    expect(row).toContain("'=cmd");
    expect(row).toContain("'+1");
    expect(row).toContain("'@x");
  });

  it("serializes full results as JSON", () => {
    expect(JSON.parse(buildJson([base]))[0].url).toBe(
      "http://user:pass@1.2.3.4:8080"
    );
  });

  it("keeps the old CSV prefix and appends evidence", () => {
    const lines = buildCsv([base]).split("\n");
    expect(lines[0]).toBe("proxy,url,proto,alive,latency_ms,jitter_ms,success_rate,attempts,ip,country_code,country,city,isp,org,asn,ip_type,anonymity,tamper,tls,tls_info,error,sites,speed_mbps,dnsbl,transport_reachable,target_response_valid,target_confirmed,judge_status,legacy_alive");
    expect(lines[1]).toContain(",1,1,1,not_configured,");
  });

  it("never exports invalid or legacy evidence as compatibility alive", () => {
    const invalid = { ...base, alive: true, target_confirmed: true, judge_status: "invalid" as const };
    expect(JSON.parse(buildJson([invalid]))[0].alive).toBe(false);
    expect(JSON.parse(buildJson([invalid]))[0].target_confirmed).toBe(false);
    const legacy = { ...base, alive: true } as Partial<ProxyResult>;
    delete legacy.transport_reachable;
    delete legacy.target_response_valid;
    delete legacy.target_confirmed;
    delete legacy.judge_status;
    delete legacy.legacy_alive;
    expect(JSON.parse(buildJson([legacy as ProxyResult]))[0]).toMatchObject({ alive: false, legacy_alive: true, target_confirmed: null });
    expect(buildCsv([invalid]).split("\n")[1].split(",")[3]).toBe("0");
  });
});
