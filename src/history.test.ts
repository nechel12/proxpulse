import { describe, expect, it } from "vitest";
import { historyTitle, uptimeClass, uptimeLabel, type HistSummary } from "./history.ts";

const old: HistSummary = {
  checks: 10,
  alive: 9,
  uptime: 0.9,
  score: 0.8,
  lastAlive: 1,
  lastCheck: 1,
  avgMs: 100,
};

describe("history evidence", () => {
  it("does not display legacy uptime as confirmed target uptime", () => {
    expect(uptimeLabel(old)).toBe("—");
    expect(uptimeClass(old)).toBe("");
    const t = (key: string) => key;
    expect(historyTitle(old, t, "en")).toBe("hist_legacy_t");
  });

  it("uses only confirmed target checks in the visible uptime", () => {
    const current = { ...old, targetChecks: 2, targetAlive: 1, targetUptime: 0.5, targetScore: 0.5, transportChecks: 4, transportAlive: 3, transportUptime: 0.75 };
    expect(uptimeLabel(current)).toBe("50%");
    expect(uptimeClass(current)).toBe("ping-mid");
    const t = (key: string) => key;
    expect(historyTitle(current, t, "en")).toBe("hist_evidence_t");
  });
});
