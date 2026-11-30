import { describe, expect, it } from "vitest";
import { judgeKeyNeedsRotation, judgeKeyText, type JudgeKeyInfo } from "./judge-key.ts";

const info = (extra: Partial<JudgeKeyInfo> = {}): JudgeKeyInfo => ({
  origin: "https://judge.example",
  keyId: "informational",
  fingerprint: "a".repeat(64),
  pinnedFingerprint: null,
  trusted: false,
  overTls: true,
  storageError: null,
  ...extra,
});

describe("Judge key trust display", () => {
  it("distinguishes first use, a matching pin and a changed key", () => {
    const unpinned = info();
    expect(judgeKeyNeedsRotation(unpinned)).toBe(false);
    expect(judgeKeyText(unpinned, (key) => key)).toContain("judge_key_unpinned");

    const trusted = info({ pinnedFingerprint: "a".repeat(64), trusted: true });
    expect(judgeKeyNeedsRotation(trusted)).toBe(false);

    const changed = info({ pinnedFingerprint: "b".repeat(64) });
    expect(judgeKeyNeedsRotation(changed)).toBe(true);
    expect(judgeKeyText(changed, (key) => key)).toContain("b".repeat(64));
  });

  it("does not offer rotation when persistent storage is broken", () => {
    const text = judgeKeyText(info({ storageError: "corrupt" }), (key) => key);
    expect(text).toBe("judge_key_storage_error");
    expect(text).not.toContain("judge_key_unpinned");
  });
});
