import type { Translate } from "./ui-types.ts";

/** `JudgeKeyInfo` in judge_trust.rs. */
export type JudgeKeyInfo = {
  origin: string;
  keyId: string;
  fingerprint: string;
  pinnedFingerprint: string | null;
  trusted: boolean;
  overTls: boolean;
  storageError: string | null;
};

export function judgeKeyNeedsRotation(info: JudgeKeyInfo): boolean {
  return info.pinnedFingerprint !== null && !info.trusted;
}

export function judgeKeyText(info: JudgeKeyInfo, t: Translate): string {
  if (info.storageError) return t("judge_key_storage_error", { error: info.storageError });
  const status = t(info.trusted ? "judge_key_trusted" : judgeKeyNeedsRotation(info) ? "judge_key_changed" : "judge_key_unpinned");
  const previous = info.pinnedFingerprint ? `\n${t("judge_key_previous")}: ${info.pinnedFingerprint}` : "";
  return `${status}\n${info.origin}\nSHA-256: ${info.fingerprint}${previous}`;
}
