import { describe, expect, it } from "vitest";
import { speedTargets } from "./speed-client.ts";

describe("speed targets", () => {
  it("marks only the rows whose pool entry came from a subscription", () => {
    const rows = [
      { proxy: "a:1", url: "http://a:1" },
      { proxy: "b:2", url: "http://b:2" },
      { proxy: "c:3", url: "http://c:3" },
    ];
    const pool = [
      { url: "http://a:1", publicOnly: true },
      { url: "http://b:2", publicOnly: false },
    ];
    expect(speedTargets(rows, pool)).toEqual([
      { proxy: "a:1", url: "http://a:1", publicOnly: true },
      { proxy: "b:2", url: "http://b:2", publicOnly: false },
      { proxy: "c:3", url: "http://c:3", publicOnly: false },
    ]);
  });
});
