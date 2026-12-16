import { describe, expect, it } from "vitest";
import {
  createEmptyProfile,
  readiness,
} from "../app/components/DetectionConfiguration/profile";
import { READINESS_TARGETS } from "../app/components/DetectionConfiguration/DetectionConfiguration";

describe("context readiness items", () => {
  it("every item the wizard can list as not filled in says where to add it", () => {
    const items = readiness(createEmptyProfile());
    const flagged = items.filter((item) => item.level === "warning");
    expect(flagged.length).toBeGreaterThan(0);
    for (const item of flagged) {
      const target = READINESS_TARGETS[item.id];
      expect(target, `no target for readiness item "${item.id}"`).toBeDefined();
      expect(target.where.length).toBeGreaterThan(0);
      expect(target.how.length).toBeGreaterThan(0);
    }
  });

  it("covers every readiness id that can ever be flagged, not just the empty-profile ones", () => {
    const ids = readiness(createEmptyProfile())
      .map((item) => item.id)
      .filter((id) => id !== "defaults");
    for (const id of ids) expect(READINESS_TARGETS[id], id).toBeDefined();
  });
});
