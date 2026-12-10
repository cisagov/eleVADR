import { describe, expect, it } from "vitest";
import { deriveFindings } from "../app/components/FindingsPanel/FindingsPanel";
import { createMockReport } from "./reportFactory";

function reportWithFindings(titles: string[]) {
  return {
    ...createMockReport(),
    arch_insights: {
      detector_findings: titles.map((title, index) => ({
        module_id: `module_${index}`,
        severity: "high",
        title,
        summary: title,
        devices: ["10.0.0.1"],
        services: ["modbus"],
        connection_pairs: [],
        flows: [],
        tags: [],
      })),
    },
  };
}

describe("deriveFindings cache", () => {
  it("derives once per report object and shares the result", () => {
    const report = reportWithFindings(["A", "B"]);
    const first = deriveFindings(report);
    expect(deriveFindings(report)).toBe(first);
    expect(first.map((f) => f.title)).toEqual(
      expect.arrayContaining(["A", "B"]),
    );
  });

  it("does not share results between different reports", () => {
    const a = reportWithFindings(["A"]);
    const b = reportWithFindings(["B"]);
    expect(deriveFindings(a)).not.toBe(deriveFindings(b));
    expect(deriveFindings(b).some((f) => f.title === "B")).toBe(true);
    expect(deriveFindings(a).some((f) => f.title === "B")).toBe(false);
  });

  it("returns a frozen array so shared results cannot be mutated in place", () => {
    const findings = deriveFindings(reportWithFindings(["A"]));
    expect(Object.isFrozen(findings)).toBe(true);
    expect(() => (findings as unknown[]).push({})).toThrow(TypeError);
  });
});
