import { describe, expect, it } from "vitest";
import { cleanVlan, createEmptyProfile, migrateProfile } from "../app/components/DetectionConfiguration/profile";
import { groupIssues, validateProfile } from "../app/components/DetectionConfiguration/validation";

function profileWithSegments(vlans: unknown[]) {
  const profile = createEmptyProfile();
  profile.segments = vlans.map((vlan, i) => ({
    id: `s${i}`,
    name: `Observed 10.1.${i}.0/24`,
    cidr: `10.1.${i}.0/24`,
    role: "unknown",
    purdueLevel: "",
    vlanId: vlan as number,
    addressing: "unknown",
  })) as never;
  return profile;
}

describe("blank VLANs from a saved profile", () => {
  it("cleanVlan treats null, blank, dash and NaN as no VLAN and parses numeric strings", () => {
    expect(cleanVlan(null)).toBeUndefined();
    expect(cleanVlan("")).toBeUndefined();
    expect(cleanVlan("-")).toBeUndefined();
    expect(cleanVlan(Number.NaN)).toBeUndefined();
    expect(cleanVlan(undefined)).toBeUndefined();
    expect(cleanVlan("120")).toBe(120);
    expect(cleanVlan(120)).toBe(120);
  });

  it("a profile with null VLANs loads without validation errors", () => {
    const raw = { ...profileWithSegments([null, null, "", 10]), schemaVersion: 3 };
    const { profile, issues } = migrateProfile(JSON.parse(JSON.stringify(raw)));
    expect(issues.filter((x) => x.severity === "error")).toEqual([]);
    expect(profile!.segments.map((s) => s.vlanId)).toEqual([undefined, undefined, undefined, 10]);
  });

  it("validation itself tolerates null", () => {
    const issues = validateProfile(profileWithSegments([null]));
    expect(issues.filter((x) => x.severity === "error")).toEqual([]);
  });
});

describe("validation errors identify the entry", () => {
  it("names the segment and the value that is wrong, and the tab that fixes it", () => {
    const issues = validateProfile(profileWithSegments([9999, 10])).filter((x) => x.severity === "error");
    expect(issues).toHaveLength(1);
    expect(issues[0].item).toBe('Network segment "Observed 10.1.0.0/24" (10.1.0.0/24)');
    expect(issues[0].value).toBe("9999");
    expect(issues[0].tab).toBe("segments");
    expect(issues[0].tabLabel).toBe("Network Segments");
  });

  it("groups many identical errors into one entry listing each affected segment", () => {
    const issues = validateProfile(profileWithSegments(Array.from({ length: 35 }, () => 5000)));
    const errors = issues.filter((x) => x.severity === "error");
    expect(errors).toHaveLength(35);
    const groups = groupIssues(errors);
    expect(groups).toHaveLength(1);
    expect(groups[0].items).toHaveLength(35);
    expect(groups[0].items[0]).toContain('entered "5000"');
    expect(groups[0].message).toBe("VLAN must be between 0 and 4095.");
  });

  it("keeps different problems as separate groups, errors first", () => {
    const profile = profileWithSegments([5000]);
    profile.segments[0].cidr = "";
    profile.segments.push({ ...profile.segments[0], id: "x", cidr: "10.9.9.0/24", name: "", vlanId: undefined } as never);
    const groups = groupIssues(validateProfile(profile));
    expect(groups[0].severity).toBe("error");
    expect(new Set(groups.map((g) => g.message)).size).toBe(groups.length);
  });

  it("falls back gracefully for issues about the profile name", () => {
    const profile = createEmptyProfile();
    profile.name = "";
    const issue = validateProfile(profile).find((x) => x.path === "name")!;
    expect(issue.item).toBeUndefined();
    expect(groupIssues([issue])[0].tab).toBeUndefined();
  });
});
