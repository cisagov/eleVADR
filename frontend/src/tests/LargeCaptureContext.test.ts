import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  createEmptyProfile,
  describeStorageUsage,
  describeTrim,
  isStorageQuotaError,
  removeObservedDataFromStored,
  saveProfile,
  saveProfileWithinQuota,
  storageUsage,
  withoutScannerEntries,
} from "../app/components/DetectionConfiguration/profile";
import { mergeScanIntoProfile } from "../app/components/DetectionConfiguration/zeekScanner";
import type { ZeekScanResult } from "../app/components/DetectionConfiguration/zeekScanner";

const asset = (i: number, over: Record<string, unknown> = {}) => ({
  id: `a${i}`,
  ip: `10.${(i >> 8) & 255}.${i & 255}.1`,
  macAddresses: [],
  assetType: "Observed host",
  role: "Unknown",
  services: ["tcp/443"],
  ports: [443],
  source: "zeek",
  confidence: "low",
  reason: "Observed in conn.log",
  observedCount: 3,
  ...over,
});

function scan(n: number, over: Partial<ZeekScanResult> = {}): ZeekScanResult {
  return {
    segments: [],
    assets: Array.from({ length: n }, (_, i) => asset(i)) as never,
    infrastructure: [],
    pairs: [],
    filesScanned: 1,
    selectedFileCount: 1,
    sourceLabel: "t",
    fileNames: [],
    recordsParsed: 1,
    logTypes: {},
    warnings: [],
    dhcpAssignmentsObserved: 0,
    ipv6AddressesObserved: 0,
    logs: {},
    ...over,
  };
}

describe("merging a large scan", () => {
  it("scales roughly linearly: 20,000 hosts is far from 16x the cost of 5,000", () => {
    const time = (n: number) => {
      const t = performance.now();
      mergeScanIntoProfile(createEmptyProfile(), scan(n));
      return performance.now() - t;
    };
    time(1000); // warm up
    const small = Math.max(time(5000), 1);
    const large = time(20000);
    expect(large).toBeLessThan(2500); // was about 5,000 ms when quadratic
    expect(large / small).toBeLessThan(10); // quadratic would be about 16
  });

  it("still merges rows with the same key, ignoring case and spaces, and keeps the first", () => {
    const existing = createEmptyProfile();
    existing.assets = [
      asset(1, {
        ip: " 10.0.0.1 ",
        services: ["ssh"],
        source: "user",
        reason: "mine",
      }),
    ] as never;
    const merged = mergeScanIntoProfile(
      existing,
      scan(0, {
        assets: [
          asset(2, { ip: "10.0.0.1", services: ["tcp/443"] }),
          asset(3, { ip: "10.0.0.2" }),
        ] as never,
      }),
    );
    expect(merged.assets).toHaveLength(2);
    expect(merged.assets[0].services.sort()).toEqual(["ssh", "tcp/443"]);
    expect(merged.assets[0].reason).toBe("mine"); // user-owned row keeps its own reason
  });

  it("collapses duplicate hosts inside one scan and duplicate segments and infrastructure", () => {
    const segment = (id: string, cidr: string) => ({
      id,
      name: id,
      cidr,
      role: "unknown",
      purdueLevel: "",
      addressing: "unknown",
      source: "zeek",
    });
    const merged = mergeScanIntoProfile(
      createEmptyProfile(),
      scan(0, {
        assets: [
          asset(1, { ip: "10.0.0.9" }),
          asset(2, { ip: "10.0.0.9" }),
        ] as never,
        segments: [
          segment("s1", "10.0.0.0/24"),
          segment("s2", "10.0.0.0/24 "),
        ] as never,
        infrastructure: [
          { id: "i1", kind: "dns", value: "10.0.0.53", source: "zeek" },
          { id: "i2", kind: "DNS", value: "10.0.0.53", source: "zeek" },
        ] as never,
      }),
    );
    expect(merged.assets).toHaveLength(1);
    expect(merged.segments).toHaveLength(1);
    expect(merged.infrastructure).toHaveLength(1);
  });
});

describe("saving a profile too big for browser storage", () => {
  beforeEach(() => localStorage.clear());

  it("recognizes storage-quota errors", () => {
    expect(
      isStorageQuotaError(
        Object.assign(new Error("x"), { name: "QuotaExceededError" }),
      ),
    ).toBe(true);
    expect(isStorageQuotaError({ code: 22 })).toBe(true);
    expect(isStorageQuotaError(new Error("other"))).toBe(false);
    expect(isStorageQuotaError(null)).toBe(false);
  });

  it("stores a normal profile unchanged", () => {
    const profile = createEmptyProfile();
    profile.name = "small";
    profile.assets = Array.from({ length: 50 }, (_, i) => asset(i)) as never;
    const result = saveProfileWithinQuota(profile);
    expect(result.trimmed).toBeUndefined();
    expect(result.profile.assets).toHaveLength(50);
  });

  it("keeps the most informative hosts, OT first, and reports how many were left out", () => {
    const profile = createEmptyProfile();
    profile.name = "huge";
    profile.assets = [
      ...Array.from({ length: 30000 }, (_, i) => asset(i)),
      asset(99999, {
        ip: "192.168.50.50",
        role: "OT",
        assetType: "PLC",
        services: ["modbus"],
      }),
    ] as never;
    const result = saveProfileWithinQuota(profile);
    expect(result.trimmed).toBeDefined();
    expect(result.trimmed!.totalAssets).toBe(30001);
    expect(result.trimmed!.keptAssets).toBeLessThan(30001);
    expect(result.profile.assets).toHaveLength(result.trimmed!.keptAssets);
    expect(result.profile.assets.some((a) => a.ip === "192.168.50.50")).toBe(
      true,
    ); // the OT device survives
    expect(
      JSON.parse(
        localStorage.getItem("elevadr:detection-configuration:profiles:v3")!,
      ).length,
    ).toBe(1);
  });

  it("does not hide errors that are not about size", () => {
    const spy = vi
      .spyOn(Storage.prototype, "setItem")
      .mockImplementation(() => {
        throw new Error("storage disabled");
      });
    try {
      expect(() => saveProfileWithinQuota(createEmptyProfile())).toThrow(
        "storage disabled",
      );
    } finally {
      spy.mockRestore();
    }
  });

  it("says what to do when nothing fits", () => {
    const spy = vi
      .spyOn(Storage.prototype, "setItem")
      .mockImplementation(() => {
        throw Object.assign(new Error("full"), { name: "QuotaExceededError" });
      });
    try {
      const profile = createEmptyProfile();
      profile.assets = Array.from({ length: 300 }, (_, i) => asset(i)) as never;
      expect(() => saveProfileWithinQuota(profile)).toThrow(
        /Delete saved Contexts/,
      );
    } finally {
      spy.mockRestore();
    }
  });
});

describe("another saved Context using most of the shared storage", () => {
  const named = (name: string, n: number) => {
    const profile = createEmptyProfile();
    profile.id = `id-${name}`; // the test environment returns the same random id every time
    profile.name = name;
    profile.assets = Array.from({ length: n }, (_, i) =>
      asset(i, { id: `${name}-${i}` }),
    ) as never;
    return profile;
  };
  beforeEach(() => localStorage.clear());

  it("reports what each saved Context uses, largest first", () => {
    saveProfile(named("small", 100));
    saveProfile(named("big", 4000));
    const usage = storageUsage();
    expect(usage.profiles.map((p) => p.name)).toEqual(["big", "small"]);
    expect(usage.usedChars).toBeGreaterThan(usage.profiles[0].chars);
    expect(describeStorageUsage(usage)).toMatch(/"big" \d+\.\d MB/);
  });

  it("saves what fits when other Contexts hold most of the space, and says so, instead of refusing", () => {
    saveProfile(named("old", 20000)); // about 4.5 MB of the 5 MB
    const result = saveProfileWithinQuota(named("new capture", 5000));
    expect(result.trimmed).toBeDefined();
    expect(result.trimmed!.keptAssets).toBeGreaterThan(0);
    expect(result.trimmed!.keptAssets).toBeLessThan(5000);
    expect(result.trimmed!.otherChars).toBeGreaterThan(4_000_000);
    expect(result.profile.assets).toHaveLength(result.trimmed!.keptAssets);
    expect(describeTrim(result.trimmed!)).toMatch(
      /other saved Contexts use 4\.\d MB/,
    );
    // the other Context is untouched
    expect(
      storageUsage()
        .profiles.map((p) => p.name)
        .sort(),
    ).toEqual(["new capture", "old"]);
  });

  it("only refuses when not even a minimal Context fits, and then names who is using the space", () => {
    saveProfile(named("big", 100));
    const key = "elevadr:detection-configuration:profiles:v3";
    const stored = JSON.parse(localStorage.getItem(key)!);
    stored[0].description = "x".repeat(
      4_999_000 - JSON.stringify(stored).length,
    ); // leave about 1 KB free
    localStorage.setItem(key, JSON.stringify(stored));
    let message = "";
    try {
      saveProfileWithinQuota(named("new capture", 5000));
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/Browser storage is full/);
    expect(message).toContain('"big"');
  });

  it("never drops hosts or subnets you added or edited, only observed ones", () => {
    saveProfile(named("old", 20000));
    const profile = named("new capture", 6000);
    profile.assets.push(
      asset(777777, { id: "mine", ip: "192.168.7.7", source: "user" }) as never,
    );
    profile.segments = [
      {
        id: "ys",
        name: "Plant floor",
        cidr: "192.168.7.0/24",
        role: "ot",
        purdueLevel: "Level 1",
        addressing: "static",
        source: "user",
      },
      ...Array.from({ length: 3000 }, (_, i) => ({
        id: `z${i}`,
        name: `Observed ${i}`,
        cidr: `10.9.${i % 250}.0/24`,
        role: "unknown",
        purdueLevel: "",
        addressing: "unknown",
        source: "zeek",
        observedCount: i,
      })),
    ] as never;
    const result = saveProfileWithinQuota(profile);
    expect(result.profile.assets.some((a) => a.id === "mine")).toBe(true);
    expect(result.profile.segments.some((x) => x.id === "ys")).toBe(true);
    expect(result.trimmed!.keptSegments).toBeLessThan(3001);
  });

  it("still saves a small Context alongside the large one", () => {
    saveProfile(named("old large capture", 21000));
    const result = saveProfileWithinQuota(named("small", 100));
    expect(result.trimmed).toBeUndefined();
    expect(storageUsage().profiles).toHaveLength(2);
  });

  it("freeing space lets the whole Context be saved", () => {
    saveProfile(named("old", 20000));
    expect(
      saveProfileWithinQuota(named("new capture", 5000)).trimmed,
    ).toBeDefined();
    localStorage.setItem("elevadr:detection-configuration:profiles:v3", "[]");
    const result = saveProfileWithinQuota(named("new capture", 5000));
    expect(result.trimmed).toBeUndefined();
    expect(result.profile.assets).toHaveLength(5000);
  });
});

describe("removing observed data to free browser storage", () => {
  const named = (name: string, zeekAssets: number) => {
    const profile = createEmptyProfile();
    profile.id = `id-${name}`;
    profile.name = name;
    profile.assets = [
      ...Array.from({ length: zeekAssets }, (_, i) =>
        asset(i, { id: `${name}-z${i}` }),
      ),
      asset(900001, {
        id: `${name}-mine`,
        ip: "192.168.1.50",
        source: "user",
        role: "OT",
        assetType: "PLC",
      }),
    ] as never;
    profile.segments = [
      {
        id: "zs",
        name: "Observed 10.0.0.0/24",
        cidr: "10.0.0.0/24",
        role: "unknown",
        purdueLevel: "",
        addressing: "unknown",
        source: "zeek",
      },
      {
        id: "us",
        name: "Plant floor",
        cidr: "192.168.1.0/24",
        role: "ot",
        purdueLevel: "Level 1",
        addressing: "static",
        source: "user",
      },
    ] as never;
    profile.allowedHosts = ["10.9.9.9"];
    profile.captureScope = {
      internalIcsOnlyExpected: true,
      dedicatedOtSensor: false,
      ipv4OnlyExpected: true,
    };
    return profile;
  };
  beforeEach(() => localStorage.clear());

  it("drops only scanner-owned entries and keeps user entries and policy settings", () => {
    const stripped = withoutScannerEntries(named("a", 50));
    expect(stripped.assets.map((x) => x.id)).toEqual(["a-mine"]);
    expect(stripped.segments.map((x) => x.name)).toEqual(["Plant floor"]);
    expect(stripped.segments[0].purdueLevel).toBe("Level 1");
    expect(stripped.allowedHosts).toEqual(["10.9.9.9"]);
    expect(stripped.captureScope.internalIcsOnlyExpected).toBe(true);
    expect(stripped.scan.filesScanned).toBe(0);
  });

  it("frees space in storage for the chosen Context only, and leaves the active Context unchanged", () => {
    saveProfile(named("big", 15000));
    saveProfile(named("other", 100)); // saved last, so it is the active one
    const activeBefore = localStorage.getItem(
      "elevadr:detection-configuration:active:v3",
    );
    const before = storageUsage();
    const result = removeObservedDataFromStored("id-big")!;
    const after = storageUsage();
    expect(result.removed).toBe(15001); // 15,000 hosts and the observed segment
    expect(result.freedChars).toBeGreaterThan(3_000_000);
    expect(before.usedChars - after.usedChars).toBeGreaterThanOrEqual(
      result.freedChars - 5,
    );
    expect(after.profiles.find((p) => p.id === "id-other")!.chars).toBe(
      before.profiles.find((p) => p.id === "id-other")!.chars,
    );
    expect(
      localStorage.getItem("elevadr:detection-configuration:active:v3"),
    ).toBe(activeBefore);
  });

  it("makes room so a save that had to be reduced now fits whole", () => {
    saveProfile(named("big", 21000));
    expect(
      saveProfileWithinQuota(named("new capture", 5000)).trimmed,
    ).toBeDefined();
    removeObservedDataFromStored("id-big");
    const result = saveProfileWithinQuota(named("another capture", 5000));
    expect(result.trimmed).toBeUndefined();
  });

  it("returns null for a Context that does not exist", () => {
    expect(removeObservedDataFromStored("nope")).toBeNull();
  });
});
