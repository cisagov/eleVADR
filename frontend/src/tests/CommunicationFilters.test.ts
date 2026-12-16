import { describe, expect, it } from "vitest";
import { createEmptyProfile } from "../app/components/DetectionConfiguration/profile";
import {
  hasInvalidPort,
  groupIssues,
  lacksPort,
  pairMatchesFilter,
  pairsInView,
  validateProfile,
} from "../app/components/DetectionConfiguration/validation";

const pair = (over: Record<string, unknown>) =>
  ({
    id: String(over.id ?? "p"),
    sourceIp: "10.0.0.1",
    destinationIp: "10.0.0.2",
    protocol: "tcp",
    service: "modbus",
    destinationPort: 502,
    ...over,
  }) as never;

describe("missing-port detection", () => {
  it("flags tcp, udp and unspecified protocols with no port", () => {
    expect(lacksPort({ protocol: "tcp", destinationPort: undefined })).toBe(
      true,
    );
    expect(lacksPort({ protocol: "udp", destinationPort: null })).toBe(true);
    expect(lacksPort({ protocol: "", destinationPort: undefined })).toBe(true);
    expect(lacksPort({ protocol: "tcp", destinationPort: 502 })).toBe(false);
  });
  it("does not flag protocols that have no ports", () => {
    for (const protocol of ["icmp", "ICMP", "icmpv6", "igmp", "arp"])
      expect(lacksPort({ protocol, destinationPort: undefined })).toBe(false);
  });
});

describe("communication filters", () => {
  const profile = createEmptyProfile();
  profile.communicationPairs = [
    pair({ id: "ok" }),
    pair({ id: "noport", destinationPort: undefined }),
    pair({ id: "icmp", protocol: "icmp", destinationPort: undefined }),
    pair({ id: "noservice", service: "" }),
    pair({ id: "noproto", protocol: "" }),
    pair({ id: "badip", sourceIp: "not-an-ip" }),
    pair({ id: "port0", destinationPort: 0 }),
    pair({ id: "port70000", destinationPort: 70000 }),
    pair({ id: "icmp0", protocol: "icmp", destinationPort: 0 }),
    pair({ id: "dup1", destinationIp: "10.0.0.9" }),
    pair({ id: "dup2", destinationIp: "10.0.0.9" }),
  ];
  const issues = validateProfile(profile);
  const ids = (filter: Parameters<typeof pairMatchesFilter>[1]) =>
    profile.communicationPairs
      .filter((p) => pairMatchesFilter(p, filter, issues))
      .map((p) => p.id);

  it("all keeps everything", () => expect(ids("all")).toHaveLength(11));
  it("missing port excludes ICMP and complete rows", () =>
    expect(ids("no-port")).toEqual(["noport"]));
  it("missing protocol and service", () => {
    expect(ids("no-protocol")).toEqual(["noproto"]);
    expect(ids("no-service")).toEqual(["noservice"]);
  });
  it("invalid lists rows with an error other than duplication", () =>
    expect(ids("invalid").sort()).toEqual([
      "badip",
      "icmp0",
      "port0",
      "port70000",
    ]));
  it("duplicates lists the repeated rows", () =>
    expect(ids("duplicate").length).toBeGreaterThan(0));
});

describe("invalid ports", () => {
  it("treats 0 and values above 65535 as invalid, and absent ports as not invalid", () => {
    expect(hasInvalidPort({ destinationPort: 0 })).toBe(true);
    expect(hasInvalidPort({ destinationPort: 70000 })).toBe(true);
    expect(hasInvalidPort({ destinationPort: 1 })).toBe(false);
    expect(hasInvalidPort({ destinationPort: 65535 })).toBe(false);
    expect(hasInvalidPort({ destinationPort: undefined })).toBe(false);
    expect(hasInvalidPort({ destinationPort: null })).toBe(false);
  });

  it("the invalid-port filter lists port 0 rows (including ICMP) and not missing-port rows", () => {
    const profile = createEmptyProfile();
    profile.communicationPairs = [
      pair({ id: "ok" }),
      pair({ id: "port0", destinationPort: 0 }),
      pair({ id: "icmp0", protocol: "icmp", destinationPort: 0 }),
      pair({ id: "none", destinationPort: undefined }),
      pair({ id: "big", destinationPort: 65536 }),
    ];
    const issues = validateProfile(profile);
    const ids = profile.communicationPairs
      .filter((p) => pairMatchesFilter(p, "bad-port", issues))
      .map((p) => p.id);
    expect(ids).toEqual(["port0", "icmp0", "big"]);
  });

  it("the error names the row, its protocol and the port that was entered", () => {
    const profile = createEmptyProfile();
    profile.communicationPairs = [
      pair({ id: "a", destinationPort: 0, protocol: "udp" }),
    ];
    const group = groupIssues(
      validateProfile(profile).filter((x) => x.severity === "error"),
    )[0];
    expect(group.message).toBe("Port must be between 1 and 65535.");
    expect(group.items[0]).toContain("10.0.0.1 \u2192 10.0.0.2 (udp)");
    expect(group.items[0]).toContain('entered "0"');
  });
});

describe("a filtered list is fixed while rows are edited", () => {
  const make = (port: number | undefined) => {
    const profile = createEmptyProfile();
    profile.communicationPairs = [
      pair({ id: "a", destinationPort: port }),
      pair({ id: "b" }),
    ];
    return profile;
  };

  it("no filter and no search means show everything", () => {
    const profile = make(0);
    expect(
      pairsInView(
        profile.communicationPairs,
        "all",
        "",
        validateProfile(profile),
      ),
    ).toBeNull();
    expect(
      pairsInView(
        profile.communicationPairs,
        "all",
        "   ",
        validateProfile(profile),
      ),
    ).toBeNull();
  });

  it("the invalid-port view lists the row when chosen, and a fresh view drops it once fixed", () => {
    const before = make(0);
    const pinned = pairsInView(
      before.communicationPairs,
      "bad-port",
      "",
      validateProfile(before),
    )!;
    expect([...pinned]).toEqual(["a"]);
    // after the user fixes the port, a recomputed view no longer contains it ...
    const after = make(502);
    expect(
      pairsInView(
        after.communicationPairs,
        "bad-port",
        "",
        validateProfile(after),
      )!.size,
    ).toBe(0);
    // ... which is why the table keeps using the set captured when the filter was chosen
    expect(pinned.has("a")).toBe(true);
  });

  it("combines the filter with the search text", () => {
    const profile = createEmptyProfile();
    profile.communicationPairs = [
      pair({ id: "a", destinationPort: 0, service: "dns" }),
      pair({ id: "b", destinationPort: 0, service: "ntp" }),
    ];
    const set = pairsInView(
      profile.communicationPairs,
      "bad-port",
      "ntp",
      validateProfile(profile),
    )!;
    expect([...set]).toEqual(["b"]);
  });
});
