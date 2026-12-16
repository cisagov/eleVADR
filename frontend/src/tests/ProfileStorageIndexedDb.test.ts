import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createEmptyProfile,
  describeStorageUsage,
  initProfileStorage,
  listProfiles,
  profileStorageMode,
  removeObservedDataFromStored,
  removeProfile,
  saveProfile,
  saveProfileWithinQuota,
  storageUsage,
} from "../app/components/DetectionConfiguration/profile";
import {
  flushProfileStore,
  resetProfileStoreForTests,
  storeError,
} from "../app/components/DetectionConfiguration/profileStore";

const PROFILES_KEY = "elevadr:detection-configuration:profiles:v3";
const ACTIVE_KEY = "elevadr:detection-configuration:active:v3";

const asset = (name: string, i: number, source = "zeek") => ({
  id: `${name}-${i}`,
  ip: `10.${(i >> 8) & 255}.${i & 255}.1`,
  macAddresses: [],
  assetType: "Observed host",
  role: "Unknown",
  services: ["tcp/443"],
  ports: [443],
  source,
  confidence: "low",
  reason: "Observed in conn.log",
  observedCount: 3,
});
const make = (name: string, assets = 0, updatedAt?: string) => {
  const profile = createEmptyProfile();
  profile.id = `id-${name}`; // the test environment returns the same random id every time
  profile.name = name;
  profile.assets = Array.from({ length: assets }, (_, i) =>
    asset(name, i),
  ) as never;
  if (updatedAt) profile.updatedAt = updatedAt;
  return profile;
};

/** Reads what is actually in IndexedDB, independent of the app's in-memory copy. */
function rawRecords(): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("elevadr-contexts", 1);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const req = open.result
        .transaction("profiles", "readonly")
        .objectStore("profiles")
        .getAll();
      req.onsuccess = () => {
        open.result.close();
        resolve(req.result);
      };
      req.onerror = () => reject(req.error);
    };
  });
}

/** Simulates closing and reopening the page: memory is forgotten, IndexedDB and local storage are kept. */
async function reload() {
  await flushProfileStore();
  resetProfileStoreForTests();
  return initProfileStorage();
}

beforeEach(() => {
  localStorage.clear();
  resetProfileStoreForTests();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB =
    new IDBFactory();
});
afterEach(() => vi.restoreAllMocks());

describe("saved Contexts in IndexedDB", () => {
  it("starts in IndexedDB mode when it is available", async () => {
    expect(profileStorageMode()).toBe("localstorage");
    expect(await initProfileStorage()).toBe("indexeddb");
    expect(profileStorageMode()).toBe("indexeddb");
  });

  it("saves one record per Context and keeps them across a reload", async () => {
    await initProfileStorage();
    saveProfile(make("alpha", 10));
    saveProfile(make("beta", 20));
    await flushProfileStore();
    expect((await rawRecords()).map((r) => r.name).sort()).toEqual([
      "alpha",
      "beta",
    ]);
    expect(localStorage.getItem(PROFILES_KEY)).toBeNull(); // nothing large goes to local storage

    await reload();
    expect(
      listProfiles()
        .map((p) => p.name)
        .sort(),
    ).toEqual(["alpha", "beta"]);
    expect(listProfiles().find((p) => p.name === "beta")!.assets).toHaveLength(
      20,
    );
  });

  it("stores a Context far larger than the 5 MB local-storage limit, with nothing trimmed", async () => {
    await initProfileStorage();
    const result = saveProfileWithinQuota(make("flood", 40000)); // about 9 MB as JSON
    expect(result.trimmed).toBeUndefined();
    expect(result.profile.assets).toHaveLength(40000);
    await reload();
    expect(listProfiles()[0].assets).toHaveLength(40000);
    expect(JSON.stringify(listProfiles()[0]).length).toBeGreaterThan(5_000_000);
  });

  it("holds several large Contexts at once, which filled local storage before", async () => {
    await initProfileStorage();
    for (const name of ["one", "two", "three"]) saveProfile(make(name, 20000));
    await reload();
    expect(listProfiles().map((p) => p.assets.length)).toEqual([
      20000, 20000, 20000,
    ]);
  });

  it("writes only the Contexts that changed", async () => {
    await initProfileStorage();
    saveProfile(make("alpha", 5));
    saveProfile(make("beta", 5));
    await flushProfileStore();
    const put = vi.spyOn(IDBObjectStore.prototype, "put");
    saveProfile({ ...make("beta", 6) });
    await flushProfileStore();
    expect(put).toHaveBeenCalledTimes(1);
    expect((put.mock.calls[0][0] as { name: string }).name).toBe("beta");
  });

  it("deleting a Context removes its record", async () => {
    await initProfileStorage();
    saveProfile(make("alpha", 5));
    saveProfile(make("beta", 5));
    await flushProfileStore();
    removeProfile("id-alpha");
    await flushProfileStore();
    expect((await rawRecords()).map((r) => r.name)).toEqual(["beta"]);
    await reload();
    expect(listProfiles().map((p) => p.name)).toEqual(["beta"]);
  });

  it("writes in the background without blocking the save, and flushes on request", async () => {
    await initProfileStorage();
    saveProfile(make("alpha", 5));
    expect(await rawRecords()).toHaveLength(0); // not written yet: the write is debounced
    await flushProfileStore();
    expect(await rawRecords()).toHaveLength(1);
  });

  it("keeps the active Context setting in local storage", async () => {
    await initProfileStorage();
    saveProfile(make("alpha", 1));
    expect(localStorage.getItem(ACTIVE_KEY)).toBe("id-alpha");
  });
});

describe("moving Contexts from local storage", () => {
  const seedLocalStorage = (profiles: ReturnType<typeof make>[]) => {
    // written the way the previous version did, before IndexedDB was in use
    localStorage.setItem(PROFILES_KEY, JSON.stringify(profiles));
  };

  it("moves them across, then removes the local copy to free its space", async () => {
    seedLocalStorage([make("old one", 30), make("old two", 40)]);
    localStorage.setItem(ACTIVE_KEY, "id-old two");
    expect(await initProfileStorage()).toBe("indexeddb");
    expect((await rawRecords()).map((r) => r.name).sort()).toEqual([
      "old one",
      "old two",
    ]);
    expect(localStorage.getItem(PROFILES_KEY)).toBeNull();
    expect(
      listProfiles()
        .map((p) => p.name)
        .sort(),
    ).toEqual(["old one", "old two"]);
    expect(localStorage.getItem(ACTIVE_KEY)).toBe("id-old two");
  });

  it("keeps whichever copy was updated most recently when a Context is in both places", async () => {
    await initProfileStorage();
    saveProfile(make("shared", 1, "2026-01-01T00:00:00.000Z"));
    saveProfile({ ...make("shared", 2, "2026-01-01T00:00:00.000Z") });
    await flushProfileStore();
    resetProfileStoreForTests();
    // a newer copy and an extra Context are in local storage
    seedLocalStorage([
      make("shared", 7, "2030-01-01T00:00:00.000Z"),
      make("extra", 3),
    ]);
    await initProfileStorage();
    const byName = Object.fromEntries(listProfiles().map((p) => [p.name, p]));
    expect(byName["shared"].assets).toHaveLength(7);
    expect(byName["extra"]).toBeDefined();
  });

  it("does not lose the local copy if writing to IndexedDB fails, and falls back to local storage", async () => {
    seedLocalStorage([make("precious", 30)]);
    vi.spyOn(IDBObjectStore.prototype, "put").mockImplementation(() => {
      throw new Error("disk full");
    });
    expect(await initProfileStorage()).toBe("localstorage");
    expect(localStorage.getItem(PROFILES_KEY)).not.toBeNull();
    expect(listProfiles().map((p) => p.name)).toEqual(["precious"]); // still usable through local storage
  });
});

describe("when IndexedDB is not available", () => {
  it("keeps using local storage, as before", async () => {
    delete (globalThis as unknown as { indexedDB: unknown }).indexedDB;
    expect(await initProfileStorage()).toBe("localstorage");
    saveProfile(make("alpha", 3));
    expect(
      (
        JSON.parse(localStorage.getItem(PROFILES_KEY)!) as Array<{
          name: string;
        }>
      ).map((p) => p.name),
    ).toEqual(["alpha"]);
  });

  it("falls back when opening it fails, leaving local storage untouched", async () => {
    localStorage.setItem(PROFILES_KEY, JSON.stringify([make("kept", 2)]));
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = {
      open: () => {
        throw new Error("blocked by policy");
      },
    };
    expect(await initProfileStorage()).toBe("localstorage");
    expect(listProfiles().map((p) => p.name)).toEqual(["kept"]);
  });
});

describe("a failed background write", () => {
  it("reports it, keeps the Contexts in memory, and recovers on the next successful write", async () => {
    await initProfileStorage();
    saveProfile(make("alpha", 2));
    await flushProfileStore();
    const put = vi
      .spyOn(IDBObjectStore.prototype, "put")
      .mockImplementationOnce(() => {
        throw new Error("quota");
      });
    saveProfile(make("beta", 2));
    await flushProfileStore();
    expect(storeError()).toMatch(/could not be written to browser storage/);
    expect(
      listProfiles()
        .map((p) => p.name)
        .sort(),
    ).toEqual(["alpha", "beta"]); // still usable
    put.mockRestore();
    saveProfile(make("gamma", 2));
    await flushProfileStore();
    expect(storeError()).toBeNull();
    expect((await rawRecords()).map((r) => r.name).sort()).toEqual([
      "alpha",
      "beta",
      "gamma",
    ]); // beta is retried too
  });
});

describe("storage usage and cleanup with IndexedDB", () => {
  it("reports each Context's size without the local-storage limit wording", async () => {
    await initProfileStorage();
    saveProfile(make("small", 10));
    saveProfile(make("big", 3000));
    const usage = storageUsage();
    expect(usage.profiles.map((p) => p.name)).toEqual(["big", "small"]);
    expect(describeStorageUsage(usage)).toMatch(
      /Saved Contexts use \d+\.\d MB of browser storage/,
    );
    expect(describeStorageUsage(usage)).not.toMatch(/of about/);
  });

  it("Remove observed data frees space and the change is saved", async () => {
    await initProfileStorage();
    const profile = make("big", 5000);
    profile.assets.push(asset("big", 99999, "user") as never);
    saveProfile(profile);
    const before = storageUsage().usedChars;
    const result = removeObservedDataFromStored("id-big")!;
    expect(result.removed).toBe(5000);
    expect(storageUsage().usedChars).toBeLessThan(before / 10);
    await reload();
    expect(listProfiles()[0].assets.map((a) => a.id)).toEqual(["big-99999"]); // your own host kept
  });
});
