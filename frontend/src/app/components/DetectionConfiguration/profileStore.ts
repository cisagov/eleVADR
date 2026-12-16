/**
 * Where saved Contexts live.
 *
 * Browser local storage holds about 5 MB for everything on a site, which a few Contexts that carry observed hosts from
 * large captures can fill. IndexedDB holds far more, so Contexts are kept there when it is available.
 *
 * The rest of the app reads and writes Contexts synchronously, so this module keeps them in memory and writes the
 * changes to IndexedDB in the background, one record per Context. `initProfileStorage()` loads them once before the
 * app first renders. If IndexedDB is unavailable (private browsing in some browsers, blocked by policy, an error while
 * opening), the store stays in "localstorage" mode and the app behaves exactly as it did before.
 *
 * Only the large Context list moves. The small "active Context" setting stays in local storage.
 */

export type StoreMode = "indexeddb" | "localstorage";

interface Identified {
  id: string;
  updatedAt?: string;
}

const DB_NAME = "elevadr-contexts";
const DB_VERSION = 1;
const STORE = "profiles";
const OPEN_TIMEOUT_MS = 5000;
const WRITE_DELAY_MS = 250;

let mode: StoreMode = "localstorage";
let cache: Identified[] = [];
let db: IDBDatabase | null = null;
/** The object last written to IndexedDB for each Context id, so only changed Contexts are written again. */
let persisted = new Map<string, unknown>();
let timer: ReturnType<typeof setTimeout> | null = null;
let writing: Promise<void> = Promise.resolve();
let lastError: string | null = null;
const listeners = new Set<() => void>();
let lifecycleHooked = false;

export function storeMode(): StoreMode {
  return mode;
}

/** The most recent background write failure, or null. Contexts stay available in memory until the page closes. */
export function storeError(): string | null {
  return lastError;
}

export function onStoreStatus(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function setError(message: string | null): void {
  lastError = message;
  listeners.forEach((listener) => listener());
}

const describe = (error: unknown) =>
  error instanceof Error ? `${error.name}: ${error.message}` : String(error);

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () =>
      reject(req.error ?? new Error("IndexedDB request failed"));
  });
}

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(
      () => reject(new Error("Opening IndexedDB timed out")),
      OPEN_TIMEOUT_MS,
    );
    let opened: IDBOpenDBRequest;
    try {
      opened = indexedDB.open(DB_NAME, DB_VERSION);
    } catch (error) {
      clearTimeout(timeout);
      reject(error);
      return;
    }
    opened.onupgradeneeded = () => {
      if (!opened.result.objectStoreNames.contains(STORE))
        opened.result.createObjectStore(STORE, { keyPath: "id" });
    };
    opened.onsuccess = () => {
      clearTimeout(timeout);
      resolve(opened.result);
    };
    opened.onerror = () => {
      clearTimeout(timeout);
      reject(opened.error ?? new Error("Opening IndexedDB failed"));
    };
    opened.onblocked = () => {
      clearTimeout(timeout);
      reject(new Error("IndexedDB is blocked by another open tab"));
    };
  });
}

function writeChanges(): Promise<void> {
  const database = db;
  if (!database) return Promise.resolve();
  const snapshot = cache.slice();
  const keep = new Set(snapshot.map((profile) => profile.id));
  const changed = snapshot.filter(
    (profile) => persisted.get(profile.id) !== profile,
  );
  const removed = [...persisted.keys()].filter((id) => !keep.has(id));
  if (!changed.length && !removed.length) return Promise.resolve();
  return new Promise<void>((resolve) => {
    let tx: IDBTransaction;
    try {
      tx = database.transaction(STORE, "readwrite");
    } catch (error) {
      setError(
        `Saved Contexts could not be written to browser storage (${describe(error)}). They stay available until this page closes.`,
      );
      resolve();
      return;
    }
    let failed = false;
    const fail = () => {
      if (failed) return;
      failed = true;
      setError(
        `Saved Contexts could not be written to browser storage (${describe(tx.error)}). They stay available until this page closes; free space or export them.`,
      );
      resolve();
    };
    tx.oncomplete = () => {
      changed.forEach((profile) => persisted.set(profile.id, profile));
      removed.forEach((id) => persisted.delete(id));
      if (lastError) setError(null);
      resolve();
    };
    tx.onerror = fail;
    tx.onabort = fail;
    try {
      const store = tx.objectStore(STORE);
      changed.forEach((profile) => store.put(profile));
      removed.forEach((id) => store.delete(id));
    } catch (error) {
      // For example data that cannot be stored. Abort so nothing is half-written, and keep later writes working.
      if (!failed) {
        failed = true;
        setError(
          `Saved Contexts could not be written to browser storage (${describe(error)}). They stay available until this page closes.`,
        );
      }
      try {
        tx.abort();
      } catch {
        /* already finished */
      }
      resolve();
    }
  });
}

function startWrite(): Promise<void> {
  if (timer) {
    clearTimeout(timer);
    timer = null;
  }
  writing = writing.then(writeChanges, writeChanges);
  return writing;
}

function schedule(): void {
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => void startWrite(), WRITE_DELAY_MS);
}

/** Writes any pending changes now. Resolves when the write has finished (or failed; see `storeError`). */
export function flushProfileStore(): Promise<void> {
  return startWrite();
}

function hookLifecycle(): void {
  if (lifecycleHooked || typeof window === "undefined") return;
  lifecycleHooked = true;
  const flush = () => void startWrite();
  window.addEventListener("pagehide", flush);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") flush();
  });
}

/** The saved Contexts (a copy of the list; the Contexts themselves are shared and must not be mutated). */
export function readProfiles<T>(): T[] {
  return cache.slice() as unknown as T[];
}

/** Replaces the saved Contexts and schedules the background write. Only used in "indexeddb" mode. */
export function writeProfiles<T extends Identified>(profiles: T[]): void {
  cache = profiles.slice();
  schedule();
}

/**
 * Opens IndexedDB, loads the saved Contexts, and merges in any Contexts still in local storage (the previous
 * location). `fromLocalStorage` supplies those, already migrated to the current format. Where a Context exists in
 * both, the most recently updated one wins. The local-storage copy is removed only after the merged list has been
 * written to IndexedDB and confirmed, so a failure here loses nothing.
 */
export async function initProfileStore<T extends Identified>(options: {
  migrate: (raw: unknown) => T | undefined;
  fromLocalStorage: () => T[];
  clearLocalStorageCopy: () => void;
}): Promise<StoreMode> {
  if (mode === "indexeddb") return mode;
  if (typeof indexedDB === "undefined") return mode;
  try {
    const database = await openDatabase();
    database.onversionchange = () => database.close();
    const stored = (await request(
      database.transaction(STORE, "readonly").objectStore(STORE).getAll(),
    )) as unknown[];
    const fromDb = stored
      .map((raw) => options.migrate(raw))
      .filter((p): p is T => Boolean(p));
    const fromLocal = options.fromLocalStorage();

    const byId = new Map<string, T>();
    for (const profile of fromDb) byId.set(profile.id, profile);
    for (const profile of fromLocal) {
      const existing = byId.get(profile.id);
      if (
        !existing ||
        String(profile.updatedAt ?? "") > String(existing.updatedAt ?? "")
      )
        byId.set(profile.id, profile);
    }

    db = database;
    cache = [...byId.values()];
    persisted = new Map(); // nothing is known to be on disk in its current form yet
    mode = "indexeddb";
    await startWrite();
    if (lastError) throw new Error(lastError);
    if (fromLocal.length) {
      const confirmed = await request(
        database.transaction(STORE, "readonly").objectStore(STORE).count(),
      );
      if (confirmed >= byId.size) options.clearLocalStorageCopy();
    }
    hookLifecycle();
    return mode;
  } catch (error) {
    // Anything wrong: use local storage as before. Nothing was removed from it.
    if (db) {
      try {
        db.close();
      } catch {
        /* already closed */
      }
    }
    db = null;
    mode = "localstorage";
    cache = [];
    persisted = new Map();
    setError(null);
    console.warn(
      "eleVADR: IndexedDB is unavailable; saved Contexts stay in local storage.",
      describe(error),
    );
    return mode;
  }
}

/** Test helper: forget everything held in memory, as a page reload would, without touching IndexedDB itself. */
export function resetProfileStoreForTests(): void {
  if (timer) clearTimeout(timer);
  timer = null;
  try {
    db?.close();
  } catch {
    /* already closed */
  }
  db = null;
  mode = "localstorage";
  cache = [];
  persisted = new Map();
  writing = Promise.resolve();
  lastError = null;
  listeners.clear();
}
