import React, { useSyncExternalStore } from "react";

/**
 * Holds the "current report section" outside React state.
 *
 * The section changes on every navigation click and, through the scroll spy,
 * while the user scrolls. Keeping it in `App` state re-rendered the entire
 * report (every table, chart and panel) each time. With this store only the
 * components that display the section (via `ActiveSectionView`) re-render.
 */
export interface ActiveSectionStore {
  get(): string;
  set(next: string): void;
  subscribe(listener: () => void): () => void;
}

export function createActiveSectionStore(initial: string): ActiveSectionStore {
  let current = initial;
  const listeners = new Set<() => void>();
  return {
    get: () => current,
    set(next) {
      if (next === current) return;
      current = next;
      listeners.forEach((listener) => listener());
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

export function useActiveSection(store: ActiveSectionStore): string {
  return useSyncExternalStore(store.subscribe, store.get, store.get);
}

/** Render-prop wrapper: re-renders only itself when the active section changes. */
export function ActiveSectionView({
  store,
  children,
}: {
  store: ActiveSectionStore;
  children: (activeSection: string) => React.ReactNode;
}): React.ReactElement {
  return <>{children(useActiveSection(store))}</>;
}
