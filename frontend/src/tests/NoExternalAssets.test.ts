import { describe, expect, it } from "vitest";

// Pictures and fonts fetched from another site fail on a locked-down or offline network and tell that site when the
// tool is opened, which an OT analysis tool should not do. Everything must ship with the app.
const sources = import.meta.glob("../app/**/*.{ts,tsx,css}", {
  query: "?raw",
  import: "default",
  eager: true,
});
const seal = import.meta.glob("../app/assets/cisa-seal.svg", {
  query: "?raw",
  import: "default",
  eager: true,
});

describe("the app loads nothing from outside sites", () => {
  it("scans real source files", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(20);
  });

  it("has no image or font from a web address", () => {
    const offenders = Object.entries(sources)
      .filter(
        ([, text]) =>
          /\b(?:src|srcSet|poster)\s*=\s*\{?\s*["'`]https?:\/\//.test(text) ||
          /url\(\s*["']?https?:\/\//.test(text) ||
          /@import\s+(?:url\()?["']?https?:\/\//.test(text),
      )
      .map(([file]) => file);
    expect(offenders).toEqual([]);
  });

  it("ships the CISA seal with the app", () => {
    const text = Object.values(seal)[0] ?? "";
    expect(text).toContain("<svg");
    expect(text).not.toMatch(/<script|onload=/i);
    const app = sources["../app/App.tsx"];
    expect(app).toContain('import cisaSealUrl from "./assets/cisa-seal.svg"');
  });
});
