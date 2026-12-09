import { afterEach, describe, expect, it, vi } from "vitest";
import { handleParseRequest } from "../app/utils/jsonChunks";
import {
  INLINE_PARSE_MAX_BYTES,
  parseJsonInput,
  readJsonFile,
  readJsonOrNull,
  readJsonResponse,
  setJsonWorkerFactoryForTests,
  type JsonWorkerLike,
} from "../app/utils/parseJsonOffThread";

/** A stand-in worker that runs the real worker logic and copies every message. */
function fakeWorker(behavior: "ok" | "crash" = "ok") {
  const terminate = vi.fn();
  const worker: JsonWorkerLike = {
    onmessage: null,
    onerror: null,
    onmessageerror: null,
    terminate,
    postMessage(message) {
      const { input } = message as {
        input: Parameters<typeof handleParseRequest>[0];
      };
      if (behavior === "crash") {
        setTimeout(() => worker.onerror?.({}), 0);
        return;
      }
      setTimeout(() => {
        void handleParseRequest(input, (m) =>
          worker.onmessage?.({ data: structuredClone(m) } as MessageEvent),
        );
      }, 0);
    },
  };
  return { worker, terminate };
}

const bigObject = () => ({
  report_id: "big",
  items: Array.from({ length: 12000 }, (_, i) => ({ i, name: `device-${i}` })),
});
const bigText = () => JSON.stringify(bigObject());

afterEach(() => setJsonWorkerFactoryForTests(undefined));

describe("parseJsonInput", () => {
  it("parses large payloads in the worker and rebuilds the same value", async () => {
    const text = bigText();
    expect(text.length).toBeGreaterThan(INLINE_PARSE_MAX_BYTES);
    const { worker, terminate } = fakeWorker();
    const factory = vi.fn(() => worker);
    setJsonWorkerFactoryForTests(factory);

    expect(await parseJsonInput(text)).toStrictEqual(bigObject());
    expect(factory).toHaveBeenCalledTimes(1);
    expect(terminate).toHaveBeenCalled();
  });

  it("does not start a worker for small payloads", async () => {
    const factory = vi.fn(() => fakeWorker().worker);
    setJsonWorkerFactoryForTests(factory);
    expect(await parseJsonInput('{"small":true}')).toEqual({ small: true });
    expect(factory).not.toHaveBeenCalled();
  });

  it("falls back to an inline parse when workers are unavailable", async () => {
    setJsonWorkerFactoryForTests(null);
    expect(await parseJsonInput(bigText())).toStrictEqual(bigObject());
  });

  it("falls back to an inline parse when the worker crashes", async () => {
    const { worker, terminate } = fakeWorker("crash");
    setJsonWorkerFactoryForTests(() => worker);
    expect(await parseJsonInput(bigText())).toStrictEqual(bigObject());
    expect(terminate).toHaveBeenCalled();
  });

  it("rejects with a SyntaxError for invalid JSON, like JSON.parse", async () => {
    const { worker } = fakeWorker();
    const factory = vi.fn(() => worker);
    setJsonWorkerFactoryForTests(factory);
    const invalid = bigText().slice(0, -5);
    await expect(parseJsonInput(invalid)).rejects.toBeInstanceOf(SyntaxError);
    expect(factory).toHaveBeenCalledTimes(1); // the error came from the worker
  });

  it("accepts bytes and files, and keeps the input usable after a worker run", async () => {
    const { worker } = fakeWorker();
    const factory = vi.fn(() => worker);
    setJsonWorkerFactoryForTests(factory);
    const bytes = new TextEncoder().encode(bigText()).buffer as ArrayBuffer;
    expect(await parseJsonInput(bytes)).toStrictEqual(bigObject());
    expect(factory).toHaveBeenCalledTimes(1);
    expect(bytes.byteLength).toBeGreaterThan(0); // copied, not transferred

    const file = new File([bigText()], "report.json", {
      type: "application/json",
    });
    setJsonWorkerFactoryForTests(() => fakeWorker().worker);
    expect(await readJsonFile(file)).toStrictEqual(bigObject());
  });
});

describe("response helpers", () => {
  it("readJsonResponse behaves like response.json()", async () => {
    setJsonWorkerFactoryForTests(() => fakeWorker().worker);
    expect(await readJsonResponse(new Response(bigText()))).toStrictEqual(
      bigObject(),
    );
    expect(await readJsonResponse(new Response('{"a":1}'))).toEqual({ a: 1 });
  });

  it("readJsonOrNull returns null for bodies that are not JSON", async () => {
    expect(await readJsonOrNull(new Response("<html>nope</html>"))).toBeNull();
    expect(await readJsonOrNull(new Response(""))).toBeNull();
    expect(await readJsonOrNull(new Response('{"ok":true}'))).toEqual({
      ok: true,
    });
  });
});
