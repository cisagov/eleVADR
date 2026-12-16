import {
  createJsonAssembler,
  type ChunkMessage,
  type ParseInput,
} from "./jsonChunks";

/**
 * Parse JSON without freezing the page.
 *
 * Large reports (tens of MB) take hundreds of milliseconds to parse, which
 * blocks scrolling, clicks and the progress display. Payloads at or above
 * {@link INLINE_PARSE_MAX_BYTES} are parsed in a Web Worker and handed back in
 * small chunks. Smaller payloads, and any environment where a worker cannot be
 * started (tests, a restrictive Content-Security-Policy), parse inline exactly
 * as before, so behavior never depends on the worker.
 */
export const INLINE_PARSE_MAX_BYTES = 256 * 1024;

export interface JsonWorkerLike {
  postMessage(message: unknown): void;
  terminate(): void;
  onmessage: ((event: MessageEvent) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onmessageerror: ((event: unknown) => void) | null;
}

type WorkerFactory = () => JsonWorkerLike | null;

// undefined = use the real Worker; null = behave as if workers are unavailable.
let workerFactoryOverride: WorkerFactory | null | undefined;

/** Test hook: replace (or disable, with null) the worker. Pass undefined to reset. */
export function setJsonWorkerFactoryForTests(
  factory: WorkerFactory | null | undefined,
): void {
  workerFactoryOverride = factory;
}

function createWorker(): JsonWorkerLike | null {
  if (workerFactoryOverride !== undefined)
    return workerFactoryOverride ? workerFactoryOverride() : null;
  if (typeof Worker === "undefined") return null;
  try {
    return new Worker(new URL("./parseJson.worker.ts", import.meta.url), {
      type: "module",
    }) as unknown as JsonWorkerLike;
  } catch {
    return null;
  }
}

class WorkerUnavailableError extends Error {}

function sizeOf(input: ParseInput): number {
  if (typeof input === "string") return input.length;
  if (input instanceof Blob) return input.size;
  return input.byteLength;
}

async function toText(input: ParseInput): Promise<string> {
  if (typeof input === "string") return input;
  if (input instanceof Blob) return input.text();
  return new TextDecoder().decode(input);
}

function parseInWorker<T>(
  worker: JsonWorkerLike,
  input: ParseInput,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const assembler = createJsonAssembler();
    const finish = () => {
      worker.onmessage = null;
      worker.onerror = null;
      worker.onmessageerror = null;
      worker.terminate();
    };
    worker.onmessage = (event) => {
      const message = event.data as
        | ChunkMessage
        | { op: "done" }
        | { op: "error"; message: string };
      try {
        if (message.op === "done") {
          const value = assembler.result() as T;
          finish();
          resolve(value);
        } else if (message.op === "error") {
          finish();
          // Same error type and text the inline JSON.parse would have raised.
          reject(new SyntaxError(message.message));
        } else {
          assembler.apply(message);
        }
      } catch (error) {
        finish();
        reject(new WorkerUnavailableError(String(error)));
      }
    };
    const unavailable = () => {
      finish();
      reject(new WorkerUnavailableError("The JSON worker failed"));
    };
    worker.onerror = unavailable;
    worker.onmessageerror = unavailable;
    // The input is copied (not transferred) so it is still intact for the
    // inline fallback if the worker cannot run.
    worker.postMessage({ input });
  });
}

export async function parseJsonInput<T = unknown>(
  input: ParseInput,
): Promise<T> {
  if (sizeOf(input) >= INLINE_PARSE_MAX_BYTES) {
    const worker = createWorker();
    if (worker) {
      try {
        return await parseInWorker<T>(worker, input);
      } catch (error) {
        if (!(error instanceof WorkerUnavailableError)) throw error;
        // fall through to the inline parse
      }
    }
  }
  return JSON.parse(await toText(input)) as T;
}

/** Drop-in for `response.json()` that keeps large bodies off the main thread. */
export async function readJsonResponse<T = unknown>(
  response: Response,
): Promise<T> {
  return parseJsonInput<T>(await response.arrayBuffer());
}

/** Parse a response body as JSON, or return null if it is not valid JSON. */
export async function readJsonOrNull(response: Response): Promise<unknown> {
  try {
    return await readJsonResponse(response);
  } catch {
    return null;
  }
}

/** Drop-in for `JSON.parse(await file.text())`; the worker reads the file itself. */
export async function readJsonFile<T = unknown>(file: Blob): Promise<T> {
  return parseJsonInput<T>(file);
}
