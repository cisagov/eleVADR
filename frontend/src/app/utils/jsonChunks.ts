/**
 * Chunked hand-off of a parsed JSON value from a Web Worker to the main thread.
 *
 * Why chunks: posting one huge parsed object makes the main thread deserialize it
 * in a single long task. Posting it as many small messages lets the browser paint
 * and handle input between them. The worker emits {@link ChunkMessage}s and the
 * main thread rebuilds the identical value with {@link createJsonAssembler}.
 *
 * This file has no DOM or worker dependencies so both sides (and the tests) share it.
 */

export type JsonPath = string[];

export type ChunkMessage =
  | { op: "obj"; path: JsonPath }
  | { op: "arr"; path: JsonPath }
  | { op: "push"; path: JsonPath; items: unknown[] }
  | { op: "set"; path: JsonPath; value: unknown };

/** Arrays longer than this are sent in slices of this many items. */
export const CHUNK_ARRAY_ITEMS = 200;
/** Objects are split key by key down to this depth; deeper values are sent whole. */
export const CHUNK_MAX_DEPTH = 4;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function emit(
  post: (message: ChunkMessage) => void,
  path: JsonPath,
  value: unknown,
  depth: number,
): void {
  if (Array.isArray(value)) {
    if (value.length > CHUNK_ARRAY_ITEMS) {
      post({ op: "arr", path });
      for (let index = 0; index < value.length; index += CHUNK_ARRAY_ITEMS) {
        post({
          op: "push",
          path,
          items: value.slice(index, index + CHUNK_ARRAY_ITEMS),
        });
      }
      return;
    }
  } else if (isPlainObject(value) && depth < CHUNK_MAX_DEPTH) {
    post({ op: "obj", path });
    for (const key of Object.keys(value)) {
      emit(post, [...path, key], value[key], depth + 1);
    }
    return;
  }
  post({ op: "set", path, value });
}

/** Split `value` into messages that {@link createJsonAssembler} can rebuild. */
export function emitJsonChunks(
  value: unknown,
  post: (message: ChunkMessage) => void,
): void {
  emit(post, [], value, 0);
}

// JSON.parse creates own properties even for keys such as "__proto__". Plain
// assignment would instead change the object's prototype, so define explicitly.
function setOwn(target: Record<string, unknown>, key: string, value: unknown) {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

export interface JsonAssembler {
  apply(message: ChunkMessage): void;
  result(): unknown;
}

export function createJsonAssembler(): JsonAssembler {
  let root: unknown;
  let hasRoot = false;

  const container = (path: JsonPath): unknown =>
    path.reduce<unknown>(
      (node, key) => (node as Record<string, unknown>)[key],
      root,
    );

  const place = (path: JsonPath, value: unknown) => {
    if (path.length === 0) {
      root = value;
      hasRoot = true;
      return;
    }
    const parent = container(path.slice(0, -1)) as Record<string, unknown>;
    setOwn(parent, path[path.length - 1], value);
  };

  return {
    apply(message) {
      switch (message.op) {
        case "obj":
          place(message.path, {});
          break;
        case "arr":
          place(message.path, []);
          break;
        case "push": {
          const target = container(message.path) as unknown[];
          for (const item of message.items) target.push(item);
          break;
        }
        case "set":
          place(message.path, message.value);
          break;
      }
    },
    result() {
      if (!hasRoot) throw new Error("No JSON data was received");
      return root;
    },
  };
}

export type ParseInput = ArrayBuffer | Blob | string;

/** Worker-side request handler: decode, parse, then stream the value as chunks. */
export async function handleParseRequest(
  input: ParseInput,
  post: (message: unknown) => void,
): Promise<void> {
  try {
    const text =
      typeof input === "string"
        ? input
        : input instanceof Blob
          ? await input.text()
          : new TextDecoder().decode(input);
    const value: unknown = JSON.parse(text);
    emitJsonChunks(value, post);
    post({ op: "done" });
  } catch (error) {
    post({
      op: "error",
      message: error instanceof Error ? error.message : String(error),
    });
  }
}
