import { describe, expect, it } from "vitest";
import {
  CHUNK_ARRAY_ITEMS,
  createJsonAssembler,
  emitJsonChunks,
  handleParseRequest,
  type ChunkMessage,
} from "../app/utils/jsonChunks";

function roundTrip(text: string) {
  const original: unknown = JSON.parse(text);
  const messages: ChunkMessage[] = [];
  emitJsonChunks(original, (m) => messages.push(m));
  const assembler = createJsonAssembler();
  // structuredClone mimics postMessage: the receiver gets copies, not references.
  for (const message of messages) assembler.apply(structuredClone(message));
  return { original, rebuilt: assembler.result(), messages };
}

describe("JSON chunk hand-off", () => {
  it.each([
    ["an object", '{"a":1,"b":{"c":[1,2,3],"d":null},"e":"text"}'],
    ["an empty object", "{}"],
    ["an empty array", "[]"],
    ["a string", '"hello"'],
    ["a number", "-12.5e3"],
    ["null", "null"],
    ["booleans", "[true,false]"],
    ["unicode", '{"名前":"値 ✓","emoji":"🙂"}'],
    [
      "deeper than the split depth",
      '{"a":{"b":{"c":{"d":{"e":{"f":[1,{"g":2}]}}}}}}',
    ],
  ])("rebuilds %s exactly", (_label, text) => {
    const { original, rebuilt } = roundTrip(text);
    expect(rebuilt).toStrictEqual(original);
  });

  it("splits long arrays into bounded slices and preserves order", () => {
    const items = Array.from({ length: CHUNK_ARRAY_ITEMS * 3 + 7 }, (_, i) => ({
      i,
    }));
    const { original, rebuilt, messages } = roundTrip(
      JSON.stringify({ modules: { connections: items } }),
    );
    expect(rebuilt).toStrictEqual(original);
    const pushes = messages.filter((m) => m.op === "push");
    expect(pushes).toHaveLength(4);
    for (const push of pushes)
      expect((push as { items: unknown[] }).items.length).toBeLessThanOrEqual(
        CHUNK_ARRAY_ITEMS,
      );
  });

  it("handles a long array at the root", () => {
    const { original, rebuilt } = roundTrip(
      JSON.stringify(Array.from({ length: 450 }, (_, i) => i)),
    );
    expect(rebuilt).toStrictEqual(original);
  });

  it("keeps key order identical to JSON.parse", () => {
    const text = '{"z":1,"a":{"y":2,"b":3},"10":4,"2":5,"m":[1]}';
    const { original, rebuilt } = roundTrip(text);
    expect(Object.keys(rebuilt as object)).toEqual(
      Object.keys(original as object),
    );
    expect(Object.keys((rebuilt as { a: object }).a)).toEqual(
      Object.keys((original as { a: object }).a),
    );
  });

  it("treats __proto__ as an ordinary key, like JSON.parse does", () => {
    const { rebuilt } = roundTrip(
      '{"a":{"__proto__":{"polluted":true},"x":1}}',
    );
    const inner = (rebuilt as { a: Record<string, unknown> }).a;
    expect(Object.prototype.hasOwnProperty.call(inner, "__proto__")).toBe(true);
    expect(Object.getPrototypeOf(inner)).toBe(Object.prototype);
    expect(({} as { polluted?: boolean }).polluted).toBeUndefined();
    expect(inner.x).toBe(1);
  });

  it("reports an error when nothing was received", () => {
    expect(() => createJsonAssembler().result()).toThrow();
  });
});

describe("handleParseRequest", () => {
  const collect = async (input: Parameters<typeof handleParseRequest>[0]) => {
    const out: Array<Record<string, unknown>> = [];
    await handleParseRequest(input, (m) => out.push(m as never));
    return out;
  };

  it("parses a string, bytes and a Blob the same way", async () => {
    const text = '{"k":[1,2,3]}';
    for (const input of [
      text,
      new TextEncoder().encode(text).buffer as ArrayBuffer,
      new Blob([text]),
    ]) {
      const out = await collect(input);
      expect(out.at(-1)).toEqual({ op: "done" });
      const assembler = createJsonAssembler();
      out.slice(0, -1).forEach((m) => assembler.apply(m as never));
      expect(assembler.result()).toEqual({ k: [1, 2, 3] });
    }
  });

  it("reports invalid JSON as an error message", async () => {
    const out = await collect("{not json");
    expect(out).toHaveLength(1);
    expect(out[0].op).toBe("error");
    expect(typeof out[0].message).toBe("string");
  });
});
