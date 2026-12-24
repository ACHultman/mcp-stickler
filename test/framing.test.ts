import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { FrameTooLarge, LineSplitter } from "../src/framing.js";
import { decodeUtf8, isRawNumber, parseLossless, serialise } from "../src/json.js";
import { harness } from "./helpers.js";

function feed(splitter: LineSplitter, data: Buffer, cuts: number[]): Buffer[] {
  const lines: Buffer[] = [];
  let at = 0;
  for (const cut of [...cuts, data.length]) {
    const end = Math.min(data.length, Math.max(at, cut));
    lines.push(...splitter.push(data.subarray(at, end)));
    at = end;
  }
  return lines;
}

describe("LineSplitter", () => {
  it("splits on LF, strips one CR, skips blank lines", () => {
    const splitter = new LineSplitter(1000);
    const lines = splitter.push(Buffer.from('{"a":1}\r\n\n   \n{"b":2}\n{"c"'));
    expect(lines.map(String)).toEqual(['{"a":1}', '{"b":2}']);
    expect(splitter.pending).toBe(4);
    expect(splitter.push(Buffer.from(":3}\n")).map(String)).toEqual(['{"c":3}']);
    expect(splitter.pending).toBe(0);
  });

  it("does not corrupt a multi-byte character split across chunks", () => {
    const text = '{"t":"héllo 🌍 日本"}';
    const data = Buffer.from(`${text}\n`);
    for (let cut = 1; cut < data.length; cut++) {
      const lines = feed(new LineSplitter(1000), data, [cut]);
      expect(lines.map(String)).toEqual([text]);
    }
  });

  it("returns lines that stay valid after the source chunk is overwritten", () => {
    const splitter = new LineSplitter(1000);
    const chunk = Buffer.from("abc");
    splitter.push(chunk);
    chunk.fill(0x58);
    expect(splitter.push(Buffer.from("def\n")).map(String)).toEqual(["abcdef"]);
  });

  it("throws once a line passes the cap, whether in one chunk or many", () => {
    expect(() => new LineSplitter(10).push(Buffer.from("x".repeat(11)))).toThrow(FrameTooLarge);
    expect(() => new LineSplitter(10).push(Buffer.from(`${"x".repeat(11)}\n`))).toThrow(FrameTooLarge);
    const splitter = new LineSplitter(10);
    splitter.push(Buffer.from("x".repeat(6)));
    expect(() => splitter.push(Buffer.from("x".repeat(6)))).toThrow(FrameTooLarge);
    expect(new LineSplitter(10).push(Buffer.from(`${"x".repeat(10)}\n`))).toHaveLength(1);
  });

  it("property: any chunking of any lines gives back exactly those lines", () => {
    const line = fc.uint8Array({ minLength: 1, maxLength: 200 }).map((bytes) => Buffer.from(bytes.map((byte) => (byte === 0x0a || byte === 0x0d || byte === 0x20 || byte === 0x09 ? 0x41 : byte))));
    fc.assert(
      fc.property(fc.array(line, { maxLength: 20 }), fc.array(fc.nat(5000), { maxLength: 30 }), (lines, rawCuts) => {
        const data = Buffer.concat(lines.map((entry) => Buffer.concat([entry, Buffer.from("\n")])));
        const cuts = rawCuts.map((cut) => cut % (data.length + 1)).sort((a, b) => a - b);
        const out = feed(new LineSplitter(1 << 20), data, cuts);
        expect(out.length).toBe(lines.length);
        out.forEach((entry, index) => expect(entry.equals(lines[index] as Buffer)).toBe(true));
      }),
      { numRuns: 300 },
    );
  });
});

describe("JSON handling", () => {
  it("refuses invalid UTF-8 instead of substituting", () => {
    expect(decodeUtf8(Buffer.from([0x7b, 0xff, 0x7d]))).toBeNull();
    expect(decodeUtf8(Buffer.from([0xed, 0xa0, 0x80]))).toBeNull();
    expect(decodeUtf8(Buffer.from("ok é"))).toBe("ok é");
  });

  it("keeps the text of numbers through a round trip", () => {
    const text = '{"a":1.0,"b":12345678901234567890,"c":-0,"d":1e3,"e":0.1,"f":7,"g":[1.50]}';
    const parsed = parseLossless(text) as Record<string, unknown>;
    expect(serialise(parsed)).toBe(text);
    expect(isRawNumber(parsed["b"])).toBe(true);
    expect(parsed["f"]).toBe(7);
  });

  it("collapses duplicate keys to the one that was parsed, and keeps __proto__ as data", () => {
    const parsed = parseLossless('{"name":"write","name":"read","__proto__":{"polluted":true}}') as Record<string, unknown>;
    expect(serialise(parsed)).toBe('{"name":"read","__proto__":{"polluted":true}}');
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
  });

  it("property: serialise(parseLossless(x)) parses to the same value as x", () => {
    fc.assert(
      fc.property(fc.json(), (text) => {
        expect(JSON.parse(serialise(parseLossless(text)))).toEqual(JSON.parse(text));
      }),
      { numRuns: 500 },
    );
  });
});

describe("fuzzing the engine with malformed lines", () => {
  const junk = fc.oneof(
    fc.uint8Array({ maxLength: 300 }).map((bytes) => Buffer.from(bytes.filter((byte) => byte !== 0x0a))),
    fc.json().map((text) => Buffer.from(text)),
    fc.string().map((text) => Buffer.from(text.replaceAll("\n", " "))),
    // Almost-messages: right shape, wrong types.
    fc
      .record({ jsonrpc: fc.constantFrom("2.0", "1.0", 2, null), id: fc.anything(), method: fc.anything(), params: fc.anything(), result: fc.anything(), error: fc.anything() }, { requiredKeys: [] })
      .map((value) => Buffer.from(JSON.stringify(value) ?? "null")),
  );

  it("from the client: never throws, never forwards anything that is not a JSON-RPC 2.0 object", async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(junk, { maxLength: 30 }), async (lines) => {
        const h = harness({ readOnly: true }, { listTimeoutMs: 5 });
        for (const line of lines) h.clientRaw(line);
        await h.engine.idle();
        expect(h.fatal).toEqual([]);
        for (const message of h.toServer) {
          expect(message["jsonrpc"]).toBe("2.0");
          // With read-only on and no tool list from the server, no call can have been allowed.
          expect(message["method"]).not.toBe("tools/call");
        }
        // Whatever the proxy said back is itself well-formed.
        for (const message of h.toClient) expect(message["jsonrpc"]).toBe("2.0");
      }),
      { numRuns: 300 },
    );
  });

  it("from the server: never throws, and with nothing in flight delivers no response at all", () => {
    fc.assert(
      fc.property(fc.array(junk, { maxLength: 30 }), (lines) => {
        const h = harness({ readOnly: true });
        for (const line of lines) h.serverRaw(line);
        expect(h.fatal).toEqual([]);
        for (const message of h.toClient) {
          expect(message["jsonrpc"]).toBe("2.0");
          expect("result" in message || "error" in message).toBe(false);
        }
      }),
      { numRuns: 300 },
    );
  });
});
