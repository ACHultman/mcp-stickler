/**
 * Newline-delimited framing over a byte stream, as the stdio transport defines
 * it: one JSON-RPC message per line, no embedded newlines.
 *
 * Works on bytes, not strings, so a multi-byte character split across two
 * chunks is not a problem and a forwarded line is the bytes that arrived.
 */

export interface Frame {
  /** The line, without its terminator. */
  bytes: Buffer;
}

export class FrameTooLarge extends Error {
  constructor(readonly limit: number) {
    super(`a line exceeded ${String(limit)} bytes without a newline`);
  }
}

const LF = 0x0a;
const CR = 0x0d;

export class LineSplitter {
  private chunks: Buffer[] = [];
  private buffered = 0;

  constructor(private readonly maxFrameBytes: number) {}

  /**
   * Feed a chunk; get back the complete lines it finished. Blank lines are
   * skipped. Throws `FrameTooLarge` once more than `maxFrameBytes` have arrived
   * with no newline; the splitter is unusable after that.
   */
  push(chunk: Buffer): Buffer[] {
    const lines: Buffer[] = [];
    let start = 0;
    for (;;) {
      const newline = chunk.indexOf(LF, start);
      if (newline < 0) break;
      const tail = chunk.subarray(start, newline);
      if (this.buffered + tail.length > this.maxFrameBytes) throw new FrameTooLarge(this.maxFrameBytes);
      let line: Buffer;
      if (this.buffered > 0) {
        this.chunks.push(tail);
        line = Buffer.concat(this.chunks, this.buffered + tail.length);
        this.chunks = [];
        this.buffered = 0;
      } else {
        line = tail;
      }
      if (line.length > 0 && line[line.length - 1] === CR) line = line.subarray(0, line.length - 1);
      if (!isBlank(line)) lines.push(line);
      start = newline + 1;
    }
    if (start < chunk.length) {
      const rest = chunk.subarray(start);
      if (this.buffered + rest.length > this.maxFrameBytes) throw new FrameTooLarge(this.maxFrameBytes);
      // Copy: the stream may reuse the chunk's memory after this call returns.
      this.chunks.push(Buffer.from(rest));
      this.buffered += rest.length;
    }
    return lines;
  }

  /**
   * The stream ended. Whatever was waiting for a newline is the last line; a
   * writer that forgot the final newline still gets judged like any other.
   */
  flush(): Buffer | null {
    if (this.buffered === 0) return null;
    let line = Buffer.concat(this.chunks, this.buffered);
    this.chunks = [];
    this.buffered = 0;
    if (line.length > 0 && line[line.length - 1] === CR) line = line.subarray(0, line.length - 1);
    return isBlank(line) ? null : line;
  }

  /** Bytes held waiting for a newline. */
  get pending(): number {
    return this.buffered;
  }
}

function isBlank(line: Buffer): boolean {
  for (const byte of line) {
    if (byte !== 0x20 && byte !== 0x09 && byte !== CR) return false;
  }
  return true;
}
