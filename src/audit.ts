import { createHash } from "node:crypto";
import { closeSync, mkdirSync, openSync, writeSync } from "node:fs";
import path from "node:path";

export type Decision = "allowed" | "hidden" | "refused" | "redacted" | "dropped";

/** One line of the audit log. Field reference: docs/audit-log.md. */
export interface AuditRecord {
  /** `session` opens a log; `message` is one JSON-RPC message; `event` is something the proxy noticed. */
  type: "session" | "message" | "event" | "end";
  [key: string]: unknown;
}

export interface AuditSink {
  write(record: AuditRecord): void;
  close(): void;
}

/** The log could not be written. The session must stop. */
export class AuditFailure extends Error {}

export function sha256(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Append-only JSONL. The file is opened with O_APPEND, created 0600, and each
 * record is written with one synchronous `write` before the message it
 * describes is forwarded. If a write fails, `write` throws `AuditFailure`.
 */
export class AuditFile implements AuditSink {
  private fd: number | null;
  private seq = 0;

  constructor(
    readonly file: string,
    private readonly session: string,
  ) {
    try {
      mkdirSync(path.dirname(file), { recursive: true });
      this.fd = openSync(file, "a", 0o600);
    } catch (error) {
      throw new AuditFailure(`cannot open audit log ${file}: ${(error as Error).message}`);
    }
  }

  write(record: AuditRecord): void {
    if (this.fd === null) throw new AuditFailure("audit log is closed");
    const { type, ...rest } = record;
    const line = `${JSON.stringify({ ts: new Date().toISOString(), session: this.session, seq: this.seq++, type, ...rest })}\n`;
    try {
      const buffer = Buffer.from(line);
      let written = 0;
      while (written < buffer.length) written += writeSync(this.fd, buffer, written);
    } catch (error) {
      throw new AuditFailure(`cannot write audit log ${this.file}: ${(error as Error).message}`);
    }
  }

  close(): void {
    if (this.fd === null) return;
    try {
      closeSync(this.fd);
    } catch {
      // Nothing useful to do.
    }
    this.fd = null;
  }
}

export class NoAudit implements AuditSink {
  write(): void {
    // No log configured.
  }
  close(): void {
    // Nothing to close.
  }
}
