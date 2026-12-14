/** One JSON message per line. A line longer than the limit ends the connection instead of growing a buffer. */
export class LineDecoder {
  private parts: Uint8Array[] = [];
  private size = 0;
  overflow = false;

  constructor(private readonly maxLineBytes: number) {}

  push(chunk: Uint8Array): string[] {
    const lines: string[] = [];
    let start = 0;
    for (let i = 0; i < chunk.length; i++) {
      if (chunk[i] !== 0x0a) continue;
      const piece = chunk.subarray(start, i);
      if (this.size + piece.length > this.maxLineBytes) {
        this.overflow = true;
        return lines;
      }
      this.parts.push(piece);
      lines.push(Buffer.concat(this.parts).toString('utf8'));
      this.parts = [];
      this.size = 0;
      start = i + 1;
    }
    if (start < chunk.length) {
      // Copy: Bun reuses the chunk's memory after the callback returns.
      const rest = chunk.slice(start);
      this.size += rest.length;
      if (this.size > this.maxLineBytes) {
        this.overflow = true;
        return lines;
      }
      this.parts.push(rest);
    }
    return lines;
  }
}

/** Queues writes that the kernel did not take at once. */
export class SocketWriter {
  private queue: Uint8Array[] = [];
  private queued = 0;

  constructor(
    private readonly write: (data: Uint8Array) => number,
    private readonly maxQueuedBytes: number,
    private readonly onOverflow: () => void,
  ) {}

  send(text: string): void {
    const data = new TextEncoder().encode(text);
    if (this.queue.length === 0) {
      const n = this.write(data);
      if (n >= data.length) return;
      this.enqueue(data.subarray(Math.max(0, n)));
      return;
    }
    this.enqueue(data);
  }

  private enqueue(data: Uint8Array): void {
    this.queue.push(data);
    this.queued += data.length;
    if (this.queued > this.maxQueuedBytes) this.onOverflow();
  }

  drain(): void {
    while (this.queue.length > 0) {
      const head = this.queue[0] as Uint8Array;
      const n = this.write(head);
      if (n < head.length) {
        if (n > 0) {
          this.queue[0] = head.subarray(n);
          this.queued -= n;
        }
        return;
      }
      this.queue.shift();
      this.queued -= head.length;
    }
  }
}
