import { describe, expect, test } from 'bun:test';
import { LineDecoder, SocketWriter } from '../src/framing.ts';

const bytes = (s: string) => new TextEncoder().encode(s);

describe('line framing', () => {
  test('lines split across chunks are reassembled; several lines in one chunk are separated', () => {
    const d = new LineDecoder(1024);
    expect(d.push(bytes('{"a":'))).toEqual([]);
    expect(d.push(bytes('1}\n{"b":2}\n{"c"'))).toEqual(['{"a":1}', '{"b":2}']);
    expect(d.push(bytes(':3}\n'))).toEqual(['{"c":3}']);
    expect(d.overflow).toBe(false);
  });

  test('a multi-byte character cut by a chunk boundary survives', () => {
    const d = new LineDecoder(1024);
    const raw = bytes('"їжак"\n');
    expect(d.push(raw.subarray(0, 2))).toEqual([]);
    expect(d.push(raw.subarray(2))).toEqual(['"їжак"']);
  });

  test('the decoder keeps its own copy of a partial chunk', () => {
    const d = new LineDecoder(1024);
    const chunk = bytes('abc');
    d.push(chunk);
    chunk.fill(0x78);
    expect(d.push(bytes('\n'))).toEqual(['abc']);
  });

  test('a line over the limit ends the stream instead of growing a buffer', () => {
    const d = new LineDecoder(8);
    expect(d.push(bytes('12345'))).toEqual([]);
    expect(d.push(bytes('6789'))).toEqual([]);
    expect(d.overflow).toBe(true);

    const e = new LineDecoder(8);
    expect(e.push(bytes('ok\n123456789\nlater\n'))).toEqual(['ok']);
    expect(e.overflow).toBe(true);
  });
});

describe('socket writer', () => {
  test('partial writes are queued in order and drained', () => {
    const got: number[] = [];
    let room = 3;
    const w = new SocketWriter(
      (data) => {
        const n = Math.min(room, data.length);
        got.push(...data.subarray(0, n));
        room -= n;
        return n;
      },
      1024,
      () => {
        throw new Error('overflow');
      },
    );
    w.send('hello\n');
    w.send('world\n');
    expect(new TextDecoder().decode(new Uint8Array(got))).toBe('hel');
    room = 4;
    w.drain();
    room = 100;
    w.drain();
    expect(new TextDecoder().decode(new Uint8Array(got))).toBe('hello\nworld\n');
  });

  test('a peer that stops reading is cut off at the queue limit', () => {
    let overflowed = 0;
    const w = new SocketWriter(
      () => 0,
      10,
      () => overflowed++,
    );
    w.send('12345');
    expect(overflowed).toBe(0);
    w.send('678901');
    expect(overflowed).toBe(1);
  });
});
