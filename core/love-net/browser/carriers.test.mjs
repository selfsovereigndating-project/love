import assert from "node:assert/strict";
import { test } from "node:test";
import { closeSession, rtcStreams, webTransportStreams } from "./carriers.js";

class DataChannel extends EventTarget {
  readyState = "open";
  ordered = true;
  maxRetransmits = null;
  maxPacketLifeTime = null;
  bufferedAmount = 0;
  sent = [];

  send(value) {
    this.sent.push(value.slice());
    this.bufferedAmount += value.byteLength;
  }

  close() {
    this.readyState = "closed";
    this.dispatchEvent(new Event("close"));
  }

  receive(data) {
    this.dispatchEvent(new MessageEvent("message", { data }));
  }

  drain() {
    this.bufferedAmount = 0;
    this.dispatchEvent(new Event("bufferedamountlow"));
  }
}

test("rejects closed, unordered and partially reliable channels", () => {
  for (const error of [
    { readyState: "closed" },
    { ordered: false },
    { maxRetransmits: 0 },
    { maxPacketLifeTime: 100 },
  ]) {
    assert.throws(() => rtcStreams(Object.assign(new DataChannel(), error)));
  }
});

test("binary messages concatenate and closing resolves a pending BYOB read", async () => {
  const ch = new DataChannel();
  const [readable, writable] = rtcStreams(ch);
  assert.equal(ch.binaryType, "arraybuffer");
  const reader = readable.getReader({ mode: "byob" });
  ch.receive(new Uint8Array([1, 2]).buffer);
  ch.receive(new Uint8Array([3, 4]).buffer);
  ch.receive(new ArrayBuffer(0));
  const result = await reader.read(new Uint8Array(4));
  assert.deepEqual(result.value, new Uint8Array([1, 2, 3, 4]));
  const writer = writable.getWriter();
  await writer.write(new Uint8Array([5, 6]));
  assert.deepEqual(ch.sent, [new Uint8Array([5, 6])]);
  const pending = reader.read(new Uint8Array(8));
  await writer.close();
  assert.equal((await pending).done, true);
});

test("oversized or nonbinary input closes the carrier", async () => {
  for (const value of ["text", new ArrayBuffer(256 * 1024 + 1)]) {
    const ch = new DataChannel();
    const [readable] = rtcStreams(ch);
    const reader = readable.getReader({ mode: "byob" });
    ch.receive(value);
    await assert.rejects(reader.read(new Uint8Array(8)));
    assert.equal(ch.readyState, "closed");
  }
});

test("outbound backpressure blocks writes until drained and rejects on close", async () => {
  const ch = new DataChannel();
  const [, writable] = rtcStreams(ch);
  const writer = writable.getWriter();
  ch.bufferedAmount = 256 * 1024;
  const first = writer.write(new Uint8Array([1]));
  await Promise.resolve();
  assert.deepEqual(ch.sent, []);
  ch.drain();
  await first;
  assert.equal(ch.sent.length, 1);
  ch.bufferedAmount = 256 * 1024;
  const second = writer.write(new Uint8Array([2]));
  await Promise.resolve();
  ch.close();
  await assert.rejects(second);
});

test("cancelling the reader closes its data channel", async () => {
  const ch = new DataChannel();
  const [readable] = rtcStreams(ch);
  await readable.cancel();
  assert.equal(ch.readyState, "closed");
});

function fakeWebTransport({ ready = true, stream = true } = {}) {
  const sessions = [];
  globalThis.WebTransport = class {
    constructor(url, options) {
      this.url = url;
      this.options = options;
      this.closedCount = 0;
      this.closed = Promise.reject(new Error("session ended"));
      this.ready = ready ? Promise.resolve() : Promise.reject(new Error("refused"));
      sessions.push(this);
    }
    async createBidirectionalStream() {
      if (!stream) throw new Error("no stream");
      return { readable: "readable", writable: "writable" };
    }
    close() {
      this.closedCount += 1;
      if (this.closedCount > 1) throw new Error("already closed");
    }
  };
  return sessions;
}

test("WebTransport pins only the offered hashes and returns the first stream", async () => {
  const sessions = fakeWebTransport();
  const hash = new Uint8Array(32).fill(1);
  const [readable, writable, transport] = await webTransportStreams(
    "https://192.0.2.1:443/love/1",
    [hash],
  );
  assert.equal(readable, "readable");
  assert.equal(writable, "writable");
  assert.equal(transport, sessions[0]);
  assert.equal(transport.url, "https://192.0.2.1:443/love/1");
  assert.deepEqual(transport.options, {
    serverCertificateHashes: [{ algorithm: "sha-256", value: hash }],
    allowPooling: false,
    requireUnreliable: false,
  });
  assert.equal(transport.closedCount, 0);
  closeSession(transport);
  closeSession(transport);
  assert.equal(transport.closedCount, 2);
});

test("a refused session or stream closes the session", async () => {
  for (const options of [{ ready: false }, { stream: false }]) {
    const sessions = fakeWebTransport(options);
    await assert.rejects(webTransportStreams("https://192.0.2.1:443/love/1", []));
    assert.equal(sessions[0].closedCount, 1);
  }
});
