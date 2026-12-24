// Adapt an already established RTCDataChannel to reliable byte streams.
// WebRTC signalling and peer pin distribution belong to P1.NET.9 part 3.
const MAX_PENDING = 256 * 1024;
const MAX_CHUNK = 16 * 1024;

export function rtcStreams(channel) {
  if (
    channel.readyState !== "open" ||
    !channel.ordered ||
    channel.maxRetransmits !== null ||
    channel.maxPacketLifeTime !== null
  ) {
    throw new TypeError("LP-20 requires an open, reliable, ordered channel");
  }
  channel.binaryType = "arraybuffer";
  channel.bufferedAmountLowThreshold = MAX_PENDING / 2;

  let controller;
  let ended = false;
  function detach() {
    channel.removeEventListener("message", receive);
    channel.removeEventListener("close", closed);
    channel.removeEventListener("error", failed);
  }
  function finish(error) {
    if (ended) return;
    ended = true;
    detach();
    if (error) {
      controller.error(error);
    } else {
      controller.close();
      controller.byobRequest?.respond(0);
    }
  }
  function receive(event) {
    if (ended) return;
    const value = event.data;
    if (
      !(value instanceof ArrayBuffer) ||
      value.byteLength > controller.desiredSize
    ) {
      finish(new Error("Invalid or excessive carrier data"));
      channel.close();
      return;
    }
    // A zero length data channel message contributes no bytes.
    if (value.byteLength !== 0) controller.enqueue(new Uint8Array(value));
  }
  function closed() {
    finish();
  }
  function failed() {
    finish(new Error("Carrier failed"));
    channel.close();
  }

  const readable = new ReadableStream(
    {
      type: "bytes",
      start(c) {
        controller = c;
        channel.addEventListener("message", receive);
        channel.addEventListener("close", closed);
        channel.addEventListener("error", failed);
      },
      cancel() {
        // The stream is already cancelled; don't close its controller again.
        ended = true;
        detach();
        channel.close();
      },
    },
    { highWaterMark: MAX_PENDING },
  );

  function drained() {
    if (channel.readyState !== "open") {
      return Promise.reject(new Error("Carrier closed"));
    }
    if (channel.bufferedAmount <= channel.bufferedAmountLowThreshold) {
      return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
      function cleanup() {
        channel.removeEventListener("bufferedamountlow", low);
        channel.removeEventListener("close", lost);
        channel.removeEventListener("error", lost);
      }
      function low() {
        cleanup();
        resolve();
      }
      function lost() {
        cleanup();
        reject(new Error("Carrier closed while writing"));
      }
      channel.addEventListener("bufferedamountlow", low, { once: true });
      channel.addEventListener("close", lost, { once: true });
      channel.addEventListener("error", lost, { once: true });
    });
  }

  const writable = new WritableStream({
    async write(chunk) {
      if (!(chunk instanceof Uint8Array) || chunk.byteLength > MAX_CHUNK) {
        throw new TypeError("Invalid byte chunk");
      }
      if (channel.bufferedAmount + chunk.byteLength > MAX_PENDING) {
        await drained();
      }
      if (channel.readyState !== "open") throw new Error("Carrier closed");
      channel.send(chunk);
    },
    close() {
      channel.close();
    },
    abort() {
      channel.close();
    },
  });
  return [readable, writable];
}

// Open a WebTransport session to an anchor at an IP address, accepting only
// the derived outer certificates whose hashes LP-20-R21 offers. The caller
// owns the session from here on and closes it on every failure, cancellation
// included (LP-20-R22).
export function openWebTransport(url, hashes) {
  const transport = new WebTransport(url, {
    serverCertificateHashes: hashes.map((value) => ({
      algorithm: "sha-256",
      value,
    })),
    allowPooling: false,
    requireUnreliable: false,
  });
  // The session's end is reported through the byte streams.
  transport.closed.catch(() => {});
  return transport;
}

// The session's first bidirectional stream, the carrier of LP-20-R22.
// Nothing else is opened or sent.
export async function firstStream(transport) {
  await transport.ready;
  const stream = await transport.createBidirectionalStream();
  return [stream.readable, stream.writable];
}

export function closeSession(transport) {
  try {
    transport.close();
  } catch {
    // Already closed.
  }
}
