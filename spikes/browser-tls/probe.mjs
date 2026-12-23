import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { probe, reject_malformed_shares } = require("./pkg-node/love_browser_provider_probe.js");
const anchorPath = process.argv[2];
if (!anchorPath) throw new Error("Specify path to native anchor probe");

async function scenario(name) {
  const child = spawn(anchorPath, [], { stdio: ["pipe", "pipe", "pipe"] });
  child.stdin.on("error", () => {});
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", data => { stderr += data; });
  const exited = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  const iter = child.stdout[Symbol.asyncIterator]();
  const readable = new ReadableStream({
    type: "bytes",
    async pull(controller) {
      const { value, done } = await iter.next();
      if (done) {
        controller.close();
        controller.byobRequest?.respond(0);
      } else {
        controller.enqueue(Uint8Array.from(value));
      }
    },
    cancel() { child.stdout.destroy(); },
  });
  let bytesWritten = 0;
  const writable = new WritableStream({
    write(chunk) {
      bytesWritten += chunk.byteLength;
      return new Promise((resolve, reject) => {
        child.stdin.write(chunk, error => error ? reject(error) : resolve());
      });
    },
    close() { child.stdin.end(); },
    abort() { child.stdin.destroy(); },
  });
  const timer = setTimeout(() => child.kill(), 25000);
  try {
    let result;
    let failure;
    try {
      result = await probe(readable, writable, name);
    } catch (error) {
      failure = String(error);
    } finally {
      child.stdin.end();
    }
    const exit = await exited;
    if (name === "ok") {
      assert.equal(failure, undefined, stderr);
      assert.equal(result, "authenticated TLS and composite binding");
      assert.equal(exit.code, 0, stderr);
      assert.match(stderr, /anchor authenticated and exchanged payload/);
      console.log("PASS WASM provider to native AWS-LC, composite binding and payload");
    } else {
      assert.ok(failure, `${name} must fail`);
      assert.notEqual(exit.code, 0, stderr);
      assert.doesNotMatch(stderr, /anchor authenticated and exchanged payload/);
      if (name === "classical") assert.equal(bytesWritten, 0);
      console.log(`PASS rejected ${name} (${failure})`);
    }
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null) child.kill();
  }
}
assert.equal(reject_malformed_shares(), 5);
console.log("PASS rejected five malformed hybrid shares");
for (const name of ["ok", "wrong-endpoint", "wrong-node", "wrong-network", "classical"]) {
  await scenario(name);
}
