// Node's own WebSocket client (undici) against examples/autobahn server.
import { createInterface } from "node:readline";
import { spawn } from "node:child_process";
const bin = process.argv[2];
for (const driver of ["blocking", "tokio"]) {
  const server = spawn(bin, ["server", driver, "0"], { stdio: ["ignore", "pipe", "inherit"] });
  const lines = createInterface({ input: server.stdout });
  try {
    const [line] = await Promise.race([
      (async () => {
        for await (const ready of lines) return [ready];
        throw new Error("server exited before readiness");
      })(),
      new Promise((_, reject) => {
        setTimeout(() => reject(new Error("server readiness timed out")), 15_000).unref();
      }),
    ]);
    const match = /^listening ([0-9]+)$/.exec(line);
    if (!match) throw new Error(`invalid readiness message ${line}`);
    const [, port] = match;
    const ws = new WebSocket(`ws://127.0.0.1:${port}/x`);
    ws.binaryType = "arraybuffer";
    await new Promise((ok, bad) => { ws.onopen = ok; ws.onerror = bad; });
    const next = () => new Promise((r) => { ws.onmessage = (e) => r(e.data); });
    for (const n of [0, 1, 125, 126, 65535, 65536, 2_000_000]) {
      let got = next();
      ws.send("æ".repeat(n));
      if ((await got) !== "æ".repeat(n)) throw new Error("text " + n);
      got = next();
      ws.send(new Uint8Array(n).fill(7));
      if ((await got).byteLength !== n) throw new Error("binary " + n);
    }
    const closed = new Promise((r) => { ws.onclose = r; });
    ws.close(3001, "bye");
    const e = await closed;
    console.log(driver, "extensions", JSON.stringify(ws.extensions), "close", e.code, "clean", e.wasClean);
  } finally {
    lines.close();
    server.kill();
  }
}
