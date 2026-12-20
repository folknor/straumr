// Node's own WebSocket client (undici) against examples/autobahn server.
import { spawn } from "node:child_process";
const bin = process.argv[2];
for (const [driver, port] of [["blocking", 19011], ["tokio", 19012]]) {
  const server = spawn(bin, ["server", driver, String(port)], { stdio: "inherit" });
  await new Promise((r) => setTimeout(r, 300));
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
  server.kill();
}
