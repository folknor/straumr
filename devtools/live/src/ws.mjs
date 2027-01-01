// The live runner supplies an ephemeral loopback port and an echo server.
const port = process.argv[2];
const deadline = setTimeout(() => process.exit(1), 15000);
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
  const bytes = new Uint8Array(await got);
  if (bytes.length !== n || !bytes.every((b) => b === 7)) throw new Error("binary " + n);
}
const closed = new Promise((r) => { ws.onclose = r; });
ws.close(3001, "bye");
const e = await closed;
if (e.code !== 3001 || !e.wasClean) throw new Error("unclean close " + e.code);
clearTimeout(deadline);
