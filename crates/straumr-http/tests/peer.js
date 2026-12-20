// Independent HTTP/1.1 and prior-knowledge HTTP/2 peers for the Rust tests.
const zlib = require("node:zlib")
const h2 = process.argv[2] === "h2"
const connections = new Set()
let pings = 0
function serve(req, res) {
  const path = req.url
  if (path === "/echo") {
    res.writeHead(200)
    req.pipe(res)
    return
  }
  if (path === "/slow") {
    setTimeout(() => res.end(String(pings)), 200)
    return
  }
  if (path === "/large") {
    res.end(Buffer.alloc(1024 * 1024, 47))
    return
  }
  if (path === "/connections") {
    res.end(String(connections.size))
    return
  }
  if (path === "/redirect") {
    res.writeHead(303, {location: "/details"})
    res.end()
    return
  }
  if (path === "/range") {
    res.writeHead(206, {"content-range":"bytes 3-6/7",etag:'"v1"'})
    res.end("defg")
    return
  }
  if (path === "/progress") {
    res.writeHead(308, {range:"bytes=0-42"})
    res.end()
    return
  }
  const encoding = path.split("/")[1]
  const encode = {gzip:zlib.gzipSync,br:zlib.brotliCompressSync,zstd:zlib.zstdCompressSync}[encoding]
  if (encode) {
    let data = encode(Buffer.alloc(100000, 90))
    if (path.endsWith("/bad")) data = data.subarray(0, data.length - 1)
    if (path.endsWith("/junk")) data = Buffer.concat([data,Buffer.from("junk")])
    if (path.endsWith("/multi")) data = Buffer.concat([data,data])
    res.writeHead(200, {"content-encoding":encoding, "content-length":data.length})
    res.end(data)
    return
  }
  const chunks = []
  req.on("data", c => chunks.push(c))
  req.on("end", () => res.end(JSON.stringify({method:req.method,headers:req.headers,body:Buffer.concat(chunks).toString(),url:req.url})))
}
const server = require(h2 ? "node:http2" : "node:http").createServer(serve)
server.on("connection", socket => connections.add(socket))
server.on("session", s => s.on("ping", () => pings++))
server.on("stream", s => s.on("error", () => {}))
server.listen(0,"127.0.0.1", () => console.log(server.address().port))
process.stdin.resume()
process.stdin.on("end", () => process.exit(0))
