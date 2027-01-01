// Node's compatibility API gives both protocols the same request handler.
const { createServer } = process.argv[2] === 'h2' ? require('node:http2') : require('node:http')
const { gzipSync, brotliCompressSync, zstdCompressSync } = require('node:zlib')
const codecs = new Map([
    ['br', brotliCompressSync],
    ['gzip', gzipSync],
    ['zstd', zstdCompressSync],
])

function compressed(response, coding, variant) {
    const compress = codecs.get(coding)
    const member = compress(Buffer.alloc(100_000, 'Z'))
    let payload = member
    switch (variant) {
        case 'multi':
            payload = Buffer.concat([member, member])
            break
        case 'bad':
            payload = member.subarray(0, -1)
            break
        case 'junk':
            payload = Buffer.concat([member, Buffer.from('junk')])
            break
    }
    response.setHeader('Content-Length', payload.byteLength)
    response.setHeader('Content-Encoding', coding)
    response.end(payload)
}

let accepted = 0
let pingCount = 0
const server = createServer(async (request, response) => {
    const { url, headers, method } = request
    switch (url) {
        case '/connections':
            return response.end(accepted.toString())
        case '/slow':
            // Sample after the delay so the client can ping during the wait.
            return setTimeout(() => response.end(pingCount.toString()), 200)
        case '/large':
            return response.end(Buffer.alloc(1 << 20, '/'))
        case '/echo':
            response.flushHeaders()
            return request.pipe(response)
        case '/progress':
            response.statusCode = 308
            response.setHeader('Range', 'bytes=0-42')
            return response.end()
        case '/range':
            response.statusCode = 206
            response.setHeader('ETag', '"v1"')
            response.setHeader('Content-Range', 'bytes 3-6/7')
            return response.end('defg')
        case '/redirect':
            response.statusCode = 303
            response.setHeader('Location', '/details')
            return response.end()
    }

    const [, coding, variant] = url.split('/')
    if (codecs.has(coding)) return compressed(response, coding, variant)

    const parts = []
    try {
        for await (const part of request) parts.push(part)
    } catch {
        // The client gave up its upload. Unhandled, that would end this process.
        return
    }
    const body = Buffer.concat(parts).toString('utf8')
    response.end(JSON.stringify({ url, headers, method, body }))
})

server.on('connection', () => { accepted += 1 })
server.on('session', session => {
    session.on('ping', () => { pingCount += 1 })
})
// Tests deliberately drop responses with unread data.
server.on('stream', stream => stream.on('error', () => {}))
server.listen({ host: '127.0.0.1', port: 0 }, () => {
    console.log(server.address().port)
})
process.stdin.once('end', () => process.exit(0))
process.stdin.resume()
