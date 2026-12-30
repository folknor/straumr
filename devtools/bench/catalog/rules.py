"""Rejection predicates on the resolved plan. Hyphens in flags become underscores.

Only comparisons, boolean operators and unsigned arithmetic are in the language.
The generator type checks each expression against each bench that uses it.
"""
from collections import defaultdict

rules = defaultdict(list)


def reject(names, predicate, reason):
    for name in names.split():
        rules[name].append((predicate, reason))


for name, unit in [('chacha20poly1305', 'message'), ('digest', 'chunk'),
                   ('tls-bulk', 'record_bytes'), ('tls-stream', 'write_bytes')]:
    reject(name, f'bytes == 0 or bytes % {unit} != 0',
           f'--bytes must be a positive multiple of --{unit.replace("_", "-")}')
reject('signature', 'op == "keygen" and (key == "rsa2048" or key == "rsa3072" or key == "rsa4096")',
       '--op keygen is not for RSA')
reject('signature', 'count % threads != 0', '--count must be a multiple of --threads')
reject('tls-bulk', '(suite == "tls12-ecdhe-ecdsa-aes128-gcm" or suite == "tls12-ecdhe-ecdsa-chacha20") and identity != "ecdsa-p256"',
       'ECDHE-ECDSA needs --identity ecdsa-p256')
reject('tls-handshake', 'identity != "ecdsa-p256"', 'ECDHE-ECDSA needs --identity ecdsa-p256')
neg = 'tls-negotiation'
reject(neg, '(identity == "mldsa65" or group == "secp384r1mlkem1024" or group == "x25519mlkem768") and versions != "tls13"',
       'private profiles and hybrid groups need --versions tls13')
reject(neg, 'group == "secp384r1mlkem1024" and identity != "mldsa65" and identity != "ecdsa-p384"',
       '--group secp384r1mlkem1024 needs --identity ecdsa-p384 or mldsa65')
reject(neg, 'identity == "mldsa65" and (group == "p384" or group == "x25519")', 'mldsa65 needs a hybrid group')
reject(neg, 'outcome != "completed" and (client_auth == "yes" or group != "default")',
       'a refusal needs --client-auth no and --group default')
reject(neg, 'outcome == "no-group" and identity != "ecdsa-p256"', '--outcome no-group needs --identity ecdsa-p256')
reject('tls-connect tls-idle', 'client_auth == "no" and client_identity != "ecdsa-p256"',
       '--client-identity needs --client-auth yes')
reject('tls-connect', 'side == "client" and signer != "in-process" and client_auth == "no"',
       '--signer at a client needs --client-auth yes: a client signs only with authentication')
reject('tls-connect', 'side == "server" and verifier == "blocking" and client_auth == "no"',
       '--verifier blocking at a server needs --client-auth yes')
reject('tls-connect', 'abandoned != 0 and (driver == "blocking" or verifier != "blocking")',
       '--abandoned needs an asynchronous driver and --verifier blocking')
reject('tls-connect', 'count < concurrent', '--count is less than --concurrent')
reject('tls-stream', 'flow == "duplex" and (driver != "tokio-io" or transport == "choppy")',
       '--flow duplex needs --driver tokio-io and --transport memory or tcp')

reject('http-reply', 'depth * (fields + 1) > 512', '--depth times one more than --fields is 512 at most')
reject('http-body', 'total % size != 0', '--total is no multiple of --size')
reject('http-body', 'read == 0 and pause_us != 0', '--read 0 leaves nothing to pause between')
reject('http-body', 'read == 0 and direction == "up" and length == "unknown"', '--read 0 hands over a body whose length is known')
reject('http-burst', 'pause_ms >= 800 and pause_ms <= 1200', '--pause-ms from 800 through 1200 has ambiguous dial counts')
reject('http-callers', 'requests < 20 * callers', '--requests has to be at least 20 for each of --callers')
reject('http-callers', 'dial == "stalled" and protocol != "h2"', '--dial stalled needs --protocol h2')
reject('http-callers', 'dial == "stalled" and streams >= callers', '--dial stalled needs fewer --streams than --callers')
cancel = 'http-cancel'
reject(cancel, 'protocol == "h1" and requests > 25000', 'at most 25000 over HTTP/1.1, a connection each')
reject(cancel, 'protocol == "h1" and (end != "head" or late > 0)', 'HTTP/1.1 has no streams to reset')
reject(cancel, 'end == "early" and driver == "blocking"', '--end early needs a Tokio driver')
reject(cancel, 'end == "early" and requests % callers != 0', '--requests must be a multiple of --callers')
reject(cancel, 'end == "early" and complete != 0', '--end early goes without --complete')
reject(cancel, 'late > 0 and end != "head" and end != "early"', '--late goes with --end head or early')
reject(cancel, 'size + 1024 * late > 65535', '--size and --late have to fit in 65535 bytes')
reject('proxy-http', 'requests < 2 * paths', '--requests has to be at least twice --paths')
reject('proxy-settings', '(answer == "gnome" or answer == "idle") and profiles != 1', 'this answer has no profiles: give --profiles 1')
reject('proxy-tunnel', 'api == "blocking" and (path == "memory" or path == "memory-tunnel")',
       '--api blocking has no memory path: a blocking tunnel takes sockets only')
idle = 'server-idle'
reject(idle, '(state == "watched" and server != "callback") or (state == "session" and server != "blocking") or (server == "callback" and (state == "stalled" or state == "async"))',
       '--server has no --state of this kind')
reject(idle, 'protocol == "h2" and (server == "callback" or (state != "idle" and state != "async" and state != "sync"))',
       '--protocol h2 is for idle, async and sync on the web servers')
reject(idle, '(state == "watched" or state == "stalled") and connections > 1000', '--connections at most 1000 here')
reject(idle, '(state == "sync" or server == "callback") and connections > 4096', '--connections at most 4096 here')
reject('server-bodies server-upload', 'protocol == "h1" and depth != 1', 'an upload on HTTP/1.1 has its connection for itself')
reject('server-bodies', 'connections * depth * size > 4294967296', 'the server could come to hold more than 4096 MiB')
connect = 'server-connect'
reject(connect, 'connections < clients', '--connections at least one for each of --clients')
reject(connect, 'mode == "queue" and places >= clients', '--places leaves none of --clients waiting')
reject(connect, 'mode != "queue" and places < 2 * clients', '--places has to be twice --clients or more')
reject(connect, 'closer == "server" and protocol == "h2"', '--closer server is for HTTP/1.1')
reject(connect, 'closer != "client" and mode == "evict"', '--mode evict is where nobody closes')
reject('server-reply server-upload', 'requests % connections != 0 or requests < connections * depth',
       '--requests is no multiple of --connections with at least --depth for each')
reject('server-reply', '(reply == "reader" or reply == "writer" or (layer_kind == "sync" and layers != 0)) and connections * depth > 128',
       'synchronous bodies and layers take a worker each: keep --connections times --depth to 128')
reject('server-upload', 'route == "read-sync" and protocol == "h2" and places < connections * depth and depth * size >= 1048576',
       '--route read-sync: uploads without a place could fill the window of their connection')
reject('server-upload', 'hold_us != 0 and route != "read-sync" and route != "collected"', 'this route has no place to hold')

reject('ws-blocking-idle', 'traffic != "silent" and interval >= seconds * 500', '--interval must be less than half of --seconds')
reject('ws-handshake', 'side == "client" and entries != 0', '--entries is for a server')
reject('ws-handshake', 'side == "server" and driver == "blocking" and transport == "memory"', 'the blocking server accepts on a socket only')
reject('ws-messages', 'frame != 0 and (frame < 125 or frame >= size)', '--frame is 0, or at least 125 and less than --size')
reject('ws-messages', 'depth * size > 16777216', 'a batch of --depth messages has at most 16 MiB')
reject('ws-messages', 'messages % depth != 0', '--messages is a multiple of --depth')
reject('ws-messages', 'flow == "recv" and depth != 1', '--depth is for echo and send')
reject('ws-messages', 'content == "ping" and (flow != "echo" or depth != 1 or frame != 0 or size > 125)', '--content ping is an echo, one at a time, of at most 125 bytes, and sends nothing itself')
reject('ws-messages', 'flow == "recv" and send != "each"', '--send is for echo and send')
reject('ws-messages', 'flow == "send" and recv != "owned"', '--recv is for echo and recv')
reject('ws-messages', 'empty != 0 and (flow != "echo" or content == "ping")', '--empty is for an echo of messages')
reject('ws-messages', 'send == "prepared" and side == "client"', '--send prepared is for a server: a client masks every frame')
reject('ws-messages', 'content == "ping" and send != "each"', '--content ping sends nothing itself')
# Number of exact samples that fit in 256 MiB, including merge storage.
for names, size, samples in [
    ('http-connect', 8, 'connections'),
    ('http-callers http-cancel http-stale', 8, 'requests'),
    ('http-burst', 8, 'bursts * (callers + 1)'),
    ('ws-handshake', 16, 'handshakes'),
]:
    reject(names, f'{samples} > {268435456 // size}', 'exact latency samples exceed 256 MiB')
reject('ws-messages', 'flow == "echo" and messages > depth * 16777216', 'exact latency samples exceed 256 MiB')
reject('tls-connect', 'count * (1 + int(verifier == "blocking") + int(signer != "in-process")) * (1 + int(concurrent != 1)) > 16777216',
       'exact latency samples exceed 256 MiB')
reject('sftp-session', 'sessions % concurrency != 0', '--sessions must be a multiple of --concurrency')
reject('sftp-transfer sftp-files sftp-session sftp-ops sftp-release sftp-list',
       'clock == "tokio" and driver == "tokio-current"', '--clock tokio is for the blocking driver')
reject('proxy-tunnel', 'chunks * chunk > 18446744073709551615', '--chunks times --chunk must fit in u64')

# Implicit in Lua's encoding of omitted parameters and unit conversions.
# Check the same constraints on an invocation that bypassed the script.
encoded = {
    'sftp-transfer': [
        ('size * files % 1073741824 != 0 or size * files > 4611686017353646080',
         'the transfer must be a whole number of GiB fitting in u32'),
    ],
    'sftp-idle': [
        ('(case == "idle") != (seconds != 0) or (case == "stop-to-join") != (hold != 0)',
         'give --seconds for idle or --hold for stop-to-join'),
    ],
    'sftp-decode': [
        ('(arm == "decoder") != (feed != 0) or (arm == "decoder") != (offset != "") or (arm == "decoder") != (packet != "")',
         'only the decoder needs --feed, --offset and --packet'),
    ],
}
