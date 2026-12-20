"""Runs the Autobahn TestSuite's own case files against straumr-ws, without
Docker and without Python 2.

The suite (https://github.com/crossbario/autobahn-testsuite, Apache-2.0) is
Python 2 code on a Twisted fork from 2015. Its cases are small classes that
drive a protocol object (`self.p.sendFrame(...)`, `self.p.killAfter(...)`) and
judge what came back. This script translates those files in memory with
lib2to3, gives them a protocol object written here on asyncio, and lets them
judge. The case definitions, payloads, timings, and pass rules are the
suite's; the peer under them is this file's, so it is the nearest equivalent
of a run of `wstest`, not `wstest` itself.

Sections 12 and 13 (permessage-deflate) are left out: straumr-ws has no
compression, and `wstest` calls them UNIMPLEMENTED for such a peer.

    python3.12 run.py CASES server HOST PORT      # we are the client, the peer is tested as server
    python3.12 run.py CASES client PORT           # we are the server, the peer is tested as client

CASES is the suite's `autobahntestsuite/autobahntestsuite/case` directory.
Needs Python 3.12 or older (lib2to3). Exit status 1 unless every case is OK
or INFORMATIONAL in both behavior and close behavior; results that are not OK
are printed. `examples/autobahn.rs` is the peer.
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import struct
import sys
import types
import urllib.parse
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)
from lib2to3 import refactor  # noqa: E402

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WebSocketProtocol:
    """The constants the cases use, with autobahn's values."""

    STATE_CLOSED, STATE_CONNECTING, STATE_CLOSING, STATE_OPEN = range(4)
    MESSAGE_TYPE_TEXT = 1
    MESSAGE_TYPE_BINARY = 2
    CLOSE_STATUS_CODE_NORMAL = 1000
    CLOSE_STATUS_CODE_GOING_AWAY = 1001
    CLOSE_STATUS_CODE_PROTOCOL_ERROR = 1002
    CLOSE_STATUS_CODE_INVALID_PAYLOAD = 1007


class Utf8Validator:
    """(valid so far, ends on a code point) for the one call the cases make."""

    def reset(self):
        pass

    def validate(self, text):
        data = text.encode("latin-1")
        try:
            data.decode("utf-8")
            return (True, True)
        except UnicodeDecodeError as e:
            cut = e.end == len(data) and e.reason == "unexpected end of data"
            return (cut, False)


def load_cases(directory):
    """The suite's case classes. Every payload is a `str` of bytes 0 to 255:
    Python 2's `str`, spelled in latin-1."""
    protocol = types.ModuleType("autobahn.websocket.protocol")
    protocol.WebSocketProtocol = WebSocketProtocol
    validator = types.ModuleType("autobahn.websocket.utf8validator")
    validator.Utf8Validator = Utf8Validator
    hexer = types.ModuleType("binascii_latin1")
    hexer.b2a_hex = lambda s: s.encode("latin-1").hex()
    sys.modules.update(
        {
            "autobahn": types.ModuleType("autobahn"),
            "autobahn.websocket": types.ModuleType("autobahn.websocket"),
            "autobahn.websocket.protocol": protocol,
            "autobahn.websocket.utf8validator": validator,
            "binascii_latin1": hexer,
        }
    )
    # No `unicode` or `import` fixers: the literals are bytes, and the flat
    # imports resolve through `Finder` below.
    names = ["xrange", "print", "has_key", "unicode", "except", "raise", "dict"]
    tool = refactor.RefactoringTool([f"lib2to3.fixes.fix_{n}" for n in names])

    def translate(name):
        file = "__init__.py" if name == "case_index" else name + ".py"
        # A non-ASCII literal is its bytes, as it is in Python 2.
        with open(os.path.join(directory, file), encoding="latin-1") as f:
            source = f.read()
        if name == "case_index":
            # 9.9.1 is imported but disabled by the suite itself.
            source = re.sub(r"(?m)^.*(case12|Case12|Case13|case9_9_1).*$", "", source)
        source = str(tool.refactor_string(source + "\n", file))
        source = source.replace("import binascii", "import binascii_latin1 as binascii")
        # Old-style classes: `(object, Case)` has no order in Python 3.
        source = source.replace("(object, Case, )", "(Case, )")
        # The one integer division.
        return source.replace(
            "len(self.payload) / self.p.autoFragmentSize",
            "len(self.payload) // self.p.autoFragmentSize",
        )

    class Finder:
        @staticmethod
        def find_spec(name, path=None, target=None):
            from importlib.machinery import ModuleSpec

            if name == "case_index" or (
                path is None and os.path.exists(os.path.join(directory, name + ".py"))
            ):
                return ModuleSpec(name, Finder)
            return None

        @staticmethod
        def create_module(spec):
            return None

        @staticmethod
        def exec_module(module):
            exec(compile(translate(module.__name__), module.__name__, "exec"), module.__dict__)

    sys.meta_path.insert(0, Finder)
    index = __import__("case_index")
    base = sys.modules["case"].Case
    # The suite compares pickles, which in Python 3 also compares object
    # identity; values are what it means.
    base.compare = lambda self, a, b: a == b
    return [(c.__name__[4:].replace("_", "."), c) for c in index.Cases], base


def xor(data, key):
    n = len(data)
    if n == 0:
        return b""
    pad = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big")


class Violation(Exception):
    pass


class Peer(WebSocketProtocol):
    """The protocol object the cases drive: autobahn 0.10's close semantics
    with `failByDrop = False`, as `wstest` sets them."""

    def __init__(self, reader, writer, is_server, case_class):
        self.reader, self.writer = reader, writer
        self.is_server = is_server
        self.factory = types.SimpleNamespace(isServer=is_server)
        self.state = self.STATE_OPEN
        self.connectionWasOpen = True
        self.closedByMe = self.failedByMe = self.droppedByMe = self.wasClean = False
        self.remoteCloseCode = self.remoteCloseReason = None
        self.localCloseCode = self.localCloseReason = None
        self.createWirelog = True
        self.autoFragmentSize = 0
        self.txFrameStats = {}
        self.violation = None
        self.loop = asyncio.get_running_loop()
        self.timers = []
        self.queue = asyncio.Queue()
        self.producer = None
        self.case = case_class(self)

    # What the cases call.

    def enableWirelog(self, enable):
        self.createWirelog = enable

    def _later(self, delay, fun):
        self.timers.append(self.loop.call_later(delay, fun))

    def continueLater(self, delay, fun, tag=None):
        self._later(delay, lambda: self.state != self.STATE_CLOSED and fun())

    def killAfter(self, delay):
        self._later(delay, self._fail)

    def closeAfter(self, delay):
        self._later(delay, self.sendClose)

    def _fail(self, code=WebSocketProtocol.CLOSE_STATUS_CODE_GOING_AWAY):
        if self.state in (self.STATE_CLOSED, self.STATE_CLOSING):
            return
        self.failedByMe = True
        self.sendCloseFrame(code)

    def _raw(self, data):
        self.queue.put_nowait(data)

    def _header(self, opcode, fin, rsv, length):
        mask_bit = 0 if self.is_server else 0x80
        head = bytes([(0x80 if fin else 0) | rsv << 4 | opcode])
        if length < 126:
            head += bytes([mask_bit | length])
        elif length < 65536:
            head += bytes([mask_bit | 126]) + struct.pack("!H", length)
        else:
            head += bytes([mask_bit | 127]) + struct.pack("!Q", length)
        key = None if self.is_server else os.urandom(4)
        return head + (key or b""), key

    def sendFrame(
        self,
        opcode,
        payload="",
        fin=True,
        rsv=0,
        mask=None,
        payload_len=None,
        chopsize=None,
        sync=False,
    ):
        data = payload.encode("latin-1")
        if payload_len is not None:
            data = (data * (payload_len // max(len(data), 1) + 1))[:payload_len]
        self.txFrameStats[opcode] = self.txFrameStats.get(opcode, 0) + 1
        head, key = self._header(opcode, fin, rsv, len(data))
        wire = head + (xor(data, key) if key else data)
        if chopsize:
            for i in range(0, len(wire), chopsize):
                self._raw(wire[i : i + chopsize])
        else:
            self._raw(wire)

    def sendMessage(self, payload, isBinary=False, fragmentSize=None):
        if self.state != self.STATE_OPEN:
            return
        opcode = 2 if isBinary else 1
        size = fragmentSize or self.autoFragmentSize
        if not size or len(payload) <= size:
            self.sendFrame(opcode, payload)
            return
        for i in range(0, len(payload), size):
            self.sendFrame(opcode if i == 0 else 0, payload[i : i + size], fin=i + size >= len(payload))

    def beginMessage(self, opcode=1):
        self.message_opcode = opcode

    def beginMessageFrame(self, length):
        head, self.frame_key = self._header(self.message_opcode, False, 0, length)
        self.frame_at = 0
        self.message_opcode = 0
        self._raw(head)

    def sendMessageFrameData(self, payload):
        data = payload.encode("latin-1")
        if self.frame_key:
            turn = self.frame_at % 4
            data = xor(data, self.frame_key[turn:] + self.frame_key[:turn])
        self.frame_at += len(payload)
        self._raw(data)

    def endMessage(self):
        self.sendFrame(0, "", fin=True)

    def sendClose(self, code=None, reason=None):
        if self.state == self.STATE_OPEN:
            self.sendCloseFrame(code, reason)

    def sendCloseFrame(self, code=None, reasonUtf8=None, isReply=False):
        if self.state != self.STATE_OPEN:
            return
        payload = struct.pack("!H", code).decode("latin-1") if code is not None else ""
        self.localCloseCode, self.localCloseReason = code, reasonUtf8
        self.state = self.STATE_CLOSING
        self.closedByMe = not isReply
        self.sendFrame(8, payload + (reasonUtf8 or ""))
        if self.closedByMe:
            self._later(1, self._drop)

    def _drop(self):
        if self.state != self.STATE_CLOSED:
            self.droppedByMe = True
            self.wasClean = False
            self.state = self.STATE_CLOSED
            self.writer.transport.abort()

    # The wire.

    async def _send_loop(self):
        while True:
            item = await self.queue.get()
            if item is None:
                return
            self.writer.write(item)
            await self.writer.drain()
            if len(item) <= 2048:
                # Let chopped writes leave one by one.
                await asyncio.sleep(0)

    async def _frame(self):
        b0, b1 = await self.reader.readexactly(2)
        opcode, fin, length = b0 & 15, bool(b0 & 0x80), b1 & 0x7F
        if b0 & 0x70:
            raise Violation("reserved bits")
        if opcode not in (0, 1, 2, 8, 9, 10):
            raise Violation("reserved opcode")
        if opcode >= 8 and (not fin or length > 125):
            raise Violation("bad control frame")
        if bool(b1 & 0x80) != self.is_server:
            raise Violation("wrong masking direction")
        if length == 126:
            (length,) = struct.unpack("!H", await self.reader.readexactly(2))
            if length < 126:
                raise Violation("length not minimal")
        elif length == 127:
            (length,) = struct.unpack("!Q", await self.reader.readexactly(8))
            if length < 65536:
                raise Violation("length not minimal")
        key = await self.reader.readexactly(4) if self.is_server else None
        data = await self.reader.readexactly(length)
        return opcode, fin, xor(data, key) if key else data

    async def _receive_loop(self):
        kind, parts = None, []
        while True:
            opcode, fin, data = await self._frame()
            if opcode == 8:
                if len(data) == 1:
                    raise Violation("one-byte close")
                if data:
                    (self.remoteCloseCode,) = struct.unpack("!H", data[:2])
                    self.remoteCloseReason = data[2:].decode("utf-8")
                self.wasClean = True
                if self.state == self.STATE_OPEN:
                    self.sendCloseFrame(self.remoteCloseCode, isReply=True)
                return
            if opcode == 9:
                if self.state == self.STATE_OPEN:
                    self.sendFrame(10, data.decode("latin-1"))
                continue
            if opcode == 10:
                self.case.onPong(data.decode("latin-1"))
                continue
            if (opcode == 0) != (kind is not None):
                raise Violation("fragmentation order")
            kind = kind or opcode
            parts.append(data)
            if fin:
                message = b"".join(parts)
                if kind == 1:
                    message.decode("utf-8")
                done, kind, parts = kind, None, []
                if self.state == self.STATE_OPEN:
                    self.case.onMessage(message.decode("latin-1"), done == 2)

    async def run(self):
        sender = asyncio.ensure_future(self._send_loop())
        try:
            self.case.onOpen()
            await self._receive_loop()
            # Both Close frames are exchanged: the server closes TCP first.
            self._raw(None)
            await sender
            if self.is_server:
                self.droppedByMe = True
                self.writer.close()
            else:
                try:
                    async with asyncio.timeout(1):
                        while await self.reader.read(65536):
                            pass
                except TimeoutError:
                    self.droppedByMe, self.wasClean = True, False
        except (Violation, UnicodeDecodeError) as e:
            self.violation = str(e)
            self.wasClean = False
            self.failedByMe = True
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            sender.cancel()
            for t in self.timers:
                t.cancel()
            self.state = self.STATE_CLOSED
            self.writer.close()
        self.case.onConnectionLost(self.failedByMe)
        result = {"behavior": self.case.behavior, "close": self.case.behaviorClose}
        if self.violation:
            result["behavior"] = "FAILED"
            result["violation"] = self.violation
        if result["behavior"] not in ("OK", "INFORMATIONAL"):
            result["why"] = str(self.case.result)[:300]
        if result["close"] not in ("OK", "INFORMATIONAL"):
            result["whyClose"] = str(self.case.resultClose)[:300]
        return result


def show(case_id, result):
    if result != {"behavior": "OK", "close": "OK"}:
        print(case_id, json.dumps(result), flush=True)


async def read_head(reader):
    head = await reader.readuntil(b"\r\n\r\n")
    first, *lines = head.decode("latin-1").split("\r\n")
    fields = {}
    for line in lines:
        if line:
            name, value = line.split(":", 1)
            fields[name.lower()] = value.strip()
    return first, fields


def accept_for(key):
    return base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()


async def test_server(cases, host, port):
    """We connect; the peer is the server under test."""
    results = {}
    for case_id, case in cases:
        reader, writer = await asyncio.open_connection(host, port)
        writer.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        key = base64.b64encode(os.urandom(16)).decode()
        writer.write(
            f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        first, fields = await read_head(reader)
        if " 101 " not in first + " " or fields.get("sec-websocket-accept") != accept_for(key):
            raise SystemExit(f"handshake refused: {first}")
        results[case_id] = await Peer(reader, writer, False, case).run()
        show(case_id, results[case_id])
    return results


async def test_client(cases, port):
    """The peer connects: `/count`, then `/case?n=N` for each, then `/done`."""
    results = {}
    done = asyncio.Event()

    async def serve(reader, writer):
        writer.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            first, fields = await read_head(reader)
        except asyncio.IncompleteReadError:
            writer.close()
            return
        target = urllib.parse.urlsplit(first.split(" ")[1])
        writer.write(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_for(fields['sec-websocket-key'])}\r\n\r\n".encode()
        )
        if target.path == "/case":
            case_id, case = cases[int(urllib.parse.parse_qs(target.query)["n"][0])]
            results[case_id] = await Peer(reader, writer, True, case).run()
            show(case_id, results[case_id])
            return
        if target.path == "/count":
            body = str(len(cases)).encode()
            writer.write(bytes([0x81, len(body)]) + body)
        writer.write(b"\x88\x02\x03\xe8")
        await writer.drain()
        await reader.read(64)
        writer.close()
        if target.path == "/done":
            done.set()

    server = await asyncio.start_server(serve, "127.0.0.1", port)
    print(f"listening on ws://127.0.0.1:{port}", flush=True)
    await done.wait()
    server.close()
    return results


def main(argv):
    if len(argv) < 4 or argv[2] not in ("server", "client"):
        raise SystemExit(__doc__)
    cases, _ = load_cases(argv[1])
    if argv[2] == "server":
        results = asyncio.run(test_server(cases, argv[3], int(argv[4])))
    else:
        results = asyncio.run(test_client(cases, int(argv[3])))
    good = ("OK", "INFORMATIONAL")
    bad = [c for c, r in results.items() if r["behavior"] not in good or r["close"] not in good]
    info = [c for c, r in results.items() if r["behavior"] == "INFORMATIONAL"]
    print(f"{len(results)} of {len(cases)} cases run, {len(bad)} not OK, {len(info)} informational")
    for c in bad:
        print("NOT OK", c)
    return 1 if bad or len(results) != len(cases) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
