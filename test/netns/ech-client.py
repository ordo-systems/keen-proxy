import socket
import ssl
import struct
import sys

PUBLIC_NAME = "public.ech.test"


def u16(n):
    return struct.pack("!H", n)


def vector(data):
    return u16(len(data)) + data


def https_rdata():
    name = PUBLIC_NAME.encode()
    contents = b"\x01" + u16(32) + vector(b"\x09" + bytes(31))
    contents += vector(u16(1) + u16(1)) + b"\x00" + bytes([len(name)]) + name + u16(0)
    config = vector(bytes.fromhex("fe0d") + vector(contents))
    return (u16(1) + b"\x00" + u16(5) + vector(config)).hex()


def client_hello(name, ech):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    out = ssl.MemoryBIO()
    client = context.wrap_bio(ssl.MemoryBIO(), out, server_hostname=PUBLIC_NAME if ech else name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = bytearray(out.read())
    if ech:
        # Add a synthetic ECH extension. This fixture checks route selection,
        # not ECH encryption or acceptance by a TLS server.
        assert hello[0] == 22 and hello[5] == 1 and len(hello) == 5 + int.from_bytes(hello[3:5], "big")
        p = 43
        p += 1 + hello[p]  # legacy_session_id
        p += 2 + int.from_bytes(hello[p:p+2], "big")  # cipher_suites
        p += 1 + hello[p]  # legacy_compression_methods
        assert int.from_bytes(hello[p:p+2], "big") == len(hello) - p - 2
        extension = b"\x00" + u16(1) + u16(1) + b"\x01" + vector(bytes(32)) + vector(bytes(64))
        hello.extend(bytes.fromhex("fe0d") + vector(extension))
        hello[p:p+2] = u16(len(hello) - p - 2)
        hello[6:9] = (len(hello) - 9).to_bytes(3, "big")
        hello[3:5] = u16(len(hello) - 5)
    return hello


if sys.argv[1] == "rr":
    print(https_rdata())
else:
    _, name, address, answer = sys.argv
    with socket.create_connection((address, 80), timeout=3) as sock:
        sock.sendall(client_hello(name, " ech=" in answer))
        sock.shutdown(socket.SHUT_WR)
        try:
            sock.recv(1)
        except ConnectionResetError:
            pass
