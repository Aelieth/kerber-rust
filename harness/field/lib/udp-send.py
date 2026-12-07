#!/usr/bin/env python3
"""udp-send.py: kpasswd's answer to its own error frame, for the kpasswd scenario (CVE-2002-2443's loop).

    udp-send.py <kdc host> [ap-req <realm> | junk]

Sends UDP 464 a framed request that no server reads: with ap-req, an AP-REQ for kadmin/changepw@<realm> whose ticket
and authenticator are zero bytes (`process_chpw_request` answers it: length, version 1, AP-REP length 0, a KRB-ERROR
whose e-data is the result); with junk, the default, an AP-REQ of one zero byte, which MIT answers the same way and
ours does not. Prints the reply, then sends it back, from the same socket, and prints what comes: another frame, or
nothing in 3 s. Each reply line: its size, version, AP-REP length, the KRB-ERROR's code and the e-data's result code
and text.
"""
import socket
import sys


def tlv(b, i):
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    return tag, b[i:i + n], i + n


def shape(rep):
    out = f"{len(rep)} bytes, version {int.from_bytes(rep[2:4], 'big')}, AP-REP length {int.from_bytes(rep[4:6], 'big')}"
    try:
        _, body, _ = tlv(rep, 6)
        _, seq, _ = tlv(body, 0)
        fields, i = {}, 0
        while i < len(seq):
            tag, v, i = tlv(seq, i)
            fields[tag & 0x1F] = tlv(v, 0)[1]
        e = fields.get(12, b"")
        out += f", KRB-ERROR {int.from_bytes(fields[6], 'big')}, result {int.from_bytes(e[:2], 'big')} {e[2:].decode(errors='replace')!r}"
    except (IndexError, KeyError):
        out += ", not a KRB-ERROR: " + rep[6:22].hex()
    return out


def der(tag, body):
    n, k = len(body), (len(body).bit_length() + 7) // 8
    return bytes([tag]) + (bytes([n]) if n < 0x80 else bytes([0x80 | k]) + n.to_bytes(k, "big")) + body


def sequence(*parts):
    return der(0x30, b"".join(der(0xA0 + i, v) for i, v in enumerate(parts) if v is not None))


def num(v):
    return der(0x02, bytes([v]))


def ap_req(realm):
    sealed = sequence(num(18), None, der(0x04, bytes(16)))
    sname = sequence(num(1), der(0x30, der(0x1B, b"kadmin") + der(0x1B, b"changepw")))
    ticket = der(0x61, sequence(num(5), der(0x1B, realm.encode()), sname, sealed))
    return der(0x6E, sequence(num(5), num(14), der(0x03, bytes(5)), ticket, sealed))


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect((sys.argv[1], 464))
s.settimeout(3)
ap = ap_req(sys.argv[3]) if sys.argv[2:3] == ["ap-req"] else b"\x00"
probe = (len(ap) + 7).to_bytes(2, "big") + b"\x00\x01" + len(ap).to_bytes(2, "big") + ap + b"\x00"
s.send(probe)
try:
    first = s.recv(65536)
except socket.timeout:
    print(f"probe: sent {len(probe)} bytes, no reply in 3 s")
    sys.exit(0)
print(f"probe: sent {len(probe)} bytes, reply {shape(first)}")
s.send(first)
try:
    print(f"echo: sent the reply back ({len(first)} bytes), reply {shape(s.recv(65536))}")
except socket.timeout:
    print(f"echo: sent the reply back ({len(first)} bytes), no reply in 3 s")
