"""Select a proof representation without changing the proof, witness order, or dictionary state."""

import sys
from struct import Struct

from screening.daily_binding import replay as r

SIZE = Struct(">I")
MODES = ("raw", "content", "position", "hybrid")


def layout(raw, point, scopes):
    """Return header length and dictionary slot per sibling in original Merkle order."""
    if point:
        head = r.Reader(raw)
        n = SIZE.unpack(head.take(4))[0]
        opened = SIZE.unpack(head.take(4))[0]
        if opened > n or opened > (len(raw) - 8) // 26:
            raise ValueError("invalid opened-leaf count")
        indices = []
        shard = None
        for _ in range(opened):
            indices.append(SIZE.unpack(head.take(4))[0])
            key = head.take(20)
            if shard is not None and key[0] != shard:
                raise ValueError("mixed shards")
            shard = key[0]
            width = head.take(1)[0]
            if not 1 <= width <= 32:
                raise ValueError("invalid FID width")
            head.take(width)
        if indices != sorted(set(indices)) or any(i >= n for i in indices):
            raise ValueError("invalid leaf positions")
        start = head.pos
        positions = []
    else:
        n, indices = 256, list(scopes)
        if not indices or indices != sorted(set(indices)):
            raise ValueError("invalid top proof scope")
        start = 0
        positions = [256 + s for s in indices]
    width = 1 << (max(1, n) - 1).bit_length()
    for depth in range(width.bit_length() - 1):
        group = set(indices)
        for i in indices:
            other = i ^ 1
            if other not in group and (other << depth) < n:
                if point:
                    # Collisions replace older predictions identically at both peers.
                    slot = 512 + ((shard * 4051 + depth * 2657 + other) & 16383)
                else:
                    slot = width + other
                positions.append(slot)
        indices = sorted({i >> 1 for i in indices})
        width >>= 1
    return start, positions


class Dictionaries:
    def __init__(self):
        self.content = bytearray(4096 * 32)
        self.valid = bytearray(4096)
        self.position = bytearray((16384 + 512) * 32)
        self.seen = bytearray(16384 + 512)

    def size(self):
        return sum(
            map(sys.getsizeof, (self.content, self.valid, self.position, self.seen))
        )

    def observe(self, pos, digest):
        slot = int.from_bytes(digest[:2], "big") & 4095
        i = slot * 32
        j = pos * 32
        same = self.seen[pos] and self.position[j : j + 32] == digest
        known = self.valid[slot] and self.content[i : i + 32] == digest
        self.content[i : i + 32] = self.position[j : j + 32] = digest
        self.valid[slot] = self.seen[pos] = 1
        return same, known, slot

    def plan(self, raw, point, scopes):
        start, positions = layout(raw, point, scopes)
        if len(raw) != start + 32 * len(positions):
            raise ValueError("proof layout disagrees with serializer")
        nodes = []
        for i, pos in enumerate(positions):
            digest = raw[start + i * 32 : start + (i + 1) * 32]
            nodes.append((*self.observe(pos, digest), digest))
        return raw[:start], nodes

    def decode(self, packet, point, scopes, expected=None):
        rd = r.Reader(packet)
        frame = SIZE.unpack(rd.take(4))[0]
        mode, length = divmod(frame, 1 << 30)
        if length != len(packet) - 4 or (expected is not None and mode != expected):
            raise ValueError("invalid witness frame")
        start, positions = layout(packet[4:], point, scopes)
        head = rd.take(start)
        n = len(positions)
        pbits = rd.take((n + 7) // 8) if mode in (2, 3) else b""
        if pbits and n % 8 and pbits[-1] >> (n % 8):
            raise ValueError("noncanonical position mask")
        misses = n - sum(b.bit_count() for b in pbits)
        cbits = rd.take((misses + 7) // 8) if mode in (1, 3) else b""
        if cbits and misses % 8 and cbits[-1] >> (misses % 8):
            raise ValueError("noncanonical content mask")
        chunks = [head]
        j = 0
        for i, pos in enumerate(positions):
            if pbits and pbits[i // 8] & (1 << (i % 8)):
                if not self.seen[pos]:
                    raise ValueError("unavailable position")
                digest = bytes(self.position[pos * 32 : (pos + 1) * 32])
            else:
                if cbits and cbits[j // 8] & (1 << (j % 8)):
                    slot = r.U16.unpack(rd.take(2))[0]
                    if slot >= 4096 or not self.valid[slot]:
                        raise ValueError("unavailable content")
                    digest = bytes(self.content[slot * 32 : (slot + 1) * 32])
                else:
                    digest = rd.take(32)
                j += 1
            self.observe(pos, digest)
            chunks.append(digest)
        rd.done()
        return b"".join(chunks)


def pack(head, nodes, mode):
    n = len(nodes)
    positions = bytearray((n + 7) // 8) if mode in (2, 3) else b""
    misses = n - sum(bool(x[0]) for x in nodes) if positions else n
    cached = bytearray((misses + 7) // 8) if mode in (1, 3) else b""
    pieces = []
    j = 0
    for i, (same, known, slot, digest) in enumerate(nodes):
        if positions and same:
            positions[i // 8] |= 1 << (i % 8)
            continue
        if cached and known:
            cached[j // 8] |= 1 << (j % 8)
            pieces.append(r.U16.pack(slot))
        else:
            pieces.append(digest)
        j += 1
    payload = head + positions + cached + b"".join(pieces)
    if len(payload) >= 1 << 30:
        raise ValueError("proof exceeds wire limit")
    return SIZE.pack((mode << 30) + len(payload)) + payload


def lengths(head, nodes):
    n = len(nodes)
    same = known = residual = 0
    for p, c, *_ in nodes:
        same += bool(p)
        known += bool(c)
        residual += bool(c and not p)
    miss = n - same
    base = len(head) + 4
    bitmap = (n + 7) // 8
    return (
        base + n * 32,
        base + bitmap + (n - known) * 32 + known * 2,
        base + bitmap + 32 * miss,
        base + bitmap + (miss + 7) // 8 + (miss - residual) * 32 + 2 * residual,
    )


def choose(sizes):
    return min(range(len(sizes)), key=sizes.__getitem__)


def threshold(nodes):
    pos = any(item[0] for item in nodes)
    content = any(c and not (pos and p) for p, c, *_ in nodes)
    return 2 * pos + content
