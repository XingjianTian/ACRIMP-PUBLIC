"""Authenticated sharded address-to-FID index for the trusted-index replay.

Point proofs open matching leaves, or adjacent sorted leaves for a missing key.
Complete local pages/patches authenticate to those exact same shard roots.
Version selection and authentication of the expected index root are external.
"""
from bisect import bisect_left
from hashlib import sha256
from struct import Struct

KEY_BYTES = 20
VALUE_BYTES = 32
U32 = Struct(">I")
ZERO = sha256(b"empty").digest()


def _node(left, right):
    return sha256(b"I" + left + right).digest()


def _leaf(key, fid):
    return sha256(b"L" + key + fid.to_bytes(VALUE_BYTES, "big")).digest()


def _commit(prefix, count, tree_root):
    return sha256(b"P" + bytes([prefix]) + U32.pack(count) + tree_root).digest()


def _valid_record(key, value, allow_delete=False):
    if not isinstance(key, bytes) or len(key) != KEY_BYTES:
        raise ValueError(f"expected a {KEY_BYTES}-byte key")
    if type(value) is not int or not (0 if allow_delete else 1) <= value < 2**(8 * VALUE_BYTES):
        raise ValueError("FID outside permitted range")


def _pack(items):
    width = max(1, (max((v for _, v in items), default=0).bit_length() + 7) // 8)
    return bytes([width]) + b"".join(key + value.to_bytes(width, "big") for key, value in items)


def encode_page(mapping):
    items = sorted(mapping.items())
    for key, value in items:
        _valid_record(key, value)
    return _pack(items)


def _shape(raw):
    if not raw or not 1 <= raw[0] <= VALUE_BYTES:
        raise ValueError("invalid page width")
    stride = KEY_BYTES + raw[0]
    count, remainder = divmod(len(raw) - 1, stride)
    if remainder:
        raise ValueError("partial address record")
    return stride, count


def _unpack(raw, *, deletions):
    stride, _ = _shape(raw)
    rows = {}
    previous = b""
    peak = 0
    for pos in range(1, len(raw), stride):
        key = raw[pos:pos + KEY_BYTES]
        value = int.from_bytes(raw[pos + KEY_BYTES:pos + stride], "big")
        if key <= previous or not (deletions or value):
            raise ValueError("invalid sort order or zero FID")
        rows[key] = value
        previous = key
        peak = max(peak, value)
    if max(1, (peak.bit_length() + 7) // 8) != raw[0]:
        raise ValueError("noncanonical FID width")
    return rows


def decode_page(raw):
    return _unpack(raw, deletions=False)


def lookup_page(raw, keys):
    """Fast random access to a packed page which the caller already authenticated."""
    stride, count = _shape(raw)
    out = {}
    for key in keys:
        lo, hi = 0, count
        while lo < hi:
            mid = (lo + hi) // 2
            pos = 1 + mid * stride
            if raw[pos:pos + KEY_BYTES] < key:
                lo = mid + 1
            else:
                hi = mid
        pos = 1 + lo * stride
        out[key] = (int.from_bytes(raw[pos + KEY_BYTES:pos + stride], "big")
                    if lo < count and raw[pos:pos + KEY_BYTES] == key else 0)
    return out


def make_patch(oldraw, newraw):
    old, new = decode_page(oldraw), decode_page(newraw)
    edits = [(key, new.get(key, 0)) for key in sorted(old.keys() | new.keys())
             if old.get(key) != new.get(key)]
    return _pack(edits)


def apply_patch(oldraw, patch):
    rows = decode_page(oldraw)
    for key, value in _unpack(patch, deletions=True).items():
        if value:
            rows[key] = value
        else:
            rows.pop(key, None)
    return encode_page(rows)


def _levels(leaves):
    width = 1 << (max(len(leaves), 1) - 1).bit_length()
    current = leaves + [ZERO] * (width - len(leaves))
    levels = [current]
    while len(current) > 1:
        current = [_node(current[i], current[i + 1]) for i in range(0, len(current), 2)]
        levels.append(current)
    return levels


def _frontier(levels, selected, n):
    """Deterministic ordered siblings, omitting public empty padding."""
    indexes = set(selected)
    siblings = []
    for depth, layer in enumerate(levels[:-1]):
        for i in sorted(indexes):
            if i ^ 1 not in indexes and ((i ^ 1) << depth) < n:
                siblings.append(layer[i ^ 1])
        indexes = {i >> 1 for i in indexes}
    return b"".join(siblings)


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            raise ValueError("truncated proof")
        chunk = self.data[self.pos:end]
        self.pos = end
        return chunk

    def uint(self):
        return U32.unpack(self.take(4))[0]

    def done(self):
        if self.pos != len(self.data):
            raise ValueError("extra proof bytes")


def _recover(nodes, n, reader):
    if n == 0:
        if nodes:
            raise ValueError("empty tree with opened leaves")
        return ZERO
    if not nodes or not all(0 <= i < n for i in nodes):
        raise ValueError("invalid leaf indexes")
    pad = ZERO
    for depth in range((n - 1).bit_length()):
        parents = {}
        for i in sorted(nodes):
            parent = i >> 1
            if parent in parents:
                continue
            sibling = i ^ 1
            other = nodes.get(sibling)
            if other is None:
                other = pad if (sibling << depth) >= n else reader.take(32)
            parents[parent] = _node(other, nodes[i]) if i & 1 else _node(nodes[i], other)
        nodes = parents
        pad = _node(pad, pad)
    return nodes[0]


def _keys(prefix, keys):
    keys = sorted(set(keys))
    if not keys or any(len(k) != KEY_BYTES or k[0] != prefix for k in keys):
        raise ValueError("missing or misrouted address")
    return keys


def _which(keys, records):
    positions = set()
    for key in keys:
        i = bisect_left(records, key)
        if i < len(records):
            positions.add(i)
        if i and (i == len(records) or records[i] != key):
            positions.add(i - 1)
    return sorted(positions)


class _Page:
    def __init__(self, prefix, mapping):
        self.mapping = mapping
        items = sorted(mapping.items())
        self.keys = [key for key, _ in items]
        self.raw = _pack(items)
        self.levels = _levels([_leaf(key, value) for key, value in items])
        self.root = _commit(prefix, len(items), self.levels[-1][0])


def verify_page(prefix, expected_shard_root, raw):
    rows = decode_page(raw)
    if any(key[0] != prefix for key in rows):
        raise ValueError("page has foreign prefix")
    levels = _levels([_leaf(key, value) for key, value in rows.items()])
    if _commit(prefix, len(rows), levels[-1][0]) != expected_shard_root:
        raise ValueError("page commitment mismatch")
    return rows


class State:
    def __init__(self, mapping):
        shards = [{} for _ in range(256)]
        for key, value in mapping.items():
            _valid_record(key, value)
            shards[key[0]][key] = value
        self.pages = [_Page(s, data) for s, data in enumerate(shards)]
        self.top = _levels([p.root for p in self.pages])

    @property
    def root(self):
        return self.top[-1][0]

    def update(self, writes):
        writes = list(writes)
        for key, value in writes:
            _valid_record(key, value, allow_delete=True)
        changed = set()
        for key, value in writes:
            rows = self.pages[key[0]].mapping
            if rows.get(key, 0) == value:
                continue
            if value:
                rows[key] = value
            else:
                del rows[key]
            changed.add(key[0])
        for s in changed:
            self.pages[s] = _Page(s, self.pages[s].mapping)
            self.top[0][s] = self.pages[s].root
        for d in range(8):
            changed = {i >> 1 for i in changed}
            for i in changed:
                self.top[d + 1][i] = _node(self.top[d][2*i], self.top[d][2*i + 1])

    def page(self, prefix):
        return self.pages[prefix].raw

    def shard_root(self, prefix):
        return self.pages[prefix].root

    def top_proof(self, prefixes):
        indexes = _prefixes(prefixes)
        return b"".join(self.top[0][i] for i in indexes) + _frontier(self.top, indexes, 256)

    def point_proof(self, prefix, keys):
        page = self.pages[prefix]
        positions = _which(_keys(prefix, keys), page.keys)
        fields = [U32.pack(len(page.keys)), U32.pack(len(positions))]
        for i in positions:
            k = page.keys[i]
            v = page.mapping[k]
            size = (v.bit_length() + 7) // 8
            fields.extend([U32.pack(i), k, bytes([size]), v.to_bytes(size, "big")])
        fields.append(_frontier(page.levels, positions, len(page.keys)))
        return b"".join(fields)


def _prefixes(prefixes):
    values = sorted(set(prefixes))
    if not values or any(type(x) is not int or not 0 <= x < 256 for x in values):
        raise ValueError("invalid shard set")
    return values


def verify_top(root, prefixes, proof):
    reader = _Reader(proof)
    commitments = {s: reader.take(32) for s in _prefixes(prefixes)}
    if _recover(commitments, 256, reader) != root:
        raise ValueError("target root mismatch")
    reader.done()
    return commitments


def verify_points(prefix, expected_shard_root, keys, proof):
    root, values = recover_points(prefix, keys, proof)
    if root != expected_shard_root:
        raise ValueError("point commitment mismatch")
    return values


def recover_points(prefix, keys, proof):
    """Recover a candidate commitment. Authenticate it before using returned answers."""
    keys = _keys(prefix, keys)
    reader = _Reader(proof)
    n, opened = reader.uint(), reader.uint()
    if opened > min(n, 2 * len(keys)):
        raise ValueError("surplus opened leaves")
    nodes, positions, values, addresses = {}, [], [], []
    for _ in range(opened):
        i, k, size = reader.uint(), reader.take(KEY_BYTES), reader.take(1)[0]
        if not 1 <= size <= VALUE_BYTES:
            raise ValueError("invalid FID width")
        raw = reader.take(size)
        v = int.from_bytes(raw, "big")
        if not raw[0] or k[0] != prefix or (positions and (i <= positions[-1] or k <= addresses[-1])):
            raise ValueError("invalid revealed record")
        positions.append(i)
        addresses.append(k)
        values.append(v)
        nodes[i] = _leaf(k, v)
    root = _commit(prefix, n, _recover(nodes, n, reader))
    reader.done()
    out = {}
    for key in keys:
        i = bisect_left(addresses, key)
        if i < len(addresses) and addresses[i] == key:
            out[key] = values[i]
            continue
        left = positions[i - 1] if i else -1
        right = positions[i] if i < len(positions) else n
        if right != left + 1:
            raise ValueError("missing adjacent witnesses")
        out[key] = 0
    return root, out
