"""An authenticated 256-shard directory with 16 key-routed physical pages per shard."""

from collections import defaultdict
from struct import Struct
from unittest.mock import patch

from screening.daily_binding import auth
from screening.daily_binding import replay as r

PAGE_BYTES = 4096
PAGE_COUNT = 4096
U16 = Struct(">H")
OLD_RECOVER = auth.recover_points
OLD_OFFSET = r.NodeMemo.offset


def page_id(key):
    return (key[0] << 4) | (key[1] >> 4)


def groups(keys):
    grouped = defaultdict(list)
    for key in keys:
        grouped[page_id(key)].append(key)
    return dict(sorted(grouped.items()))


def image(raw):
    if len(raw) + 2 > PAGE_BYTES:
        raise ValueError("physical page overflow")
    return (U16.pack(len(raw)) + raw).ljust(PAGE_BYTES, b"\0")


def logical(page):
    if len(page) != PAGE_BYTES:
        raise ValueError("wrong physical page size")
    n = U16.unpack_from(page)[0]
    if not 1 <= n <= PAGE_BYTES - 2 or any(page[2 + n :]):
        raise ValueError("noncanonical page length or padding")
    return page[2 : 2 + n]


class Index:
    def __init__(self, mapping):
        rows = [{} for _ in range(PAGE_COUNT)]
        for k, v in mapping.items():
            auth._valid_record(k, v)
            rows[page_id(k)][k] = v
        self.pages = [auth._Page(i >> 4, row) for i, row in enumerate(rows)]
        self.images = [image(p.raw) for p in self.pages]
        self.max_used = max(len(p.raw) + 2 for p in self.pages)
        self.levels = auth._levels([p.root for p in self.pages])
        self.top = self.levels[4:]
        self.sender = None

    root = property(lambda self: self.top[-1][0])

    def shard_root(self, prefix):
        return self.top[0][prefix]

    def digest(self, node):
        depth = node.bit_length() - 1
        return self.levels[12 - depth][node - (1 << depth)]

    def top_proof(self, prefixes):
        return auth.State.top_proof(self, prefixes)

    def update(self, writes):
        dirty = set()
        for key, value in writes:
            auth._valid_record(key, value, allow_delete=True)
            idx = page_id(key)
            rows = self.pages[idx].mapping
            if rows.get(key, 0) != value:
                if value:
                    rows[key] = value
                else:
                    del rows[key]
                dirty.add(idx)
        for idx in dirty:
            page = auth._Page(idx >> 4, self.pages[idx].mapping)
            self.pages[idx], self.images[idx] = page, image(page.raw)
            self.max_used = max(self.max_used, len(page.raw) + 2)
            self.levels[0][idx] = page.root
        for layer, parent in zip(self.levels, self.levels[1:]):
            dirty = {i // 2 for i in dirty}
            for i in dirty:
                parent[i] = auth._node(layer[2 * i], layer[2 * i + 1])

    def point_proof(self, prefix, keys):
        # Each opened leaf belongs to a key-routed physical page. The four additional
        # levels are shared across all keys of this shard, including absent keys.
        by_page = groups(auth._keys(prefix, keys))
        heads, hashes = [], []
        for idx, local in by_page.items():
            page = self.pages[idx]
            positions = auth._which(sorted(set(local)), page.keys)
            head = [r.U32.pack(len(page.keys)), r.U32.pack(len(positions))]
            for i in positions:
                key = page.keys[i]
                fid = page.mapping[key]
                size = (fid.bit_length() + 7) // 8
                head.extend(
                    [r.U32.pack(i), key, bytes([size]), fid.to_bytes(size, "big")]
                )
            witnesses = auth._frontier(page.levels, positions, len(page.keys))
            heads.append(r.framed(b"".join(head)) + U16.pack(len(witnesses) // 32))
            hashes.append(witnesses)
        # _frontier takes local positions, so slice only the 16-page shard.
        layers = [
            layer[(prefix * 16) >> d : ((prefix + 1) * 16) >> d]
            for d, layer in enumerate(self.levels[:5])
        ]
        hashes.append(auth._frontier(layers, [idx & 15 for idx in by_page], 16))
        return r.framed(b"".join(heads)) + b"".join(hashes)


def recover(prefix, keys, raw):
    by_page = groups(auth._keys(prefix, keys))
    stream = r.Reader(raw)
    headers = r.Reader(stream.frame())
    anchors, answers = {}, {}
    for idx, local in by_page.items():
        head = headers.frame()
        count = U16.unpack(headers.take(2))[0]
        page_root, values = OLD_RECOVER(prefix, local, head + stream.take(32 * count))
        anchors[idx & 15] = page_root
        answers.update(values)
    headers.done()
    root = auth._recover(anchors, 16, stream)
    stream.done()
    return root, answers


def offset(raw, point):
    return 4 + r.U32.unpack_from(raw)[0] if point else OLD_OFFSET(raw, False)


def codec():
    # All compared point methods import auth dynamically; only replace the leaf
    # codec in this dedicated process. The upper-directory decision code is frozen.
    from contextlib import ExitStack

    scope = ExitStack()
    scope.enter_context(patch.object(auth, "recover_points", recover))
    scope.enter_context(patch.object(r.NodeMemo, "offset", staticmethod(offset)))
    return scope
