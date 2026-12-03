"""V²FS §V-A cached-subtree validation over a 12-level page directory."""

import hmac
import sys
from array import array

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import page4k_index as ix
from . import v2cache

N = ix.PAGE_COUNT


class Cache(v2cache.PageCache):
    def __init__(self, mode):
        self.mode = mode
        self.pages = [None] * N
        # Intrusive LRU, with page N as an empty-list sentinel.
        self.prev = array("H", [N]) * (N + 1)
        self.next = array("H", [N]) * (N + 1)
        self.hashes = bytearray(2 * N * 32)
        self.valid = bytearray(2 * N)
        self.fresh = bytearray(2 * N)
        self.root = None
        self.tick = 0
        self.memo = r.NodeMemo(True)
        self.size = (
            self.memo.cost()
            + 8192
            + sum(
                sys.getsizeof(obj)
                for obj in (
                    self.pages,
                    self.prev,
                    self.next,
                    self.hashes,
                    self.valid,
                    self.fresh,
                )
            )
        )
        self.peak = self.size

    def unlink(self, idx):
        left, right = self.prev[idx], self.next[idx]
        self.next[left], self.prev[right] = right, left

    def newest(self, idx):
        last = self.prev[N]
        self.prev[idx], self.next[idx] = last, N
        self.next[last], self.prev[N] = idx, idx

    def store(self, idx, page):
        if self.pages[idx] is not None:
            self.unlink(idx)
            self.size -= sys.getsizeof(self.pages[idx])
            self.pages[idx] = None
        self.forget_path(N + idx)
        cost = sys.getsizeof(page)
        while self.size + cost > r.LIMIT:
            evict = self.next[N]
            if evict == N:
                raise ValueError("page exceeds cache budget")
            self.unlink(evict)
            self.size -= sys.getsizeof(self.pages[evict])
            self.pages[evict] = None
            self.forget_path(N + evict)
        self.pages[idx] = page
        self.newest(idx)
        self.size += cost
        self.peak = max(self.peak, self.size)

    def path(self, idx):
        node, nodes = idx + N, []
        while node and self.valid[node]:
            nodes.append(node)
            node //= 2
        return nodes[::-1]

    def install(self, idx, digest):
        node = idx + N
        self.mark(node, digest)
        while node > 1 and self.fresh[node ^ 1]:
            left = node & ~1
            node //= 2
            self.mark(node, auth._node(self.digest(left), self.digest(left + 1)))

    def logical(self, idx):
        if self.mode == "compact-cache":
            return self.pages[idx]
        image = self.pages[idx]
        n = ix.U16.unpack_from(image)[0]
        return image[2 : 2 + n]  # Already authenticated and checked on insertion.


def fold(anchors, sibling):
    nodes = dict(anchors)
    for depth in range(12, 0, -1):
        for node in sorted(i for i in nodes if i.bit_length() == depth + 1):
            if node not in nodes:
                continue
            value = nodes.pop(node)
            other = nodes.pop(node ^ 1, None)
            if other is None:
                other = sibling(node ^ 1)
            if node // 2 in nodes:
                raise ValueError("overlapping page anchors")
            nodes[node // 2] = (
                (auth._node(other, value) if node & 1 else auth._node(value, other))
                if value
                else b""
            )
    return nodes[1]


def run(row, client, mirror, state):
    begin = r.NOW()
    token = row.version()
    t = r.NOW()
    signed = token + state.root
    header = signed + hmac.digest(r.KEY, r.DOMAIN + signed, "sha256")
    server_ns = r.NOW() - t
    if header[: r.POS.size] != token or not hmac.compare_digest(
        header[-32:], hmac.digest(r.KEY, r.DOMAIN + header[:-32], "sha256")
    ):
        raise ValueError("wrong checkpoint")
    root = header[r.POS.size : -32]
    if root != client.root:
        client.fresh[:] = bytes(2 * N)
    request_b, reply_b = len(token), len(header)
    local = ix.groups(row.q)
    pending, anchors, covered, answers = {}, {}, set(), {}
    server_anchors = {}
    payload = fetches = exchanges = changed_fetches = 0
    for idx, keys in local.items():
        leaf = N + idx
        path = client.path(idx)
        if idx in covered or any(client.fresh[n] for n in path):
            answers.update(auth.lookup_page(client.logical(idx), keys))
            continue
        req = (
            ix.U16.pack(idx)
            + bytes([len(path)])
            + b"".join(client.digest(n) for n in path)
        )
        exchanges += 1
        request_b += len(req)
        t = r.NOW()
        stream = r.Reader(req)
        target = N + ix.U16.unpack(stream.take(2))[0]
        count = stream.take(1)[0]
        if target >= 2 * N or count > 13:
            raise ValueError("invalid path")
        match = 0
        for shift in reversed(range(count)):
            node = target >> shift
            prior = stream.take(32)
            if not match and prior == state.digest(node):
                match = node
        stream.done()
        if match:
            response = bytes([target.bit_length() - match.bit_length()])
        else:
            page = (
                state.images[target - N]
                if client.mode == "fixed"
                else state.pages[target - N].raw
            )
            response = b"\xff" + r.framed(page)
        server_anchors[match or target] = b""
        server_ns += r.NOW() - t
        reply_b += len(response)
        stream = r.Reader(response)
        code = stream.take(1)[0]
        if code == 255:
            page = stream.frame()
            raw = ix.logical(page) if client.mode == "fixed" else page
            entries = auth.decode_page(raw)
            if any(ix.page_id(k) != idx for k in entries):
                raise ValueError("wrong page address range")
            if len(raw) + 2 > ix.PAGE_BYTES:
                raise ValueError("oversized logical page")
            levels = auth._levels([auth._leaf(k, v) for k, v in entries.items()])
            digest = auth._commit(idx >> 4, len(entries), levels[-1][0])
            saved = ix.image(raw) if client.mode == "sparse-wire" else page
            pending[idx] = saved, digest
            anchors[leaf] = digest
            fetches += 1
            changed_fetches += bool(path)
            payload += len(page)
        else:
            anchor = leaf >> code
            if anchor not in path:
                raise ValueError("unrequested node")
            anchors[anchor] = client.digest(anchor)
            start = (anchor << code) - N
            covered.update(range(start, start + (1 << code)))
            raw = client.logical(idx)
        stream.done()
        answers.update(auth.lookup_page(raw, keys))
    request_b += len(b"\xff\xff")  # Reserved page ID means finalize.
    if anchors:
        t = r.NOW()
        siblings = []

        def send(node):
            siblings.append(state.digest(node))
            return b""

        fold(server_anchors, send)
        packet = r.framed(mirror.encode(b"".join(siblings)))
        server_ns += r.NOW() - t
        reply_b += len(packet)
        reader = r.Reader(packet)
        proof = r.Reader(client.memo.decode(reader.frame()))
        reader.done()
        if fold(anchors, lambda _: proof.take(32)) != root:
            raise ValueError("invalid page witness")
        proof.done()
    for idx in covered:
        client.fresh[N + idx] = 1
    for idx in local:
        if idx in pending:
            page, digest = pending[idx]
            client.store(idx, page)
            client.install(idx, digest)
        elif client.pages[idx] is not None:
            client.unlink(idx)
            client.newest(idx)
    for idx in covered:
        if client.pages[idx] is not None:
            client.install(idx, client.digest(N + idx))
    client.root = root
    if tuple(answers[k] for k in row.q) != row.truth or client.peak > r.LIMIT:
        raise ValueError("wrong output or cache limit")
    return {
        "request_B": request_b,
        "reply_B": reply_b,
        "client_ns": r.NOW() - begin - server_ns,
        "server_ns": server_ns,
        "fetches": fetches,
        "stale_fetches": changed_fetches,
        "page_payload_B": payload,
        "rounds": 1 + exchanges + bool(anchors),
    }
