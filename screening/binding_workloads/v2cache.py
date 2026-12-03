"""Page-only adaptation of V²FS §V-A Algorithm 5 to the 256-leaf binding index."""

import hmac
import sys
from array import array

from screening.daily_binding import auth
from screening.daily_binding import replay as r


def server_digest(state, node):
    depth = node.bit_length() - 1
    return state.top[8 - depth][node - (1 << depth)]


def fold(anchors, sibling, *, generate=False):
    """Merge the proof of an antichain of heap nodes, bottom up and left to right."""
    nodes = dict(anchors)
    if not nodes:
        raise ValueError("no anchors")
    for depth in range(8, 0, -1):
        for node in sorted(k for k in nodes if k.bit_length() == depth + 1):
            if node not in nodes:
                continue
            value = nodes.pop(node)
            other = nodes.pop(node ^ 1, None)
            if other is None:
                other = sibling(node ^ 1)
            parent = node // 2
            if parent in nodes:
                raise ValueError("overlapping anchors")
            if generate:
                nodes[parent] = b""  # Only sibling coordinates matter to the prover.
            else:
                nodes[parent] = (
                    auth._node(other, value) if node % 2 else auth._node(value, other)
                )
    return nodes[1]


def page_root(prefix, page):
    rows = auth.decode_page(page)
    if any(key[0] != prefix for key in rows):
        raise ValueError("wrong shard")
    tree = auth._levels([auth._leaf(key, fid) for key, fid in rows.items()])
    return auth._commit(prefix, len(rows), tree[-1][0])


class PageCache:
    def __init__(self):
        self.pages = [None] * 256
        self.touch = array("Q", [0]) * 256
        self.hashes = bytearray(512 * 32)
        self.valid = bytearray(512)
        self.fresh = bytearray(512)
        self.root = None
        self.tick = 0
        self.memo = r.NodeMemo(True)
        self.size = (
            self.memo.cost()
            + 8192
            + sum(
                map(
                    sys.getsizeof,
                    (self.pages, self.touch, self.hashes, self.valid, self.fresh),
                )
            )
        )
        self.peak = self.size

    def digest(self, node):
        return bytes(self.hashes[node * 32 : (node + 1) * 32])

    def forget_path(self, node):
        while node:
            self.valid[node] = self.fresh[node] = 0
            node //= 2

    def mark(self, node, digest):
        self.valid[node] = self.fresh[node] = 1
        self.hashes[node * 32 : (node + 1) * 32] = digest

    def store(self, prefix, page):
        if self.pages[prefix] is not None:
            self.size -= sys.getsizeof(self.pages[prefix])
            self.pages[prefix] = None
        self.forget_path(256 + prefix)
        cost = sys.getsizeof(page)
        while self.size + cost > r.LIMIT:
            candidates = [s for s, raw in enumerate(self.pages) if raw is not None]
            if not candidates:
                return False
            s = min(candidates, key=self.touch.__getitem__)
            self.size -= sys.getsizeof(self.pages[s])
            self.pages[s] = None
            self.forget_path(256 + s)
        self.pages[prefix] = page
        self.size += cost
        self.peak = max(self.peak, self.size)
        return True

    def path(self, prefix):
        node = prefix + 256
        path = []
        while node and self.valid[node]:
            path.append(node)
            node //= 2
        return path[::-1]

    def install(self, prefix, digest):
        node = prefix + 256
        self.mark(node, digest)
        while node > 1 and self.fresh[node ^ 1]:
            left = node & ~1
            node //= 2
            self.mark(node, auth._node(self.digest(left), self.digest(left + 1)))


def run(row, client, server, state, history=None):
    begin = r.NOW()
    groups = r.group(row.q)
    token = row.version()
    request_b = len(token)
    t = r.NOW()
    signed = token + state.root
    header = signed + hmac.digest(r.KEY, r.DOMAIN + signed, "sha256")
    server_ns = r.NOW() - t
    if header[: r.POS.size] != token or not hmac.compare_digest(
        header[-32:], hmac.digest(r.KEY, r.DOMAIN + header[:-32], "sha256")
    ):
        raise ValueError("bad checkpoint")
    root = header[r.POS.size : -32]
    if root != client.root:
        client.fresh[:] = bytes(512)
    reply_b = len(header)
    server_anchors, client_anchors, pending, answers = {}, {}, {}, {}
    covered = set()
    fresh_skips = fetch_b = fetches = stale = exchanges = subtree_matches = 0
    for prefix, keys in groups.items():
        leaf = prefix + 256
        path = client.path(prefix)
        if prefix in covered or any(client.fresh[node] for node in path):
            fresh_skips += 1
            answers.update(auth.lookup_page(client.pages[prefix], keys))
            continue
        req = bytes([prefix, len(path)]) + b"".join(
            client.digest(node) for node in path
        )
        request_b += len(req)
        exchanges += 1
        t = r.NOW()
        stream = r.Reader(req)
        s, count = stream.take(2)
        if count > 9:
            raise ValueError("oversized path")
        target = 256 + s
        match = 0
        for level in reversed(range(count)):
            node = target >> level
            d = stream.take(32)
            if not match and d == server_digest(state, node):
                match = node
        stream.done()
        if match:
            # The path and page ID identify the matched digest; do not retransmit it.
            response = bytes([target.bit_length() - match.bit_length()])
            anchor = match
        else:
            response = b"\xff" + r.framed(state.page(s))
            anchor = target
        server_anchors[anchor] = server_digest(state, anchor)
        server_ns += r.NOW() - t
        reply_b += len(response)
        wire = r.Reader(response)
        code = wire.take(1)[0]
        if code == 255:
            raw = wire.frame()
            digest = page_root(prefix, raw)
            client_anchors[leaf] = digest
            pending[prefix] = (raw, digest)
            fetch_b += len(raw)
            fetches += 1
            stale += int(bool(path))
        else:
            anchor = leaf >> code
            if anchor not in path:
                raise ValueError("unoffered subtree")
            client_anchors[anchor] = client.digest(anchor)
            height = 8 - (anchor.bit_length() - 1)
            start = (anchor << height) - 256
            covered.update(range(start, start + (1 << height)))
            subtree_matches += int(code > 0)
            raw = client.pages[prefix]
        wire.done()
        answers.update(auth.lookup_page(raw, keys))
    # Two bytes distinguish finalization from every (page id, path length) request.
    finalize = b"\x00\xff"
    request_b += len(finalize)
    if client_anchors:
        t = r.NOW()
        siblings = []

        def send_sibling(node):
            digest = server_digest(state, node)
            siblings.append(digest)
            return digest

        fold(server_anchors, send_sibling, generate=True)
        packet = r.framed(server.encode(b"".join(siblings)))
        server_ns += r.NOW() - t
        reply_b += len(packet)
        wire = r.Reader(packet)
        proof = r.Reader(client.memo.decode(wire.frame()))
        wire.done()
        if fold(client_anchors, lambda _: proof.take(32)) != root:
            raise ValueError("invalid subtree proof")
        proof.done()
    # Answer only after all subtree and page obligations authenticate. Previously fresh
    # leaves at this same root were verified in an earlier completed exchange.
    for prefix in covered:
        client.fresh[256 + prefix] = 1
    for prefix in groups:
        client.tick += 1
        client.touch[prefix] = client.tick
    for prefix, (page, digest) in pending.items():
        if client.store(prefix, page):
            client.install(prefix, digest)
    for prefix in covered:
        if client.pages[prefix] is not None:
            client.install(prefix, client.digest(256 + prefix))
    client.root = root
    if tuple(answers[k] for k in row.q) != row.truth or client.peak > r.LIMIT:
        raise ValueError("wrong answer or client budget")
    return {
        "request_B": request_b,
        "reply_B": reply_b,
        "server_ns": server_ns,
        "client_ns": r.NOW() - begin - server_ns,
        "full_payload_B": fetch_b,
        "fetches": fetches,
        "stale_pages": stale,
        "fresh_skips": fresh_skips,
        "subtree_matches": subtree_matches,
        "access_exchanges": exchanges,
        "peak_cache_B": client.peak,
    }
