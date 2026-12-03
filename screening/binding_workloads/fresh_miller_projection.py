"""Extend the frozen reinforced Miller port to the union of paths requested at one position."""
from screening.daily_binding import auth, replay as r
from . import adaptive_directory as directory
from .miller_projection import ProjectionMemo


def opened_nodes(scopes):
    nodes = {256 + prefix for prefix in scopes}
    for leaf in tuple(nodes):
        node = leaf // 2
        while node and node not in nodes:
            nodes.add(node)
            node //= 2
    return nodes, sorted(node for node in nodes if node < 256)


class BatchProjection(ProjectionMemo):
    def __init__(self):
        super().__init__("miller-both-side")

    def install_pairs(self, entries):
        for node, key, pair in reversed(entries):
            self.remember_projection(key, pair)
            self.tree[node] = key
            self.tree[node * 2:node * 2 + 2] = pair

    def encode(self, raw, point=False, dry=False):
        if point or len(self.scopes) == 1:
            return super().encode(raw, point=point, dry=dry)
        if dry:
            raise ValueError("unexpected prospective directory encode")
        opened, tree = opened_nodes(self.scopes)
        known = {1: self.state.root}
        flags = bytearray((2 * len(tree) + 7) // 8)
        chunks, visited = [], []
        for index, node in enumerate(tree):
            pair = tuple(directory.current(self.state, 2 * node + j) for j in (0, 1))
            key = directory.current(self.state, node)
            visited.append((node, key, pair))
            if known.get(node) in self.cache:
                assert self.cache[known[node]] == pair
                known[node * 2], known[node * 2 + 1] = pair
                continue
            for j, digest in enumerate(pair):
                child = 2 * node + j
                if child in opened:
                    tag = child < 256 and digest in self.cache
                    if tag:
                        chunks.append(digest)
                        known[child] = digest
                else:
                    tag = self.tree[child] == digest
                    if not tag:
                        chunks.append(digest)
                if tag:
                    bit = 2 * index + j
                    flags[bit // 8] |= 1 << (bit % 8)
        self.install_pairs(visited)
        return (b"p" + flags if any(flags) else b"P") + b"".join(chunks)

    def decode(self, wire):
        if not self.top_pending or len(self.scopes) == 1:
            return super().decode(wire)
        self.top_pending = False
        opened, tree = opened_nodes(self.scopes)
        rd = r.Reader(wire)
        kind = rd.take(1)
        if kind not in (b"p", b"P"):
            raise ValueError("invalid joint projection")
        count = 2 * len(tree)
        flags = rd.take((count + 7) // 8) if kind == b"p" else bytes((count + 7) // 8)
        if count % 8 and flags[-1] >> (count % 8):
            raise ValueError("invalid joint bitmap")
        known = {1: self.root_received}
        for index, node in enumerate(tree):
            hit = self.cache.get(known.get(node))
            for j in (0, 1):
                child = 2 * node + j
                bit = 2 * index + j
                tag = (flags[bit // 8] >> (bit % 8)) & 1
                if hit is not None:
                    if tag:
                        raise ValueError("unexpected cached projection tag")
                    known[child] = hit[j]
                elif child not in opened:
                    known[child] = self.tree[child] if tag else rd.take(32)
                    if known[child] is None:
                        raise ValueError("unavailable sibling reference")
                elif tag:
                    if child >= 256:
                        raise ValueError("unexpected opened leaf tag")
                    known[child] = rd.take(32)
        rd.done()
        for s in self.scopes:
            leaf = 256 + s
            value = self.tree[leaf]
            if value is None or (leaf in known and known[leaf] != value):
                raise ValueError("point leaf mismatch")
            known[leaf] = value
        visited = []
        for node in reversed(tree):
            pair = (known[node * 2], known[node * 2 + 1])
            key = auth._node(*pair)
            if node in known and known[node] != key:
                raise ValueError("batch projection digest mismatch")
            known[node] = key
            visited.append((node, key, pair))
        self.install_pairs(list(reversed(visited)))
        return b"".join(known[n] for n in directory.frontier(self.scopes))
