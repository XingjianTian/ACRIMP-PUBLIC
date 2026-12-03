"""Send corrections to a client's cached authenticated directory, with per-node depth selection."""

import sys

from screening.daily_binding import auth
from screening.daily_binding import replay as r


def frontier(scopes):
    layer = [256 + s for s in scopes]
    result = layer.copy()
    while layer and layer[0] > 1:
        here = set(layer)
        result.extend(i ^ 1 for i in layer if i ^ 1 not in here)
        layer = sorted({i >> 1 for i in layer})
    return result


def current(state, node):
    d = node.bit_length() - 1
    return state.top[8 - d][node - (1 << d)]


class Memo(r.NodeMemo):
    def __init__(self, mode):
        super().__init__(True)
        self.compact = mode.startswith("compact-")
        self.mode = mode.removeprefix("compact-")
        self.tree = [None] * 512
        self.credit = 0
        self.offers = 0
        self.prior_leaves = None
        self.sealed = False
        self.scopes = ()
        self.free_prefixes = ()
        self.top_pending = True

    def cost(self):
        return (
            super().cost() + sys.getsizeof(self.tree) + 511 * sys.getsizeof(bytes(32))
        )

    def begin(self, keys):
        self.scopes = tuple(sorted({key[0] for key in keys}))
        self.top_pending = True

    def apply(self, packet):
        rd = r.Reader(packet)
        flag = rd.take(1)
        if flag == b"F":
            self.tree[256:] = [rd.take(32) for _ in range(256)]
            for i in range(255, 0, -1):
                self.tree[i] = auth._node(self.tree[2 * i], self.tree[2 * i + 1])
            self.sealed = True
        elif flag == b"M":
            nodes = frontier(self.scopes)
            bitmap = rd.take((len(nodes) + 7) // 8)
            if len(nodes) % 8 and bitmap[-1] >> (len(nodes) % 8):
                raise ValueError("invalid frontier bitmap")
            corrections = [
                r.U16.pack(n) + rd.take(32)
                for i, n in enumerate(nodes)
                if bitmap[i // 8] & (1 << (i % 8))
            ]
            rd.done()
            self.apply(b"C" + b"".join(corrections))
            return
        elif flag in (b"C", b"L", b"A"):
            dirty = set()
            unit = 2 if flag == b"C" else 1
            while rd.pos < len(packet):
                index = int.from_bytes(rd.take(unit), "big")
                node = 256 + index if unit == 1 else index
                if not 1 <= node < 512 or node in dirty:
                    raise ValueError("invalid directory correction")
                self.tree[node] = rd.take(32)
                dirty.add(node)
            if flag == b"L" and not self.sealed:
                if any(v is None for v in self.tree[256:]):
                    raise ValueError("incomplete directory")
                parents = range(255, 0, -1)
            else:
                ancestors = set()
                for changed in dirty:
                    i = changed // 2
                    while i and i not in ancestors:
                        ancestors.add(i)
                        i //= 2
                parents = sorted(ancestors - dirty, reverse=True)
            for i in parents:
                if self.tree[2 * i] is not None and self.tree[2 * i + 1] is not None:
                    self.tree[i] = auth._node(self.tree[2 * i], self.tree[2 * i + 1])
            if dirty or flag == b"L":
                self.sealed = flag == b"L"
        else:
            raise ValueError("bad directory mode")
        rd.done()

    def repair_node(self, state, node):
        original = node
        limit = int(self.mode[5:]) if self.mode.startswith("depth") else 8
        while node < 256 and limit:
            limit -= 1
            left = 2 * node
            right = left + 1
            lmatch = self.tree[left] == current(state, left)
            rmatch = self.tree[right] == current(state, right)
            if lmatch == rmatch:
                break
            node = right if lmatch else left
        return original if self.mode == "leaf" and node < 256 else node

    def encode(self, raw, point=False, dry=False):
        if point:
            return super().encode(raw, point=True, dry=dry)
        if dry:
            raise ValueError("speculative directory encode")
        state = self.state
        nodes = frontier(self.scopes)
        corrections = [n for n in nodes if self.tree[n] != current(state, n)]
        dirty_frontier = corrections
        if self.mode in ("deep", "deep-min", "buy", "leaf") or self.mode.startswith(
            "depth"
        ):
            corrections = [self.repair_node(state, n) for n in corrections]
        form = b"C"
        direct_cost = 1 + 34 * len(corrections)
        if self.compact:
            leaf_cost = 1 + 33 * len(corrections)
            mask_cost = 1 + (len(nodes) + 7) // 8 + 32 * len(corrections)
            if all(n >= 256 for n in corrections) and leaf_cost < direct_cost:
                form, direct_cost = b"A", leaf_cost
            if corrections == dirty_frontier and mask_cost < direct_cost:
                form, direct_cost = b"M", mask_cost
        self.offers += 1
        after = int(self.mode.split("-")[1]) if self.mode.startswith("after-") else 0
        send_whole = self.mode == "whole" or bool(after and self.offers >= after)
        if after or self.mode in ("whole", "min", "deep-min", "buy", "buy-frontier"):
            leaves = state.top[0]
            changed = [i for i, v in enumerate(leaves) if self.tree[256 + i] != v]
            full_cost = min(1 + 8192, 1 + 33 * len(changed))
            send_whole = send_whole or full_cost <= direct_cost
            if self.mode in ("buy", "buy-frontier"):
                if self.prior_leaves is not None:
                    delta_count = sum(
                        v != self.prior_leaves[i]
                        for i, v in enumerate(leaves)
                        if i not in self.free_prefixes
                    )
                    self.credit += max(0, direct_cost - 1 - 33 * delta_count)
                self.prior_leaves = list(leaves)
                send_whole = send_whole or self.credit >= full_cost - direct_cost
                if send_whole:
                    self.credit = 0
        if send_whole:
            if full_cost == 1 + 8192:
                packet = b"F" + b"".join(leaves)
            else:
                # This form also certifies the whole directory once every leaf is known.
                packet = b"L" + b"".join(bytes([i]) + leaves[i] for i in changed)
        elif form == b"A":
            packet = form + b"".join(
                bytes([n - 256]) + current(state, n) for n in corrections
            )
        elif form == b"M":
            flags = bytearray((len(nodes) + 7) // 8)
            for i, n in enumerate(nodes):
                if n in corrections:
                    flags[i // 8] |= 1 << (i % 8)
            packet = form + flags + b"".join(current(state, n) for n in corrections)
        else:
            packet = b"C" + b"".join(
                r.U16.pack(n) + current(state, n) for n in corrections
            )
        self.apply(packet)
        # Sender-side old cache may hold an internal digest newer than its children.
        # Use the canonical verified frontier to populate all opened ancestors.
        self.learn()
        return packet

    def learn(self):
        layer = [256 + s for s in self.scopes]
        while layer and layer[0] > 1:
            layer = sorted({i >> 1 for i in layer})
            for i in layer:
                self.tree[i] = auth._node(self.tree[2 * i], self.tree[2 * i + 1])

    def decode(self, wire):
        if not self.top_pending:
            return super().decode(wire)
        self.top_pending = False
        self.apply(wire)
        nodes = frontier(self.scopes)
        try:
            raw = b"".join(self.tree[n] for n in nodes)
        except TypeError as exc:
            raise ValueError("incomplete authenticated frontier") from exc
        self.learn()
        return raw
