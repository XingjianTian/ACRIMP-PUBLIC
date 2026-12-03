"""Miller et al. §5.2 shallow-projection streams for this fixed directory's point lookup."""
from collections import OrderedDict
import sys

from screening.daily_binding import auth, replay as r

from . import adaptive_directory as directory


class ProjectionMemo(directory.Memo):
    def __init__(self, mode):
        super().__init__("compact-frontier")
        self.reuse = mode in ("miller-reuse", "miller-both", "miller-both-side")
        self.defer = mode in ("miller-suspend", "miller-both", "miller-both-side")
        self.side = mode == "miller-both-side"
        self.cache = OrderedDict()
        self.root_received = None
        self.capture = False

    def cache_bytes(self):
        return sys.getsizeof(self.cache) + sum(
            sys.getsizeof(key) + sys.getsizeof(pair) + sum(map(sys.getsizeof, pair))
            for key, pair in self.cache.items()
        )

    def remember_projection(self, expected, children):
        if self.reuse:
            self.cache[expected] = children
            self.cache.move_to_end(expected)
            # At most eight opens per query. This bound leaves room for the common point cache.
            if len(self.cache) > 512:
                self.cache.popitem(last=False)

    def walk(self):
        if len(self.scopes) != 1:
            raise ValueError("X1 expects one shard per request")
        leaf = 256 + self.scopes[0]
        return [(leaf >> shift, leaf >> (shift - 1)) for shift in range(8, 0, -1)]

    def encode(self, raw, point=False, dry=False):
        if point:
            return r.NodeMemo.encode(self, raw, point=True, dry=dry)
        state = self.state
        steps = self.walk()
        visited = []
        chunks = []
        carried = []
        explicit = 0
        side_mask = 0
        known = state.root
        for level, (node, child) in enumerate(steps):
            pair = (directory.current(state, node * 2), directory.current(state, node * 2 + 1))
            key = directory.current(state, node)
            if self.reuse and known in self.cache:
                if self.cache[known] != pair:
                    raise ValueError("sender mirror disagreement")
                known = pair[child & 1]
            else:
                sibling = child ^ 1
                if self.side and self.tree[sibling] == pair[sibling & 1]:
                    side_mask |= 1 << level
                else:
                    chunks.append(pair[sibling & 1])
                    carried.append(sibling)
                child_key = pair[child & 1]
                # A transmitted child digest permits immediate content-keyed lookup at the next level.
                supply_child = child < 256 and (
                    not self.defer or (self.reuse and child_key in self.cache)
                )
                known = child_key if supply_child else None
                if supply_child:
                    explicit |= 1 << level
                    chunks.append(child_key)
                    carried.append(child)
            visited.append((node, key, pair))
        if self.defer:
            head = b"B" + bytes([explicit]) if explicit else b"S"
        else:
            head = b"R"
        if side_mask:
            head = (b"X" + bytes([explicit, side_mask])) if explicit else (b"L" + bytes([side_mask]))
        for node, key, pair in reversed(visited):
            self.remember_projection(key, pair)
            if self.side:
                self.tree[node] = key
                self.tree[node * 2:node * 2 + 2] = pair
        if self.capture:
            self.carried = carried
        return head + b"".join(chunks)

    def decode(self, wire):
        if not self.top_pending:
            return r.NodeMemo.decode(self, wire)
        self.top_pending = False
        rd = r.Reader(wire)
        kind = rd.take(1)
        kinds = (b"S", b"B", b"L", b"X") if self.side else ((b"S", b"B") if self.defer else (b"R",))
        if kind not in kinds:
            raise ValueError("invalid projection mode")
        mask = rd.take(1)[0] if kind in (b"B", b"X") else 0
        side_mask = rd.take(1)[0] if kind in (b"L", b"X") else 0
        if mask and not self.reuse:
            raise ValueError("unexpected child reference")
        steps = self.walk()
        current = self.root_received
        opened = []
        for level, (node, child) in enumerate(steps):
            hit = self.cache.get(current) if self.reuse else None
            if hit is not None:
                if (mask | side_mask) & (1 << level):
                    raise ValueError("unexpected child tag")
                sibling, child_key = hit[(child ^ 1) & 1], hit[child & 1]
            else:
                sibling = self.tree[child ^ 1] if side_mask & (1 << level) else rd.take(32)
                if sibling is None:
                    raise ValueError("unknown side reference")
                explicit = (not self.defer and child < 256) or mask & (1 << level)
                if explicit and child >= 256:
                    raise ValueError("unexpected leaf reference")
                child_key = rd.take(32) if explicit else None
            opened.append((node, child, sibling, current))
            current = child_key
        rd.done()
        # The point witness supplies the leaf once in every arm.
        derived = self.tree[steps[-1][1]]
        if current is not None and current != derived:
            raise ValueError("wrong opened leaf")
        validated = []
        for node, child, sibling, expected in reversed(opened):
            pair = (sibling, derived) if child & 1 else (derived, sibling)
            derived = auth._node(*pair)
            if expected is not None and derived != expected:
                raise ValueError("projection digest mismatch")
            validated.append((node, derived, pair))
        if derived != self.root_received:
            raise ValueError("unbound directory root")
        for node, key, pair in validated:
            self.remember_projection(key, pair)
            if self.side:
                self.tree[node] = key
                self.tree[node * 2:node * 2 + 2] = pair
        leaf = self.tree[steps[-1][1]]
        return leaf + b"".join(entry[2] for entry in reversed(opened))
