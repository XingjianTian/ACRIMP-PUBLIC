"""Lazy initialization baseline: piggyback recent changes, then fill any missing proof."""

from screening.daily_binding import replay as r

from . import adaptive_directory as directory


class Journal(directory.Memo):
    def __init__(self, name):
        _, depth, rule = name.split("-")
        super().__init__("compact-" + depth)
        self.rule = rule
        self.previous = None

    def apply(self, packet):
        if packet[:1] != b"J":
            return super().apply(packet)
        rd = r.Reader(packet)
        rd.take(1)
        n = rd.take(1)[0]
        super().apply(b"A" + rd.take(33 * n))
        super().apply(rd.take(len(packet) - rd.pos))

    def encode(self, raw, point=False, dry=False):
        if point:
            return super().encode(raw, point=True, dry=dry)
        now = self.state.top[0]
        previous, self.previous = self.previous, list(now)
        if previous is None:
            return super().encode(raw)
        changes = [
            i for i, v in enumerate(now) if v != previous[i] and self.tree[256 + i] != v
        ]
        exact = self.rule == "choose"
        if not changes or len(changes) > (255 if exact else int(self.rule)):
            return super().encode(raw)
        if exact:
            original, sealed = self.tree, self.sealed
            self.tree = original.copy()
            plain = super().encode(raw)
            direct_tree, direct_sealed = self.tree, self.sealed
            if 3 + len(changes) * 33 > len(plain):
                return plain
            self.tree, self.sealed = original, sealed
        updates = b"".join(bytes([i]) + now[i] for i in changes)
        super().apply(b"A" + updates)
        tail = super().encode(raw)
        candidate = b"J" + bytes([len(changes)]) + updates + tail
        if exact and len(plain) < len(candidate):
            self.tree, self.sealed = direct_tree, direct_sealed
            return plain
        return candidate
