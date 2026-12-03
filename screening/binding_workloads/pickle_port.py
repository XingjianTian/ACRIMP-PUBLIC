"""PICKLE §V position witnesses and one shared publisher, with lazy remote delivery."""

from screening.daily_binding import replay as r

from . import adaptive_directory as directory


def positions(scopes):
    """Paper P_v, the union of every individual leaf's sibling path."""
    nodes = {256 + s for s in scopes}
    siblings = set()
    while nodes and 1 not in nodes:
        siblings.update(n ^ 1 for n in nodes)
        nodes = {n // 2 for n in nodes}
    return siblings


class Publisher:
    def __init__(self):
        self.views = {}
        self.counts = {}
        self.labels = {}
        self.patch_B = 0
        self.issued_B = 0
        self.max_positions = 0

    def subscribe(self, who, scopes, state):
        """A changing query batch replaces this verifier's last position witness."""
        old_scopes, old = self.views.get(who, ((), set()))
        if scopes == old_scopes:
            return
        current = positions(scopes)
        for n in old - current:
            self.counts[n] -= 1
            if self.counts[n] == 0:
                del self.counts[n]
                del self.labels[n]
        for n in current - old:
            if n not in self.labels:
                self.labels[n] = directory.current(state, n)
                self.issued_B += 32
            self.counts[n] = self.counts.get(n, 0) + 1
        self.views[who] = scopes, current
        self.max_positions = max(self.max_positions, len(self.labels))

    def update(self, state, writes):
        """Call just after applying each atomic write group (including rollback)."""
        nodes = {256 + k[0] for k, _ in writes}
        while nodes and 1 not in nodes:
            for n in nodes:
                if n not in self.labels:
                    continue
                label = directory.current(state, n)
                if label != self.labels[n]:
                    self.labels[n] = label
                    self.patch_B += 32
            nodes = {n // 2 for n in nodes}


class Memo(directory.Memo):
    """A remote view. Its point evidence, framing and cache match the contender."""

    def __init__(self):
        super().__init__("compact-frontier")

    def encode(self, raw, point=False, dry=False):
        if point:
            return r.NodeMemo.encode(self, raw, point=True, dry=dry)
        if dry:
            raise ValueError("speculative directory encode")
        # Fused point evidence has already supplied the opened leaf at each scope.
        # Remote verifiers need only the canonical multiproof subset of P_v.
        scopes = self.scopes
        nodes = directory.frontier(scopes)
        labels = self.publisher.labels
        entries = [
            (n, labels[n]) for n in nodes[len(scopes) :] if self.tree[n] != labels[n]
        ]

        # Same compact frontier formats as directory.Memo; evaluate their true lengths.
        k = len(entries)
        direct = 1 + 34 * k
        leaves = all(n >= 256 for n, _ in entries) and k > 0
        best = 1 + 33 * k if leaves else direct
        mask_size = (len(nodes) + 7) // 8
        if 1 + mask_size + 32 * k < best:
            flags = bytearray(mask_size)
            changed = dict(entries)
            for i, n in enumerate(nodes):
                if n in changed:
                    flags[i // 8] |= 1 << (i % 8)
            packet = b"M" + flags + b"".join(label for _, label in entries)
        elif leaves:
            packet = b"A" + b"".join(bytes([n - 256]) + label for n, label in entries)
        else:
            packet = b"C" + b"".join(r.U16.pack(n) + label for n, label in entries)
        self.apply(packet)
        self.learn()
        return packet
