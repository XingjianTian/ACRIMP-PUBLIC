"""Shared authenticated actions with alternative online admission rules.

Parameters are fixed before evaluation. Rent thresholds are percentages of a
16 KiB initial page estimate. Both threshold controls have the same repair,
point-cache, wire and verification capabilities as rent admission.
"""

import sys

from screening.daily_binding import replay

NEVER = replay.INFINITY
TUNINGS = {
    "rent": (25, 50, 100, NEVER),
    "q_threshold": (2, 8, 32, NEVER),
    "freq_threshold": (2, 8, 32, NEVER),
    "points": (NEVER,),
    "incremental": (1,),
    "refetch": (1,),
}


class WorkloadClient(replay.Client):
    def result_slot(self, key):
        # Bounded-cost exact-key lookup even after a large working set fills
        # all slots. After four probes replace the home slot on insertion.
        start = replay.key_slot(key)
        for offset in range(4):
            slot = (start + offset) & 1023
            pos = slot * self.result_stride
            if not self.result_valid[slot] or self.results[pos:pos + replay.auth.KEY_BYTES] == key:
                return slot
        return start

    def has_key(self, key):
        slot = self.result_slot(key)
        pos = slot * self.result_stride
        return self.result_valid[slot] and self.results[pos:pos + replay.auth.KEY_BYTES] == key

    def mode(self, prefix, keys):
        previous = self.touch[prefix]
        self.touch[prefix] = self.t
        if self.pages[prefix] is not None:
            return b"C"
        if self.param == NEVER:
            return b"P"

        if self.kind == "rent":
            # Point leaves with cached values may still be stale. Count only
            # absent cache entries as rent, a conservative pre-answer forecast.
            missing = sum(not self.has_key(key) for key in keys)
            decay = 0.5 ** ((self.t - previous) / 32)
            self.reuse[prefix] = (
                decay * self.reuse[prefix] + missing * self.avg_point[prefix]
            )
            admit = self.reuse[prefix] >= 16384 * self.param / 100
        elif self.kind == "q_threshold":
            admit = len(keys) >= self.param
        elif self.kind == "freq_threshold":
            self.seen[prefix] += 1
            admit = self.seen[prefix] >= self.param
        else:
            # Always admit for conventional incremental and page-refetch LRU.
            admit = True
        return b"F" if admit else b"P"

    def store(self, prefix, page, root, hint=None):
        # A multiproof can use existing pages later in the same request.
        # Do not evict them while another verified page is being admitted.
        added = sum(
            (sys.getsizeof(new) if new is not None else 0)
            - (sys.getsizeof(old) if old is not None else 0)
            for old, new in ((self.pages[prefix], page),
                             (self.roots[prefix], root),
                             (self.hints[prefix], hint))
        )
        if self.size + added > replay.LIMIT:
            victims = sorted(
                (i for i, stored in enumerate(self.pages)
                 if stored is not None and i != prefix and self.touch[i] != self.t),
                key=self.touch.__getitem__,
            )
            for victim in victims:
                self.evict(victim)
                if self.size + added <= replay.LIMIT:
                    break
            if self.size + added > replay.LIMIT:
                # The verified reply can still answer the query without being
                # retained. In particular, preserve an in-use old patch base.
                return
        super().store(prefix, page, root, hint)
        self.reuse[prefix] = 0

    def hint_edits(self, kind, keys, answers):
        # These constructed requests ask for FIDs, independent of real writes.
        # Do not treat the corresponding registry transaction as a free hint.
        return


def make_client(family, param):
    if family not in TUNINGS or param not in TUNINGS[family]:
        raise ValueError(f"unsupported workload policy {family!r}, parameter {param!r}")
    return WorkloadClient(family, param)
