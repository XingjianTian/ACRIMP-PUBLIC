"""Controlled requests on actual post-migration state. Only the query stream is designed.

A random positive draw uses the immutable initial key population; a random missing
draw excludes only initial keys, never future updates. Returned truth uses the
actual pre-update mapping. Local queries share an 8-prefix working set; global
draws choose uniformly among all 256 prefixes for each address. Requested reuse
refers to addresses in the previous batch *for the same prefix*, including past
misses; an independent fresh draw can also coincidentally repeat a prior address.
"""
import random
from collections import Counter

from screening.daily_binding.replay import Row

PHASE_NAMES = ("sparse", "dense", "mixed4", "mixed16", "mixed64", "alternating")
MATRIX = {
    f"q{size}-s{spread}-r{reuse}": (size, spread, reuse / 100)
    for size in (1, 8, 32, 128)
    for spread in (1, 8, "global")
    for reuse in (0, 75)
}
MATRIX_NAMES = tuple(MATRIX)
NAMES = PHASE_NAMES + MATRIX_NAMES
MIXED_MODES = ("sparse", "dense", "wide", "rotated")


def phase_name(name, seed, query_index):
    """Diagnostics label, withheld from online policies. Index counts actual requests."""
    if name in MATRIX or name in ("sparse", "dense"):
        return name
    if name == "alternating":
        return ("sparse", "dense")[(query_index + seed // 7) % 2]
    if name not in PHASE_NAMES:
        raise ValueError(f"unknown workload {name!r}")
    duration = int(name.removeprefix("mixed"))
    start = random.Random(f"phase:{seed}").randrange(len(MIXED_MODES))
    return MIXED_MODES[(start + query_index // duration) % len(MIXED_MODES)]


class AddressSampler:
    def __init__(self, initial, seed):
        self.rng = random.Random(seed)
        self.initial = initial
        self.pools = [[] for _ in range(256)]
        # Stable input order across serialization and Python hash salts.
        for address in sorted(initial):
            self.pools[address[0]].append(address)
        self.hot = self.rng.sample(range(256), 16)
        self.previous = {}
        self.n_by_origin = Counter()

    def prefix_counts(self, size, spread, rotated, index):
        if spread == "global":
            return Counter(self.rng.randrange(256) for _ in range(size))
        offset = 8 if rotated else 0
        # Across queries each of the eight positions has the same opportunity.
        return Counter(self.hot[offset + (index + (j % spread)) % 8] for j in range(size))

    def draw(self, origin):
        index = self.n_by_origin[origin]
        self.n_by_origin[origin] += 1
        if origin in MATRIX:
            size, spread, reuse = MATRIX[origin]
        else:
            size = 1 if origin == "sparse" else 32
            spread = "global" if origin in ("sparse", "wide") else 1
            reuse = 0.0
        keys = []
        for p, count in self.prefix_counts(size, spread, origin == "rotated", index).items():
            previous = self.previous.get(p, ())
            # Bernoulli thinning also works for singleton requests (unlike floor(0.75)).
            wanted = sum(self.rng.random() < reuse for _ in range(count))
            chosen = self.rng.sample(previous, min(wanted, len(previous)))
            used = set(chosen)
            pool = self.pools[p]
            for _ in range(count - len(chosen)):
                if self.rng.random() < 0.8:
                    if len(pool) < count:
                        raise ValueError("workload needs a larger source prefix for positive draws")
                    key = self.rng.choice(pool)
                    while key in used:
                        key = self.rng.choice(pool)
                else:
                    key = bytes([p]) + self.rng.randbytes(19)
                    while key in used or key in self.initial:
                        key = bytes([p]) + self.rng.randbytes(19)
                chosen.append(key)
                used.add(key)
            self.previous[p] = tuple(chosen)
            keys.extend(chosen)
        self.rng.shuffle(keys)
        return tuple(keys)


def make_schedule(initial, rows, name="mixed16", seed=41, cadence=1):
    """Keep every write at its original coordinate. Query just before every kth update.

    Cadence 1 includes the first update; cadence 8 includes the eighth, sixteenth,
    etc. The synthetic client is a lookup client; it never learns writes from
    method names. Empty q rows advance the server only.
    """
    if name not in NAMES or cadence not in (1, 8):
        raise ValueError("unknown workload or cadence")
    sampler = AddressSampler(initial, seed)
    state = initial.copy()
    result = []
    n_queries = 0
    for update_number, row in enumerate((r for r in rows if r.writes), 1):
        query = ()
        if update_number % cadence == 0:
            query = sampler.draw(phase_name(name, seed, n_queries))
            n_queries += 1
        truth = tuple(state.get(key, 0) for key in query)
        result.append(Row(row.b, row.txi, row.i, row.tx, "lookup", query, row.writes, truth))
        for key, value in row.writes:
            if value:
                state[key] = value
            else:
                del state[key]
    return result


def _multiple_queries(initial, coordinates, name, seed):
    if name not in NAMES:
        raise ValueError(f"unknown workload {name!r}")
    sampler = AddressSampler(initial, seed)
    state = initial.copy()
    result = []
    for row, count in coordinates:
        for slot in range(count):
            keys = sampler.draw(phase_name(name, seed, len(result)))
            truth = tuple(state.get(k, 0) for k in keys)
            # Each read before the same write observes exactly the same authenticated snapshot.
            writes = row.writes if slot == count - 1 else ()
            result.append(Row(row.b, row.txi, row.i, row.tx, "lookup", keys, writes, truth))
        for key, value in row.writes:
            if value:
                state[key] = value
            else:
                del state[key]
    return result


def make_read_rich_schedule(initial, rows, name="mixed16", seed=41, queries_per_write=8):
    """Issue k generated requests at each actual write's pre-state, then apply that write.

    Repeated execution coordinates denote the same authenticated snapshot; consecutive
    request positions in the returned list give their artificial issue order.
    """
    if type(queries_per_write) is not int or queries_per_write < 1:
        raise ValueError("queries_per_write must be a positive integer")
    return _multiple_queries(initial, ((r, queries_per_write) for r in rows if r.writes), name, seed)


def make_matched_schedule(initial, rows, name="mixed16", seed=41):
    """Exactly one generated lookup at each original observed read-call coordinate.

    Preserves all original read timestamps, update positions and write values. Keys,
    arities, repetition and locality remain generated rather than observed.
    """
    return _multiple_queries(initial, ((r, 1) for r in rows), name, seed)
