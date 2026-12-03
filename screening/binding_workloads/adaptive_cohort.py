"""Use recent co-queries as extra evidence only for a cohort the client can retain."""

import sys

from screening.daily_binding import replay as r

from . import adaptive_cost as cost
from . import omit

MODES = ("cohort4", "cohort-count", "cohort-unbounded", "cohort-hit")


class Cohort(cost.Cost):
    def __init__(self, mode):
        super().__init__(mode)
        self.recent = [0] * 32
        self.bonus = 0
        self.winners = 0
        self.size += sys.getsizeof(self.recent) + 34 * sys.getsizeof((1 << 256) - 1)
        self.base_size = self.size
        self.peak = self.size

    def inspect(self, groups):
        footprint = sum(1 << s for s in groups)
        matches = self.recent.count(footprint) if len(groups) > 1 else 0
        self.recent[self.t % len(self.recent)] = footprint
        self.bonus = matches if self.kind == "cohort-count" else (4 if matches else 0)
        self.winners = footprint
        slots = int((r.LIMIT - self.base_size) / (self.page_price + 128))
        if self.bonus and len(groups) > slots and self.kind != "cohort-unbounded":
            protected = sum(self.pages[s] is not None for s in groups)
            ranking = sorted(
                (s for s in groups if self.pages[s] is None),
                key=lambda s: -self.rent(s, groups[s]),
            )
            self.winners = sum(1 << s for s in ranking[: max(0, slots - protected)])

    def rent(self, s, keys):
        return (19 + self.avg_point[s]) * sum(not self.has_key(k) for k in keys)

    def mode(self, s, keys):
        self.touch[s] = self.t
        if self.pages[s] is not None:
            return b"C"
        rent = self.rent(s, keys)
        bonus = self.bonus if self.winners & (1 << s) else 0
        if self.kind == "cohort-hit" and bonus and rent:
            return b"F"
        return b"F" if (1 + bonus) * rent >= self.page_price else b"P"


def execute(row, client, memo, state, history):
    t = r.NOW()
    client.inspect(r.group(row.q))
    planning = r.NOW() - t
    result = omit.execute(row, client, memo, state, history)
    result["client_ns"] += planning
    return result
