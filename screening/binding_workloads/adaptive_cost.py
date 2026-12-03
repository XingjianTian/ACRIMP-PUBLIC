"""Per-shard page admission based on recent verified point costs and observed page sizes."""

from . import policies


class Cost(policies.WorkloadClient):
    def __init__(self, mode):
        super().__init__(mode, 0)
        self.page_price = 16384.0

    def store(self, prefix, page, root, hint=None):
        super().store(prefix, page, root, hint)
        self.page_price += (len(page) - self.page_price) / 8

    def mode(self, prefix, keys):
        self.touch[prefix] = self.t
        if self.pages[prefix] is not None:
            return b"C"
        missing = sum(not self.has_key(k) for k in keys)
        if self.kind.startswith("missing-"):
            admit = missing >= int(self.kind.split("-")[1])
        else:
            count = len(keys) if self.kind == "cost-all" else missing
            unit = 440 if self.kind == "cost-fixed-point" else self.avg_point[prefix]
            price = 16384 if self.kind == "cost-fixed-page" else self.page_price
            admit = count * (19 + unit) >= price
        return b"F" if admit else b"P"


MODES = (
    "cost",
    "cost-all",
    "cost-fixed-point",
    "cost-fixed-page",
    *(f"missing-{i}" for i in range(1, 65)),
)
