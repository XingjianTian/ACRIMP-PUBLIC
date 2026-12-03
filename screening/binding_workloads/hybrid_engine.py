"""Online outer choice between authenticated full synchronization and frozen deep repair."""

import hmac
import sys

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import adaptive_fused, paper_pickle_bench, roster_confirmation

ROUTE_STORAGE = 256  # Client: mode, configured limit and active-cache reference.
FULL_BASE = 89  # position request + signed (position,root) + response opcode
UINT_RECORD = 52  # Default address + uint256 record; zero deletes.


def table_root(rows):
    return auth.State(rows).root


class PriceBook:
    """Publisher-only, current size and a log of actual edits in execution order."""

    def __init__(self, initial, boolean, allow_full=True):
        if boolean and any(v != 1 for v in initial.values()):
            raise ValueError("non-boolean initial roster")
        self.boolean = boolean
        self.allow_full = allow_full
        self.members = len(initial)
        self.journal = bytearray()

    @property
    def snapshot_bytes(self):
        return self.members * (20 if self.boolean else UINT_RECORD)

    def fits(self, limit):
        # Upper bound for the same CPython representations checked after verification.
        resident = (
            65536 + 64 * self.members if self.boolean else 512 + self.snapshot_bytes
        )
        return self.allow_full and ROUTE_STORAGE + resident <= limit

    def observe(self, edit, state):
        prior = {}
        for key, value in edit:
            auth._valid_record(key, value, allow_delete=True)
            if self.boolean and value not in (0, 1):
                raise ValueError("non-boolean roster edit")
            old = prior.get(key, state.pages[key[0]].mapping.get(key, 0))
            if old != value:
                self.members += int(value != 0) - int(old != 0)
                self.journal.extend(key)
                if not self.boolean:
                    self.journal.extend(value.to_bytes(auth.VALUE_BYTES, "big"))
            prior[key] = value


class UintTable:
    """Persist a packed, sorted address/value array; rebuild and check the frozen root."""

    __slots__ = ("data", "peak", "root")

    def __init__(self):
        self.data = self.root = b""
        self.peak = 0

    @staticmethod
    def decode(raw, allow_zero):
        if len(raw) % UINT_RECORD:
            raise ValueError("partial address/value record")
        rows = {}
        previous = b""
        for i in range(0, len(raw), UINT_RECORD):
            key = raw[i : i + auth.KEY_BYTES]
            value = int.from_bytes(raw[i + auth.KEY_BYTES : i + UINT_RECORD], "big")
            if key <= previous or (not value and not allow_zero):
                raise ValueError("invalid sorted table")
            rows[key] = value
            previous = key
        return rows

    @staticmethod
    def encode(items):
        return b"".join(k + v.to_bytes(auth.VALUE_BYTES, "big") for k, v in items)

    def accept(self, pos, packet, domain):
        n = r.POS.size + 32
        head, mac = packet[:n], packet[n : n + 32]
        if head[: r.POS.size] != pos or not hmac.compare_digest(
            mac, hmac.digest(r.KEY, domain + head, "sha256")
        ):
            raise ValueError("bad table checkpoint")
        root = head[r.POS.size :]
        mode, raw = packet[n + 32 : n + 33], packet[n + 33 :]
        if mode == b"U":
            if self.root != root or raw:
                raise ValueError("stale table")
            return
        if mode == b"F":
            rows = self.decode(raw, False)
        elif mode == b"D" and self.root:
            rows = self.decode(self.data, False)
            for key, value in self.decode(raw, True).items():
                if value:
                    rows[key] = value
                else:
                    rows.pop(key, None)
            raw = self.encode(sorted(rows.items()))
        else:
            raise ValueError("unexpected table mode")
        if table_root(rows) != root:
            raise ValueError("table commitment mismatch")
        size = (
            sys.getsizeof(self)
            + sys.getsizeof(raw)
            + sys.getsizeof(root)
            + sys.getsizeof(self.peak)
        )
        if size > r.LIMIT:
            raise ValueError("oversized table")
        self.data, self.root = raw, root
        self.peak = max(self.peak, size)

    def lookup(self, key):
        lo, hi = 0, len(self.data) // UINT_RECORD
        while lo < hi:
            mid = (lo + hi) // 2
            pos = mid * UINT_RECORD
            if self.data[pos : pos + auth.KEY_BYTES] < key:
                lo = mid + 1
            else:
                hi = mid
        pos = lo * UINT_RECORD
        if self.data[pos : pos + auth.KEY_BYTES] != key:
            return 0
        return int.from_bytes(self.data[pos + auth.KEY_BYTES : pos + UINT_RECORD], "big")


def uint_exchange(row, client, cursor, book, state, domain):
    start = r.NOW()
    request = row.version()
    serving = r.NOW()
    if len(request) != r.POS.size:
        raise ValueError("invalid requested position")
    signed = request + state.root
    mode, raw = b"U", b""
    if cursor is None:
        mode = b"F"
    elif cursor != len(book.journal):
        latest = {}
        for i in range(cursor, len(book.journal), UINT_RECORD):
            key = bytes(book.journal[i : i + auth.KEY_BYTES])
            latest[key] = int.from_bytes(book.journal[i + auth.KEY_BYTES : i + UINT_RECORD], "big")
        if len(latest) < book.members:
            mode, raw = b"D", UintTable.encode(sorted(latest.items()))
        else:
            mode = b"F"
    if mode == b"F":
        raw = UintTable.encode(
            (k, page.mapping[k]) for page in state.pages for k in page.keys
        )
    packet = signed + hmac.digest(r.KEY, domain + signed, "sha256") + mode + raw
    verifying = r.NOW()
    client.accept(request, packet, domain)
    got = tuple(client.lookup(k) for k in row.q)
    done = r.NOW()
    if got != row.truth:
        raise ValueError("wrong authenticated value")
    return (
        {
            "request_B": len(request),
            "reply_B": len(packet),
            "client_ns": serving - start + done - verifying,
            "server_ns": verifying - serving,
        },
        mode.decode(),
        len(raw),
    )


class Session:
    """In-order reliable session. Admission credit and log cursors live on the server."""

    def __init__(self, policy, limit=r.LIMIT):
        if policy not in ("capacity", "rent", "count") or not 0 < limit <= r.LIMIT:
            raise ValueError("invalid policy or budget")
        self.policy, self.limit = policy, limit
        self.want_full = policy == "capacity"
        self.deep = self.table = self.cursor = self.last_deep = None
        self.credit = 0

    def query(self, row, state, book, domain):
        if domain != r.DOMAIN:
            raise ValueError("deep and roster must share the authenticated domain")
        started = r.NOW()
        request_control = reply_control = exits = 0
        if self.want_full and not book.fits(self.limit):
            # The client sent a position-only request. It must learn the rejection
            # and send its keys in a separate logical exchange at the SAME position.
            probe, denial = row.version(), b"R"
            request_control, reply_control = len(probe), len(denial)
            exits = int(self.table is not None)
            self.table = self.cursor = self.last_deep = None
            self.credit = 0
            self.want_full = False
        retry = int(request_control > 0)
        if self.want_full:
            entering = int(self.table is None)
            if entering:
                # Retire deep state before staging the new persistent representation.
                self.deep = None
                self.table = (
                    roster_confirmation.Client() if book.boolean else UintTable()
                )
            dispatched = r.NOW()
            if book.boolean:
                rec, mode, payload = roster_confirmation.exchange(
                    row,
                    self.table,
                    self.cursor,
                    book.journal,
                    state,
                    book.members,
                    domain,
                )
            else:
                rec, mode, payload = uint_exchange(
                    row, self.table, self.cursor, book, state, domain
                )
            finished = r.NOW()
            self.cursor = len(book.journal)
            peak, is_full = self.table.peak, True
        else:
            if self.deep is None:
                self.deep = paper_pickle_bench.clients("compact-deep", None)
            client, sender = self.deep
            if client.peak + ROUTE_STORAGE > self.limit:
                raise ValueError("deep cache exceeds budget")
            state.sender, sender.state = sender, state
            client.memo.begin(row.q)
            dispatched = r.NOW()
            rec = adaptive_fused.execute(row, client, sender, state, {})
            finished = r.NOW()
            if self.policy == "rent":
                log_end = len(book.journal)
                changed = 0 if self.last_deep is None else log_end - self.last_deep
                self.credit = max(
                    0,
                    self.credit
                    + rec["request_B"]
                    + rec["reply_B"]
                    - FULL_BASE
                    - changed,
                )
                self.last_deep = log_end
            elif self.policy == "count":
                self.credit += 8 * 32
            admit = book.fits(self.limit) and (
                self.policy == "capacity" or self.credit >= book.snapshot_bytes
            )
            # Append one routing byte to THIS deep reply. Its recipient follows the
            # suggestion on the next query; the server rechecks eligibility then.
            hint = b"F" if admit else b"P"
            self.want_full = hint == b"F"
            reply_control += len(hint)
            entering, peak, is_full, mode, payload = 0, client.peak, False, "", 0
        rec["request_B"] += request_control
        rec["reply_B"] += reply_control
        rec.update(
            rounds=1 + retry,
            deep_n=int(not is_full),
            full_n=int(is_full),
            snapshot_n=int(mode == "F"),
            delta_n=int(mode == "D"),
            unchanged_n=int(mode == "U"),
            enter_n=entering,
            exit_n=exits,
            control_B=request_control + reply_control,
            payload_B=payload,
            peak_B=peak + ROUTE_STORAGE,
        )
        if rec["peak_B"] > self.limit:
            raise ValueError("actual cache exceeds budget")
        rec["server_ns"] += dispatched - started + r.NOW() - finished
        return rec
