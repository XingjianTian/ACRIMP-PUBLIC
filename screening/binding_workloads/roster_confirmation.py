"""Replay a verified whole USDC roster with an on-demand journal against frozen deep."""

import csv
import gzip
import hmac
import json
import sys
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
from statistics import median

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import adaptive_fused, bench, paper_pickle_bench
from .adaptive_directory_bench import ServingState

OUT = r.ROOT / "results/roster-confirmation"
ARMS = ("compact-deep", "full-roster-delta")


class Client:
    __slots__ = ("hashes", "pages", "peak", "root")

    def __init__(self):
        self.pages = []
        self.hashes = []
        self.root = b""
        self.peak = 0

    def accept(self, pos, packet, domain):
        width = r.POS.size + 32
        header, mac = packet[:width], packet[width : width + 32]
        if header[: r.POS.size] != pos or not hmac.compare_digest(
            hmac.digest(r.KEY, domain + header, "sha256"), mac
        ):
            raise ValueError("unauthenticated checkpoint")
        root = header[r.POS.size :]
        mode, raw = packet[width + 32 : width + 33], packet[width + 33 :]
        if mode == b"U":
            if raw or self.root != root:
                raise ValueError("stale local roster")
            return
        if (
            mode not in (b"F", b"D")
            or len(raw) % 20
            or (mode == b"D" and not self.root)
        ):
            raise ValueError("invalid roster frame")
        edits = defaultdict(list)
        previous = b""
        for j in range(0, len(raw), 20):
            key = raw[j : j + 20]
            if key <= previous:
                raise ValueError("duplicate or unsorted key")
            edits[key[0]].append(key)
            previous = key
        if mode == b"F":
            pages = [tuple(edits[i]) for i in range(256)]
            hashes = [b""] * 256
            touched = range(256)
        else:
            pages, hashes = self.pages.copy(), self.hashes.copy()
            touched = edits.keys()
            for i, keys in edits.items():
                pages[i] = tuple(sorted(set(pages[i]).symmetric_difference(keys)))
        for i in touched:
            leaves = [auth._leaf(k, 1) for k in pages[i]]
            hashes[i] = auth._commit(i, len(leaves), auth._levels(leaves)[-1][0])
        if auth._levels(hashes)[-1][0] != root:
            raise ValueError("roster/root mismatch")
        # Conservative: count repeated empty tuples and each stored bytes object.
        size = (
            sys.getsizeof(self)
            + sys.getsizeof(pages)
            + sys.getsizeof(hashes)
            + sys.getsizeof(root)
            + sys.getsizeof(self.peak)
            + sum(sys.getsizeof(h) for h in hashes)
            + sum(
                sys.getsizeof(page) + len(page) * sys.getsizeof(b"0" * 20)
                for page in pages
            )
        )
        if size > r.LIMIT:
            raise ValueError("roster exceeds the client budget")
        self.pages, self.hashes, self.root = pages, hashes, root
        self.peak = max(self.peak, size)

    def lookup(self, key):
        page = self.pages[key[0]]
        i = bisect_left(page, key)
        return int(i < len(page) and page[i] == key)


def exchange(row, client, cursor, journal, state, members, domain):
    t = r.NOW()
    request = row.version()
    s = r.NOW()
    if len(request) != r.POS.size:
        raise ValueError("invalid version")
    header = request + state.root
    signed = header + hmac.digest(r.KEY, domain + header, "sha256")
    mode = b"F" if cursor is None else b"U"
    raw = b""
    if cursor is not None and cursor != len(journal):
        flips = set()
        for i in range(cursor, len(journal), 20):
            key = bytes(journal[i : i + 20])
            if key in flips:
                flips.remove(key)
            else:
                flips.add(key)
        if flips:
            if len(flips) < members:
                mode, raw = b"D", b"".join(sorted(flips))
            else:
                mode = b"F"
    if mode == b"F":
        raw = b"".join(k for page in state.pages for k in page.keys)
    packet = signed + mode + raw
    v = r.NOW()
    client.accept(request, packet, domain)
    got = tuple(client.lookup(k) for k in row.q)
    end = r.NOW()
    if got != row.truth:
        raise ValueError("wrong membership")
    return (
        {
            "request_B": len(request),
            "reply_B": len(packet),
            "client_ns": s - t + end - v,
            "server_ns": v - s,
        },
        mode.decode(),
        len(raw),
    )


def selfcheck():
    domain = b"roster-selfcheck"
    k, other = b"a" * 20, b"b" * 20
    state, journal, client = auth.State({k: 1}), bytearray(), Client()

    def row(i, truth):
        return r.Row(1, 1, i, "", "toy", (k, other), (), truth)

    def one(i, truth, cursor, members):
        return exchange(row(i, truth), client, cursor, journal, state, members, domain)

    assert one(1, (1, 0), None, 1)[1:] == ("F", 20)
    assert one(2, (1, 0), 0, 1)[1:] == ("U", 0)
    state.update([(other, 1)])
    journal.extend(other)
    assert one(3, (1, 1), 0, 2)[1:] == ("D", 20)
    token = row(4, (1, 1)).version()
    header = token + state.root
    packet = header + hmac.digest(r.KEY, domain + header, "sha256") + b"D" + other
    for forged in (packet, bytes(76) + b"U"):
        try:
            client.accept(token, forged, domain)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted forged response")
    assert client.lookup(other) == 1


def run(initial, events, digest, domain, split, rep):
    start = r.NOW()
    state = ServingState(initial)
    build = r.NOW() - start
    root0 = state.root.hex()
    t = r.NOW()
    journal = bytearray()
    members = len(initial)
    stats = {a: Counter() for a in ARMS}
    stats[ARMS[1]]["setup_ns"] += r.NOW() - t
    sessions = {}
    reads = changes = writes = common_update = 0
    witness = sha256()
    path = OUT / f"{split}-{rep}-queries.csv.gz"
    with gzip.open(path.with_suffix(".tmp"), "wt", compresslevel=1) as out:
        log = csv.writer(out)
        log.writerow(
            [
                "b",
                "txi",
                "i",
                "session",
                "arm",
                "request_B",
                "reply_B",
                "client_ns",
                "server_ns",
                "message",
                "payload_B",
            ]
        )
        for row, caller, payer, edit in events:
            if row.q:
                who = caller if split == "caller" else payer
                if who not in sessions:
                    t = r.NOW()
                    pair = paper_pickle_bench.clients(ARMS[0], None)
                    stats[ARMS[0]]["setup_ns"] += r.NOW() - t
                    t = r.NOW()
                    sessions[who] = [pair, Client(), None]
                    stats[ARMS[1]]["setup_ns"] += r.NOW() - t
                bag = sessions[who]
                for arm in ARMS if (reads + rep) % 2 == 0 else reversed(ARMS):
                    if arm == ARMS[0]:
                        t = r.NOW()
                        client, sender = bag[0]
                        state.sender = sender
                        sender.state = state
                        client.memo.begin(row.q)
                        setup = r.NOW() - t
                        result = adaptive_fused.execute(row, client, sender, state, {})
                        result["client_ns"] += setup
                        mode, payload, peak = "", 0, client.peak
                    else:
                        result, mode, payload = exchange(
                            row, bag[1], bag[2], journal, state, members, domain
                        )
                        bag[2] = len(journal)
                        peak = bag[1].peak
                        stats[arm][f"{mode}_count"] += 1
                        stats[arm][f"{mode}_payload_B"] += payload
                    stats[arm].update(result)
                    stats[arm]["peak_B"] = max(peak, stats[arm]["peak_B"])
                    log.writerow(
                        [
                            row.b,
                            row.txi,
                            row.i,
                            who,
                            arm,
                            result["request_B"],
                            result["reply_B"],
                            result["client_ns"],
                            result["server_ns"],
                            mode,
                            payload,
                        ]
                    )
                witness.update(
                    row.version() + state.root + b"".join(row.q) + bytes(row.truth)
                )
                reads += 1
            if edit:
                t = r.NOW()
                # The journal needs the prewrite membership, unlike the plain index.
                prior = {}
                for k, v in edit:
                    old = prior.get(k, state.pages[k[0]].mapping.get(k, 0))
                    if v not in (0, 1):
                        raise ValueError("roster requires boolean membership")
                    if old != v:
                        members += v - old
                        journal.extend(k)
                        changes += 1
                    prior[k] = v
                stats[ARMS[1]]["journal_ns"] += r.NOW() - t
                t = r.NOW()
                state.update(edit)
                common_update += r.NOW() - t
                writes += len(edit)
    path.with_suffix(".tmp").replace(path)
    results = []
    for arm in ARMS:
        row = stats[arm]
        results.append(
            dict(
                split=split,
                rep=rep,
                arm=arm,
                queries=reads,
                writes=writes,
                sessions=len(sessions),
                initial_members=len(initial),
                final_members=members,
                flips=changes,
                journal_payload_B=len(journal) if arm == ARMS[1] else 0,
                input_sha256=digest,
                query_truth_root_sha256=witness.hexdigest(),
                initial_root=root0,
                final_root=state.root.hex(),
                **row,
                bytes=row["request_B"] + row["reply_B"],
                build_ns=build,
                index_update_ns=common_update,
                total_ns=build
                + common_update
                + row["setup_ns"]
                + row["journal_ns"]
                + row["client_ns"]
                + row["server_ns"],
            )
        )
    return results


def check_independent():
    """Join each deep request and response with the separate seven-arm replay."""
    ref = r.ROOT / "results/independent-confirmation"
    with (OUT / "runs.csv").open() as f:
        runs = list(csv.DictReader(f))
    joined = 0
    for split in ("caller", "payer"):
        for rep in range(3):
            tag = f"{split}-{rep}"
            with (ref / f"{tag}.csv").open() as f:
                oracle = next(z for z in csv.DictReader(f) if z["arm"] == ARMS[0])
            local = next(
                z
                for z in runs
                if z["split"] == split and int(z["rep"]) == rep and z["arm"] == ARMS[0]
            )
            assert all(
                local[k] == oracle[k]
                for k in (
                    "request_B",
                    "reply_B",
                    "bytes",
                    "initial_root",
                    "final_root",
                    "input_sha256",
                    "peak_B",
                    "sessions",
                )
            )
            sums = {arm: Counter() for arm in ARMS}
            with (
                gzip.open(OUT / f"{tag}-queries.csv.gz", "rt") as ours,
                gzip.open(ref / f"{tag}-queries.csv.gz", "rt") as other,
            ):
                other_deep = (z for z in csv.DictReader(other) if z["arm"] == ARMS[0])
                count = 0
                for z in csv.DictReader(ours):
                    vals = sums[z["arm"]]
                    for k in ("request_B", "reply_B", "client_ns", "server_ns"):
                        vals[k] += int(z[k])
                    if z["arm"] == ARMS[0]:
                        q = next(other_deep)
                        assert all(
                            z[k] == q[k]
                            for k in ("session", "request_B", "reply_B", "txi")
                        )
                        assert (z["b"], z["i"]) == (q["block"], q["leg"])
                        count += 1
                assert next(other_deep, None) is None and count == int(oracle["calls"])
                joined += count
            for arm, totals in sums.items():
                row = next(
                    z
                    for z in runs
                    if z["split"] == split and int(z["rep"]) == rep and z["arm"] == arm
                )
                assert all(int(row[k]) == v for k, v in totals.items())
    print(
        f"{joined:,} paired deep request positions and directional byte counts matched."
    )


def main():
    from . import independent_replay as independent

    selfcheck()
    initial, events, digest = independent.read_inputs()
    assert set(initial.values()) == {1}
    data = []
    OUT.mkdir(exist_ok=True, parents=True)
    prev = r.DOMAIN
    try:
        r.DOMAIN = independent.DOMAIN
        for rep in range(3):
            for split in ("caller", "payer") if rep % 2 == 0 else ("payer", "caller"):
                data.extend(run(initial, events, digest, r.DOMAIN, split, rep))
    finally:
        r.DOMAIN = prev
    bench.write_csv(OUT / "runs.csv", data)
    summary = []
    for split in ("caller", "payer"):
        deep = [v for v in data if v["split"] == split and v["arm"] == ARMS[0]]
        roster = [v for v in data if v["split"] == split and v["arm"] == ARMS[1]]
        assert len({v["query_truth_root_sha256"] for v in data}) == 1
        for group in (deep, roster):
            assert (
                len({(v["request_B"], v["reply_B"], v["peak_B"]) for v in group}) == 1
            )
        diff = [
            (a["total_ns"] - b["total_ns"]) / 1e9
            for a, b in zip(deep, roster, strict=True)
        ]
        summary.append(
            {
                "split": split,
                "queries": deep[0]["queries"],
                "sessions": deep[0]["sessions"],
                "deep_B": deep[0]["bytes"],
                "roster_B": roster[0]["bytes"],
                "deep_cpu_s": median(v["total_ns"] for v in deep) / 1e9,
                "roster_cpu_s": median(v["total_ns"] for v in roster) / 1e9,
                "deep_minus_roster_cpu_s": median(diff),
                "paired_min_s": min(diff),
                "paired_max_s": max(diff),
            }
        )
    bench.write_csv(OUT / "summary.csv", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify"]:
        check_independent()
    else:
        main()
