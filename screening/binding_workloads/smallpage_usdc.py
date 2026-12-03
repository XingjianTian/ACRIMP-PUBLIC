"""USDC full/point/page actions against an identical 4,096-leaf page directory."""
import argparse
import csv
import gzip
import hmac
import json
import sys
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
from statistics import median
from unittest.mock import patch

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import bench, hybrid_engine, independent_replay, pickle_port, roster_confirmation as roster
from . import hybrid_farcaster4k as common
from . import page4k_index as ix

OUT = common.OUT
WHOLE = "full-roster-delta"
ARMS = ("rent", "count", "capacity", WHOLE, "compact-deep", "pickle-demand",
        "compact-cache", "sparse-wire", "fixed", "fresh-points", "cached-points", "compact-leaf")
COUNTS = ("request_B", "reply_B", "rounds", "control_B", "full_n", "enter_n", "snapshot_n",
          "delta_n", "unchanged_n", "fetches", "stale_fetches", "page_payload_B")


def roster_root(keys):
    """Recreate every physical-page commitment from the complete boolean list."""
    leaves = [digest for prefix in range(256)
              for digest in [auth._commit(prefix, 0, auth.ZERO)] * 16]
    for page, members in ix.groups(keys).items():
        subroot = auth._levels([auth._leaf(k, 1) for k in members])[-1][0]
        leaves[page] = auth._commit(page >> 4, len(members), subroot)
    return auth._levels(leaves)[-1][0]


class FullClient:
    """Only the verified ordered roster is persistent. Page-fold workspace is transient."""
    __slots__ = ("keys", "peak", "root")

    def __init__(self):
        self.keys, self.peak, self.root = (), 0, b""

    def accept(self, pos, packet, domain):
        n = r.POS.size + 32
        signed, sig, mode, raw = packet[:n], packet[n:n+32], packet[n+32:n+33], packet[n+33:]
        if signed[:r.POS.size] != pos or not hmac.compare_digest(sig, hmac.digest(r.KEY, domain+signed, "sha256")):
            raise ValueError("unauthenticated page-directory checkpoint")
        root = signed[r.POS.size:]
        if mode == b"U":
            if root != self.root or raw:
                raise ValueError("stale roster")
            return
        if mode not in (b"F", b"D") or len(raw) % 20 or (mode == b"D" and not self.root):
            raise ValueError("invalid roster frame")
        patch_keys = tuple(raw[i:i+20] for i in range(0, len(raw), 20))
        if any(a >= b for a,b in zip(patch_keys, patch_keys[1:])):
            raise ValueError("unsorted or duplicate roster")
        keys = tuple(sorted(set(self.keys).symmetric_difference(patch_keys))) if mode == b"D" else patch_keys
        if roster_root(keys) != root:
            raise ValueError("roster/page root mismatch")
        size = (sys.getsizeof(self) + sys.getsizeof(self.peak) + sys.getsizeof(root)
                + sys.getsizeof(keys) + sum(map(sys.getsizeof, keys)))
        if size > r.LIMIT:
            raise ValueError("oversized roster")
        self.keys, self.root, self.peak = keys, root, max(self.peak, size)

    def lookup(self, key):
        i = bisect_left(self.keys, key)
        return int(i < len(self.keys) and self.keys[i] == key)


def shard_commit(prefix, members):
    empty = auth._commit(prefix, 0, auth.ZERO)
    if not members:
        for _ in range(4):
            empty = auth._node(empty, empty)
        return empty
    leaves = [empty] * 16
    for page, group in ix.groups(members).items():
        inner = auth._levels([auth._leaf(k, 1) for k in group])[-1][0]
        leaves[page & 15] = auth._commit(prefix, len(group), inner)
    return auth._levels(leaves)[-1][0]


class CachedFullClient(roster.Client):
    """Original 256 logical address-tuples and shard-root cache, with 16 pages per shard."""
    __slots__ = ()

    def accept(self, pos, packet, domain):
        n = r.POS.size + 32
        signed, sig, mode, raw = packet[:n], packet[n:n+32], packet[n+32:n+33], packet[n+33:]
        if signed[:r.POS.size] != pos or not hmac.compare_digest(sig, hmac.digest(r.KEY,domain+signed,"sha256")):
            raise ValueError("unauthenticated page-directory checkpoint")
        root = signed[r.POS.size:]
        if mode == b"U":
            if root != self.root or raw:
                raise ValueError("stale roster")
            return
        if mode not in (b"F", b"D") or len(raw) % 20 or (mode == b"D" and not self.root):
            raise ValueError("invalid roster frame")
        edits = defaultdict(list)
        last = b""
        for i in range(0, len(raw), 20):
            key = raw[i:i+20]
            if key <= last:
                raise ValueError("unsorted or duplicate roster")
            edits[key[0]].append(key)
            last = key
        if mode == b"F":
            pages = [tuple(edits[i]) for i in range(256)]
            hashes = [b""] * 256
            touched = range(256)
        else:
            pages, hashes = self.pages.copy(), self.hashes.copy()
            touched = edits.keys()
            for i, delta in edits.items():
                pages[i] = tuple(sorted(set(pages[i]).symmetric_difference(delta)))
        for i in touched:
            hashes[i] = shard_commit(i, pages[i])
        if auth._levels(hashes)[-1][0] != root:
            raise ValueError("roster/page root mismatch")
        size = (sys.getsizeof(self) + sys.getsizeof(self.peak) + sys.getsizeof(root)
                + sys.getsizeof(pages) + sys.getsizeof(hashes) + sum(map(sys.getsizeof, hashes))
                + sum(sys.getsizeof(p) + len(p) * sys.getsizeof(bytes(20)) for p in pages))
        if size > 65536 + 64 * sum(map(len, pages)) or size + hybrid_engine.ROUTE_STORAGE > r.LIMIT:
            raise ValueError("unsafe roster admission or oversized retained state")
        self.pages, self.hashes, self.root, self.peak = pages, hashes, root, max(self.peak, size)


def one(arm, session, who, row, state, book, pub):
    if arm != WHOLE:
        return common.exchange(arm, session, who, row, state, book, pub)
    client, cursor = session
    rec, mode, _ = roster.exchange(row, client, cursor, book.journal, state, book.members, r.DOMAIN)
    session[1] = len(book.journal)
    rec[{"F": "snapshot_n", "D": "delta_n", "U": "unchanged_n"}[mode]] = 1
    rec["full_n"] = 1
    return rec, client.peak


def selfcheck(client_type=FullClient):
    a,b = b"A"*20, b"B"*20
    state, c = ix.Index({a:1}), client_type()
    token = r.Row(1,0,0,"","",(),(),()).version()
    def deliver(mode, payload, root):
        head = token + root
        return c.accept(token, head + hmac.digest(r.KEY,r.DOMAIN+head,"sha256")+mode+payload,r.DOMAIN)
    deliver(b"F",a,state.root)
    for mode, data, root in ((b"D",a,state.root), (b"F",a+b,state.root),
                             (b"U", b"", bytes(32)), (b"F", a+a, state.root)):
        try:
            deliver(mode,data,root)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted invalid root/list")
        assert c.lookup(a) == 1 and c.lookup(b) == 0
    state.update([(a,0),(b,1)])
    deliver(b"D",a+b,state.root)
    assert c.lookup(a) == 0 and c.lookup(b) == 1 and roster_root([]) == ix.Index({}).root


def run(split, rep, cached=False):
    client_type = CachedFullClient if cached else FullClient
    prefix = "smallpage-cached" if cached else "smallpage-usdc"
    initial, events, digest = independent_replay.read_inputs()
    with (independent_replay.OUT/f"{split}-{rep}.csv").open() as f:
        ref = next(csv.DictReader(f))
    assert digest == ref["input_sha256"]
    t = r.NOW()
    state = ix.Index(initial)
    build = r.NOW()-t
    first = state.root.hex()
    assert roster_root(sorted(initial)) == state.root
    t = r.NOW()
    book, view = hybrid_engine.PriceBook(initial, True), common.EditView(state)
    book_cost = r.NOW()-t
    t = r.NOW()
    pub = pickle_port.Publisher()
    pub_cost = r.NOW()-t
    stats = {a:Counter() for a in ARMS}
    sessions, final = {}, initial.copy()
    reads = edits = updates = 0
    proof_trace, wire_traces = sha256(), {a:sha256() for a in ARMS}
    path = OUT/f"{prefix}-{split}-{rep}-queries.csv.gz"
    tmp = path.with_suffix(".tmp")
    with ix.codec(), patch.object(r, "DOMAIN",independent_replay.DOMAIN), \
         patch.object(roster,"Client",client_type), gzip.open(tmp,"wt",newline="",compresslevel=1) as f:
        writer=csv.writer(f)
        writer.writerow(("seq","arm","session",*COUNTS,"cpu_ns"))
        for row,caller,payer,changes in events:
            if row.q:
                who = caller if split=="caller" else payer
                assert tuple(final.get(k,0) for k in row.q) == tuple(view.get(k,0) for k in row.q) == row.truth
                proof_trace.update(row.version()+state.root+b"".join(row.q)+bytes(row.truth))
                if who not in sessions:
                    bag=sessions[who]={}
                    for arm in ARMS:
                        t=r.NOW()
                        bag[arm] = [client_type(),None] if arm==WHOLE else common.setup(arm,pub)
                        stats[arm]["init_ns"] += r.NOW()-t
                for arm in r.round_robin(ARMS,reads+rep):
                    t=r.NOW()
                    rec,peak=one(arm,sessions[who][arm],who,row,state,book,pub)
                    cost=r.NOW()-t
                    rec.setdefault("rounds",1)
                    costs=tuple(rec.get(k,0) for k in COUNTS)
                    assert 0 <= peak <= r.LIMIT
                    acc=stats[arm]
                    acc["query_cpu_ns"]+=cost
                    acc["peak_B"]=max(acc["peak_B"],peak)
                    acc.update(dict(zip(COUNTS,costs)))
                    writer.writerow((reads,arm,who,*costs,cost))
                    for v in costs:
                        wire_traces[arm].update(v.to_bytes(8,"big"))
                reads+=1
            if changes:
                t=r.NOW()
                book.observe(changes,view)
                book_cost+=r.NOW()-t
                t=r.NOW()
                state.update(changes)
                updates+=r.NOW()-t
                t=r.NOW()
                pub.update(state,changes)
                pub_cost+=r.NOW()-t
                for k,v in changes:
                    if v: final[k]=v
                    else: final.pop(k,None)
                assert len(final)==book.members
                edits+=1
    assert (reads,edits,len(sessions))==(int(ref["calls"]),int(ref["edit_groups"]),int(ref["sessions"]))
    assert ix.Index(final).root==state.root==roster_root(sorted(final))
    with gzip.open(independent_replay.DATA/"final.json.gz","rt") as f:
        assert final=={r.address(k):v for k,v in json.load(f).items()}
    output=[]
    for arm,acc in stats.items():
        specific=book_cost if arm in (*common.SELECTORS,WHOLE) else pub_cost if arm=="pickle-demand" else 0
        output.append(dict(split=split,rep=rep,arm=arm,bytes=acc["request_B"]+acc["reply_B"],**acc,
            queries=reads,sessions=len(sessions),edits=edits,total_ns=build+updates+specific+acc["init_ns"]+acc["query_cpu_ns"],
            build_ns=build,update_ns=updates,specific_ns=specific,initial_root=first,final_root=state.root.hex(),
            source_sha256=digest,read_root_truth_sha256=proof_trace.hexdigest(),
            per_query_wire_sha256=wire_traces[arm].hexdigest(),max_page_used_B=state.max_used))
    tmp.replace(path)
    bench.write_csv(OUT/f"{prefix}-{split}-{rep}.csv",output)
    print(split,rep,[(v["arm"],v["bytes"]) for v in output],flush=True)


def summary(cached=False):
    prefix = "smallpage-cached" if cached else "smallpage-usdc"
    sensitivity = []
    out=[]
    for split in ("caller","payer"):
        runs=[]
        for rep in range(3):
            with (OUT/f"{prefix}-{split}-{rep}.csv").open() as f:
                runs.append({row["arm"]:row for row in csv.DictReader(f)})
        for a in ARMS:
            aa=[run[a] for run in runs]
            cols=["bytes","queries","sessions","edits","peak_B","initial_root","final_root",
                  "source_sha256","read_root_truth_sha256","per_query_wire_sha256","max_page_used_B",*COUNTS]
            assert all(len({row[k] for row in aa})==1 for k in cols)
            for run in runs:
                assert all(len({v[k] for v in run.values()})==1 for k in
                           ("initial_root","final_root","read_root_truth_sha256","source_sha256"))
            total_cpu_s = median(int(v["total_ns"]) for v in aa) / 1e9
            diff_ms = median(int(run["rent"]["total_ns"]) - int(run[a]["total_ns"])
                             for run in runs) / 1e6
            saved_pct = 100 * (1 - int(runs[0]["rent"]["bytes"]) / int(aa[0]["bytes"]))
            if cached:
                prior = []
                compare = [k for k in cols if k != "peak_B"]
                for rep in range(3):
                    with (OUT/f"smallpage-usdc-{split}-{rep}.csv").open() as f:
                        old = next(row for row in csv.DictReader(f) if row["arm"] == a)
                    assert all(old[k] == aa[rep][k] for k in compare)
                    prior.append(old)
                sensitivity.append(dict(workload=f"usdc-{split}", arm=a, bytes=aa[0]["bytes"],
                    complete_fold_cpu_s=median(int(o["total_ns"]) for o in prior)/1e9,
                    cached_fold_cpu_s=total_cpu_s,
                    cached_minus_complete_ms=median(int(x["total_ns"])-int(o["total_ns"])
                        for x,o in zip(aa,prior))/1e6,
                    complete_peak_B=prior[0]["peak_B"], cached_peak_B=aa[0]["peak_B"],
                    all_per_query_wire_and_root_truth_equal=True))
            out.append(dict(workload=f"usdc-{split}", split=split, arm=a, **{k:aa[0][k] for k in cols},
                            cpu_s=total_cpu_s, saved_vs_arm_pct=saved_pct, rent_minus_arm_ms=diff_ms))
    bench.write_csv(OUT/f"{prefix}-summary.csv",out)
    if cached:
        bench.write_csv(OUT/"smallpage-cached-sensitivity.csv",sensitivity)


def audit_wire():
    """Replay each reachable full-mode packet into both verifiers before each lookup."""
    initial, events, digest = independent_replay.read_inputs()
    records = []
    for split in ("caller","payer"):
        arms = (*common.SELECTORS, WHOLE)
        state = ix.Index(initial)
        book = hybrid_engine.PriceBook(initial,True)
        view = common.EditView(state)
        pool = {}
        streams = {a: sha256() for a in arms}
        counts, sizes = Counter(), Counter()
        active = ""

        class TwinClient:
            def __init__(self):
                self.plain, self.cached = FullClient(), CachedFullClient()

            @property
            def peak(self):
                return max(self.plain.peak,self.cached.peak)

            def accept(self,pos,packet,domain):
                self.plain.accept(pos,packet,domain)
                self.cached.accept(pos,packet,domain)
                assert self.plain.root == self.cached.root
                streams[active].update(pos + len(packet).to_bytes(4,"big") + packet)
                counts[active] += 1

            def lookup(self,k):
                v = self.cached.lookup(k)
                assert v == self.plain.lookup(k)
                return v

        with ix.codec(), patch.object(r,"DOMAIN",independent_replay.DOMAIN), patch.object(roster,"Client",TwinClient):
            for row, caller, payer, changes in events:
                if row.q:
                    who = caller if split == "caller" else payer
                    if who not in pool:
                        pool[who] = {a: [TwinClient(),None] if a==WHOLE else common.setup(a,None) for a in arms}
                    for active in arms:
                        rec,_ = one(active,pool[who][active],who,row,state,book,None)
                        sizes[active] += rec["request_B"] + rec["reply_B"]
                if changes:
                    book.observe(changes,view)
                    state.update(changes)
        with (OUT/"smallpage-cached-summary.csv").open() as f:
            ref = {v["arm"]:v for v in csv.DictReader(f) if v["split"]==split}
        for a in arms:
            assert counts[a] == int(ref[a]["full_n"]) and sizes[a]==int(ref[a]["bytes"])
            records.append(dict(split=split,arm=a,full_packets_verified_by_both=counts[a],bytes=sizes[a],
                                ordered_checkpoint_and_actual_packet_sha256=streams[a].hexdigest(),
                                same_outputs=True,source_sha256=digest))
    bench.write_csv(OUT/"smallpage-cached-wire-audit.csv",records)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=["run","summary","selfcheck","audit-wire"])
    p.add_argument("rep",type=int,nargs="?",choices=range(3),default=0)
    p.add_argument("--cached",action="store_true")
    args=p.parse_args()
    client = CachedFullClient if args.cached else FullClient
    if args.mode=="run":
        selfcheck(client)
        for split in ("caller","payer"): run(split,args.rep,args.cached)
    elif args.mode=="summary": summary(args.cached)
    elif args.mode=="audit-wire": audit_wire()
    else: selfcheck(client)
