"""Same-root ordered multiproofs. All lengths except opened-record counts are implicit.

Paths and batches share the exact request and checkpoint. The cached arm adds
bounded key, answer and digest references and a verified upper-directory cache.
"""
from hmac import compare_digest, digest

from screening.daily_binding import auth, replay as r
from . import adaptive_directory, adaptive_fused, page4k_index as ix, paper_pickle_bench, rival

ARMS = ("paths", "batch", "batch-cache", "compact-frontier", "compact-deep", "batch-cache-cold")


def siblings(selected, n):
    """(depth, sibling index) in the canonical compact multiproof order."""
    layer = set(selected)
    out = []
    for depth in range((max(n, 1)-1).bit_length()):
        out.extend((depth, i ^ 1) for i in sorted(layer)
                   if i ^ 1 not in layer and ((i ^ 1) << depth) < n)
        layer = {i // 2 for i in layer}
    return out


def bits(flags):
    bitmap = bytearray((len(flags)+7)//8)
    for i, flag in enumerate(flags):
        if flag:
            bitmap[i//8] |= 1 << (i%8)
    return bytes(bitmap)


def flags(rd, n):
    mask = rd.take((n+7)//8)
    if n % 8 and mask[-1] >> (n%8):
        raise ValueError("surplus bitmap bits")
    return [bool(mask[i//8] & 1 << (i%8)) for i in range(n)]


def pack_hashes(hashes, memo):
    if memo is None:
        return b"".join(hashes)
    refs, words = [], []
    for h in hashes:
        slot = int.from_bytes(h[:2], "big") & 4095
        start = 32*slot
        hit = memo.valid[slot] and memo.slots[start:start+32] == h
        refs.append(hit)
        words.append(r.U16.pack(slot) if hit else h)
        if not hit:
            memo.valid[slot] = 1
            memo.slots[start:start+32] = h
    return bits(refs) + b"".join(words)


def unpack_hashes(rd, count, memo):
    if memo is None:
        return rd.take(32*count)
    hashes = []
    for hit in flags(rd, count):
        if hit:
            slot = r.U16.unpack(rd.take(2))[0]
            if slot >= 4096 or not memo.valid[slot]:
                raise ValueError("unknown digest reference")
            start = 32*slot
            h = bytes(memo.slots[start:start+32])
        else:
            h = rd.take(32)
            slot = int.from_bytes(h[:2], "big") & 4095
            memo.valid[slot] = 1
            memo.slots[slot*32:slot*32+32] = h
        hashes.append(h)
    return b"".join(hashes)


def point_packet(state, prefix, keys, memo):
    pages = ix.groups(keys)
    headers, hashes = [], []
    for idx, local in pages.items():
        page = state.pages[idx]
        n = len(page.keys)
        opened = auth._which(sorted(set(local)), page.keys)
        headers.extend((r.U32.pack(n), r.U32.pack(len(opened))))
        for i in opened:
            k = page.keys[i]
            v = page.mapping[k]
            size = (v.bit_length()+7)//8
            headers.extend((r.U32.pack(i), k, bytes([size]), v.to_bytes(size, "big")))
        hashes.extend(page.levels[d][j] for d, j in siblings(opened, n))
    hashes.extend(state.levels[d][(prefix*16 >> d)+j] for d, j in siblings([i%16 for i in pages],16))
    return b"".join(headers) + pack_hashes(hashes, memo)


def read_points(rd, prefix, keys, memo):
    pages = ix.groups(keys)
    entries = []
    for idx, local in pages.items():
        start = rd.pos
        n, count = (r.U32.unpack(rd.take(4))[0] for _ in range(2))
        if n > ix.PAGE_BYTES//(auth.KEY_BYTES + 1) or count > min(2*len(local), n):
            raise ValueError("impossible opened leaf count")
        opened = []
        for _ in range(count):
            i = r.U32.unpack(rd.take(4))[0]
            key = rd.take(auth.KEY_BYTES)
            if ix.page_id(key) != idx or i >= n or (opened and i <= opened[-1]):
                raise ValueError("misrouted or unordered leaf")
            opened.append(i)
            size = rd.take(1)[0]
            if not 1 <= size <= auth.VALUE_BYTES:
                raise ValueError("invalid FID width")
            rd.take(size)
        entries.append((idx, local, rd.data[start:rd.pos], len(siblings(opened, n))))
    subtree_count = len(siblings([i%16 for i in pages],16))
    stream = r.Reader(unpack_hashes(rd, sum(e[-1] for e in entries)+subtree_count, memo))
    anchors, answers = {}, {}
    for idx, local, head, count in entries:
        root, values = ix.OLD_RECOVER(prefix, local, head+stream.take(32*count))
        anchors[idx%16] = root
        answers.update(values)
    root = auth._recover(anchors,16,stream)
    stream.done()
    return root, answers


def upper_nodes(groups):
    return [(256 >> d) + i for d,i in siblings(groups,256)]


def pack_top(state, groups, memo):
    nodes = upper_nodes(groups)
    hashes = [adaptive_directory.current(state,n) for n in nodes]
    if memo is None:
        return b"".join(hashes)
    send = [memo.tree[n] != h for n,h in zip(nodes,hashes)]
    for n,h in zip(nodes,hashes):
        memo.tree[n] = h
    for s in groups:
        memo.tree[256+s] = state.shard_root(s)
    memo.scopes = tuple(groups)
    memo.learn()
    return bits(send) + b"".join(h for h,dirty in zip(hashes,send) if dirty)


def check_top(rd, roots, expected, memo):
    nodes = upper_nodes(roots)
    send = flags(rd,len(nodes)) if memo is not None else [True]*len(nodes)
    proof = bytearray()
    for n,dirty in zip(nodes,send):
        h = rd.take(32) if dirty else memo.tree[n]
        if h is None:
            raise ValueError("unknown cached sibling")
        proof.extend(h)
        if memo is not None:
            memo.tree[n] = h
    stream = r.Reader(bytes(proof))
    if auth._recover(roots,256,stream) != expected:
        raise ValueError("directory root mismatch")
    stream.done()
    if memo is not None:
        for s,h in roots.items():
            memo.tree[256+s] = h
        memo.scopes = tuple(roots)
        memo.learn()


def setup(arm):
    if arm in ("paths","batch","batch-cache-cold"):
        return None
    if arm not in ARMS:
        raise ValueError(arm)
    client,sender = paper_pickle_bench.clients("compact-frontier" if arm=="batch-cache" else arm,None)
    if arm == "batch-cache":
        sender.answer_mirror = rival.Mirror()
        sender.last_root = None
    return client,sender


def exchanges(keys, arm):
    return ([r.group([k]) for k in keys] if arm=="paths" else [r.group(keys)])


def exchange(arm, session, row, state):
    if arm == "batch-cache-cold":
        return exchange("batch-cache",setup("batch-cache"),row,state)
    if arm in ("compact-frontier","compact-deep"):
        client,sender = session
        state.sender,sender.state = sender,state
        client.memo.begin(row.q)
        return adaptive_fused.execute(row,client,sender,state,{}), client.peak

    cached = arm == "batch-cache"
    client,sender = session if cached else (None,None)
    cells = {k:client.cell(k) for k in row.q} if cached else {}
    mode, block = rival.encode_refs(row.q,cells,client) if cached else (0,b"".join(row.q))
    ready = cached and all(c is not None and c[1] == client.last_root for c in cells.values())
    request = row.version() + bytes([mode|ready]) + r.U16.pack(len(row.q)) + block
    rd = r.Reader(request)
    pos = rd.take(r.POS.size)
    mode = rd.take(1)[0]
    count = r.U16.unpack(rd.take(2))[0]
    keys = rival.decode_refs(rd,count,sender.answer_mirror) if mode&2 else [rd.take(auth.KEY_BYTES) for _ in range(count)]
    rd.done()
    if mode & ~3 or not count:
        raise ValueError("invalid query")
    signed = pos + state.root
    skip = bool(mode&1 and cached and sender.last_root == state.root)
    out = [signed,digest(r.KEY,r.DOMAIN+signed,"sha256"),bytes([skip])]
    if not skip:
        for groups in exchanges(keys,arm):
            order = [k for local in groups.values() for k in local]
            missing = {k for k in order if not cached or not sender.answer_mirror.has(k,state.shard_root(k[0]))}
            if cached:
                out.append(bits([k in missing for k in order]))
            for s,local in groups.items():
                opened = [k for k in local if k in missing]
                if opened:
                    out.append(point_packet(state,s,opened,sender))
            out.append(pack_top(state,groups,sender))
    if cached:
        for k in keys:
            sender.answer_mirror.remember(k,state.shard_root(k[0]))
        sender.last_root = state.root
    packet = b"".join(out)
    rd = r.Reader(packet)
    header = rd.take(r.POS.size+32)
    if header[:r.POS.size] != row.version() or not compare_digest(rd.take(32),digest(r.KEY,r.DOMAIN+header,"sha256")):
        raise ValueError("invalid checkpoint")
    expected = header[r.POS.size:]
    marker = rd.take(1)
    answers, known = {}, {}
    if marker == b"\x01":
        if not ready or expected != client.last_root:
            raise ValueError("stale root")
        answers = {k:c[2] for k,c in cells.items()}
        known = {k[0]:bytes(c[0]) for k,c in cells.items()}
    elif marker == b"\x00":
        for groups in exchanges(row.q,arm):
            order = [k for local in groups.values() for k in local]
            missing = {k for k,v in zip(order,flags(rd,len(order))) if v} if cached else set(order)
            roots = {}
            for s,local in groups.items():
                opened = [k for k in local if k in missing]
                if opened:
                    roots[s], values = read_points(rd,s,opened,client.memo if cached else None)
                    answers.update(values)
                elif cells[local[0]] is not None:
                    roots[s] = bytes(cells[local[0]][0])
                else:
                    raise ValueError("missing cached answer")
                for k in local:
                    if k not in missing:
                        if cells[k] is None or cells[k][0] != roots[s]:
                            raise ValueError("answer belongs to a different shard root")
                        answers[k] = cells[k][2]
            check_top(rd,roots,expected,client.memo if cached else None)
            known.update(roots)
    else:
        raise ValueError("bad reply")
    rd.done()
    if cached:
        for k in row.q:
            client.remember(k,answers[k],known[k[0]],expected)
        client.last_root = expected
    if tuple(answers[k] for k in row.q) != row.truth:
        raise ValueError("wrong result")
    return {"request_B":len(request),"reply_B":len(packet)}, client.peak if cached else 0
