"""Derive queried directory leaves from cached answers or the actual point witnesses."""

from hmac import compare_digest, digest

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import rival


def consume(reader, client, groups, cells, signed_root):
    # All candidate values stay private until verify_top authenticates their roots.
    ordered = [k for keys in groups.values() for k in keys]
    flags = reader.take((len(ordered) + 7) // 8)
    if len(ordered) % 8 and flags[-1] >> (len(ordered) % 8):
        raise ValueError("invalid witness bitmap")
    missing = {k for i, k in enumerate(ordered) if flags[i // 8] & (1 << (i % 8))}
    known, values = {}, {}
    for s, keys in groups.items():
        open_keys = [k for k in keys if k in missing]
        if open_keys:
            raw = r.NodeMemo.decode(client.memo, reader.frame())
            known[s], found = auth.recover_points(s, open_keys, raw)
            values.update(found)
        else:
            cached = cells[keys[0]]
            if cached is None:
                raise ValueError("missing cached answer")
            known[s] = bytes(cached[0])
        for k in keys:
            if k not in missing:
                if cells[k] is None or cells[k][0] != known[s]:
                    raise ValueError("wrong cached shard")
                values[k] = cells[k][2]
    for s, root in known.items():
        client.memo.tree[256 + s] = root
    client.memo.top_pending = True
    proof = client.memo.decode(reader.frame())
    roots = auth.verify_top(signed_root, groups, proof)
    if roots != known:
        raise ValueError("unbound point witness")
    return roots, values


def execute(row, client, sender, state, history):
    start = r.NOW()
    token = row.version()
    groups = r.group(row.q)
    cells = {k: client.cell(k) for k in row.q}
    ready = all(c is not None and c[1] == client.last_root for c in cells.values())
    mode, block = rival.encode_refs(row.q, cells, client)
    request = (
        token
        + bytes([ready | mode])
        + r.U16.pack(len(row.q))
        + block
        + b"P" * len(groups)
    )
    received = r.NOW()
    rd = r.Reader(request)
    target = rd.take(r.POS.size)
    flags = rd.take(1)[0]
    count = r.U16.unpack(rd.take(2))[0]
    if flags & ~3:
        raise ValueError("invalid query flags")
    if not hasattr(sender, "answer_mirror"):
        sender.answer_mirror = rival.Mirror()
    mirror = sender.answer_mirror
    keys = (
        rival.decode_refs(rd, count, mirror)
        if flags & 2
        else [rd.take(auth.KEY_BYTES) for _ in range(count)]
    )
    requested = r.group(keys)
    if rd.take(len(requested)) != b"P" * len(requested):
        raise ValueError("invalid point modes")
    rd.done()
    root = state.root
    skip = bool(flags & 1) and getattr(sender, "last_root", None) == root
    signed = target + root
    chunks = [signed, digest(r.KEY, r.DOMAIN + signed, "sha256"), bytes([skip])]
    if not skip:
        missing_bits = bytearray((count + 7) // 8)
        pos = 0
        points = []
        for s, local in requested.items():
            leaf = state.shard_root(s)
            missing = []
            for k in local:
                if not mirror.has(k, leaf):
                    missing.append(k)
                    missing_bits[pos // 8] |= 1 << (pos % 8)
                pos += 1
            if missing:
                points.append(
                    r.framed(sender.encode(state.point_proof(s, missing), point=True))
                )
            sender.tree[256 + s] = leaf
        sender.scopes = tuple(requested)
        sender.free_prefixes = tuple(requested)
        chunks.extend([missing_bits, *points, r.framed(sender.encode(b""))])
    for k in keys:
        mirror.remember(k, state.shard_root(k[0]))
    sender.last_root = root
    packet = b"".join(chunks)
    sent = r.NOW()
    rd = r.Reader(packet)
    msg = rd.take(r.POS.size + 32)
    if msg[: r.POS.size] != token or not compare_digest(
        rd.take(32), digest(r.KEY, r.DOMAIN + msg, "sha256")
    ):
        raise ValueError("bad checkpoint")
    current = msg[r.POS.size :]
    marker = rd.take(1)
    if marker == b"\1":
        if not ready or current != client.last_root:
            raise ValueError("stale target")
        roots = {s: bytes(cells[local[0]][0]) for s, local in groups.items()}
        values = {k: c[2] for k, c in cells.items()}
    elif marker == b"\0":
        roots, values = consume(rd, client, groups, cells, current)
    else:
        raise ValueError("invalid result flag")
    rd.done()
    for k in row.q:
        client.remember(k, values[k], roots[k[0]], current)
    client.last_root = current
    end = r.NOW()
    if tuple(values[k] for k in row.q) != row.truth:
        raise ValueError("wrong FID")
    return {
        "request_B": len(request),
        "reply_B": len(packet),
        "server_ns": sent - received,
        "client_ns": received - start + end - sent,
    }
