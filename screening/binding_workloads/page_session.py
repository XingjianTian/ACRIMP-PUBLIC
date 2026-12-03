"""Conditional authenticated pages in one round using a bounded server-side session shadow."""

from collections import Counter
import hmac
from array import array
import sys
from functools import partial
from screening.daily_binding import auth, replay as r


def execute(row, client, memo, state, history, *, push, tagged=False):
    start = r.NOW()
    groups = r.group(row.q)
    prefixes = list(groups)
    client.t += 1
    if tagged and not hasattr(client, "page_tickets"):
        client.page_tickets = array("H", [0]) * 256
        client.size += sys.getsizeof(client.page_tickets)
        client.peak = max(client.peak, client.size)
    flags = bytearray((len(prefixes) + 7) // 8)
    for i, s in enumerate(prefixes):
        mode = client.mode(s, groups[s])
        if mode not in (b"C", b"F"):
            raise ValueError("page-only policy required")
        if mode == b"C":
            flags[i // 8] |= 1 << (i % 8)
    token = row.version()
    req = token + bytes([len(prefixes) - 1]) + bytes(prefixes) + flags
    if tagged:
        req += b"".join(
            r.U16.pack(client.page_tickets[s])
            for i, s in enumerate(prefixes)
            if flags[i // 8] & (1 << (i % 8))
        )
    sent = r.NOW()
    wire = r.Reader(req)
    target = wire.take(r.POS.size)
    if target != token:
        raise ValueError("wrong version")
    n = wire.take(1)[0] + 1
    ids = wire.take(n)
    cf = wire.take((n + 7) // 8)
    tickets = {
        s: r.U16.unpack(wire.take(2))[0]
        for i, s in enumerate(ids)
        if tagged and cf[i // 8] & (1 << (i % 8))
    }
    wire.done()
    if len(set(ids)) != n or (n % 8 and cf[-1] >> (n % 8)):
        raise ValueError("invalid page list")
    if tagged and not hasattr(state, "issued_pages"):
        state.issued_pages = [[] for _ in range(256)]
    if push and not tagged and not hasattr(memo, "page_shadow"):
        memo.page_shadow = bytearray(256 * 32)
        memo.page_valid = bytearray(256)
    msg = target + state.root
    frames = [
        msg,
        hmac.digest(r.KEY, r.DOMAIN + msg, "sha256"),
        r.framed(memo.encode(state.top_proof(ids))),
    ]
    for i, s in enumerate(ids):
        cached = bool(cf[i // 8] & (1 << (i % 8)))
        if tagged:
            # Public, shareable dictionary. Tickets locate bytes; only the root authenticates them.
            versions = state.issued_pages[s]
            current = state.shard_root(s)
            if not versions or versions[-1] != current:
                if len(versions) >= 65535:
                    raise ValueError("page ticket space exhausted")
                versions.append(current)
            if cached and not 1 <= tickets[s] <= len(versions):
                raise ValueError("unknown page ticket")
            old = versions[tickets[s] - 1] if cached else None
            if old != current:
                frames.append(r.U16.pack(len(versions)))
                frames.append(
                    r.framed(r.response(b"D" if cached else b"F", s, (), state, history, old, memo))
                )
            continue
        if not cached:
            frames.append(r.framed(b"F" + state.page(s)))
        elif push:
            if not memo.page_valid[s]:
                raise ValueError("missing server session, cold restart required")
            old = bytes(memo.page_shadow[s * 32 : (s + 1) * 32])
            if old != state.shard_root(s):
                frames.append(r.framed(r.response(b"D", s, (), state, history, old, memo)))
        if push:
            memo.page_shadow[s * 32 : (s + 1) * 32] = state.shard_root(s)
            memo.page_valid[s] = 1
    packet = b"".join(frames)
    received = r.NOW()
    server = received - sent
    reader = r.Reader(packet)
    signed = reader.take(r.POS.size + 32)
    mac = reader.take(32)
    if signed[: r.POS.size] != token or not hmac.compare_digest(
        mac, hmac.digest(r.KEY, r.DOMAIN + signed, "sha256")
    ):
        raise ValueError("bad signed checkpoint")
    roots = auth.verify_top(signed[r.POS.size :], prefixes, client.memo.decode(reader.frame()))
    result = {}
    follow = []
    stats = Counter()

    def accept(s, reader):
        if tagged:
            client.page_tickets[s] = r.U16.unpack(reader.take(2))[0]
        result.update(r.consume(client, s, groups[s], roots[s], reader.frame(), stats))
        # When the verified new page did not fit, an old copy must not be advertised to the shadow.
        if client.pages[s] is not None and client.roots[s] != roots[s]:
            client.evict(s)

    for i, s in enumerate(prefixes):
        resident = bool(flags[i // 8] & (1 << (i % 8)))
        if resident and client.roots[s] == roots[s]:
            result.update(auth.lookup_page(client.pages[s], groups[s]))
        elif resident and not push:
            follow.append(s)
        else:
            accept(s, reader)
    reader.done()
    request_B = len(req)
    reply_B = len(packet)
    if follow:
        retry = (
            token
            + bytes([len(follow) - 1])
            + b"".join(bytes([s]) + client.roots[s] for s in follow)
        )
        begin = r.NOW()
        wire = r.Reader(retry)
        if wire.take(r.POS.size) != token:
            raise ValueError("bad retry target")
        frames = []
        for _ in range(wire.take(1)[0] + 1):
            s = wire.take(1)[0]
            if s not in ids:
                raise ValueError("bad prefix in retry")
            frames.append(r.framed(r.response(b"D", s, (), state, history, wire.take(32), memo)))
        wire.done()
        delta = b"".join(frames)
        server += r.NOW() - begin
        reader = r.Reader(delta)
        for s in follow:
            accept(s, reader)
        reader.done()
        request_B += len(retry)
        reply_B += len(delta)
    for k in row.q:
        client.remember(k, result[k], roots[k[0]], signed[r.POS.size :])
    client.last_root = signed[r.POS.size :]
    client.hint_edits(row.kind, row.q, result)
    elapsed = r.NOW() - start
    if tuple(result[k] for k in row.q) != row.truth or client.peak > r.LIMIT:
        raise ValueError("wrong answer or storage cap")
    return dict(
        request_B=request_B,
        reply_B=reply_B,
        client_ns=elapsed - server,
        server_ns=server,
        retries=int(bool(follow)),
        cache_B=client.size,
        peak_cache_B=client.peak,
        **stats,
    )


pull = partial(execute, push=False)
push = partial(execute, push=True)

tagged = partial(execute, push=True, tagged=True)
