"""Omit locally answerable keys. Certify the target roots before using any cached answer."""

from collections import Counter
import hmac
from screening.daily_binding import replay as r, auth


def encode_keys(keys):
    return r.U16.pack(len(keys)) + b"".join(k[1:] for k in keys)


def decode_keys(reader, s):
    n = r.U16.unpack(reader.take(2))[0]
    return [bytes([s]) + reader.take(19) for _ in range(n)]


def execute(row, client, memo, state, history, *, reuse=True):
    start = r.NOW()
    groups = r.group(row.q)
    token = row.version()
    client.t += 1
    cells = {k: client.cell(k) for k in row.q} if reuse else {}
    modes = {}
    missing = {}
    body = []
    for s, keys in groups.items():
        mode = modes[s] = client.mode(s, keys)
        part = bytes([s]) + mode
        if mode == b"P":
            missing[s] = [k for k in keys if cells.get(k) is None]
            part += encode_keys(missing[s])
        body.append(part)
    last = all(m == b"P" for m in modes.values()) and all(
        cells.get(k) is not None and cells[k][1] == client.last_root for k in row.q
    )
    request = token + bytes([last, len(groups) - 1]) + b"".join(body)
    ready = r.NOW()
    wire = r.Reader(request)
    if wire.take(r.POS.size) != token:
        raise ValueError("incorrect request coordinate")
    flag, count = wire.take(2)
    commands = {}
    for _ in range(count + 1):
        s, mode = wire.take(1)[0], wire.take(1)
        if s in commands or mode not in (b"P", b"C", b"F"):
            raise ValueError("invalid prefix/action")
        commands[s] = (mode, decode_keys(wire, s) if mode == b"P" else [])
    wire.done()
    root = state.root
    signed = token + root
    skip = bool(flag) and getattr(memo, "last_root", None) == root
    memo.last_root = root
    chunks = [signed, hmac.digest(r.KEY, r.DOMAIN + signed, "sha256"), bytes([skip])]
    if not skip:
        chunks.append(r.framed(memo.encode(state.top_proof(commands))))
        for s, (mode, keys) in commands.items():
            if mode == b"F" or keys:
                chunks.append(r.framed(r.response(mode, s, keys, state, history, None, memo)))
    packet = b"".join(chunks)
    sent = r.NOW()
    reader = r.Reader(packet)
    signed = reader.take(r.POS.size + 32)
    mac = reader.take(32)
    if signed[: r.POS.size] != token or not hmac.compare_digest(
        mac, hmac.digest(r.KEY, r.DOMAIN + signed, "sha256")
    ):
        raise ValueError("bad target checkpoint")
    current = signed[r.POS.size :]
    skip_flag = reader.take(1)
    if skip_flag not in (b"\x00", b"\x01"):
        raise ValueError("invalid fast-path flag")
    if skip_flag == b"\x01" and (not last or current != client.last_root):
        raise ValueError("stale root")
    roots = (
        {s: bytes(cells[keys[0]][0]) for s, keys in groups.items()}
        if skip_flag == b"\x01"
        else auth.verify_top(current, groups, client.memo.decode(reader.frame()))
    )
    answers, follow = {}, {}
    stats = Counter()
    for s, keys in groups.items():
        mode = modes[s]
        if mode == b"F":
            answers.update(r.consume(client, s, keys, roots[s], reader.frame(), stats))
        elif mode == b"C":
            if client.roots[s] == roots[s]:
                answers.update(auth.lookup_page(client.pages[s], keys))
            else:
                follow[s] = (b"D", keys)
        else:
            if missing[s]:
                answers.update(r.consume(client, s, missing[s], roots[s], reader.frame(), stats))
            stale = []
            for k in keys:
                cell = cells.get(k)
                if cell is not None:
                    if bytes(cell[0]) == roots[s]:
                        answers[k] = cell[2]
                        stats["reused_keys"] += 1
                    else:
                        stale.append(k)
            if stale:
                follow[s] = (b"P", stale)
    reader.done()
    nreq, nresp = len(request), len(packet)
    server_ns = sent - ready
    if follow:
        parts = [token, bytes([len(follow) - 1])]
        for s, (mode, keys) in follow.items():
            parts.append(
                bytes([s]) + mode + (encode_keys(keys) if mode == b"P" else client.roots[s])
            )
        retry = b"".join(parts)
        begin = r.NOW()
        wire = r.Reader(retry)
        if wire.take(r.POS.size) != token:
            raise ValueError("retry coordinate mismatch")
        out = []
        for _ in range(wire.take(1)[0] + 1):
            s, mode = wire.take(1)[0], wire.take(1)
            if s not in commands or mode not in (b"D", b"P"):
                raise ValueError("invalid retry")
            keys = decode_keys(wire, s) if mode == b"P" else ()
            old = wire.take(32) if mode == b"D" else None
            out.append(r.framed(r.response(mode, s, keys, state, history, old, memo)))
        wire.done()
        extra = b"".join(out)
        server_ns += r.NOW() - begin
        reader = r.Reader(extra)
        for s, (_, keys) in follow.items():
            answers.update(r.consume(client, s, keys, roots[s], reader.frame(), stats))
        reader.done()
        nreq += len(retry)
        nresp += len(extra)
    for k in row.q:
        client.remember(k, answers[k], roots[k[0]], current)
    client.last_root = current
    client.hint_edits(row.kind, row.q, answers)
    elapsed = r.NOW() - start
    if tuple(answers[k] for k in row.q) != row.truth or client.peak > r.LIMIT:
        raise ValueError("wrong result or cache overflow")
    return dict(
        request_B=nreq,
        reply_B=nresp,
        client_ns=elapsed - server_ns,
        server_ns=server_ns,
        retries=int(bool(follow)),
        cache_B=client.size,
        peak_cache_B=client.peak,
        **stats,
    )
