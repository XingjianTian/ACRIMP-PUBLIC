"""Session-synchronized missing-key multiproofs for the persistent point client.

Server and client keep separate address tables. Both peers install keys in
request order after a successful exchange; an interrupted session must reset.
The server never reads client state or FID truth. Current proofs (including
negative answers) are checked before the client exposes or caches any value.
"""
from collections import Counter
from hmac import compare_digest, digest
import sys
import zlib

from screening.daily_binding import auth, replay
from . import policies


class Mirror:
    """Only keys and last-proven shard roots, no FID or full mapping."""
    def __init__(self):
        self.stride = auth.KEY_BYTES + 32
        self.records = bytearray(self.stride * 1024)
        self.valid = bytearray(1024)

    def slot(self, key):
        start = replay.key_slot(key)
        for step in range(4):
            slot = (start + step) & 1023
            pos = slot * self.stride
            if not self.valid[slot] or self.records[pos:pos+auth.KEY_BYTES] == key:
                return slot
        return start

    def has(self, key, root):
        slot = self.slot(key)
        pos = slot * self.stride
        return (self.valid[slot] and self.records[pos:pos+auth.KEY_BYTES] == key
                and self.records[pos+auth.KEY_BYTES:pos+self.stride] == root)

    def remember(self, key, root):
        slot = self.slot(key)
        self.valid[slot] = 1
        self.records[slot*self.stride:(slot+1)*self.stride] = key + root

    def size(self):
        return sys.getsizeof(self.records) + sys.getsizeof(self.valid)


def encode_refs(keys, cells, client):
    bitmap = bytearray((len(keys)+7)//8)
    chunks = []
    for i,k in enumerate(keys):
        if cells[k] is None:
            chunks.append(k)
        else:
            bitmap[i//8] |= 1 << (i%8)
            chunks.append(replay.U16.pack(client.result_slot(k)))
    block = bytes(bitmap) + b''.join(chunks)
    if len(block) < len(keys)*auth.KEY_BYTES:
        return 2, block
    return 0, b''.join(keys)


def decode_refs(req, n, mirror):
    bitmap = req.take((n+7)//8)
    if n%8 and bitmap[-1] >> (n%8):
        raise ValueError('invalid address-reference bitmap')
    keys = []
    for i in range(n):
        if bitmap[i//8] & (1 << (i%8)):
            slot = replay.U16.unpack(req.take(2))[0]
            if slot >= 1024 or not mirror.valid[slot]:
                raise ValueError('unavailable address reference')
            keys.append(bytes(mirror.records[slot*mirror.stride:slot*mirror.stride+auth.KEY_BYTES]))
        else:
            keys.append(req.take(auth.KEY_BYTES))
    return keys


def execute_mirror(row, client, server_memo, state, history):
    return execute(row,client,server_memo,state,history,'raw')


def execute_ref(row, client, server_memo, state, history):
    return execute(row,client,server_memo,state,history,'ref')


def execute_deflate(row, client, server_memo, state, history):
    return execute(row,client,server_memo,state,history,'deflate')


def execute(row, client, server_memo, state, history, codec):
    if client.kind != 'points' or client.param != policies.NEVER:
        raise ValueError("the synchronized comparator uses the fixed point policy")
    now = replay.NOW
    start = now()
    token = row.version()
    cells = {k: client.cell(k) for k in row.q}
    last_ok = bool(cells) and all(c is not None and c[1] == client.last_root for c in cells.values())
    # This fixed policy needs no shard-specific mode bytes. Keeping them makes
    # differences from the existing point protocol entirely due to proof reuse.
    groups = replay.group(row.q)
    flags = 0
    if codec == 'raw':
        block = b''.join(row.q)
    elif codec == 'ref':
        flags, block = encode_refs(row.q, cells, client)
    else:
        if not hasattr(client,'compressor'):
            client.compressor = zlib.compressobj(level=1,wbits=-15,memLevel=8)
            # 320 KiB reserve exceeds zlib's documented windowBits=15,
            # memLevel=8 estimate and the CPython object/allocation overhead.
            client.size += 320*1024
            client.peak = max(client.size,client.peak)
            assert client.size <= replay.LIMIT
        raw = b''.join(row.q)
        block = replay.framed(client.compressor.compress(raw) +
                              client.compressor.flush(zlib.Z_SYNC_FLUSH))
        flags = 4
    request = (token + bytes([last_ok | flags]) + replay.U16.pack(len(row.q))
               + block + b'P'*len(groups))
    sent = now()
    req = replay.Reader(request)
    target = req.take(replay.POS.size)
    flags = req.take(1)[0]
    if flags & ~7 or (flags & 6) == 6:
        raise ValueError('invalid request codec')
    last_request = flags & 1
    n = replay.U16.unpack(req.take(2))[0]
    if not hasattr(server_memo, 'answer_mirror'):
        server_memo.answer_mirror = Mirror()
    mirror = server_memo.answer_mirror
    if flags & 2:
        keys = decode_refs(req,n,mirror)
    elif flags & 4:
        if not hasattr(server_memo,'decompressor'):
            server_memo.decompressor = zlib.decompressobj(wbits=-15)
        raw = server_memo.decompressor.decompress(req.frame(),n*auth.KEY_BYTES+1)
        if len(raw) != n*auth.KEY_BYTES or server_memo.decompressor.unconsumed_tail or server_memo.decompressor.unused_data:
            raise ValueError('invalid DEFLATE address block')
        keys = [raw[i:i+auth.KEY_BYTES] for i in range(0,len(raw),auth.KEY_BYTES)]
    else:
        keys = [req.take(auth.KEY_BYTES) for _ in range(n)]
    sg = replay.group(keys)
    if req.take(len(sg)) != b'P'*len(sg):
        raise ValueError('invalid point mode')
    req.done()
    root = state.root
    accepted = last_request == 1 and getattr(server_memo, 'last_root', None) == root
    frame_proof = getattr(server_memo, 'frame_proof', replay.framed)
    header = target + root
    reply = [header, digest(replay.KEY, replay.DOMAIN + header, 'sha256'), bytes([accepted])]
    if not accepted:
        reply.append(frame_proof(server_memo.encode(state.top_proof(sg))))
        for s, local in sg.items():
            sr = state.shard_root(s)
            missing = [k for k in local if not mirror.has(k, sr)]
            if missing:
                reply.append(frame_proof(replay.response(b'P',s,missing,state,history,None,server_memo)))
    for k in keys:
        mirror.remember(k,state.shard_root(k[0]))
    server_memo.last_root = root
    packet = b''.join(reply)
    received = now()
    answer = replay.Reader(packet)
    read_proof = getattr(client.memo, 'read_proof', replay.Reader.frame)
    msg = answer.take(replay.POS.size+32)
    mac = answer.take(32)
    if msg[:replay.POS.size] != token or not compare_digest(mac, digest(replay.KEY,replay.DOMAIN+msg,'sha256')):
        raise ValueError('bad signed checkpoint')
    flag = answer.take(1)
    current = msg[replay.POS.size:]
    if flag not in (b'\x00', b'\x01') or (flag == b'\x01' and (not last_ok or current != client.last_root)):
        raise ValueError('invalid cache flag')
    roots = ({s: bytes(cells[local[0]][0]) for s,local in groups.items()} if flag == b'\x01'
             else auth.verify_top(current,groups,client.memo.decode(read_proof(answer))))
    values = {}
    counters = Counter()
    for s, local in groups.items():
        missing = []
        for k in local:
            if cells[k] is not None and cells[k][0] == roots[s]:
                values[k] = cells[k][2]
            else:
                missing.append(k)
        counters['reused_keys'] += len(local)-len(missing)
        if missing:
            values.update(replay.consume(client,s,missing,roots[s],read_proof(answer),counters))
    answer.done()
    for k in row.q:
        client.remember(k,values[k],roots[k[0]],current)
    client.last_root = current
    finished = now()
    if tuple(values[k] for k in row.q) != row.truth:
        raise ValueError(('wrong FID',row))
    return dict(request_B=len(request),reply_B=len(packet),client_ns=sent-start+finished-received,
                server_ns=received-sent,cache_B=client.size,peak_cache_B=client.peak,**counters)
