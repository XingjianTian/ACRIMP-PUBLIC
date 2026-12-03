"""Reuse the strict pilot decoder; preserve original coordinates for auxiliary and failed frames."""
from collections import Counter, defaultdict
import trace_replay as core

# All these access storage other than idOf, or expose a constant. New selectors fail closed.
AUX={'custodyOf','recoveryOf','idCounter','name','VERSION','idGateway','gatewayFrozen',
     'eip712Domain','domainSeparatorV4','paused','owner','nonces','TRANSFER_TYPEHASH',
     'TRANSFER_AND_CHANGE_RECOVERY_TYPEHASH','CHANGE_RECOVERY_ADDRESS_TYPEHASH','hashTypedDataV4'}
TRANSFERS={'transfer','transferFor','recover','recoverFor','transferAndChangeRecovery','transferAndChangeRecoveryFor'}
def decode(blocks,events,state,methods):
    before=state.copy()
    patched=[]
    nested={}
    overrides={}
    transient={}
    deadlines=defaultdict(list)
    saved=defaultdict(dict)
    counts=Counter()
    errors=Counter()
    for b in blocks:
        changed=[]
        indexed=sorted(b['traces'],key=lambda r:(r['transactionIndex'],r['traceAddress']))
        seq=Counter()
        destinations={}
        txs={t['transactionIndex']:t for t in b['transactions']}
        for txi,t in txs.items():
            if t['status']!=0: continue
            frames=[r for r in indexed if r['transactionIndex']==txi]
            writes=[(i,r) for i,r in enumerate(frames) if methods.get(r['action']['input'][:10]) in
                    (TRANSFERS|{'register','changeRecoveryAddress','changeRecoveryAddressFor'}) and not r.get('error')]
            if not writes:continue
            from ancestors import load
            bounds=load(t['hash'],frames)
            for i,r in writes:
                bound=tuple(bounds[i])
                limit=max(j for j,f in enumerate(frames) if tuple(f['traceAddress'][:len(bound)])==bound)
                boundary_id=(b['header']['number'],txi,bound)
                destinations[txi,i]=boundary_id
                end=(b['header']['number'],txi,limit)
                if boundary_id not in deadlines[end]:deadlines[end].append(boundary_id)
            for i,f in enumerate(frames):
                if methods.get(f['action']['input'][:10])=='idOf' and not f.get('error'):
                    destinations[txi,i]=None
        for frame in indexed:
            a=frame['action'];selector=a['input'][:10]
            name=methods.get(selector)
            txi=frame['transactionIndex']; i=seq[txi];seq[txi]+=1
            coord=(b['header']['number'],txi,i)
            counts[name or selector]+=1
            err=frame.get('error')
            if (txi,i) in destinations:
                f={**frame,'action':{**a},'result':{'output':'0x'+'00'*32}}
                words=[a['input'][j:j+64] for j in range(10,len(a['input']),64)]
                if name=='changeRecoveryAddress':q=[a['from']]
                elif name in ('register','idOf','changeRecoveryAddressFor'):q=[core.address(words[0])]
                elif name in ('transfer','transferAndChangeRecovery'):q=[a['from'],core.address(words[0])]
                else:
                    assert name in TRANSFERS
                    q=list(map(core.address,words[:2]))
                f['action']['input']='0x32faac70'+q[0][2:].rjust(64,'0')+'00'*32
                transient[coord]=(name,q,frame['result']['output'],destinations[txi,i])
                changed.append(f);continue
            if name in core.METHODS.values() and not err:
                changed.append(frame);continue
            # Known auxiliary frame stands in for zero idOf accesses without renumbering original paths.
            f={**frame,'action':{**a},'result':{'output':'0x'+'00'*32}}
            f.pop('error',None)
            f['action']['input']='0x00bf26f4'
            if not err and name in AUX:
                changed.append(f);continue
            if not err:
                raise ValueError(('unmapped success',coord,selector,name))
            output=frame.get('result',{}).get('output') or ''
            failure=methods.get(output[:10],output[:10])
            errors[f'{name}:{failure or err}']+=1
            words=[a['input'][j:j+64] for j in range(10,len(a['input']),64)]
            if name=='acceptOwnership' and failure=='0x08c379a0':
                changed.append(f);continue
            if name=='recover' and err=='out of gas':
                from opcode_reads import inspect
                observed=inspect(b,frame,[core.address(words[0]),core.address(words[1])])
                if not observed:
                    changed.append(f);continue
                q=[v['address'] for v in observed]
                failure='oog:'+','.join(str(v['fid']) for v in observed)
            elif name=='register' and failure=='Unauthorized':
                changed.append(f);continue
            elif name=='register' and failure=='HasId':
                q=[core.address(words[0])]
            elif name in TRANSFERS and failure in ('HasNoId','HasId','InvalidSignature','SignatureExpired','Unauthorized'):
                q=([a['from'],core.address(words[0])] if name in ('transfer','transferAndChangeRecovery')
                   else [core.address(words[0]),core.address(words[1])])
                if failure=='HasNoId' or (name=='recover' and failure=='Unauthorized'):
                    q=q[:1]
            elif name in ('changeRecoveryAddressFor','changeRecoveryAddress') and failure in ('HasNoId','InvalidSignature','SignatureExpired'):
                q=[core.address(words[0])] if name=='changeRecoveryAddressFor' else [a['from']]
            else:raise ValueError(('unmapped failure',coord,name,failure,err,output[:100]))
            # Produces a read marker without altering state. verifyFidSignature returning false
            # is only a decoder placeholder, never counted as a real signature check or published.
            f['action']['input']='0x32faac70'+q[0][2:].rjust(64,'0')+'00'*32
            overrides[coord]=(name,q,failure)
            changed.append(f)
        bytx={}
        for f in changed:bytx.setdefault(f['transactionIndex'],[]).append(f)
        for txi,group in bytx.items():
            paths=[tuple(f['traceAddress']) for f in group]
            assert len(paths)==len(set(paths))
            if not any(a==b[:len(a)] for j,a in enumerate(paths) for b in paths[j+1:]): continue
            # transfer() validates both keys, invokes its recipient's ERC-1271 signature check,
            # then writes. Decode nested idOf() against pre-transfer state, attach parent writes
            # AFTER the returned read. Preserve the original call coordinates in released rows.
            names=[methods[f['action']['input'][:10]] for f in group]
            assert len(group)==2 and names==['transfer','idOf'] and not any(f.get('error') for f in group),(names,paths)
            parent,child=group
            assert paths[0]==paths[1][:len(paths[0])]
            bytx[txi]=[{**child,'traceAddress':[0]},{**parent,'traceAddress':[1]}]
            nested[b['header']['number'],txi]=paths
        patched.append({**b,'traces':[f for group in bytx.values() for f in group]})
    rows,report=core.decode(patched,events,state)
    for j,child in enumerate(rows):
        txcoord=child['b'],child['txi']
        if txcoord not in nested or child['i']!=0:continue
        ppath,cpath=nested.pop(txcoord)
        parent=rows[j+1]
        assert parent['i']==1 and (parent['b'],parent['txi'])==txcoord
        assert child['kind']=='idOf' and parent['kind']=='transfer' and not child['writes']
        child.update(i=1,path=list(cpath),writes=parent['writes'],log_indices=parent['log_indices'],
                     write_on_return_of=list(ppath))
        parent.update(i=0,path=list(ppath),writes=[],log_indices=[])
        rows[j],rows[j+1]=parent,child
    assert not nested
    for r in rows:
        coord=(r['b'],r['txi'],r['i'])
        if coord in transient:
            name,q,out,bound=transient.pop(coord)
            values=[before.get(k,0) for k in q]
            r.update(q=q,expected=values,kind=name+'AncestorReverted')
            if name=='idOf':
                assert int(out,16)==values[0]
                r['kind']='idOf'
                report['direct_getter_output_checks']+=1
                edits=[]
            elif name=='register':
                assert values==[0] and int(out,16)>0
                edits=[(q[0],int(out,16))]
            elif name in TRANSFERS:
                assert values[0]>0 and values[1]==0
                edits=[(q[1],values[0]),(q[0],0)]
            else:
                assert name in ('changeRecoveryAddress','changeRecoveryAddressFor') and values[0]>0
                edits=[]
            if edits:
                r['tentative']=edits
                for k,v in edits:
                    saved[bound].setdefault(k,before.get(k,0))
                    if v:before[k]=v
                    else:del before[k]
        if coord in overrides:
            name,q,err=overrides.pop(coord)
            values=[before.get(k,0) for k in q]
            if err.startswith('oog:'):assert values==[int(v) for v in err[4:].split(',')]
            if err=='HasNoId':assert values[0]==0
            if err=='HasId':assert values[-1]>0
            if err in ('InvalidSignature','SignatureExpired') and name in TRANSFERS:assert values[0]>0 and values[1]==0
            r.update(kind=name+'Reverted',q=q,expected=values)
        if coord in deadlines:
            undo=[]
            for bound in sorted(deadlines.pop(coord),key=lambda t:-len(t[2])):
                for k,v in saved.pop(bound,{}).items():
                    undo.append([k,v])
                    if v:before[k]=v
                    else:before.pop(k,None)
            if undo:r['undo']=undo
        for key,val in r['writes']:
            if val:before[key]=val
            else:del before[key]
    assert before==state and not overrides and not transient and not deadlines and not saved
    report.update(frame_counts=counts,reverts=errors)
    return rows,report
