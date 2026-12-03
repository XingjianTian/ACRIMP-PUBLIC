"""Retain compact independently checked failed-ancestor boundaries for temporary writes."""
import json
import subprocess
from collect import HERE, census
from opcode_reads import RPC

def load(tx,frames):
    directory=HERE/'rollback'
    directory.mkdir(exist_ok=True)
    path=directory/(tx+'.json')
    if path.exists():return json.loads(path.read_text())['ancestors']
    request=dict(jsonrpc='2.0',id=1,method='debug_traceTransaction',params=[tx,{'tracer':'callTracer'}])
    for endpoint in ['https://optimism.drpc.org',*RPC]:
        p=subprocess.run(['curl','-fsSL','--compressed','--max-time','23','-H','Content-Type: application/json',
            '-d',json.dumps(request),endpoint],capture_output=True)
        if p.returncode:continue
        try:root=json.loads(p.stdout)['result']
        except (ValueError,KeyError):continue
        if 'error' in root:break
    else:raise RuntimeError('missing failed transaction trace '+tx)
    nearest=[]
    for f in frames:
        branch=root
        trace=f['traceAddress']
        boundary=[] if root.get('error') else None
        for depth,child in enumerate(trace):
            if branch.get('error'):boundary=trace[:depth]
            branch=branch['calls'][child]
        assert branch['to'].lower()==census.REGISTRY and branch.get('input','0x').lower()==f['action']['input']
        assert bool(branch.get('error'))==bool(f.get('error')) and boundary is not None
        assert (branch.get('output') or '0x').lower()==(f['result']['output'] or '0x')
        nearest.append(boundary)
    path.write_text(json.dumps({'tx':tx,'source':endpoint,'paths':[r['traceAddress'] for r in frames],'ancestors':nearest})+'\n')
    return nearest
