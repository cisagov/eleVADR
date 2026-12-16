from __future__ import annotations
from collections import defaultdict
from elevadr_modules.models import Finding, ModuleResult
from elevadr_modules.modules.base import AnalysisModule, ModuleMetadata
from elevadr_modules.modules._grouping import group_by, merge_findings

RESET_STATES={'RSTO','RSTR','RSTOS0','RSTRH','REJ','SHR','SH'}
class TcpResetAbortSurgeModule(AnalysisModule):
    metadata=ModuleMetadata(id="tcp_reset_abort_surge",name="TCP Reset / Connection-Abort Surge",description="Detects bursts of reset/rejected/aborted TCP sessions against the same destination.",category="security_analysis",required_logs=("conn",))
    def analyze(self,context):
        pol=_policy(context.metadata); minimum=int(pol.get('minimum_events',10) or 10); window=float(pol.get('window_seconds',60) or 60); ratio=float(pol.get('minimum_failure_ratio',0.6) or 0.6)
        rows=[]
        for r in context.connections:
            if str(_first(r,'protocol','proto') or '').lower() not in ('tcp',''):continue
            try:t=float(_first(r,'timestamp','ts'))
            except (TypeError,ValueError):continue
            if t!=t or t in (float('inf'),float('-inf')):continue
            rows.append({'ts':t,'src':str(_first(r,'source_ip','id.orig_h') or ''),'dst':str(_first(r,'destination_ip','id.resp_h') or ''),'state':str(_first(r,'connection_state','conn_state','zeek_state','state') or ''),'raw':r})
        by=defaultdict(list)
        for r in rows:
            if r['dst']:by[r['dst']].append(r)
        fs=[]
        for dst,allrows in sorted(by.items()):
            allrows=sorted(allrows,key=lambda x:x['ts']); best=None
            # Sliding window: rows are in time order, so the rows within ``window`` of row i are the contiguous run
            # i..j-1, and j only moves forward. A prefix count of reset-state rows gives each window's failures.
            n=len(allrows); prefix=[0]
            for x in allrows:prefix.append(prefix[-1]+(1 if x['state'].upper() in RESET_STATES else 0))
            j=0
            for i,a in enumerate(allrows):
                if j<i:j=i
                while j<n and allrows[j]['ts']-a['ts']<=window:j+=1
                size=j-i; failures=prefix[j]-prefix[i]
                if failures>=minimum and failures/max(1,size)>=ratio and (best is None or failures>best[2]):best=(i,j,failures)
            if best:best=(allrows[best[0]:best[1]],[x for x in allrows[best[0]:best[1]] if x['state'].upper() in RESET_STATES])
            if best:
                cur,bad=best; srcs=sorted({x['src'] for x in bad if x['src']}); fs.append(Finding(title="TCP reset / connection-abort surge observed",severity="medium",summary=f"{len(bad)} reset/rejected TCP sessions targeted {dst} within {window:g} seconds.",confidence="high",detection_basis="derived",devices=[dst,*srcs[:5]],services=sorted({str(_first(x['raw'],'service') or 'tcp') for x in bad}),flows=[x['raw'] for x in bad[:10]],timestamps=[x['ts'] for x in bad[:10]],tags=['tcp','availability','reset-surge'],metadata={'failure_events':len(bad),'window_connections':len(cur),'failure_ratio':len(bad)/len(cur),'window_seconds':window,'sources':srcs,'states':sorted({x['state'] for x in bad})}))
        ungrouped=len(fs)
        # One host failing against many destinations (a scan) is one event.
        fs,groups=group_by(fs,lambda f:f.metadata['sources'][0] if len(f.metadata['sources'])==1 else None,5)
        for src,members in groups.items():
            dsts=sorted({m.devices[0] for m in members}); total=sum(m.metadata['failure_events'] for m in members)
            fs.append(merge_findings(members,title="TCP reset / connection-abort surge observed",summary=f"{total} reset/rejected TCP sessions from {src} targeted {len(dsts)} destinations ({', '.join(dsts[:6])}{', ...' if len(dsts)>6 else ''}) within {window:g}-second windows.",extra_tags=['fan-out'],metadata={'source':src,'destinations':dsts[:500],'failure_events':total,'window_seconds':window,'states':sorted({s for m in members for s in m.metadata['states']})}))
        return ModuleResult(self.metadata.id,fs,{'tcp_connections':len(rows),'destinations':len(by),'findings':len(fs),'ungrouped_findings':ungrouped},{'inspected_logs':['conn'],'failure_states':sorted(RESET_STATES)},[])
def _policy(m):
    v=m.get('tcp_reset_abort_policy');return dict(v) if isinstance(v,dict) else {}
def _first(r,*ks):
    for k in ks:
        if r.get(k) not in (None,''):return r[k]
