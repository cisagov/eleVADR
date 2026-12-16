from __future__ import annotations
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from elevadr_modules.models import AnalysisContext, Finding, ModuleResult
from elevadr_modules.modules.base import AnalysisModule, ModuleMetadata

# A name list in a finding or its summary is cut to this many entries; the finding keeps the true counts. A scan makes a host
# look as if it lost and gained thousands of services, and a summary naming them all was over 500 KB.
MAX_NAMES_IN_SUMMARY = 8
MAX_NAMES_IN_METADATA = 100
MAX_SERVICES_ON_FINDING = 50
MAX_EVIDENCE_FLOWS = 10
# A TCP attempt in one of these Zeek states was never answered, so the host offered nothing: not a service.
UNANSWERED_TCP_STATES = frozenset({"S0", "REJ", "RSTOS0", "SH"})


@dataclass(slots=True)
class _Host:
    """What the findings need from every connection to one host, without keeping the connections."""

    baseline_count: int = 0
    baseline_services: set[str] = field(default_factory=set)
    post_count: int = 0
    post_services: set[str] = field(default_factory=set)
    post_sample: list[tuple[float, dict[str, Any]]] = field(default_factory=list)  # the first few after the baseline, in file order


class ServiceDisappearanceReplacementModule(AnalysisModule):
    metadata=ModuleMetadata(id="service_disappearance_replacement",name="Service Disappearance / Replacement",description="Detects OT endpoints where a baseline service disappears and a different service appears after the baseline.",category="security_analysis",required_logs=("conn",))
    def analyze(self,context:AnalysisContext)->ModuleResult:
        p=_policy(context.metadata); baseline=float(p.get('baseline_seconds',300) or 300); minbase=int(p.get('minimum_baseline_observations',3) or 3); ot={str(x) for x in p.get('ot_hosts',[])} or _ot_hosts(context.metadata)
        skip_unanswered=p.get('ignore_unanswered_attempts') is not False
        skipped_unanswered=0

        def qualifying():
            nonlocal skipped_unanswered
            for r in context.connections:
                ts=_float(_first(r,'timestamp','ts')); dst=str(_first(r,'destination_ip','id.resp_h') or ''); svc=_service(r)
                if ts is None or not dst or not svc or (ot and dst not in ot):continue
                if skip_unanswered and _unanswered(r):
                    skipped_unanswered+=1
                    continue
                yield ts,dst,svc,r

        # The baseline is anchored to the earliest qualifying connection, so that has to be known before any is classified.
        start=None; observations=0
        for ts,_dst,_svc,_r in qualifying():
            start=ts if start is None else min(start,ts); observations+=1
        skipped_first_pass=skipped_unanswered; skipped_unanswered=0
        if not observations:return ModuleResult(self.metadata.id,[],{'observations':0,'findings':0},{'inspected_logs':['conn'],'skipped_unanswered_attempts':skipped_first_pass},[])
        end=start+baseline; by=defaultdict(_Host)
        for ts,dst,svc,r in qualifying():
            h=by[dst]
            if ts<=end:
                h.baseline_count+=1; h.baseline_services.add(svc)
            else:
                h.post_count+=1; h.post_services.add(svc)
                if len(h.post_sample)<MAX_EVIDENCE_FLOWS:h.post_sample.append((ts,r))
        findings=[]
        for host,h in sorted(by.items()):
            if h.baseline_count<minbase or not h.post_count:continue
            b=h.baseline_services; a=h.post_services; disappeared=sorted(b-a); appeared=sorted(a-b)
            if not disappeared or not appeared:continue
            findings.append(Finding(title="OT service disappeared and was replaced",severity="medium",summary=f"{host} lost baseline service(s) {_names(disappeared)} and exposed new service(s) {_names(appeared)} after baseline.",confidence="medium",detection_basis="derived",devices=[host],services=sorted(b|a)[:MAX_SERVICES_ON_FINDING],flows=[x[1] for x in h.post_sample],timestamps=[x[0] for x in h.post_sample],tags=['ot','service-drift','replacement'],metadata={'baseline_services':sorted(b)[:MAX_NAMES_IN_METADATA],'disappeared_services':disappeared[:MAX_NAMES_IN_METADATA],'new_services':appeared[:MAX_NAMES_IN_METADATA],'baseline_service_count':len(b),'disappeared_service_count':len(disappeared),'new_service_count':len(appeared),'baseline_end':end}))
        return ModuleResult(self.metadata.id,findings,{'observations':observations,'hosts':len(by),'findings':len(findings)},{'inspected_logs':['conn'],'baseline_start':start,'baseline_end':end,'skipped_unanswered_attempts':skipped_unanswered if skipped_unanswered else skipped_first_pass},[])
def _names(values):
    shown=', '.join(values[:MAX_NAMES_IN_SUMMARY])
    return shown if len(values)<=MAX_NAMES_IN_SUMMARY else f"{shown} and {len(values)-MAX_NAMES_IN_SUMMARY:,} more ({len(values):,} in all)"
def _unanswered(r):
    proto=str(_first(r,'protocol','proto') or '').lower()
    return proto=='tcp' and str(_first(r,'zeek_state','conn_state') or '').upper() in UNANSWERED_TCP_STATES
def _service(r):
    s=str(_first(r,'service') or '').strip().lower(); p=_first(r,'destination_port','id.resp_p'); proto=str(_first(r,'protocol','proto') or '').lower()
    return s if s and s!='-' else (f"{proto}/{p}" if p not in (None,'') else '')
def _ot_hosts(m):
    out=set()
    for a in m.get('asset_inventory',[]) if isinstance(m.get('asset_inventory'),list) else []:
        if str(a.get('role','')).lower()=='ot' or any(t in str(a.get('asset_type','')).lower() for t in ('plc','rtu','hmi','controller')):
            if a.get('ip'):out.add(str(a['ip']))
            out.update(str(x) for x in a.get('ips',[]) if x)
    return out
def _first(r,*ks):
    for k in ks:
        if r.get(k) not in (None,''):return r[k]
def _float(v):
    try:return float(v)
    except (TypeError,ValueError):return None
def _policy(m):
    v=m.get('service_disappearance_replacement_policy'); return dict(v) if isinstance(v,dict) else {}
