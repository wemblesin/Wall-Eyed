'''checks.bound_ports - listener inventory from native 5158 events.'''  
from __future__ import annotations  
  
from ..report import Finding  
  
  
def run(cfg, state, sources):  
    events = sources.records('bound_ports')  
    if not events:  
        return [Finding('bound_ports', 'skipped', 'no bound_ports records')]  
  
    current = set()  
    for e in events:  
        addr = e.get('local_addr') or ''  
        port = str(e.get('local_port') or '')  
        if port:  
            current.add(addr + ':' + port)  
  
    prev = state.get('bound_ports')  
    state['bound_ports'] = sorted(current)  
  
    out = [Finding('bound_ports', 'green', str(len(current)) + ' bound port(s) in window')]  
    if prev is None:  
        out.append(Finding('bound_ports', 'green', 'baseline established'))  
        return out  
  
    added = sorted(current - set(prev))  
    if added:  
        for a in added[:10]:  
            out.append(Finding('bound_ports', 'amber', 'new listener: ' + a))  
    else:  
        out.append(Finding('bound_ports', 'green', 'no new bound ports since baseline'))  
    return out 
