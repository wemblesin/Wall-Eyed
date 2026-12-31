'''checks.connection_events - flag notable connections in native 5156 events.'''  
from __future__ import annotations  
  
from ..report import Finding  
  
  
def _inbound(d):  
    return str(d).lower() in ('inbound', '%%14592')  
  
  
def _is_local(addr):  
    a = (addr or '').lower()  
    if not a:  
        return False  
    if a in ('::1', '0.0.0.0', '::'):  
        return True  
    if a.startswith('127.') or a.startswith('10.') or a.startswith('192.168.'):  
        return True  
    if a.startswith('172.') or a.startswith('fe80'):  
        return True  
    return False  
  
  
def run(cfg, state, sources):  
    events = sources.records('connection_events')  
    if not events:  
        return [Finding('connection_events', 'skipped', 'no connection_events records')]  
  
    inbound = 0  
    flagged = 0  
    out = []  
    for e in events:  
        d = _inbound(e.get('direction'))  
        if d:  
            inbound += 1  
        src = e.get('src_addr') or ''  
        dst = e.get('dst_addr') or ''  
        name = e.get('name') or '?'  
        path = (e.get('path') or '').lower()  
  
        if d and not _is_local(src):  
            flagged += 1  
            out.append(Finding('connection_events', 'amber',  
                               'inbound_external: ' + name + ' from ' + src + ':' + str(e.get('src_port') or '') + ' to ' + str(e.get('dst_port') or '')))  
            continue  
        if not d and ('\\appdata\\' in path or '\\temp\\' in path) and not _is_local(dst):  
            flagged += 1  
            out.append(Finding('connection_events', 'amber',  
                               'user_dir_outbound: ' + name + ' to ' + dst + ':' + str(e.get('dst_port') or '')))  
  
    head = [Finding('connection_events', 'green',  
                    str(len(events)) + ' connection event(s) in window (' + str(inbound) + ' inbound)')]  
    if flagged == 0:  
        head.append(Finding('connection_events', 'green', 'no notable connections'))  
    return head + out 
