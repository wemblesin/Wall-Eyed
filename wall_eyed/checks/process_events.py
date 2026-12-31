'''checks.process_events - flag suspicious cmdlines in native 4688 events.''' 
from __future__ import annotations  
 
from ..report import Finding  
 
RULES = [  
    ('encoded_command', ('-enc', 'frombase64string', 'encodedcommand')),  
    ('download_cradle', ('downloadstring', 'invoke-expression', 'iex(', 'net.webclient', 'start-bitstransfer')),  
    ('lolbin_download', ('certutil', 'mshta', 'regsvr32', 'bitsadmin')),  
    ('hidden_window', ('-windowstyle hidden', '-w hidden', '-w 1')),  
]  
 
 
def run(cfg, state, sources):  
    events = sources.records('process_events')  
    if not events:  
        return [Finding('process_events', 'skipped', 'no process_events records')]  
 
    out = [Finding('process_events', 'green', str(len(events)) + ' process creation event(s) in window')]  
    flagged = 0  
    for e in events:  
        cmd = (e.get('cmdline') or '').lower()  
        if not cmd:  
            continue  
        for name, needles in RULES:  
            if any(n in cmd for n in needles):  
                flagged += 1  
                out.append(Finding('process_events', 'amber', name + ': ' + (e.get('name') or '?') + ' :: ' + cmd[:120]))  
                break  
    if flagged == 0:  
        out.append(Finding('process_events', 'green', 'no suspicious command lines'))  
    return out  
