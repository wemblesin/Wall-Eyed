'''checks.scriptblock_events - flag suspicious PowerShell ScriptBlock text (EID 4104).'''  
from __future__ import annotations  
  
from ..report import Finding  
  
RULES = [  
    ('encoded_or_obfuscated', ('frombase64string', 'convert.frombase64', '-bxor', ' -enc ')),  
    ('download_cradle', ('downloadstring', 'downloadfile', 'invoke-webrequest', 'net.webclient', 'start-bitstransfer', 'wget ', 'curl ')),  
    ('amsi_bypass', ('amsiinitfailed', 'amsi.dll', 'amsiscanbuffer')),  
    ('credential_access', ('mimikatz', 'lsass', 'sekurlsa', 'kerberoast')),  
    ('persistence', ('schtasks /create', 'reg add', 'hkcu:\\software\\microsoft\\windows\\currentversion\\run')),  
    ('shellcode_or_invoke', ('virtualalloc', 'createthread', 'invoke-expression', 'iex(', 'invoke-command')),  
]  
  
  
def run(cfg, state, sources):  
    if not sources.available(sources.signal_for('scriptblock_events')):
        return [Finding('scriptblock_events', 'skipped', 'scriptblock_events source not configured')]
    events = sources.records('scriptblock_events')  
    if not events:  
        return [Finding('scriptblock_events', 'skipped', 'no scriptblock_events records')]  
  
    out = [Finding('scriptblock_events', 'green', str(len(events)) + ' script block(s) in window')]  
    seen = set()  
    for e in events:  
        sid = e.get('scriptblock_id') or ''  
        if sid and sid in seen:  
            continue  
        if sid:  
            seen.add(sid)  
        text = (e.get('text') or '').lower()  
        if not text:  
            continue  
        for name, needles in RULES:  
            if any(n in text for n in needles):  
                label = e.get('name') or 'powershell'  
                out.append(Finding('scriptblock_events', 'amber', name + ': ' + label + ' :: ' + text.strip()[:120]))  
                break  
    if len(out) == 1:  
        out.append(Finding('scriptblock_events', 'green', 'no suspicious script blocks'))  
    return out 
