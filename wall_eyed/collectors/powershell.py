'''collectors.powershell - native PowerShell ScriptBlock collector (EID 4104).'''  
from __future__ import annotations  
  
import os  
import subprocess  
from ..tools import system_binary
import xml.etree.ElementTree as ET  
from datetime import datetime, timedelta, timezone  
  
NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'  
LOG = 'Microsoft-Windows-PowerShell/Operational'  
QUERY = '*[System[(EventID=4104)]]'  
  
  
def _wevtutil(args):  
    try:  
        p = subprocess.run([system_binary("wevtutil")] + args, capture_output=True, text=True, timeout=60)  
    except (OSError, subprocess.SubprocessError):  
        return ''  
    return p.stdout or ''  
  
  
def collect(cfg=None):  
    block = (cfg or {}).get('native_events', {})  
    lookback = int(block.get('lookback_minutes', 15))  
    max_events = int(block.get('max_events', 500))  
    out = _wevtutil(['qe', LOG, '/q:' + QUERY, '/c:' + str(max_events), '/rd:true', '/f:xml'])  
    if not out:  
        return []  
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=lookback)).isoformat(timespec='seconds')[:19]  
    rows = []  
    for chunk in out.split('</Event>'):  
        chunk = chunk.strip()  
        if not chunk:  
            continue  
        try:  
            root = ET.fromstring(chunk + '</Event>')  
        except ET.ParseError:  
            continue  
        fields = {}  
        for item in root.iter(NS + 'Data'):  
            fields[item.get('Name') or ''] = item.text or ''  
        tc = root.find(NS + 'System/' + NS + 'TimeCreated')  
        stamp = tc.get('SystemTime', '') if tc is not None else ''  
        if stamp[:19] and stamp[:19] < cutoff:  
            continue  
        script = fields.get('ScriptBlockText', '')  
        path = fields.get('Path', '')  
        rows.append({  
            'time': stamp,  
            'scriptblock_id': fields.get('ScriptBlockId', ''),  
            'name': os.path.basename(path) if path else '',  
            'path': path,  
            'length': len(script),  
            'text': script[:4000],  
        })  
    return rows 
