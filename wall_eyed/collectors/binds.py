'''collectors.binds - native WFP permitted-bind collector (EID 5158).'''  
from __future__ import annotations  
  
import subprocess  
from ..tools import system_binary
import xml.etree.ElementTree as ET  
from datetime import datetime, timedelta, timezone  
  
NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'  
QUERY = '*[System[(EventID=5158)]]'  
  
  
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
    out = _wevtutil(['qe', 'Security', '/q:' + QUERY, '/c:' + str(max_events), '/rd:true', '/f:xml'])  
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
        app = fields.get('Application', '')  
        rows.append({  
            'time': stamp,  
            'pid': fields.get('ProcessID', ''),  
            'name': app.rsplit('\\', 1)[-1],  
            'path': app,  
            'protocol': fields.get('Protocol', ''),  
            'local_addr': fields.get('SourceAddress') or fields.get('LocalAddress', ''),  
            'local_port': fields.get('SourcePort') or fields.get('LocalPort', ''),  
        })  
    return rows 
