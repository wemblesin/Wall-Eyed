'''checks.network_observer - snetd-equivalent feed matching over 5156 connection events.'''  
from __future__ import annotations  
  
import ipaddress  
import time  
from pathlib import Path  
  
from ..config import resolve_path  
from ..report import Finding  
  
FEEDS = [  
    ('spamhaus-drop.txt', 'spamhaus_drop'),  
    ('spamhaus-dropv6.txt', 'spamhaus_drop'),  
    ('tor-exits.txt', 'tor_exit'),  
    ('feodo.txt', 'feodo_c2'),  
]  
  
  
def _parse_feed(path):  
    nets = []  
    count = 0  
    try:  
        lines = Path(path).read_text(encoding='utf-8', errors='ignore').splitlines()  
    except OSError:  
        return nets, count  
    for line in lines:  
        s = line.strip()  
        if not s or s.startswith(';') or s.startswith('#'):  
            continue  
        token = s.split()[0].split(';')[0].strip()  
        if not token or token.lower() == 'dstip':  
            continue  
        try:  
            if '/' in token:  
                nets.append(ipaddress.ip_network(token, strict=False))  
            else:  
                nets.append(ipaddress.ip_network(ipaddress.ip_address(token), strict=False))  
            count += 1  
        except ValueError:  
            continue  
    return nets, count  
  
  
def _in_net(addr, nets):  
    try:  
        ip = ipaddress.ip_address(addr.strip())  
    except ValueError:  
        return False  
    for n in nets:  
        if ip.version == n.version and ip in n:  
            return True  
    return False  
  
  
def run(cfg, state, sources):  
    events = sources.records('connection_events')  
    if not events:  
        return [Finding('network_observer', 'skipped', 'no connection_events records')]  
  
    feeds_dir = resolve_path(cfg, 'feeds_dir')  
    if not (feeds_dir and feeds_dir.exists()):  
        return [Finding('network_observer', 'skipped', 'feeds_dir not configured or not found')]  
  
    loaded = []  
    oldest = None  
    total = 0  
    for name, rule in FEEDS:  
        p = feeds_dir / name  
        if not p.exists():  
            continue  
        nets, n = _parse_feed(p)  
        if not nets:  
            continue  
        loaded.append((name, rule, nets))  
        total += n  
        mtime = p.stat().st_mtime  
        oldest = mtime if oldest is None else min(oldest, mtime)  
  
    out = [Finding('network_observer', 'green',  
                   str(len(events)) + ' connection event(s) checked against ' + str(total) + ' listed range(s) in ' + str(len(loaded)) + ' feed(s)')]  
  
    limit_h = cfg.get('thresholds', {}).get('snetd_feed_stale_hours', 13)  
    if oldest is not None:  
        age_h = (time.time() - oldest) / 3600.0  
        if age_h > limit_h:
            out.append(Finding('network_observer', 'amber',  
                           'feeds stale: oldest is ' + str(round(age_h, 1)) + ' h old (limit ' + str(limit_h) + ' h)'))  
        else:  
            out.append(Finding('network_observer', 'green',  
                           'feeds fresh: oldest ' + str(round(age_h, 1)) + ' h'))  
  
    hits = 0  
    for e in events:  
        dst = e.get('dst_addr') or ''  
        if not dst:  
            continue  
        for name, rule, nets in loaded:  
            if _in_net(dst, nets):  
                hits += 1  
                who = e.get('name') or '?'  
                out.append(Finding('network_observer', 'amber',  
                               rule + ': ' + who + ' to ' + dst + ':' + str(e.get('dst_port') or '') + ' (' + name + ')'))  
                break  
    if hits == 0:  
        out.append(Finding('network_observer', 'green', 'no connections to listed networks'))  
    return out 
