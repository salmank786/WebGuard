# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Persistent, opt-in SSL certificate inventory and monitoring for WebGuard.
Monitoring performs ordinary TLS handshakes only; it never renews or changes certificates.
"""
import json, sqlite3, threading, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
import cert_intel

DB = Path(__file__).with_name('certificate_monitor.sqlite3')
LOCK = threading.RLock()

def connect():
    c=sqlite3.connect(DB, timeout=15); c.row_factory=sqlite3.Row
    c.execute('''CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, url TEXT UNIQUE, enabled INTEGER NOT NULL DEFAULT 1, interval_minutes INTEGER NOT NULL DEFAULT 1440, next_run REAL NOT NULL DEFAULT 0, last_error TEXT, created TEXT NOT NULL)''')
    c.execute('''CREATE TABLE IF NOT EXISTS readings(id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL, checked TEXT NOT NULL, fingerprint TEXT, issuer TEXT, not_after TEXT, days_remaining INTEGER, tls_version TEXT, cipher TEXT, grade TEXT, risk_score INTEGER, report TEXT NOT NULL, FOREIGN KEY(target_id) REFERENCES targets(id))''')
    c.commit(); return c

def normalise(url):
    p=urlsplit((url or '').strip())
    if p.scheme!='https' or not p.hostname or p.username or p.password: raise ValueError('Enter a valid https:// URL.')
    if p.path not in ('','/') or p.query or p.fragment: raise ValueError('Enter the site origin only, e.g. https://example.com')
    return f'https://{p.hostname.lower()}:{p.port or 443}'

def assess(url):
    u=normalise(url); p=urlsplit(u); r=cert_intel.to_dict(cert_intel.analyze(p.hostname,p.port or 443))
    # TLS 1.2/1.3 capability probes are isolated handshakes; unsupported means handshake did not negotiate.
    import ssl, socket
    probes={}
    for label, version in [('TLS 1.2',ssl.TLSVersion.TLSv1_2),('TLS 1.3',ssl.TLSVersion.TLSv1_3)]:
        try:
            ctx=ssl.create_default_context(); ctx.minimum_version=version; ctx.maximum_version=version
            with socket.create_connection((p.hostname,p.port or 443),timeout=5) as raw:
                with ctx.wrap_socket(raw,server_hostname=p.hostname) as s: probes[label]={'supported':True,'cipher':(s.cipher() or ('',))[0]}
        except Exception as e: probes[label]={'supported':False,'reason':str(e)[:180]}
    r['protocol_comparison']=probes
    return u,r

def add(url, interval=1440):
    u=normalise(url); interval=max(60,min(10080,int(interval)))
    with LOCK:
        c=connect(); c.execute('INSERT OR IGNORE INTO targets(url,interval_minutes,next_run,created) VALUES(?,?,?,?)',(u,interval,0,datetime.now(timezone.utc).isoformat())); c.execute('UPDATE targets SET enabled=1,interval_minutes=? WHERE url=?',(interval,u)); c.commit(); row=c.execute('SELECT * FROM targets WHERE url=?',(u,)).fetchone(); c.close()
    run_one(row['id']); return u

def run_one(target_id):
    c=connect(); t=c.execute('SELECT * FROM targets WHERE id=? AND enabled=1',(target_id,)).fetchone(); c.close()
    if not t:return None
    try:
        u,r=assess(t['url']); now=datetime.now(timezone.utc).isoformat()
        with LOCK:
            c=connect(); prev=c.execute('SELECT fingerprint,issuer FROM readings WHERE target_id=? ORDER BY id DESC LIMIT 1',(target_id,)).fetchone()
            r['change']={'fingerprint_changed':bool(prev and prev['fingerprint']!=r['sha256_fingerprint']), 'issuer_changed':bool(prev and prev['issuer']!=r['issuer'])}
            c.execute('INSERT INTO readings(target_id,checked,fingerprint,issuer,not_after,days_remaining,tls_version,cipher,grade,risk_score,report) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(target_id,now,r['sha256_fingerprint'],r['issuer'],r['not_after'],r['days_remaining'],r['tls_version'],r['cipher'],r['grade'],r['risk_score'],json.dumps(r)))
            c.execute('UPDATE targets SET next_run=?,last_error=NULL WHERE id=?',(time.time()+t['interval_minutes']*60,target_id)); c.commit(); c.close()
        return r
    except Exception as e:
        with LOCK:
            c=connect(); c.execute('UPDATE targets SET next_run=?,last_error=? WHERE id=?',(time.time()+300,str(e)[:300],target_id)); c.commit(); c.close()
        raise

def snapshot():
    c=connect(); rows=c.execute('SELECT t.*,r.checked,r.days_remaining,r.grade,r.risk_score,r.fingerprint,r.issuer,r.not_after,r.tls_version,r.cipher,r.report FROM targets t LEFT JOIN readings r ON r.id=(SELECT MAX(id) FROM readings WHERE target_id=t.id) ORDER BY t.id DESC').fetchall(); out=[]
    for x in rows:
        d=dict(x); d['latest']=json.loads(d.pop('report')) if d.get('report') else None; out.append(d)
    c.close(); return out

def history(target_id, limit=100):
    c=connect(); rows=c.execute('SELECT id,checked,fingerprint,issuer,not_after,days_remaining,tls_version,cipher,grade,risk_score FROM readings WHERE target_id=? ORDER BY id DESC LIMIT ?', (int(target_id),min(500,max(1,int(limit))))).fetchall(); c.close(); return [dict(x) for x in rows]

def alerts():
    a=[]
    for t in snapshot():
        if t.get('days_remaining') is None: continue
        if t['days_remaining']<0: level='critical'; msg='Certificate expired'
        elif t['days_remaining']<=7: level='critical'; msg='Certificate expires within 7 days'
        elif t['days_remaining']<=30: level='high'; msg='Certificate expires within 30 days'
        elif t.get('latest',{}).get('change',{}).get('issuer_changed'): level='high'; msg='Certificate issuer changed'
        elif t.get('latest',{}).get('change',{}).get('fingerprint_changed'): level='medium'; msg='Certificate fingerprint changed'
        elif not t['latest'].get('chain_trusted') or not t['latest'].get('hostname_match'): level='high'; msg='Certificate trust or hostname issue'
        else: continue
        a.append({'url':t['url'],'severity':level,'message':msg,'days_remaining':t['days_remaining']})
    return a

def renewal_notices():
    """Dashboard-only notices: renewal due soon, or a renewal WebGuard has just observed (last 7 days)."""
    out=[]; now=datetime.now(timezone.utc)
    for t in snapshot():
        if t.get('days_remaining') is None: continue
        ev=[e for e in timeline(t['id'])['events'] if e['kind']=='renewed']
        if ev:
            try:
                if (now-datetime.fromisoformat(ev[-1]['at'])).days<=7: out.append({'url':t['url'],'kind':'renewed','message':'Renewal observed: a new certificate with a later expiry is now being served','at':ev[-1]['at']})
            except ValueError: pass
        if 0<=t['days_remaining']<=30: out.append({'url':t['url'],'kind':'due','message':f"Renewal due: {t['days_remaining']} day(s) left. WebGuard does not renew certificates; renew with the site administrator or ACME tooling.",'at':None})
    return out

def _events(rows):
    """Turn ascending readings into timeline events: first seen, renewed, certificate/issuer change."""
    ev=[]; prev=None
    for r in rows:
        if prev is None:
            ev.append({'at':r['checked'],'kind':'first','text':'First reading saved'})
        elif prev['fingerprint']!=r['fingerprint']:
            renewed=bool(prev['not_after'] and r['not_after'] and r['not_after']>prev['not_after'])
            if prev['issuer']!=r['issuer']: ev.append({'at':r['checked'],'kind':'issuer','text':'Issuer changed: '+str(prev['issuer'])+' → '+str(r['issuer'])})
            ev.append({'at':r['checked'],'kind':'renewed' if renewed else 'changed','text':'Certificate renewed (new expiry date)' if renewed else 'Certificate replaced'})
        prev=r
    return ev

def timeline(target_id, limit=200):
    c=connect(); rows=[dict(x) for x in c.execute('SELECT checked,fingerprint,issuer,not_after,days_remaining,tls_version,grade,risk_score FROM readings WHERE target_id=? ORDER BY id DESC LIMIT ?',(int(target_id),min(500,max(1,int(limit))))).fetchall()]; c.close()
    rows.reverse(); return {'points':rows,'events':_events(rows)}

_COMPARE=[('issuer','Issuer'),('subject_cn','Subject'),('not_before','Valid from'),('not_after','Valid until'),('key_type','Key type'),('key_size','Key size'),('signature_algorithm','Signature algorithm'),('tls_version','TLS version'),('cipher','Cipher'),('sha256_fingerprint','SHA-256 fingerprint'),('grade','Grade'),('risk_score','Risk score')]

def compare(target_id):
    """Compare the newest stored certificate with the most recent earlier, different certificate."""
    c=connect(); rows=c.execute('SELECT fingerprint,report FROM readings WHERE target_id=? ORDER BY id DESC LIMIT 500',(int(target_id),)).fetchall(); c.close()
    if not rows: return {'available':False,'reason':'No readings yet.'}
    new=json.loads(rows[0]['report']); old=None
    for r in rows[1:]:
        if r['fingerprint']!=rows[0]['fingerprint']: old=json.loads(r['report']); break
    if not old: return {'available':False,'reason':'Only one certificate has been seen so far. A comparison appears after the certificate changes or is renewed.'}
    return {'available':True,'fields':[{'label':l,'old':old.get(k),'new':new.get(k),'changed':old.get(k)!=new.get(k)} for k,l in _COMPARE]}

def remove(target_id):
    c=connect(); c.execute('DELETE FROM readings WHERE target_id=?',(int(target_id),)); c.execute('DELETE FROM targets WHERE id=?',(int(target_id),)); c.commit(); c.close()

_stop=threading.Event(); _started=False
def start_worker():
    global _started
    if _started:return
    _started=True
    def work():
        while not _stop.wait(30):
            try:
                c=connect(); due=c.execute('SELECT id FROM targets WHERE enabled=1 AND next_run<=?',(time.time(),)).fetchall(); c.close()
                for row in due:
                    try:run_one(row['id'])
                    except Exception:pass
            except Exception:pass
    threading.Thread(target=work,name='webguard-certificate-monitor',daemon=True).start()
