# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Owner-managed Gmail/Microsoft OAuth email delivery with SMTP fallback.

OAuth app registrations are supplied by the WebGuard owner. Tokens are Fernet-encrypted
at rest. Redirect URI: http://127.0.0.1:8787/owner/email/callback
"""
import base64, json, os, secrets, smtplib, ssl, time
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlencode

import requests
from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parent.parent
CFG = ROOT / 'email_oauth_settings.json'
TOKEN_FILE = ROOT / 'secure' / 'email_tokens.enc'
KEY_FILE = ROOT / 'secure' / 'email_token.key'
REDIRECT = 'http://127.0.0.1:8787/owner/email/callback'
PENDING = {}


def _fernet():
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not KEY_FILE.exists():
        tmp = KEY_FILE.with_suffix('.tmp')
        tmp.write_bytes(Fernet.generate_key())
        try: os.chmod(tmp, 0o600)
        except OSError: pass
        try: tmp.replace(KEY_FILE)
        except FileExistsError: tmp.unlink(missing_ok=True)
    try: os.chmod(KEY_FILE, 0o600)
    except OSError: pass
    return Fernet(KEY_FILE.read_bytes())


def _read_cfg():
    try:
        cfg=json.loads(CFG.read_text('utf-8'))
        if cfg.get('client_secret_enc'):
            cfg['client_secret']=_fernet().decrypt(cfg.pop('client_secret_enc').encode()).decode()
        return cfg
    except (OSError, ValueError, InvalidToken): return {}


def save_config(provider, client_id, client_secret, sender):
    if provider not in ('gmail', 'microsoft'):
        raise ValueError('Choose Gmail or Microsoft 365.')
    if not client_id.strip() or not client_secret.strip() or '@' not in sender:
        raise ValueError('Client ID, client secret and sender email are required.')
    cfg = _read_cfg()
    # Changing provider/app registration invalidates any previously authorised token.
    changed = (cfg.get('provider') != provider or cfg.get('client_id') != client_id.strip()
               or cfg.get('sender') != sender.strip() or cfg.get('client_secret') != client_secret.strip())
    if changed:
        TOKEN_FILE.unlink(missing_ok=True)
    cfg.update(provider=provider, client_id=client_id.strip(), sender=sender.strip())
    cfg.pop('client_secret', None)
    cfg['client_secret_enc'] = _fernet().encrypt(client_secret.strip().encode()).decode()
    # Atomic replacement prevents a partial JSON file if the process exits during a write.
    tmp = CFG.with_suffix('.json.tmp')
    tmp.write_text(json.dumps(cfg, indent=2), encoding='utf-8')
    try: os.chmod(tmp, 0o600)
    except OSError: pass
    tmp.replace(CFG)
    try: os.chmod(CFG, 0o600)
    except OSError: pass


def _token_read():
    try: return json.loads(_fernet().decrypt(TOKEN_FILE.read_bytes()).decode())
    except (OSError, InvalidToken, ValueError): return {}


def _token_write(tokens):
    TOKEN_FILE.write_bytes(_fernet().encrypt(json.dumps(tokens).encode()))
    try: os.chmod(TOKEN_FILE, 0o600)
    except OSError: pass


def begin(provider):
    cfg = _read_cfg()
    if cfg.get('provider') != provider or not cfg.get('client_id') or not cfg.get('client_secret'):
        raise ValueError('Save the provider client ID and secret first.')
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(__import__('hashlib').sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    PENDING[state] = {'provider': provider, 'verifier': verifier, 'created': time.time()}
    if provider == 'gmail':
        endpoint = 'https://accounts.google.com/o/oauth2/v2/auth'
        params = {'client_id':cfg['client_id'],'redirect_uri':REDIRECT,'response_type':'code','scope':'https://www.googleapis.com/auth/gmail.send','access_type':'offline','prompt':'consent','state':state,'code_challenge':challenge,'code_challenge_method':'S256'}
    else:
        endpoint = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize'
        params = {'client_id':cfg['client_id'],'redirect_uri':REDIRECT,'response_type':'code','response_mode':'query','scope':'offline_access https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read','state':state,'code_challenge':challenge,'code_challenge_method':'S256'}
    return endpoint + '?' + urlencode(params)


def finish(state, code):
    pending = PENDING.pop(state, None)
    if not pending or time.time() - pending['created'] > 600:
        raise ValueError('OAuth state expired. Start the connection again.')
    cfg = _read_cfg(); provider = pending['provider']
    endpoint = ('https://oauth2.googleapis.com/token' if provider == 'gmail' else 'https://login.microsoftonline.com/common/oauth2/v2.0/token')
    data = {'client_id':cfg['client_id'],'client_secret':cfg['client_secret'],'code':code,'redirect_uri':REDIRECT,'grant_type':'authorization_code','code_verifier':pending['verifier']}
    response = requests.post(endpoint, data=data, timeout=25); response.raise_for_status()
    tok = response.json(); tok.update(provider=provider, obtained_at=time.time(), sender=cfg['sender'])
    old = _token_read()
    if old.get('provider') == provider:
        tok.setdefault('refresh_token', old.get('refresh_token'))
    if not tok.get('refresh_token'):
        raise ValueError('Provider did not return a refresh token. Reconnect and grant offline access.')
    _token_write(tok)


def _access_token():
    tok = _token_read(); cfg = _read_cfg()
    if not tok or tok.get('provider') != cfg.get('provider'):
        raise RuntimeError('Email account is not connected.')
    if time.time() < tok.get('obtained_at', 0) + tok.get('expires_in', 0) - 90:
        return tok['access_token'], tok
    endpoint = ('https://oauth2.googleapis.com/token' if tok['provider']=='gmail' else 'https://login.microsoftonline.com/common/oauth2/v2.0/token')
    data = {'client_id':cfg['client_id'],'client_secret':cfg['client_secret'],'refresh_token':tok.get('refresh_token'),'grant_type':'refresh_token'}
    if tok['provider']=='microsoft': data['scope']='offline_access https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read'
    r=requests.post(endpoint,data=data,timeout=25); r.raise_for_status(); fresh=r.json()
    fresh.update(provider=tok['provider'],sender=tok['sender'],obtained_at=time.time())
    fresh.setdefault('refresh_token',tok.get('refresh_token')); _token_write(fresh)
    return fresh['access_token'], fresh


def _send(to, subject, body):
    cfg=_read_cfg(); access,tok=_access_token(); msg=EmailMessage()
    msg['To']=to; msg['From']=tok['sender']; msg['Subject']=subject; msg.set_content(body)
    if tok['provider']=='gmail':
        raw=base64.urlsafe_b64encode(msg.as_bytes()).decode().rstrip('=')
        r=requests.post('https://gmail.googleapis.com/gmail/v1/users/me/messages/send',headers={'Authorization':f'Bearer {access}'},json={'raw':raw},timeout=25)
    else:
        r=requests.post('https://graph.microsoft.com/v1.0/me/sendMail',headers={'Authorization':f'Bearer {access}'},json={'message':{'subject':subject,'body':{'contentType':'Text','content':body},'toRecipients':[{'emailAddress':{'address':to}}]},'saveToSentItems':True},timeout=25)
    r.raise_for_status()


def _smtp_send(to, subject, body):
    cfg=json.loads((ROOT/'email_settings.json').read_text('utf-8'))
    if not all(cfg.get(k) for k in ('host','port','email','password')): raise RuntimeError('SMTP fallback is not configured.')
    m=EmailMessage(); m['To']=to; m['From']=cfg['email']; m['Subject']=subject; m.set_content(body)
    with smtplib.SMTP(cfg['host'],int(cfg['port']),timeout=20) as s:
        s.starttls(context=ssl.create_default_context()); s.login(cfg['email'],cfg['password']); s.send_message(m)


def _record(to, outcome, detail=''):
    from datetime import datetime, timezone
    path=ROOT/'data'/'email_delivery.jsonl'; path.parent.mkdir(parents=True,exist_ok=True)
    row={'time':datetime.now(timezone.utc).isoformat(),'recipient':to,'outcome':outcome,'detail':detail[:240]}
    with path.open('a',encoding='utf-8') as f: f.write(json.dumps(row)+'\n')


def _oauth_connected(cfg=None, tok=None):
    cfg = cfg if cfg is not None else _read_cfg()
    tok = tok if tok is not None else _token_read()
    return bool(cfg.get('provider') and tok.get('provider') == cfg.get('provider')
                and tok.get('access_token') and tok.get('refresh_token'))


def send(to, subject, body):
    cfg=_read_cfg()
    try:
        if _oauth_connected(cfg):
            _send(to,subject,body)
        elif _smtp_ready():
            _smtp_send(to,subject,body)
        else:
            raise RuntimeError('Email is not configured. Connect Gmail or Microsoft 365, or configure SMTP fallback.')
        _record(to,'sent')
    except Exception as exc:
        _record(to,'failed',type(exc).__name__+': '+str(exc))
        raise


def test_delivery(to):
    send(to,'WebGuard email connection test','WebGuard successfully sent this test message. Email delivery is configured.')


def history(limit=30):
    path=ROOT/'data'/'email_delivery.jsonl'
    try: rows=[json.loads(x) for x in path.read_text('utf-8').splitlines() if x.strip()]
    except (OSError,ValueError): rows=[]
    return list(reversed(rows[-max(1,min(limit,100)):]))


def status():
    cfg=_read_cfg(); tok=_token_read()
    return {'provider':cfg.get('provider'),'sender':cfg.get('sender'),'connected':_oauth_connected(cfg, tok),'smtp_fallback_available':_smtp_ready(),'redirect_uri':REDIRECT}


def _smtp_ready():
    try:
        x=json.loads((ROOT/'email_settings.json').read_text('utf-8'))
        return bool(x.get('host') and x.get('port') and x.get('email') and x.get('password'))
    except (OSError,ValueError): return False


def disconnect(): TOKEN_FILE.unlink(missing_ok=True)
