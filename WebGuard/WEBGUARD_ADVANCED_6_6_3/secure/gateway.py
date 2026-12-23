# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""FastAPI front door: license + login, then the existing WebGuard (Flask) app."""
import base64, contextlib, html, sys, threading, time
from pathlib import Path
from urllib.parse import urlsplit

from a2wsgi import WSGIMiddleware
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import accounts, iis, store, email_service

LOGO = base64.b64encode((Path(__file__).resolve().parent.parent / 'website/static/img/cyberdog.svg').read_bytes()).decode()
SIGNUPS = []   # times of recent sign-ups

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'website'))
import server  # noqa: E402  (the original WebGuard application)

HOSTS = {'127.0.0.1:8787', 'localhost:8787'}
COOKIE = 'webguard_session'
FAILS = []   # times of recent failed logins


@contextlib.asynccontextmanager
async def lifespan(_app):
    # Same background workers that website/server.py used to start by itself.
    server.init_scheduler()
    server.start_scheduler_worker()
    threading.Thread(target=server.retention_worker, name='webguard-retention', daemon=True).start()
    try:
        cfg = server.load_attack_config()
        if cfg['enabled']:
            server.ATTACK.configure(cfg['sources'], True)
            server.ATTACK.start()
    except Exception as exc:
        print('Attack log watcher not started:', exc)
    server.MONITOR.start()
    server.LMI.start()
    yield


app = FastAPI(title='WebGuard Secure', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware('http')
async def guard(request: Request, call_next):
    host = request.headers.get('host', '').lower()
    if host not in HOSTS:
        return JSONResponse({'error': 'Open WebGuard at http://127.0.0.1:8787'}, 400)
    origin = request.headers.get('origin')
    if request.method not in ('GET', 'HEAD', 'OPTIONS') and origin and urlsplit(origin).netloc != host:
        return JSONResponse({'error': 'Cross-site request refused.'}, 403)
    path = request.url.path
    # The provider redirects here from another site, so the browser withholds the
    # SameSite=Strict session cookie. Reload once from our own origin to get it sent.
    if (path == '/owner/email/callback' and request.method == 'GET'
            and COOKIE not in request.cookies and 'resumed' not in request.query_params):
        target = html.escape(f'{path}?{request.url.query}&resumed=1')
        return HTMLResponse(f'<!doctype html><meta http-equiv="refresh" content="0;url={target}">'
                            f'<p><a href="{target}">Continue</a></p>',
                            headers={'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'})
    is_api = path.startswith('/api/')
    if path not in ('/license', '/healthz') and not store.license_info():
        return JSONResponse({'error': 'License required.'}, 403) if is_api else RedirectResponse('/license', 303)
    if path not in ('/login', '/register', '/license', '/healthz'):
        user = store.session_user(request.cookies.get(COOKIE))
        if not user:
            return JSONResponse({'error': 'Login required.'}, 401) if is_api else RedirectResponse('/login', 303)
        if user[1] and path not in ('/account', '/logout'):
            return JSONResponse({'error': 'Change your password first.'}, 403) if is_api else RedirectResponse('/account', 303)
        request.state.user = user[0]
    return await call_next(request)


def page(title, body, error=''):
    message = f'<p class="err">{html.escape(error)}</p>' if error else ''
    return HTMLResponse(f'''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>WebGuard - {title}</title>
<style>body{{font-family:system-ui,sans-serif;background:#08111f;color:#e6f1ff;display:grid;place-items:center;min-height:100vh;margin:0}}
main{{width:min(380px,90vw);background:#101d33;padding:28px;border-radius:12px;border:1px solid #1e3a5f}}
input,textarea,button{{box-sizing:border-box;width:100%;margin:6px 0 14px;padding:10px;border-radius:6px;border:1px solid #31527d;background:#08111f;color:inherit;font:inherit}}
button{{background:#1668dc;cursor:pointer}}.err{{color:#ff8b8b}}a{{color:#7ab8ff}}</style>
<main><style>.rd{{position:relative;width:190px;height:190px;margin:0 auto;border:1px solid #2a7da0;border-radius:50%}}
.rd i{{position:absolute;border-radius:50%}}.sw{{inset:0;background:conic-gradient(transparent 280deg,#05d69a99);animation:spin 3s linear infinite}}
.dt{{width:12px;height:12px;animation:blink 1.2s ease-in-out infinite alternate}}.rd img{{position:absolute;inset:45px;width:100px;height:100px;animation:zoom 1.5s ease-out both}}@keyframes zoom{{from{{opacity:0;transform:scale(.2)}}}}
.lg{{text-align:center;font-size:13px}}@keyframes spin{{to{{transform:rotate(360deg)}}}}@keyframes blink{{to{{opacity:.25}}}}</style>
<div class="rd" aria-hidden="true"><i class="sw"></i><i class="dt" style="top:30px;right:22px;background:#ff6473;box-shadow:0 0 10px #ff6473"></i><i class="dt" style="bottom:36px;left:14px;background:#ffd23f;box-shadow:0 0 10px #ffd23f"></i><img src="data:image/svg+xml;base64,{LOGO}" alt="CyberDog"></div>
<p class="lg"><span style="color:#ff6473">&#9679; Red alert</span> &nbsp; <span style="color:#ffd23f">&#9679; Yellow watch</span> &nbsp; <span style="color:#05e6a6">&#9679; Scanner</span></p><h1 style="text-align:center">{title}</h1>{message}{body}</main></html>''', headers={'Cache-Control': 'no-store'})


LICENSE_FORM = '<form method="post"><label>License number<textarea name="key" rows="5" required></textarea></label><button>Activate</button></form>'
def field(label, name, kind='password', auto='new-password'):
    return f'<label>{label}<input name="{name}" type="{kind}" autocomplete="{auto}" required></label>'


BACK = '<p style="text-align:center"><a href="/login">Back to log in</a></p>'
LOGIN_FORM = ('<form method="post">' + field('Email', 'username', 'text', 'username')
              + field('Password', 'password', auto='current-password') + '<button>Log in</button></form>'
              '<p style="text-align:center"><a href="/register">Create account</a></p><p style="text-align:center">Forgot your password? Ask the WebGuard owner.</p>')
REGISTER_FORM = ('<form method="post">' + field('First name', 'first', 'text', 'given-name')
                 + field('Last name', 'last', 'text', 'family-name') + field('Email', 'email', 'email', 'email')
                 + field('Password', 'password') + field('Confirm password', 'confirm')
                 + '<button>Create account</button></form>' + BACK)


def too_many():
    SIGNUPS[:] = [t for t in SIGNUPS if t > time.time() - 300]
    SIGNUPS.append(time.time())
    return len(SIGNUPS) > 5


def signed_in(username):
    response = RedirectResponse('/', 303)
    response.set_cookie(COOKIE, store.new_session(username), httponly=True, samesite='strict', max_age=store.SESSION_SECONDS)
    return response


@app.get('/register')
def register_page():
    return page('Create account', REGISTER_FORM)


@app.post('/register')
def register(first: str = Form(...), last: str = Form(...), email: str = Form(...),
             password: str = Form(...), confirm: str = Form(...)):
    if too_many():
        return page('Create account', REGISTER_FORM, 'Too many requests. Wait 5 minutes.')
    try:
        accounts.register(first, last, email, password, confirm)
    except ValueError as exc:
        return page('Create account', REGISTER_FORM, str(exc))
    return page('Account requested', '<p>The owner must approve your account before you can log in.</p>' + BACK)


ACCOUNT_FORM = ('<form method="post"><label>Current password<input name="current" type="password" required></label>'
                '<label>New password (10+ characters)<input name="new" type="password" minlength="10" required></label>'
                '<button>Change password</button></form><p><a href="/">Dashboard</a></p>'
                '<form method="post" action="/logout"><button>Log out</button></form>')


@app.get('/healthz')
def healthz():
    return {'ok': True}


@app.get('/license')
def license_page():
    info = store.license_info()
    if info:
        return page('License', f'<p>Licensed to {html.escape(info["to"])} until {info["expires"]}.</p><p><a href="/">Continue</a></p>')
    return page('Activate license', LICENSE_FORM)


@app.post('/license')
def activate(key: str = Form(...)):
    try:
        store.save_license(key)
    except ValueError as exc:
        return page('Activate license', LICENSE_FORM, str(exc))
    return RedirectResponse('/login', 303)


@app.get('/login')
def login_page():
    return page('Log in', LOGIN_FORM)


@app.post('/login')
def login(username: str = Form(...), password: str = Form(...)):
    FAILS[:] = [t for t in FAILS if t > time.time() - 300]
    if len(FAILS) >= 5:
        return page('Log in', LOGIN_FORM, 'Too many failed attempts. Wait 5 minutes.')
    username = accounts.clean(username)
    if not store.check_password(username, password):
        FAILS.append(time.time())
        return page('Log in', LOGIN_FORM, 'Wrong email or password.')
    if username == 'admin':                     # the local owner account has no email
        return signed_in(username)
    if not accounts.approved(username):
        return page('Log in', LOGIN_FORM, 'Your account is waiting for approval.')
    return signed_in(username)


EMAIL_SETTINGS_FORM = """<p>Connect an owner-managed Gmail or Microsoft 365 mailbox. OAuth app credentials are created by the owner in the provider portal.</p>
<form method="post" action="/owner/email/save">
<label>Provider<select name="provider"><option value="gmail">Gmail</option><option value="microsoft">Microsoft 365</option></select></label>
<label>OAuth Client ID<input name="client_id" required autocomplete="off"></label>
<label>OAuth Client Secret<input name="client_secret" type="password" required autocomplete="new-password"></label>
<label>Sender email<input name="sender" type="email" required></label><button>Save provider settings</button></form>
<p><b>OAuth redirect URI:</b> <code>http://127.0.0.1:8787/owner/email/callback</code></p>
<p>Connect: <a href="/owner/email/connect/gmail">Connect Gmail</a> | <a href="/owner/email/connect/microsoft">Connect Microsoft 365</a></p><p><b>SMTP is optional:</b> run <code>CONFIGURE_EMAIL.bat</code> in the installation folder only if you want SMTP fallback. OAuth connection does not require SMTP credentials or an application restart.</p><p>Tokens are encrypted locally. Never share client secrets or tokens.</p>
<form method="post" action="/owner/email/test"><label>Test recipient<input name="recipient" type="email" required></label><button>Send test email</button></form>
<form method="post" action="/owner/email/disconnect"><button>Disconnect OAuth mailbox</button></form>
<p><a href="/">Dashboard</a></p>"""


def _owner(request):
    if getattr(request.state, 'user', None) != 'admin':
        return page('Owner access required', '<p>Only the local WebGuard owner account can manage email delivery.</p>' + BACK, 'Access denied.')
    return None


@app.get('/owner/email')
@app.get('/account/email')  # stable Account navigation alias
@app.get('/settings/email') # convenience alias for local owner setup

def owner_email_page(request: Request, result: str = ''):
    denied = _owner(request)
    if denied: return denied
    st = email_service.status()
    history = email_service.history(12)
    rows = ''.join(f'<tr><td>{html.escape(x.get("time", ""))}</td><td>{html.escape(x.get("recipient", ""))}</td><td>{html.escape(x.get("outcome", ""))}</td><td>{html.escape(x.get("detail", ""))}</td></tr>' for x in history)
    summary = (f'<p><b>Provider:</b> {html.escape(str(st.get("provider") or "Not selected"))} '
               f'| <b>Sender:</b> {html.escape(str(st.get("sender") or "Not set"))} '
               f'| <b>OAuth:</b> {"Connected" if st.get("connected") else "Not connected"} '
               f'| <b>SMTP fallback:</b> {"Available" if st.get("smtp_fallback_available") else "Not configured"}</p>')
    table = '<h2>Recent delivery activity</h2><table><tr><th>Time (UTC)</th><th>Recipient</th><th>Status</th><th>Details</th></tr>'+rows+'</table>'
    return page('Email delivery settings', '<p><a href="/account">Account</a> · <a href="/">Dashboard</a></p>' + summary + (f'<p>{html.escape(result)}</p>' if result else '') + EMAIL_SETTINGS_FORM + table)


@app.get('/owner/email/status')
def owner_email_status(request: Request):
    """Owner-only, non-secret diagnostic status for support and local troubleshooting."""
    denied = _owner(request)
    if denied:
        return JSONResponse({'error': 'Owner access required.'}, status_code=403)
    st = email_service.status()
    return JSONResponse({
        'version': (Path(__file__).resolve().parent.parent / 'VERSION').read_text('utf-8').strip(),
        'provider_selected': bool(st.get('provider')),
        'provider': st.get('provider'),
        'sender_configured': bool(st.get('sender')),
        'oauth_connected': bool(st.get('connected')),
        'smtp_fallback_available': bool(st.get('smtp_fallback_available')),
        'oauth_settings_file_exists': email_service.CFG.exists(),
        'encrypted_token_file_exists': email_service.TOKEN_FILE.exists(),
        'encryption_key_file_exists': email_service.KEY_FILE.exists(),
        'redirect_uri': st.get('redirect_uri'),
    })


@app.post('/owner/email/save')
def owner_email_save(request: Request, provider: str = Form(...), client_id: str = Form(...), client_secret: str = Form(...), sender: str = Form(...)):
    denied = _owner(request)
    if denied: return denied
    try: email_service.save_config(provider, client_id, client_secret, sender)
    except ValueError as exc: return owner_email_page(request, str(exc))
    return owner_email_page(request, 'Provider settings saved. Now connect the mailbox.')


@app.get('/owner/email/connect/{provider}')
def owner_email_connect(request: Request, provider: str):
    denied = _owner(request)
    if denied: return denied
    try: return RedirectResponse(email_service.begin(provider), 303)
    except (ValueError, KeyError) as exc: return owner_email_page(request, str(exc))


@app.get('/owner/email/callback')
def owner_email_callback(request: Request, state: str = '', code: str = '', error: str = ''):
    denied = _owner(request)
    if denied: return denied
    if error: return owner_email_page(request, 'Provider authorization was cancelled or denied: ' + error)
    try: email_service.finish(state, code)
    except Exception as exc: return owner_email_page(request, 'OAuth connection failed: ' + type(exc).__name__ + '. Check app registration, redirect URI and permissions.')
    return owner_email_page(request, 'Mailbox connected successfully. Send a test email to verify delivery.')


@app.post('/owner/email/test')
def owner_email_test(request: Request, recipient: str = Form(...)):
    denied = _owner(request)
    if denied: return denied
    try: email_service.test_delivery(recipient.strip())
    except Exception as exc: return owner_email_page(request, 'Test delivery failed: ' + type(exc).__name__ + '. See delivery history and provider configuration.')
    return owner_email_page(request, 'Test email sent successfully.')


@app.post('/owner/email/disconnect')
def owner_email_disconnect(request: Request):
    denied = _owner(request)
    if denied: return denied
    email_service.disconnect()
    return owner_email_page(request, 'OAuth tokens disconnected. SMTP fallback remains available if configured.')


@app.get('/account')
def account_page(request: Request):
    extra = '<p><a href="/owner/email">Email delivery settings (owner)</a></p>' if getattr(request.state, 'user', None) == 'admin' else ''
    return page('Account', ACCOUNT_FORM + extra)


@app.post('/account')
def change_password(request: Request, current: str = Form(...), new: str = Form(...)):
    user = request.state.user
    if not store.check_password(user, current):
        return page('Account', ACCOUNT_FORM, 'Current password is wrong.')
    if new == current:
        return page('Account', ACCOUNT_FORM, 'Choose a different password.')
    try:
        store.set_password(user, new)     # also ends old sessions
    except ValueError as exc:
        return page('Account', ACCOUNT_FORM, str(exc))
    response = RedirectResponse('/account', 303)
    response.set_cookie(COOKIE, store.new_session(user), httponly=True, samesite='strict',
                        max_age=store.SESSION_SECONDS)
    return response


@app.post('/logout')
def logout(request: Request):
    store.end_session(request.cookies.get(COOKIE))
    response = RedirectResponse('/login', 303)
    response.delete_cookie(COOKIE)
    return response


@app.get('/iis')
def iis_dashboard():
    return HTMLResponse(iis.render())


app.mount('/', WSGIMiddleware(server.app, workers=16))
