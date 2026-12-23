# WebGuard Advanced 6.6.2 — Email delivery

## Preferred setup: OAuth 2.0
1. Start WebGuard and sign in as the local owner (`admin`).
2. Open **Account → Email delivery settings** (`http://127.0.0.1:8787/owner/email`).
3. Create an OAuth application with Google or Microsoft and enter its Client ID, Client Secret, and the sender mailbox.
4. Register this exact redirect URI in the provider application: `http://127.0.0.1:8787/owner/email/callback`.
5. Save the settings, choose **Connect Gmail** or **Connect Microsoft 365**, and complete the provider consent screen.
6. Return to the page and send a test email. No SMTP password or application restart is required for OAuth.

The WebGuard owner must create/approve the OAuth application and consent. WebGuard cannot create a Google or Microsoft app registration or grant mailbox consent on the owner's behalf. Provider setup details are in `EMAIL_OAUTH_SETUP.md`.

## Optional fallback: SMTP
Only run `CONFIGURE_EMAIL.bat` if you intentionally want SMTP fallback. Enter a hostname only (for example `smtp.gmail.com`), not a website URL such as `http://127.0.0.1:8787/login`. For Gmail SMTP, use an App Password where supported, not the normal account password. SMTP AUTH may be disabled by a Microsoft 365 administrator.

The wizard tests the SMTP connection before saving. Failed tests leave existing settings unchanged. SMTP credentials are stored locally in `email_settings.json`; restrict that file to the Windows account running WebGuard and administrators.

## Security
OAuth client secrets and refresh tokens are encrypted locally. The encryption key is generated on the first run and must not be shared. Back up `secure/email_token.key` together with `secure/email_tokens.enc`; losing the key requires reconnecting the mailbox. Do not distribute a populated key or credentials in a software ZIP.
