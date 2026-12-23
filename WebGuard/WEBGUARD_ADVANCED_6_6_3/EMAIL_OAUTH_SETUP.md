# WebGuard Advanced 6.6.3 — OAuth email delivery

## Included
- Gmail OAuth 2.0 using the Gmail API (`gmail.send`).
- Microsoft 365 OAuth 2.0 using Microsoft Graph `Mail.Send`.
- SMTP STARTTLS fallback using the existing `email_settings.json`.
- Automatic access-token refresh.
- Fernet encryption for OAuth tokens and the OAuth client secret at rest.
- Owner-only setup page, test delivery action and JSONL delivery history.

## Owner setup
1. Start WebGuard and sign in using the local owner account (`admin`).
2. Open Account → Email delivery settings, or visit `http://127.0.0.1:8787/account/email` (also available at `/owner/email`).
3. Create an OAuth app registration with the chosen provider. This cannot be created on the owner's behalf: the mailbox tenant/account owner must approve the app registration and consent.
4. Enter the provider's client ID, client secret and sender mailbox, then save.
5. Register this exact redirect URI in the provider app:
   `http://127.0.0.1:8787/owner/email/callback`
6. Click Connect Gmail or Connect Microsoft 365, sign in and consent.
7. Return to Email delivery settings and send a test email.

## Provider app permissions
- Google: OAuth consent screen configured; Gmail API enabled; scope `https://www.googleapis.com/auth/gmail.send`; request offline access.
- Microsoft identity platform: delegated permissions `Mail.Send` and `User.Read`; request `offline_access`. For organisational tenants, the Microsoft 365 administrator may need to grant consent or permit user consent.
- For Microsoft accounts, use an app registration that supports the account types required by the deployment. This implementation uses the `common` authority.

## SMTP fallback
If OAuth is not connected, WebGuard uses the existing `email_settings.json` SMTP credentials when complete. SMTP must be permitted by the provider/tenant. Do not use a normal Gmail password.

## Security and deployment notes
- OAuth token material and the client secret are encrypted using a local Fernet key at `secure/email_token.key`; encrypted tokens are stored at `secure/email_tokens.enc`.
- Restrict Windows NTFS permissions on the WebGuard installation and `secure` directory to the WebGuard service account and administrators. Back up the key and encrypted token file together; losing the key requires reconnecting the mailbox.
- The default redirect URI is loopback-only and this package is designed for local WebGuard at `127.0.0.1:8787`. A remotely hosted deployment must use HTTPS and a deployment-specific redirect URI before exposing OAuth routes.
- Delivery events are appended to `data/email_delivery.jsonl`. Review this file for sent/failed events. It contains recipient addresses; protect it as operational data.
- The OAuth provider's app registration, mailbox ownership, credentials and consent must be supplied by the WebGuard owner. WebGuard cannot silently create or authorize a Google/Microsoft mailbox.


## Troubleshooting: “Email delivery is not configured”
This message means neither an authorised OAuth mailbox nor complete SMTP fallback credentials are available. The owner should:
1. Sign in to WebGuard as the local owner (`admin`).
2. Open `http://127.0.0.1:8787/account/email` (also available at `/owner/email`).
3. Save the Google or Microsoft OAuth app details, then click the matching Connect link and complete provider consent.
4. Return to the page and send a test email.

SMTP is optional. Use `CONFIGURE_EMAIL.bat` only when choosing SMTP fallback. A successful OAuth connection does not require SMTP credentials or a WebGuard restart. If the OAuth provider app is not registered/consented, WebGuard cannot create or authorise it automatically.
