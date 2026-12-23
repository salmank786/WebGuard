# WebGuard Advanced 6.6.3

## Email delivery integration fixes
- Added `/account/email` and `/settings/email` aliases for the owner email settings page.
- Added an owner-only `/owner/email/status` diagnostic endpoint that reports configuration-file presence and connection state without exposing credentials or tokens.
- Account password-change flow now returns the owner to Account, where the email settings link is visible.
- OAuth settings are written atomically. Changing the OAuth client secret now invalidates previously issued tokens so a stale refresh token is not reused with a different app secret.
- Preserved Gmail OAuth 2.0, Microsoft 365 OAuth 2.0 and optional SMTP fallback.

## Setup
1. Start with `START_WEBGUARD.bat`.
2. Log in as the local owner (`admin`) and complete the forced password change.
3. Open Account → Email delivery settings, or visit `http://127.0.0.1:8787/account/email`.
4. Save the OAuth app details, connect the provider, then send a test email.

The OAuth app registration and mailbox consent must be completed by the owner in Google Cloud or Microsoft Entra.
