# OTP Login Plugin

Passwordless authentication for SonicJS via email one-time codes (OTP). Users sign in by entering a 6-digit code sent to their email - no password required.

## Features

- ✅ **Passwordless**: No passwords to remember or manage
- ✅ **Secure**: Crypto-secure random code generation
- ✅ **Rate Limited**: Prevents abuse (5 requests/hour default)
- ✅ **Brute Force Protection**: Max 3 attempts per code; a wrong guess counts against every open code for that email
- ✅ **Auto Expiry**: Codes expire after 10 minutes (configurable)
- ✅ **Mobile Friendly**: Easy to copy/paste codes
- ✅ **Email Integration**: Uses SonicJS email plugin

## API Endpoints

### Request OTP Code
```bash
POST /auth/otp/request
Content-Type: application/json

{
  "email": "user@example.com"
}
```

### Verify OTP Code
```bash
POST /auth/otp/verify
Content-Type: application/json

{
  "email": "user@example.com",
  "code": "123456"
}
```

### Resend OTP Code
```bash
POST /auth/otp/resend
Content-Type: application/json

{
  "email": "user@example.com"
}
```

## Configuration

Settings available in Admin → Plugins → OTP Login → Settings:

- **Code Length**: 4-8 digits (default: 6)
- **Code Expiry**: 5-60 minutes (default: 10)
- **Max Attempts**: 3-10 attempts (default: 3)
- **Rate Limit**: 3-20 requests/hour (default: 5)
- **Allow Registration**: Enable new user signup (default: false)

### Session / JWT TTL

The JWT issued by `/auth/otp/verify` uses the core SonicJS session config:

- `JWT_EXPIRES_IN` — TTL for the issued JWT and cookie. Accepts seconds or a
  duration string like `30d`, `12h`, `3600s`. Defaults to **30 days**.
- `JWT_REFRESH_GRACE_SECONDS` — how long after expiration a token may still
  be exchanged at `POST /auth/refresh` for a fresh one (default 7 days).

Use `POST /auth/refresh` for sliding-session renewal instead of forcing the
user back through OTP on every JWT expiration.

## Security

- Crypto-secure random generation
- One-time use codes; signing in ends the other open codes for that email
- Time-limited validity
- Rate limiting: code requests per email per hour, and requests and guesses per IP address per minute (needs `CACHE_KV`;
  best effort, as requests sent at the same moment can get past it)
- Brute force protection. Anyone who knows an email can use up its codes with wrong guesses, and its code requests for
  the hour, so keep another way to sign in
- IP and user agent logging

## Development Mode

In development (`ENVIRONMENT=development`), the API response includes the code:

```json
{
  "message": "Code sent",
  "dev_code": "123456"
}
```

## License

MIT
