# Project 9 — Gatewatch
## Secure API Gateway and Monitoring System
A complete locally runnable college prototype matching Project 9 in the Web Application Security project plan.

### Requirements
- Node.js **22.13 or newer** (Node.js 24 LTS recommended); npm is included.
- A web browser; an internet connection for the initial npm dependency installation.
- No MongoDB, cloud database, API account or external upstream is required. The SQLite database and internal example service are created automatically.

### Run on Windows
1. Extract this ZIP.
2. Open the extracted project folder, then open Command Prompt in that folder (type `cmd` in File Explorer's address bar).
3. Check Node.js, install the locked dependencies, and run:
   ```cmd
   node -v
   npm ci
   npm start
   ```
   Alternatively, double-click `start-windows.cmd` to install and launch.
4. Open **http://localhost:3009** in your browser.
5. On the first run, the terminal displays the generated administrator password. Sign in with `admin@example.com` and that password. Save it securely; it is not printed again on subsequent starts.

Optional: before the first run, choose your own password (minimum 12 characters):
```cmd
set ADMIN_PASSWORD=YourLongUniquePassword123!
npm start
```
On PowerShell use `$env:ADMIN_PASSWORD="YourLongUniquePassword123!"` instead. Changing the variable after the database has been initialized does not change the existing password. Stop with Ctrl+C. To reset a disposable demo, stop the server and delete its `data` directory; **this permanently deletes all project data**.

### Demonstration (5–10 minutes)
1. Log in. Open **API clients**, create a client with all three permissions, and copy its API key and client secret.
2. Open **Request console**. From the route list select GET /gateway/products, choose API key and send. Expect **200** and a JSON catalog response.
3. Choose None and send. Expect **401**.
4. Use the OAuth token panel: click Request JWT with the generated client ID and secret. The returned signed JWT is automatically inserted into the request form. Send again: **200**.
5. Create a read-only client with only products:read. Use its API key on POST /gateway/orders: **403**.
6. With a client authorized for orders:write, send POST /gateway/orders using `{"product":"P-101","quantity":2}`: **201**. Try a quantity of 0: **400**.
7. Send more than 10 authenticated gateway requests on the same client within a minute: **429**. Wait one minute or create another client for the next demonstration.
8. Revoke a client in API clients. Its API key and already-issued JWTs are invalid immediately.
9. Inspect the **Overview**, **Request history** and **Audit log**. Refresh to update the metrics.

### API
| Method | Endpoint | Required credential / scope |
|---|---|---|
| GET | /gateway/products | API key or JWT, products:read |
| POST | /gateway/orders | API key or JWT, orders:write |
| GET | /gateway/health | API key or JWT, health:read |
| POST | /oauth/token | HTTP Basic client ID:client secret; grant_type=client_credentials |

API key header: `X-API-Key: <client-id>.<client-secret>`. JWT header: `Authorization: Bearer <token>`. To use the token endpoint from command prompt:
```cmd
curl -X POST http://localhost:3009/oauth/token -u "CLIENT_ID:CLIENT_SECRET" -d "grant_type=client_credentials"
```
Replace the placeholders with your own generated credentials. Never use real production credentials for the demonstration.

### Technology and architecture
Browser dashboard → Express gateway → authenticated / authorized request → allowlisted HTTP relay → private loopback example service → SQLite. The gateway forwards only three fixed routes. The upstream is bound to an ephemeral loopback port and protected by an internal random secret, so it is not an open proxy.

- **Database:** users, sessions, clients, requests, orders, settings, audit.
- **Authentication:** server-side session for the dashboard; randomly generated hashed API secrets; short-lived HS256 JWTs with verified signature, issuer, audience, expiry and active client authorization.
- **OAuth 2.0 concepts:** local client credentials grant and scopes; no third-party identity provider, refresh tokens or authorization-code flow.
- **Security:** administrator role gating; per-client 10 requests/minute and IP request limits; input validation and body size limits; prepared SQL statements; scrypt password hashing; HttpOnly/SameSite cookies; CSRF token and same-origin checks for management actions; CSP and other response headers; audit and request logs. Request bodies, passwords, API keys and bearer tokens are not recorded in request history.
- **Analytics:** all recorded gateway responses, error codes, route counts, average duration and request history.

### Testing
```cmd
npm test
```
Runs a disposable in-memory database on a random port and tests login, CSRF, client creation, API keys, scoped access, signed JWTs, invalid JWTs, validation, throttling, revocation, logs and logout.

### Prototype limitations
Designed for local authorized demonstrations, not production. HTTP loopback is the default. Real deployment requires HTTPS, managed secret storage, stronger endpoint policies, centralized/distributed rate limiting, log retention and tamper-resistant logging, backups and independent security review. SQLite and the fixed-window in-process rate limiter are single-instance choices. The internal catalog and orders are simulated business services; the HTTP relay, authentication and database are real. No public scan or live third-party network is involved.

Environment variables: PORT (3009), HOST (127.0.0.1), DB_PATH (data/app.sqlite), ADMIN_EMAIL, ADMIN_PASSWORD (first run), COOKIE_SECURE (true only behind HTTPS), PUBLIC_ORIGIN (exact HTTPS origin when behind a proxy). Do not expose this prototype publicly as-is.
