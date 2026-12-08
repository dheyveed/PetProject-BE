# PetProject Backend

This Node.js service provides the authentication API and serves the sibling `PetProject FE` folder from the same origin.

<!-- Runtime prerequisites and external services needed by the backend. -->
## Requirements

- Node.js 22.5 or later
- A MongoDB Atlas cluster
- SMTP account details to send account lockout notifications

<!-- Local setup uses Atlas for persistence and dotenv for private configuration. -->
## Run locally

From this directory in PowerShell:

```powershell
npm install
Copy-Item .env.example .env
```

In MongoDB Atlas, create a database user and allow your development IP address under Network Access. Copy the cluster connection string into `MONGODB_URI` in `.env`, and set `MONGODB_DATABASE=petproject`. Keep the URI private; URL-encode special characters in the database user's password.

Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, and `SMTP_FROM` in `.env` if lockout email notifications should be delivered.

Create the first platform administrator by setting `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env` (the password must be at least 12 characters), then run:

```powershell
npm run create-admin
```

Start the app:

```powershell
npm start
```

Open `http://127.0.0.1:3000/login.html`. The backend connects to the configured Atlas database and creates its indexes on startup. Public signups create `portfolio-user` accounts and sign in immediately.

To inspect the same data in MongoDB Compass, connect using the same Atlas connection string and open the `petproject` database. The backend creates `users`, `sessions`, and `login_attempts` collections as they are needed. Existing records in the old local SQLite file are not copied automatically.

<!-- API routes and security behavior implemented by the service. -->
## Authentication behavior

- `POST /api/auth/register` validates and creates portfolio-user accounts.
- `POST /api/auth/login` accepts a username or email and password, enforces configurable failed-login lockout, and returns `{ success, user: { id, name, username, email, role } }`. The `username` field may contain either identifier; the legacy `email` field is also accepted.
- `POST /api/auth/logout`, `POST /api/auth/activity`, and `GET /api/auth/me` manage the session.
- `GET /api/admin/dashboard` requires the `platform-admin` role.
- Dashboard HTML routes also require an authenticated session and the appropriate role.
- Passwords are stored as salted scrypt hashes. Session IDs are random, stored hashed in MongoDB, and sent in HttpOnly cookies.
- Lockout defaults are five failed attempts for 15 minutes. Session inactivity defaults to 30 minutes. Override these using `.env`.
- Configure SMTP to deliver notification emails. If SMTP is missing or fails, the account remains locked and the failure is logged by the server.

The login page still contains old demo-credential text. Those values are not seeded by this backend; create a user through signup or seed an administrator as described above.

<!-- Example request payloads accepted by the authentication endpoints. -->
## API examples

Register:

```json
{
  "fullName": "Portfolio User",
  "username": "portfolio.user",
  "email": "user@example.com",
  "password": "a-long-password",
  "confirmPassword": "a-long-password",
  "termsAccepted": true
}
```

Login:

```json
{
  "username": "portfolio.user",
  "password": "a-long-password"
}
```

The `username` value may also be the account's email address.

<!-- Run the integration tests with a temporary MongoDB instance. -->
## Tests

```powershell
npm test
```

For production, serve the app over HTTPS and set `NODE_ENV=production` so session cookies are marked Secure. Keep `.env` private.
