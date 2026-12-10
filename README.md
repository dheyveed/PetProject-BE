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

To inspect the same data in MongoDB Compass, connect using the same Atlas connection string and open the `petproject` database. The backend creates `users`, `sessions`, `login_attempts`, and `admin_user_history` collections as they are needed. Existing records in the old local SQLite file are not copied automatically.

<!-- API routes and security behavior implemented by the service. -->
## Authentication behavior

- `POST /api/auth/register` validates and creates portfolio-user accounts.
- `POST /api/auth/login` accepts a username or email and password, enforces configurable failed-login lockout, and returns `{ success, user: { id, name, username, email, role } }`. Failed-login responses report the number of attempts remaining; lockout responses report the failed-attempt count. The `username` field may contain either identifier; the legacy `email` field is also accepted.
- `POST /api/auth/logout`, `POST /api/auth/activity`, and `GET /api/auth/me` manage the session.
- `PUT /api/portfolio/draft` saves a portfolio draft for the signed-in portfolio user. `POST /api/portfolio/publish` publishes it and assigns a portfolio URL.
- All `/api/admin/*` APIs require an authenticated `platform-admin` session; this authorization runs before route handlers can read platform data.
- `GET /api/admin/dashboard` returns a page of user summaries with ID, full name, username, email, user type, and active status. It defaults to 25 users per page; `pageSize` can be set from 1 to 100. Passwords and internal account fields are not returned.
- `GET /api/admin/users/:userId/history` returns the user's admin update history, including changed values, the acting administrator, and timestamp. Profile edits and account status changes are recorded.
- `PUT /api/admin/users/:userId` updates a user's full name and email.
- `PATCH /api/admin/users/:userId/status` accepts `{ "isActive": true|false }` to activate or deactivate an account. Deactivation revokes existing sessions and prevents new logins.
- `DELETE /api/admin/users/:userId` permanently deletes an account and revokes its sessions. Administrators cannot deactivate or delete themselves, and the API prevents removal of the last active platform administrator.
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
