# MySpace – Authenticated Full-Stack Capstone

A multi-user personal task app built with Node.js, Express, PostgreSQL and vanilla JavaScript.

## Assignment requirements covered

- **Login with hashed passwords:** Passwords are hashed with bcryptjs (12 salt rounds); plaintext passwords are never stored.
- **Data scoped to the signed-in user:** Every task query uses the authenticated session user's ID. Users cannot read, update or delete another user's task by changing an ID.
- **Deployed public URL:** Deployment instructions are provided for Render (free web service) + Neon (free PostgreSQL). You must create the services and publish the resulting URL using your own accounts.

## Features

- Register, sign in and sign out
- Secure, server-side sessions stored in PostgreSQL
- HTTP-only, SameSite=Lax cookies; Secure cookies in production
- CSRF token required for state-changing requests
- Rate-limited authentication endpoints
- Create, list, complete and delete personal tasks
- Dashboard totals and task filters
- Server-side input validation
- PostgreSQL schema initialized automatically
- Responsive desktop and mobile UI

## Tech stack

- Node.js 20+
- Express
- PostgreSQL (`pg`)
- bcryptjs password hashing
- express-session + connect-pg-simple
- Helmet security headers
- Vanilla HTML, CSS and JavaScript

## Run locally

### 1. Install Node.js

Install Node.js 20 or later.

### 2. Create a PostgreSQL database

Install/start PostgreSQL locally, then create the database in SQL Shell (psql):

```sql
CREATE DATABASE secure_space;
```

If using pgAdmin, create a database named `secure_space` from the Databases menu.
You can also use a hosted PostgreSQL database such as Neon (https://neon.tech/).

### 3. Configure environment variables

A starter `.env` file is included for local development. Open it and replace
`YOUR_POSTGRES_PASSWORD` with the password you created for the local `postgres`
database user. If you use a hosted database, replace the whole `DATABASE_URL`
with the connection string supplied by that provider.

The required settings are:

```env
DATABASE_URL=your_postgresql_connection_string
SESSION_SECRET=put-a-long-random-secret-here-at-least-32-characters
NODE_ENV=development
PORT=3000
```

Generate a secure session secret with Node:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Do not commit `.env` to GitHub.

### 4. Install and start

```bash
npm install
npm start
```

Open http://localhost:3000.

The `users`, `tasks` and `user_sessions` tables are created automatically when the server starts.

## API overview

| Method | Route | Purpose | Authentication |
|---|---|---|---|
| GET | `/api/session` | Session status + CSRF token | No |
| POST | `/api/auth/register` | Create account | No |
| POST | `/api/auth/login` | Sign in | No |
| POST | `/api/auth/logout` | Sign out | Yes |
| GET | `/api/tasks` | List current user's tasks | Yes |
| POST | `/api/tasks` | Create a task for current user | Yes |
| PATCH | `/api/tasks/:id` | Update own task | Yes |
| DELETE | `/api/tasks/:id` | Delete own task | Yes |

Mutating requests require the session CSRF token in the `X-CSRF-Token` header. The frontend obtains it from `/api/session` and sends it automatically.

## Database schema

### `users`

- `id`: BIGSERIAL primary key
- `name`: VARCHAR(60), required
- `email`: VARCHAR(254), unique and required
- `password_hash`: TEXT, bcrypt hash
- `created_at`: TIMESTAMPTZ

### `tasks`

- `id`: BIGSERIAL primary key
- `user_id`: BIGINT foreign key to `users.id`, cascade delete
- `title`: VARCHAR(100), required
- `description`: VARCHAR(500)
- `completed`: BOOLEAN
- `created_at`: TIMESTAMPTZ

### Data isolation decision

The API does not accept a `user_id` from the browser. It always takes the owner ID from the authenticated server-side session. SQL statements filter by both task ID and session user ID for update/delete operations. This prevents insecure direct object reference (IDOR) across accounts.

## Deploy free using Render + Neon

The app needs a hosted PostgreSQL database. A Render free web service can run the Node app, while Neon provides a free hosted PostgreSQL database (check current provider limits/pricing before deployment).

### A. Create the database on Neon

1. Create an account at https://neon.tech/.
2. Create a PostgreSQL project.
3. Copy the connection string from the Neon dashboard.
4. Keep the connection string private.

### B. Push this project to GitHub

Create a **public** GitHub repository, then from the project folder:

```bash
git init
git add .
git commit -m "Build authenticated MySpace capstone"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/myspace-auth-capstone.git
git push -u origin main
```

### C. Deploy on Render

1. Open https://render.com/ and sign in.
2. Choose **New → Web Service** and connect your public GitHub repository.
3. Select the repository and configure:
   - Runtime: Node
   - Build command: `npm install`
   - Start command: `npm start`
   - Instance type: Free (if available for your account/region)
4. Add environment variables in Render:
   - `DATABASE_URL` = your Neon connection string
   - `SESSION_SECRET` = a new random secret (at least 32 characters)
   - `NODE_ENV` = `production`
5. Deploy and wait for the build to finish.
6. Open the public `https://your-service-name.onrender.com` URL.

The server automatically creates the required tables at startup.

### D. Verify before submitting

1. Open the public URL in a private/incognito browser window.
2. Register Account A and add two tasks.
3. Sign out, register Account B and confirm Account A's tasks are not visible.
4. Try refreshing, signing out and signing back in.
5. Confirm tasks remain stored in PostgreSQL.
6. Copy the public GitHub repository URL and deployed app URL into your submission.

## Important notes

- Free hosting plans may sleep when idle and may have usage limits. The first request after inactivity can take longer.
- Keep `DATABASE_URL` and `SESSION_SECRET` in the hosting provider's environment settings, never in source code.
- This is an educational capstone. For a production system, add email verification, password reset, stronger monitoring, backups and an account deletion workflow.
- Do not store real sensitive personal information in a demonstration app.


## Troubleshooting

- **`getaddrinfo ENOTFOUND base`**: your `DATABASE_URL` contains `base` as its host. Replace it with `localhost` for local PostgreSQL, or paste the complete connection string from your hosted database provider.
- **`ECONNREFUSED 127.0.0.1:5432`**: PostgreSQL is not running, or it is listening on a different port.
- **`password authentication failed`**: check the PostgreSQL username and password in `.env`.
- **`database "secure_space" does not exist`**: run `CREATE DATABASE secure_space;` in psql.
- **`SESSION_SECRET must be set`**: set `SESSION_SECRET` to a random value at least 32 characters long.

Never share your `.env` file publicly; it contains credentials.
