# Authentication and local MongoDB runtime

eleVADR authenticates users with Argon2id password hashes and short-lived signed JWTs, backed by a localhost-only MongoDB. The analysis engine does not import the auth package. Authentication is **off by default in code** (`ELEVADR_AUTH_ENABLED` defaults to false, which gives an anonymous single-user mode) and is turned on by `first_run_elevadr.bat` once the first administrator exists.

## Configuration

Settings come from environment variables, normally loaded from the generated `.elevadr-platform.env` (never commit it; see `.elevadr-platform.env.example` for every supported setting).

| Variable | Default | Notes |
| --- | --- | --- |
| `ELEVADR_AUTH_ENABLED` | `false` | Set to `true` by first-run setup. |
| `ELEVADR_MONGODB_URI` / `ELEVADR_MONGODB_DATABASE` | `mongodb://127.0.0.1:27017` / `elevadr` | Required when auth is enabled. |
| `ELEVADR_JWT_SECRET` | none | At least 32 characters; startup fails otherwise. |
| `ELEVADR_JWT_EXPIRE_MINUTES` | `60` | Allowed range 1 to 10080. |
| `ELEVADR_CORS_ORIGINS` | `http://127.0.0.1:5173,http://localhost:5173` | Exact-match allow list; also the origins allowed to send state-changing requests. |
| `ELEVADR_ALLOWED_HOSTS` | none | Extra `Host` names accepted besides loopback and the bound address (comma separated). |

When enabled, startup connects to MongoDB, verifies connectivity, and creates unique username/email indexes on the `users` collection.

## Endpoints and sessions

- `POST /auth/login` with JSON `{ "username": "...", "password": "..." }` returns a bearer token.
- `GET /auth/me` returns the current principal (anonymous when auth is disabled).
- `POST /auth/renew` renews an existing, valid login while a processing job is running; it never resurrects an expired or revoked token.
- `POST /auth/password` changes the caller's password and revokes their existing sessions.
- `POST /auth/logout` revokes the user's sessions server-side by incrementing a per-user session version carried in every token.
- `/api/v1/users` is administrator-only user management. A change that would leave no active administrator (for example the only administrator demoting themselves) is refused, and if two administrators change each other at the same moment the second change is undone. Administrators cannot disable their own account.

When authentication is enabled, every analysis, upload, job, report, capture, audit, storage and user endpoint requires `Authorization: Bearer <token>`. `/health`, `/auth/login` and `/auth/logout` remain reachable without one. Roles are `admin`, `analyst` and `read_only`; only administrators manage users.

Two checks run before any routing, independent of authentication, to stop other web sites from using the visiting browser to reach this loopback server: the `Host` header must name the server (defeats DNS rebinding), and a `POST`/`PUT`/`PATCH`/`DELETE` that carries an `Origin` must come from the CORS allow list (defeats forged cross-site requests). Both answer 403. Requests without an `Origin` (scripts, `curl`) are unaffected. They matter most in anonymous mode, where there is no token to require; the server prints a warning at startup whenever authentication is disabled.

Failed logins are throttled per client address and per username (8 failures in 5 minutes returns HTTP 429 with `Retry-After`). The per-username limit means someone who knows a username can lock that account out for the window; this is a deliberate trade-off.

## MongoDB runtime (Docker)

- MongoDB is published only on `127.0.0.1`, with authentication enabled and a generated root credential.
- Data lives in the named Docker volume `elevadr-mongodb-data` and survives container stop and recreation. Do not run `docker compose down -v` unless you intend to destroy the local database.
- The image is `elevadr-mongodb:dev`, built from `docker/mongodb/Dockerfile` on `mongodb/mongodb-community-server:8.0.32-ubi9-slim` (pinned by tag) with the hardened `mongod.conf`. The container has a read-only root filesystem, all capabilities dropped and `no-new-privileges`. The first start builds it, so Docker must be able to pull the base image once.
- The backend does not use the root account. Setup creates an application user (`elevadr_app`) with `readWrite` on the `elevadr` database only, verifies it, and writes its credentials into `ELEVADR_MONGODB_URI`. The root credentials stay in the env file for the container and are never loaded into the backend process.

Installations created before this change keep working with the root account until you run `python -m backend.auth.local_runtime provision-app-user` once (MongoDB running, dependencies installed). It creates the user, checks that it can do everything the backend needs and cannot read MongoDB's user table, and only then switches the URI; if any check fails the env file is left untouched. Restart eleVADR afterward. `provision-app-user --revert-to-root` switches back.

```powershell
.\setup_elevadr_database.bat     # one time: creates .elevadr-platform.env, starts MongoDB, waits until healthy
.\start_elevadr_database.bat
.\check_elevadr_database.bat
.\stop_elevadr_database.bat
```

## Creating users

`first_run_elevadr.bat` creates the first administrator. Additional users can be created from the UI by an administrator, or from the command line (the password is prompted, never passed as an argument):

```powershell
python -m backend.auth.create_user analyst --role analyst
.\create_elevadr_user.bat analyst
```

Install the dependencies first with `python -m pip install -r backend\requirements-platform.txt` (`first_run_elevadr.bat` does this for you).
