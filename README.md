# RoutineSync Backend (habit-sync)

Python/FastAPI API server for the RoutineSync household habit/task app. It stores users, households, members, tasks, task occurrences, and notifications in **MongoDB** (via Motor, the async MongoDB driver) and serves them as JSON over HTTP.

```
Browser (habit-tracker on Netlify)
   │  same-origin requests:  /api/* , /health
   ▼
Netlify proxy redirect  ──►  this backend on Render  ──►  MongoDB
   (the Render URL is never shown to the browser)
```

## Tech stack

- **Python 3.12** + **FastAPI** (REST API) + **Uvicorn** (ASGI server)
- **Motor** (async MongoDB client), **Pydantic v2** request models
- **bcrypt** password hashing, **PyJWT** tokens, **python-dotenv** env loading

## Project structure

| File | Responsibility |
| --- | --- |
| `main.py` | The whole API: CORS, JWT helpers, request models, and all endpoints (auth, households, members, tasks, occurrences, notifications). |
| `database.py` | Loads `.env`, creates the Motor client from `MONGODB_URL` (required — the Render/Atlas database; localhost URLs are rejected) and exposes `db` (database handle, default name `Routinesync`). |
| `requirements.txt` | Python dependencies (see above). |
| `render.yaml` | Render blueprint: deploys this repo as a Python web service (`habit-sync-noii`) running `uvicorn main:app`. |

## Environment variables

| Variable | Required | Purpose |
| --- | --- | --- |
| `MONGODB_URL` | yes | Atlas connection string — the **same database** used by Render in production and by the local backend via `.env`. There is no local MongoDB. |
| `DATABASE_NAME` | no | Database name (default `Routinesync`). |
| `LOG_LEVEL` | no | Logging verbosity (`INFO` default; set `DEBUG` on Render for `/health` ping logs too). |
| `JWT_SECRET` | yes in prod | Secret used to sign/verify tokens (defaults to a dev-only value — always override in production). |
| `APP_URL` | no | Comma-separated list of allowed CORS origins (your Netlify site URL). |

`.env` is git-ignored — never commit real credentials. Set them in the host's dashboard (Render env vars).

## MongoDB usage

Documents use MongoDB `ObjectId` `_id`s internally; the API serializes them as string `id` fields.

| Collection | Key fields | How it's used |
| --- | --- | --- |
| `users` | `name`, `email` (unique), `passwordHash`, `authProvider`, `avatarUrl?`, `timezone`, `settings`, `createdAt` | Account records. Created by signup, demo-signin, or seeding. Passwords are stored only as bcrypt hashes. |
| `households` | `name`, `ownerUserId` (ObjectId), `inviteCode` (6-char, generated), `createdAt` | One household per user is created at signup ("<Name>'s Household"); more can be created via `POST /api/households`. |
| `household_members` | `householdId`, `userId?` (ObjectId), `displayName`, `relation`, `role` (`owner`/`member`), `status` (`active`/`invited`/`removed`), `invitedEmail?`, `invitedPhone?`, `avatarUrl?`, `joinedAt?` | The membership link between users and households. Household lists are derived from the caller's active memberships; invited members start as `invited`, removal sets `removed` (soft delete). |
| `tasks` | `householdId`, `title`, `notes?`, `category`, `createdByMemberId`, `assignee {type: member\|household, memberId?}`, `visibility` (`shared`/`private`), `schedule {type: one_time\|recurring\|biweekly, startDate, endDate?, allDay, timeOfDay?, daysOfWeek[], intervalWeeks, timezone}`, `reminder {enabled, leadMinutes}`, `escalateIfMissed`, `status` (`active`/`completed`/`archived`), timestamps | Household routines. Create accepts either the stored (nested) shape or the frontend's flat shape (`scheduleType`, `assigneeType`, `reminderEnabled`, …), which is mapped server-side; missing `householdId`/`createdByMemberId` are derived from the caller's default membership. |
| `task_occurrences` | `taskId`, `householdId`, `assigneeMemberId`, `dueDate`, `dueAt?`, `status`, `completedByMemberId?`, `completedAt?` | Per-day instances of recurring tasks, marked complete per day via `PATCH /api/occurrences/:id`. |
| `notifications` | `userId`, `type`, `taskId?`, `occurrenceId?`, `channel`, `sentAt`, `readAt?` | In-app notifications per user; `readAt` null ⇒ unread. `PATCH /api/notifications/:id/read` stamps `readAt`. |

## Auth & password storage

- **Passwords**: hashed with **bcrypt** (`bcrypt.hashpw` + per-password salt) and stored as `passwordHash`. Plain-text passwords are never stored or logged. Verification uses `bcrypt.checkpw`.
- **Token**: on signup/signin/demo-signin the API returns `{user, token}` and also sets an **httpOnly cookie** named `token` (JWT, HS256, claim `user_id`, 7-day expiry, `SameSite=Lax`). The frontend sends it automatically (`credentials: 'include'`).
- **Protected routes** read the token from the cookie, or from an `Authorization: Bearer <token>` header; missing/invalid tokens get `401 Not authenticated`.
- **Demo accounts**: `alex@routinesync.app`, `maya@routinesync.app`, `sam@routinesync.app` (password `demo`) are created on first demo-signin — for trying the app only.

## Profile sharing (households & visibility)

- Signup creates a user + their household + an `owner` membership, so a profile is always tied to at least one household.
- Members are invited with a name/relation/email (`POST /api/members/invite`); they appear with status `invited` until active. `PATCH` updates relation/role/status; `DELETE` soft-removes (status `removed`).
- Tasks carry `visibility`: `private` tasks are for the owner only, `shared` tasks are visible to household members. Assignees are either a specific member (`assignee.type = member` + `memberId`) or the whole household.
- Member responses embed the linked user (name/email/avatar) when `userId` exists, so the UI can show profiles without extra calls.

## API endpoints

| Method & path | Purpose |
| --- | --- |
| `GET /health` | Liveness check (`{status: ok}`) — also used by the frontend `/wakeup` page to wake the Render free tier. |
| `POST /api/auth/signup` | Create account + household + owner membership; returns `{ok, user, token}` + cookie. `409` if email exists. |
| `POST /api/auth/signin` | `{email, password}` → `{user, token}` + cookie. `401` on bad credentials. |
| `POST /api/auth/demo-signin` | `{email}` for a demo account → `{user, token}` + cookie (creates the user on first use). |
| `POST /api/auth/signout` | Clears the auth cookie. |
| `GET /api/auth/me` | Current user from cookie/Bearer token (frontend session restore). |
| `GET /api/households` | Caller's households (via active memberships). |
| `POST /api/households` | Create household + owner membership. |
| `GET /api/households/:id` | One household by id. |
| `GET /api/members?householdId=` | Active members (optionally filtered by household), with linked user profiles. |
| `POST /api/members/invite` | Invite a member (name/relation/email). |
| `PATCH /api/members/:id` | Update relation/role/status/contact fields. |
| `DELETE /api/members/:id` | Soft-remove a member. |
| `GET /api/tasks?householdId=&status=&visibility=` | Tasks (newest first). |
| `POST /api/tasks` | Create task (nested or flat payload), `201`. |
| `GET /api/tasks/:id` | One task. |
| `PATCH /api/tasks/:id` | Partial update (incl. flat frontend fields and `completed` → status mapping). |
| `DELETE /api/tasks/:id` | Delete task. |
| `GET /api/occurrences?householdId=&assigneeMemberId=&dueDate=` | Occurrences (by due date). |
| `PATCH /api/occurrences/:id` | Mark complete/pending (sets `completedAt`). |
| `GET /api/notifications` | Caller's notifications (newest first). |
| `PATCH /api/notifications/:id/read` | Mark one notification read. |

## Run locally

```bash
python -m venv .venv
# activate: .venv\Scripts\activate   (Windows)   |   source .venv/bin/activate (macOS/Linux)
pip install -r requirements.txt
# .env must contain MONGODB_URL=<the same Atlas URI used on Render> (plus APP_URL/JWT_SECRET for dev)
uvicorn main:app --host 0.0.0.0 --port 5000
```

There is no local MongoDB: the backend reads `habit-sync/.env` (git-ignored), so local and Render share one Atlas database — accounts/data are identical. The startup log prints `MongoDB configured host=… database=Routinesync` (host only, never credentials) to confirm.

Then start the frontend (`habit-tracker`); its dev proxy forwards `/api/*` here.

## Logs (Render)

The backend logs to stdout, so render.com → your service → **Logs** shows startup (`RoutineSync API starting…`), Mongo host/database, an INFO line per request (`method=… path=… status=… duration_ms=…`; `/health` pings are DEBUG-only), auth events (`signup_success`, `signin_failed_*`, `demo_signin_success` — emails/user ids only, never passwords/tokens), invites/linking, and tracebacks for unhandled errors. Set `LOG_LEVEL=DEBUG` in Render env vars if you also want the `/health` wake-up pings in the log.

## Hosting on Render

`render.yaml` defines a Python web service named `habit-sync-noii` (build: `pip install -r requirements.txt`, start: `uvicorn main:app --port $PORT`). In the Render dashboard set `MONGODB_URL` (Atlas — the same database your local backend uses via `.env`) and `APP_URL` (your Netlify site URL); `JWT_SECRET` is auto-generated. Watch the service's **Logs** tab for the backend logs described above. The frontend reaches it through the Netlify `/api/*` proxy, so the Render URL stays hidden from browsers.
