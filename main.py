"""FastAPI backend for RoutineSync (MongoDB via motor)."""
import logging
import os
import re
import secrets
import sys
import time
from datetime import datetime
from typing import Optional

import bcrypt
import jwt
from bson import ObjectId
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from pymongo.errors import DuplicateKeyError

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("routinesync")

import database  # noqa: E402

app = FastAPI(title="RoutineSync API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("APP_URL", "*").split(",") or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        logger.exception(
            "request_failed method=%s path=%s",
            request.method,
            request.url.path,
        )
        raise
    duration_ms = round((time.perf_counter() - start) * 1000)
    if request.url.path == "/health":
        logger.debug(
            "method=%s path=%s status=%s duration_ms=%s",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
        )
    else:
        logger.info(
            "method=%s path=%s status=%s duration_ms=%s",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
        )
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception(
        "unhandled_error method=%s path=%s error=%s",
        request.method,
        request.url.path,
        exc,
    )
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


JWT_SECRET = os.environ.get("JWT_SECRET", "routinesync-dev-secret")


@app.on_event("startup")
async def create_indexes():
    logger.info(
        "RoutineSync API starting database=%s",
        database.DATABASE_NAME,
    )
    try:
        await database.db.users.create_index("email", unique=True)
        logger.info("users.email unique index ensured")
    except Exception as exc:
        logger.warning(
            "could not create users.email unique index (duplicate emails may already exist): %s",
            exc,
        )

DEMO_USERS = [
    {"name": "Alex", "email": "alex@routinesync.app", "password": "demo", "relation": "Owner"},
    {"name": "Maya", "email": "maya@routinesync.app", "password": "demo", "relation": "Family"},
    {"name": "Sam", "email": "sam@routinesync.app", "password": "demo", "relation": "Friend"},
]


# ---------- helpers ----------
def sign_token(user_id) -> str:
    return jwt.encode({"user_id": str(user_id)}, JWT_SECRET, algorithm="HS256")


def current_user_id(request: Request) -> Optional[str]:
    """Resolve the caller from the ``token`` cookie or an Authorization header."""
    token = request.cookies.get("token")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload.get("user_id")
    except Exception:
        return None


def set_auth_cookie(response: Response, user_id) -> None:
    response.set_cookie(
        key="token",
        value=sign_token(user_id),
        httponly=True,
        samesite="lax",
        max_age=7 * 24 * 60 * 60,
    )


def make_invite_code() -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(6))


def household_out(household: dict) -> dict:
    created = household.get("createdAt")
    return {
        "id": str(household["_id"]),
        "name": household.get("name"),
        "ownerUserId": str(household["ownerUserId"]) if household.get("ownerUserId") is not None else None,
        "inviteCode": household.get("inviteCode"),
        "createdAt": created.isoformat() if isinstance(created, datetime) else created,
    }


async def require_user(request: Request):
    user_id = current_user_id(request)
    if not user_id:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user_id


# ---------- pydantic models ----------
class UserCreate(BaseModel):
    name: str
    email: str
    password: str


class SigninRequest(BaseModel):
    email: str
    password: str


class UserSigninResponse(BaseModel):
    user: dict
    token: str


class HouseholdCreate(BaseModel):
    name: str


class MemberInvite(BaseModel):
    householdId: str
    name: str
    relation: str
    email: Optional[str] = None


class TaskCreate(BaseModel):
    title: str
    householdId: str
    category: str
    createdByMemberId: str
    assignee_type: str  # member | household
    assignee_member_id: Optional[str] = None
    visibility: str = "shared"
    schedule_type: str  # one_time | recurring | biweekly
    start_date: str
    end_date: Optional[str] = None
    all_day: bool = False
    time_of_day: Optional[str] = None
    days_of_week: Optional[list] = None
    interval_weeks: Optional[int] = None
    reminder_enabled: bool = False
    reminder_lead_minutes: int = 10
    escalate_if_missed: bool = False
    notes: Optional[str] = None


def user_out(user: dict) -> dict:
    return {"id": str(user["_id"]), "name": user["name"], "email": user["email"]}


async def _user_by_email(email: str):
    normalized = (email or "").strip().lower()
    if not normalized:
        return None
    pattern = "^" + re.escape(normalized) + "$"
    return await database.db.users.find_one({"email": {"$regex": pattern, "$options": "i"}})


# ---------- endpoints ----------
@app.get("/health")
async def health():
    return {"status": "ok", "service": "routinesync-api"}


# --- auth ---
@app.post("/api/auth/signup")
async def signup(user_in: UserCreate, response: Response):
    email = user_in.email.strip().lower()
    existing = await _user_by_email(email)
    if existing:
        logger.warning("signup_duplicate email=%s", email)
        raise HTTPException(status_code=409, detail="Email already registered")
    password_hash = bcrypt.hashpw(user_in.password.encode(), bcrypt.gensalt()).decode()
    try:
        user = await database.db.users.insert_one(
            {
                "name": user_in.name,
                "email": email,
                "passwordHash": password_hash,
                "authProvider": "email",
                "timezone": "Asia/Kolkata",
                "settings": {"notificationsEnabled": True, "privateTaskLock": False},
                "createdAt": datetime.utcnow(),
            }
        )
    except DuplicateKeyError:
        logger.warning("signup_duplicate_race email=%s", email)
        raise HTTPException(status_code=409, detail="Email already registered")
    household = await database.db.households.insert_one(
        {"name": f"{user_in.name}'s Household", "ownerUserId": user.inserted_id, "inviteCode": make_invite_code()}
    )
    await database.db.household_members.insert_one(
        {
            "householdId": household.inserted_id,
            "userId": user.inserted_id,
            "displayName": user_in.name,
            "relation": "Owner",
            "role": "owner",
            "status": "active",
            "joinedAt": datetime.utcnow(),
        }
    )
    await _link_pending_invitations({"_id": user.inserted_id, "email": email})
    created_user = {"_id": user.inserted_id, "name": user_in.name, "email": email}
    logger.info("signup_success user_id=%s email=%s", user.inserted_id, email)
    set_auth_cookie(response, user.inserted_id)
    return {"ok": True, "user": user_out(created_user), "token": sign_token(user.inserted_id)}


@app.post("/api/auth/signin")
async def signin(user_in: SigninRequest, response: Response):
    user = await _user_by_email(user_in.email)
    if not user or not user.get("passwordHash"):
        logger.warning("signin_failed_no_account email=%s", user_in.email.strip().lower())
        raise HTTPException(status_code=401, detail="Invalid credentials")
    valid = bcrypt.checkpw(user_in.password.encode(), user["passwordHash"].encode())
    if not valid:
        logger.warning("signin_failed_bad_password user_id=%s email=%s", user["_id"], user.get("email"))
        raise HTTPException(status_code=401, detail="Invalid credentials")
    await _link_pending_invitations(user)
    logger.info("signin_success user_id=%s email=%s", user["_id"], user.get("email"))
    set_auth_cookie(response, user["_id"])
    return {"user": user_out(user), "token": sign_token(user["_id"])}


@app.get("/api/auth/me")
async def me(request: Request):
    user_id = await require_user(request)
    try:
        oid = ObjectId(user_id)
    except Exception:
        raise HTTPException(status_code=401, detail="Not authenticated")
    user = await database.db.users.find_one({"_id": oid})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "user": {
            "id": str(user["_id"]),
            "name": user.get("name"),
            "email": user.get("email"),
            "avatarUrl": user.get("avatarUrl"),
            "timezone": user.get("timezone", "Asia/Kolkata"),
            "settings": user.get("settings", {"notificationsEnabled": True, "privateTaskLock": False}),
        }
    }


async def _ensure_demo_household():
    demo_users = {}
    for demo in DEMO_USERS:
        user = await _user_by_email(demo["email"])
        if user is None:
            password_hash = bcrypt.hashpw(demo["password"].encode(), bcrypt.gensalt()).decode()
            result = await database.db.users.insert_one(
                {
                    "name": demo["name"],
                    "email": demo["email"],
                    "passwordHash": password_hash,
                    "authProvider": "email",
                    "timezone": "Asia/Kolkata",
                    "settings": {"notificationsEnabled": True, "privateTaskLock": False},
                    "createdAt": datetime.utcnow(),
                }
            )
            user = await database.db.users.find_one({"_id": result.inserted_id})
        demo_users[demo["email"]] = user
    household = await database.db.households.find_one({"inviteCode": "DEMO01"})
    if household is None:
        owner = demo_users[DEMO_USERS[0]["email"]]
        result = await database.db.households.insert_one(
            {"name": "Demo Household", "ownerUserId": owner["_id"], "inviteCode": "DEMO01"}
        )
        household = await database.db.households.find_one({"_id": result.inserted_id})
    for demo in DEMO_USERS:
        user = demo_users[demo["email"]]
        membership = await database.db.household_members.find_one(
            {"householdId": household["_id"], "userId": user["_id"]}
        )
        if membership is None:
            await database.db.household_members.insert_one(
                {
                    "householdId": household["_id"],
                    "userId": user["_id"],
                    "displayName": demo["name"],
                    "relation": demo["relation"],
                    "role": "owner" if demo["relation"] == "Owner" else "member",
                    "status": "active",
                    "joinedAt": datetime.utcnow(),
                }
            )
        elif membership.get("status") != "active":
            await database.db.household_members.update_one(
                {"_id": membership["_id"]},
                {
                    "$set": {
                        "displayName": demo["name"],
                        "relation": demo["relation"],
                        "status": "active",
                        "joinedAt": datetime.utcnow(),
                        "updatedAt": datetime.utcnow(),
                    }
                },
            )
    return household


@app.post("/api/auth/demo-signin")
async def demo_signin(payload: dict, response: Response):
    email = payload.get("email")
    demo = next((d for d in DEMO_USERS if d["email"] == email), None)
    if not demo:
        raise HTTPException(status_code=400, detail="Not a demo account")
    await _ensure_demo_household()
    user = await _user_by_email(email)
    await _link_pending_invitations(user)
    logger.info("demo_signin_success user_id=%s email=%s", user["_id"], user.get("email"))
    set_auth_cookie(response, user["_id"])
    return {"user": user_out(user), "token": sign_token(user["_id"])}


@app.post("/api/auth/signout")
async def signout(response: Response):
    response.delete_cookie("token")
    return {"ok": True}


# --- households ---
@app.get("/api/households")
async def list_households(request: Request):
    user_id = await require_user(request)
    try:
        oid = ObjectId(user_id)
    except Exception:
        raise HTTPException(status_code=401, detail="Not authenticated")
    members = await database.db.household_members.find({"userId": oid, "status": "active"}).to_list(None)
    households = []
    for m in members:
        hid = m.get("householdId")
        if hid is not None:
            household = await database.db.households.find_one({"_id": hid})
            if household:
                households.append(household_out(household))
    return {"households": households}


@app.post("/api/households")
async def create_household(household_in: HouseholdCreate, request: Request):
    user_id = await require_user(request)
    try:
        oid = ObjectId(user_id)
    except Exception:
        raise HTTPException(status_code=401, detail="Not authenticated")
    invite_code = make_invite_code()
    household = await database.db.households.insert_one(
        {"name": household_in.name, "ownerUserId": oid, "inviteCode": invite_code}
    )
    await database.db.household_members.insert_one(
        {
            "householdId": household.inserted_id,
            "userId": oid,
            "displayName": household_in.name,
            "relation": "Owner",
            "role": "owner",
            "status": "active",
            "joinedAt": datetime.utcnow(),
        }
    )
    created = {
        "_id": household.inserted_id,
        "name": household_in.name,
        "ownerUserId": oid,
        "inviteCode": invite_code,
    }
    return {"household": household_out(created)}


@app.get("/api/households/{household_id}")
async def get_household(household_id: str, request: Request):
    user_id = await require_user(request)
    try:
        oid = ObjectId(household_id)
    except Exception:
        raise HTTPException(status_code=404, detail="Household not found")
    if oid not in await _caller_household_ids(user_id):
        raise HTTPException(status_code=404, detail="Household not found")
    household = await database.db.households.find_one({"_id": oid})
    if not household:
        raise HTTPException(status_code=404, detail="Household not found")
    return {"household": household_out(household)}


# --- members / tasks / occurrences / notifications (ported from the removed Node service) ---
def _oid(value):
    if value is None:
        return None
    try:
        return ObjectId(value)
    except Exception:
        return None


def _iso(value):
    return value.isoformat() if isinstance(value, datetime) else value


def _id_str(value):
    return str(value) if isinstance(value, ObjectId) else value


async def _default_member(user_id: str):
    oid = _oid(user_id)
    if oid is None:
        return None
    return await database.db.household_members.find_one({"userId": oid, "status": "active"})


async def _caller_household_ids(user_id: str):
    oid = _oid(user_id)
    if oid is None:
        return []
    memberships = await database.db.household_members.find(
        {"userId": oid, "status": "active"}
    ).to_list(None)
    ids = []
    for membership in memberships:
        hid = membership.get("householdId")
        if isinstance(hid, ObjectId) and hid not in ids:
            ids.append(hid)
    if not ids:
        return []
    existing = await database.db.households.find({"_id": {"$in": ids}}).to_list(None)
    existing_ids = {household["_id"] for household in existing}
    return [hid for hid in ids if hid in existing_ids]


async def _shared_household_ids(user_id: str, household_id: Optional[str]):
    mine = await _caller_household_ids(user_id)
    if household_id:
        requested = _oid(household_id)
        if requested is None or requested not in mine:
            return []
        return [requested]
    return mine


async def _link_pending_invitations(user: dict):
    email = (user.get("email") or "").strip().lower()
    if not email or not user.get("_id"):
        return
    placeholders = await database.db.household_members.find(
        {"status": "invited", "$or": [{"invitedEmail": email}, {"displayName": email}]}
    ).to_list(None)
    if placeholders:
        logger.info(
            "link_pending_invitations email=%s count=%s",
            email,
            len(placeholders),
        )
    for placeholder in placeholders:
        existing = await database.db.household_members.find_one(
            {
                "householdId": placeholder.get("householdId"),
                "userId": user["_id"],
                "status": "active",
            }
        )
        if existing is not None and existing["_id"] != placeholder["_id"]:
            await database.db.household_members.update_one(
                {"_id": placeholder["_id"]},
                {"$set": {"status": "removed", "updatedAt": datetime.utcnow()}},
            )
            continue
        updates = {
            "userId": user["_id"],
            "invitedEmail": email,
            "status": "active",
            "joinedAt": datetime.utcnow(),
            "updatedAt": datetime.utcnow(),
        }
        if (placeholder.get("displayName") or "").strip().lower() == email:
            updates["displayName"] = user.get("name") or placeholder.get("displayName")
        await database.db.household_members.update_one(
            {"_id": placeholder["_id"]}, {"$set": updates}
        )


def member_out(member: dict, user: Optional[dict] = None, household_name: Optional[str] = None) -> dict:
    if user is not None:
        user_value = {
            "id": str(user["_id"]),
            "name": user.get("name"),
            "email": user.get("email"),
            "avatarUrl": user.get("avatarUrl"),
        }
        email = user.get("email") or member.get("invitedEmail")
        name = user.get("name") or member.get("displayName")
    else:
        user_value = _id_str(member.get("userId"))
        email = member.get("invitedEmail")
        name = member.get("displayName")
    return {
        "id": str(member["_id"]),
        "householdId": _id_str(member.get("householdId")),
        "householdName": household_name,
        "userId": user_value,
        "displayName": member.get("displayName"),
        "name": name,
        "relation": member.get("relation"),
        "role": member.get("role"),
        "status": member.get("status"),
        "linked": user is not None and isinstance(member.get("userId"), ObjectId),
        "invitedEmail": member.get("invitedEmail"),
        "invitedPhone": member.get("invitedPhone"),
        "avatarUrl": member.get("avatarUrl"),
        "email": email,
        "joinedAt": _iso(member.get("joinedAt")),
        "createdAt": _iso(member.get("createdAt")),
        "updatedAt": _iso(member.get("updatedAt")),
    }


def task_out(task: dict) -> dict:
    schedule = task.get("schedule") or {}
    assignee = task.get("assignee") or {}
    reminder = task.get("reminder") or {"enabled": False, "leadMinutes": 10}
    return {
        "id": str(task["_id"]),
        "householdId": _id_str(task.get("householdId")),
        "title": task.get("title"),
        "notes": task.get("notes"),
        "category": task.get("category"),
        "createdByMemberId": _id_str(task.get("createdByMemberId")),
        "assignee": {
            "type": assignee.get("type"),
            **({"memberId": _id_str(assignee.get("memberId"))} if assignee.get("memberId") is not None else {}),
        },
        "assigneeType": assignee.get("type"),
        "assigneeMemberId": _id_str(assignee.get("memberId")),
        "visibility": task.get("visibility", "shared"),
        "schedule": {
            "type": schedule.get("type"),
            "startDate": _iso(schedule.get("startDate")),
            "endDate": _iso(schedule.get("endDate")),
            "allDay": schedule.get("allDay", False),
            "timeOfDay": schedule.get("timeOfDay"),
            "daysOfWeek": schedule.get("daysOfWeek") or [],
            "intervalWeeks": schedule.get("intervalWeeks", 1),
            "timezone": schedule.get("timezone", "Asia/Kolkata"),
        },
        "scheduleType": schedule.get("type"),
        "startDate": _iso(schedule.get("startDate")),
        "endDate": _iso(schedule.get("endDate")),
        "allDay": schedule.get("allDay", False),
        "timeOfDay": schedule.get("timeOfDay"),
        "daysOfWeek": schedule.get("daysOfWeek") or [],
        "intervalWeeks": schedule.get("intervalWeeks", 1),
        "timezone": schedule.get("timezone", "Asia/Kolkata"),
        "reminder": {
            "enabled": reminder.get("enabled", False),
            "leadMinutes": reminder.get("leadMinutes", 10),
        },
        "reminderEnabled": reminder.get("enabled", False),
        "reminderLeadMinutes": reminder.get("leadMinutes", 10),
        "escalateIfMissed": task.get("escalateIfMissed", False),
        "status": task.get("status", "active"),
        "completed": task.get("status") == "completed",
        "isPrivate": task.get("visibility") == "private",
        "createdAt": _iso(task.get("createdAt")),
        "updatedAt": _iso(task.get("updatedAt")),
    }


def occurrence_out(occurrence: dict) -> dict:
    return {
        "id": str(occurrence["_id"]),
        "taskId": _id_str(occurrence.get("taskId")),
        "householdId": _id_str(occurrence.get("householdId")),
        "assigneeMemberId": _id_str(occurrence.get("assigneeMemberId")),
        "dueDate": occurrence.get("dueDate"),
        "dueAt": _iso(occurrence.get("dueAt")),
        "status": occurrence.get("status"),
        "completedByMemberId": _id_str(occurrence.get("completedByMemberId")),
        "completedAt": _iso(occurrence.get("completedAt")),
        "createdAt": _iso(occurrence.get("createdAt")),
        "updatedAt": _iso(occurrence.get("updatedAt")),
    }


def notification_out(notification: dict) -> dict:
    read_at = notification.get("readAt")
    return {
        "id": str(notification["_id"]),
        "userId": _id_str(notification.get("userId")),
        "type": notification.get("type"),
        "taskId": _id_str(notification.get("taskId")),
        "occurrenceId": _id_str(notification.get("occurrenceId")),
        "channel": notification.get("channel"),
        "sentAt": _iso(notification.get("sentAt")),
        "readAt": _iso(read_at),
        "read": read_at is not None,
    }


def _task_payload_to_doc(payload: dict) -> dict:
    """Accept the backend (nested) task shape or the frontend (flat) shape."""
    if "schedule" in payload or "assignee" in payload:
        return {
            "title": payload.get("title"),
            "notes": payload.get("notes"),
            "category": payload.get("category"),
            "assignee": payload.get("assignee") or {},
            "visibility": payload.get("visibility", "shared"),
            "schedule": payload.get("schedule") or {},
            "reminder": payload.get("reminder") or {"enabled": False, "leadMinutes": 10},
            "escalateIfMissed": payload.get("escalateIfMissed", False),
        }
    assignee = {"type": payload.get("assigneeType") or "member"}
    if payload.get("assigneeMemberId") is not None:
        assignee["memberId"] = payload["assigneeMemberId"]
    return {
        "title": payload.get("title"),
        "notes": payload.get("notes"),
        "category": payload.get("category"),
        "assignee": assignee,
        "visibility": payload.get("visibility", "shared"),
        "schedule": {
            "type": payload.get("scheduleType") or "one_time",
            "startDate": payload.get("startDate"),
            "endDate": payload.get("endDate"),
            "allDay": payload.get("allDay", False),
            "timeOfDay": payload.get("timeOfDay"),
            "daysOfWeek": payload.get("daysOfWeek") or [],
            "intervalWeeks": payload.get("intervalWeeks", 1),
            "timezone": payload.get("timezone", "Asia/Kolkata"),
        },
        "reminder": {
            "enabled": payload.get("reminderEnabled", False),
            "leadMinutes": payload.get("reminderLeadMinutes", 10),
        },
        "escalateIfMissed": payload.get("escalateIfMissed", False),
    }


# --- members ---
@app.get("/api/members")
async def list_members(request: Request, householdId: Optional[str] = None):
    user_id = await require_user(request)
    shared_ids = await _shared_household_ids(user_id, householdId)
    if not shared_ids:
        return {"members": []}
    query = {"status": {"$in": ["active", "invited"]}, "householdId": {"$in": shared_ids}}
    members = await database.db.household_members.find(query).to_list(None)
    out = []
    household_names = {}
    for m in members:
        uid = m.get("userId")
        user = None
        if isinstance(uid, ObjectId):
            user = await database.db.users.find_one({"_id": uid})
        hid = m.get("householdId")
        if hid not in household_names:
            household = None
            if isinstance(hid, ObjectId):
                household = await database.db.households.find_one({"_id": hid})
            household_names[hid] = household.get("name") if household else None
        out.append(member_out(m, user, household_names[hid]))
    return {"members": out}


@app.post("/api/members/invite")
async def invite_member(payload: MemberInvite, request: Request):
    user_id = await require_user(request)
    household_oid = _oid(payload.householdId)
    mine = await _caller_household_ids(user_id)
    if household_oid is not None:
        if household_oid not in mine:
            raise HTTPException(status_code=404, detail="Household not found")
    else:
        household_oid = mine[0] if mine else None
    if household_oid is None:
        raise HTTPException(status_code=400, detail="No household available for this user")
    household_doc = await database.db.households.find_one({"_id": household_oid})
    household_name = household_doc.get("name") if household_doc else None
    invited_email = payload.email.strip().lower() if payload.email else None
    target_user = None
    if invited_email:
        target_user = await _user_by_email(invited_email)
    logger.info(
        "invite household_id=%s inviter_user_id=%s invited_email=%s linked_account=%s",
        household_oid,
        user_id,
        invited_email,
        target_user is not None,
    )
    if target_user is not None:
        target_id = target_user["_id"]
        if target_id == _oid(user_id):
            own = await database.db.household_members.find_one(
                {"householdId": household_oid, "userId": target_id, "status": {"$in": ["active", "invited"]}}
            )
            if own is not None:
                await database.db.household_members.update_many(
                    {
                        "householdId": household_oid,
                        "status": "invited",
                        "_id": {"$ne": own["_id"]},
                        "$or": [{"invitedEmail": invited_email}, {"displayName": invited_email}],
                    },
                    {"$set": {"status": "removed", "updatedAt": datetime.utcnow()}},
                )
                return {"member": member_out(own, target_user, household_name)}
        existing = await database.db.household_members.find_one(
            {"householdId": household_oid, "userId": target_id, "status": {"$in": ["active", "invited"]}}
        )
        if existing is not None:
            await database.db.household_members.update_many(
                {
                    "householdId": household_oid,
                    "status": "invited",
                    "_id": {"$ne": existing["_id"]},
                    "$or": [{"invitedEmail": invited_email}, {"displayName": invited_email}],
                },
                {"$set": {"status": "removed", "updatedAt": datetime.utcnow()}},
            )
            if existing.get("status") == "invited":
                await database.db.household_members.update_one(
                    {"_id": existing["_id"]},
                    {
                        "$set": {
                            "relation": payload.relation,
                            "status": "active",
                            "joinedAt": datetime.utcnow(),
                            "updatedAt": datetime.utcnow(),
                        }
                    },
                )
                existing = await database.db.household_members.find_one({"_id": existing["_id"]})
            return {"member": member_out(existing, target_user, household_name)}
        placeholder = await database.db.household_members.find_one(
            {
                "householdId": household_oid,
                "status": "invited",
                "$or": [{"invitedEmail": invited_email}, {"displayName": invited_email}],
            }
        )
        if placeholder is not None:
            placeholder_updates = {
                "userId": target_id,
                "invitedEmail": invited_email,
                "relation": payload.relation,
                "status": "active",
                "joinedAt": datetime.utcnow(),
                "updatedAt": datetime.utcnow(),
            }
            if (placeholder.get("displayName") or "").strip().lower() == invited_email:
                placeholder_updates["displayName"] = target_user.get("name") or placeholder.get("displayName")
            await database.db.household_members.update_one(
                {"_id": placeholder["_id"]}, {"$set": placeholder_updates}
            )
            placeholder = await database.db.household_members.find_one({"_id": placeholder["_id"]})
            return {"member": member_out(placeholder, target_user, household_name)}
    if invited_email and target_user is None:
        placeholder = await database.db.household_members.find_one(
            {
                "householdId": household_oid,
                "status": "invited",
                "$or": [{"invitedEmail": invited_email}, {"displayName": invited_email}],
            }
        )
        if placeholder is not None:
            return {"member": member_out(placeholder, None, household_name)}
    doc = {
        "householdId": household_oid,
        "displayName": target_user.get("name") if target_user is not None else payload.name,
        "relation": payload.relation,
        "role": "member",
        "status": "active" if target_user is not None else "invited",
        "invitedEmail": invited_email,
        "joinedAt": datetime.utcnow() if target_user is not None else None,
    }
    if target_user is not None:
        doc["userId"] = target_user["_id"]
    result = await database.db.household_members.insert_one(doc)
    created = await database.db.household_members.find_one({"_id": result.inserted_id})
    return {"member": member_out(created, target_user, household_name)}


@app.patch("/api/members/{member_id}")
async def update_member(member_id: str, payload: dict, request: Request):
    user_id = await require_user(request)
    oid = _oid(member_id)
    if oid is None:
        raise HTTPException(status_code=404, detail="Member not found")
    existing_member = await database.db.household_members.find_one({"_id": oid})
    if not existing_member:
        raise HTTPException(status_code=404, detail="Member not found")
    if existing_member.get("householdId") not in await _caller_household_ids(user_id):
        raise HTTPException(status_code=404, detail="Member not found")
    allowed = {"displayName", "relation", "role", "status", "invitedEmail", "invitedPhone", "avatarUrl"}
    updates = {k: v for k, v in payload.items() if k in allowed}
    updates["updatedAt"] = datetime.utcnow()
    result = await database.db.household_members.update_one({"_id": oid}, {"$set": updates})
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Member not found")
    member = await database.db.household_members.find_one({"_id": oid})
    uid = member.get("userId")
    user = await database.db.users.find_one({"_id": uid}) if isinstance(uid, ObjectId) else None
    household = None
    if isinstance(member.get("householdId"), ObjectId):
        household = await database.db.households.find_one({"_id": member.get("householdId")})
    return {"member": member_out(member, user, household.get("name") if household else None)}


@app.delete("/api/members/{member_id}")
async def remove_member(member_id: str, request: Request):
    user_id = await require_user(request)
    oid = _oid(member_id)
    if oid is None:
        raise HTTPException(status_code=404, detail="Member not found")
    member = await database.db.household_members.find_one({"_id": oid})
    if not member:
        raise HTTPException(status_code=404, detail="Member not found")
    if member.get("householdId") not in await _caller_household_ids(user_id):
        raise HTTPException(status_code=404, detail="Member not found")
    caller_oid = _oid(user_id)
    is_self = isinstance(member.get("userId"), ObjectId) and member.get("userId") == caller_oid
    caller_membership = await database.db.household_members.find_one(
        {"userId": caller_oid, "householdId": member.get("householdId"), "status": "active"}
    )
    is_owner = bool(caller_membership) and str(caller_membership.get("role") or "").lower() == "owner"
    if not is_self and not is_owner:
        raise HTTPException(status_code=403, detail="Only the household owner can remove members")
    household = await database.db.households.find_one({"_id": member.get("householdId")})
    if household and household.get("ownerUserId") == member.get("userId"):
        raise HTTPException(status_code=400, detail="The household owner cannot be removed")
    result = await database.db.household_members.update_one(
        {"_id": oid}, {"$set": {"status": "removed", "updatedAt": datetime.utcnow()}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Member not found")
    return {"ok": True}


# --- tasks ---
@app.get("/api/tasks")
async def list_tasks(
    request: Request,
    householdId: Optional[str] = None,
    status: Optional[str] = None,
    visibility: Optional[str] = None,
):
    user_id = await require_user(request)
    shared_ids = await _shared_household_ids(user_id, householdId)
    if not shared_ids:
        return {"tasks": []}
    query = {"householdId": {"$in": shared_ids}}
    if status:
        query["status"] = status
    if visibility:
        query["visibility"] = visibility
    tasks = await database.db.tasks.find(query).sort("createdAt", -1).to_list(None)
    return {"tasks": [task_out(t) for t in tasks]}


@app.post("/api/tasks", status_code=201)
async def create_task(payload: dict, request: Request):
    user_id = await require_user(request)
    doc = _task_payload_to_doc(payload)
    household_oid = _oid(payload.get("householdId"))
    created_by_oid = _oid(payload.get("createdByMemberId"))
    if household_oid is None or created_by_oid is None:
        member = await _default_member(user_id)
        if member is not None:
            if household_oid is None:
                household_oid = member.get("householdId")
            if created_by_oid is None:
                created_by_oid = member.get("_id")
    mine = await _caller_household_ids(user_id)
    if household_oid is not None and household_oid not in mine:
        household_oid = mine[0] if mine else None
    assignee = doc.get("assignee") or {}
    schedule = doc.get("schedule") or {}
    reminder = doc.get("reminder") or {"enabled": False, "leadMinutes": 10}
    missing = []
    if not doc.get("title"):
        missing.append("title")
    if not doc.get("category"):
        missing.append("category")
    if household_oid is None:
        missing.append("householdId")
    if created_by_oid is None:
        missing.append("createdByMemberId")
    if assignee.get("type") not in ("member", "household"):
        missing.append("assignee.type")
    if assignee.get("type") == "member" and _oid(assignee.get("memberId")) is None:
        missing.append("assignee.memberId")
    if schedule.get("type") not in ("one_time", "recurring", "biweekly"):
        missing.append("schedule.type")
    if schedule.get("startDate") is None:
        missing.append("schedule.startDate")
    if missing:
        raise HTTPException(status_code=400, detail="Missing required fields: " + ", ".join(missing))
    stored_assignee = {"type": assignee.get("type")}
    if assignee.get("memberId") is not None:
        stored_assignee["memberId"] = _oid(assignee.get("memberId"))
    task_doc = {
        "householdId": household_oid,
        "title": doc.get("title"),
        "notes": doc.get("notes"),
        "category": doc.get("category"),
        "createdByMemberId": created_by_oid,
        "assignee": stored_assignee,
        "visibility": doc.get("visibility", "shared"),
        "schedule": {
            "type": schedule.get("type"),
            "startDate": schedule.get("startDate"),
            "endDate": schedule.get("endDate"),
            "allDay": schedule.get("allDay", False),
            "timeOfDay": schedule.get("timeOfDay"),
            "daysOfWeek": schedule.get("daysOfWeek") or [],
            "intervalWeeks": schedule.get("intervalWeeks", 1),
            "timezone": schedule.get("timezone", "Asia/Kolkata"),
        },
        "reminder": {
            "enabled": reminder.get("enabled", False),
            "leadMinutes": reminder.get("leadMinutes", 10),
        },
        "escalateIfMissed": doc.get("escalateIfMissed", False),
        "status": payload.get("status") if payload.get("status") in ("active", "completed", "archived") else "active",
        "createdAt": datetime.utcnow(),
        "updatedAt": datetime.utcnow(),
    }
    result = await database.db.tasks.insert_one(task_doc)
    created = await database.db.tasks.find_one({"_id": result.inserted_id})
    return {"task": task_out(created)}


@app.get("/api/tasks/{task_id}")
async def get_task(task_id: str, request: Request):
    user_id = await require_user(request)
    oid = _oid(task_id)
    if oid is None:
        raise HTTPException(status_code=404, detail="Task not found")
    task = await database.db.tasks.find_one({"_id": oid})
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if task.get("householdId") not in await _caller_household_ids(user_id):
        raise HTTPException(status_code=404, detail="Task not found")
    return {"task": task_out(task)}


@app.patch("/api/tasks/{task_id}")
async def update_task(task_id: str, payload: dict, request: Request):
    user_id = await require_user(request)
    oid = _oid(task_id)
    if oid is None:
        raise HTTPException(status_code=404, detail="Task not found")
    existing = await database.db.tasks.find_one({"_id": oid})
    if not existing:
        raise HTTPException(status_code=404, detail="Task not found")
    if existing.get("householdId") not in await _caller_household_ids(user_id):
        raise HTTPException(status_code=404, detail="Task not found")
    updates = {}
    for key in ("title", "notes", "category", "visibility", "escalateIfMissed"):
        if key in payload:
            updates[key] = payload[key]
    if "completed" in payload:
        updates["status"] = "completed" if payload["completed"] else "active"
    if "status" in payload:
        updates["status"] = payload["status"]
    if "isPrivate" in payload:
        updates["visibility"] = "private" if payload["isPrivate"] else "shared"
    if "assignee" in payload and isinstance(payload["assignee"], dict):
        assignee = {"type": payload["assignee"].get("type")}
        if payload["assignee"].get("memberId") is not None:
            assignee["memberId"] = _oid(payload["assignee"].get("memberId"))
        updates["assignee"] = assignee
    if "assigneeType" in payload or "assigneeMemberId" in payload:
        assignee = {"type": payload.get("assigneeType") or (existing.get("assignee") or {}).get("type") or "member"}
        member_id_value = payload.get("assigneeMemberId")
        if member_id_value is not None:
            assignee["memberId"] = _oid(member_id_value)
        updates["assignee"] = assignee
    if "schedule" in payload and isinstance(payload["schedule"], dict):
        updates["schedule"] = payload["schedule"]
    flat_schedule_keys = ("scheduleType", "startDate", "endDate", "allDay", "timeOfDay", "daysOfWeek", "intervalWeeks", "timezone")
    if any(k in payload for k in flat_schedule_keys):
        schedule = dict(existing.get("schedule") or {})
        mapping = {
            "scheduleType": "type",
            "startDate": "startDate",
            "endDate": "endDate",
            "allDay": "allDay",
            "timeOfDay": "timeOfDay",
            "daysOfWeek": "daysOfWeek",
            "intervalWeeks": "intervalWeeks",
            "timezone": "timezone",
        }
        for src, dst in mapping.items():
            if src in payload:
                schedule[dst] = payload[src]
        schedule.setdefault("allDay", False)
        schedule.setdefault("daysOfWeek", [])
        schedule.setdefault("intervalWeeks", 1)
        schedule.setdefault("timezone", "Asia/Kolkata")
        updates["schedule"] = schedule
    if "reminder" in payload and isinstance(payload["reminder"], dict):
        updates["reminder"] = payload["reminder"]
    if "reminderEnabled" in payload or "reminderLeadMinutes" in payload:
        reminder = dict(existing.get("reminder") or {"enabled": False, "leadMinutes": 10})
        if "reminderEnabled" in payload:
            reminder["enabled"] = payload["reminderEnabled"]
        if "reminderLeadMinutes" in payload:
            reminder["leadMinutes"] = payload["reminderLeadMinutes"]
        updates["reminder"] = reminder
    updates["updatedAt"] = datetime.utcnow()
    await database.db.tasks.update_one({"_id": oid}, {"$set": updates})
    updated = await database.db.tasks.find_one({"_id": oid})
    return {"task": task_out(updated)}


@app.delete("/api/tasks/{task_id}")
async def remove_task(task_id: str, request: Request):
    user_id = await require_user(request)
    oid = _oid(task_id)
    if oid is None:
        raise HTTPException(status_code=404, detail="Task not found")
    task = await database.db.tasks.find_one({"_id": oid})
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if task.get("householdId") not in await _caller_household_ids(user_id):
        raise HTTPException(status_code=404, detail="Task not found")
    await database.db.tasks.delete_one({"_id": oid})
    return {"ok": True}


# --- occurrences ---
@app.get("/api/occurrences")
async def list_occurrences(
    request: Request,
    householdId: Optional[str] = None,
    assigneeMemberId: Optional[str] = None,
    dueDate: Optional[str] = None,
):
    user_id = await require_user(request)
    shared_ids = await _shared_household_ids(user_id, householdId)
    if not shared_ids:
        return {"occurrences": []}
    query = {"householdId": {"$in": shared_ids}}
    if assigneeMemberId:
        oid = _oid(assigneeMemberId)
        if oid is not None:
            query["assigneeMemberId"] = oid
    if dueDate:
        query["dueDate"] = dueDate
    occurrences = await database.db.task_occurrences.find(query).sort("dueDate", 1).to_list(None)
    return {"occurrences": [occurrence_out(o) for o in occurrences]}


@app.patch("/api/occurrences/{occurrence_id}")
async def update_occurrence(occurrence_id: str, payload: dict, request: Request):
    user_id = await require_user(request)
    oid = _oid(occurrence_id)
    if oid is None:
        raise HTTPException(status_code=404, detail="Occurrence not found")
    existing_occurrence = await database.db.task_occurrences.find_one({"_id": oid})
    if not existing_occurrence:
        raise HTTPException(status_code=404, detail="Occurrence not found")
    if existing_occurrence.get("householdId") not in await _caller_household_ids(user_id):
        raise HTTPException(status_code=404, detail="Occurrence not found")
    updates = {}
    status = payload.get("status")
    completed_by = _oid(payload.get("completedByMemberId"))
    if status:
        updates["status"] = status
    if completed_by is not None:
        updates["completedByMemberId"] = completed_by
    if status == "completed":
        updates["completedAt"] = datetime.utcnow()
    elif status and status != "completed":
        updates["completedAt"] = None
        updates["completedByMemberId"] = None
    updates["updatedAt"] = datetime.utcnow()
    result = await database.db.task_occurrences.update_one({"_id": oid}, {"$set": updates})
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Occurrence not found")
    occurrence = await database.db.task_occurrences.find_one({"_id": oid})
    return {"occurrence": occurrence_out(occurrence)}


# --- notifications ---
@app.get("/api/notifications")
async def list_notifications(request: Request):
    user_id = await require_user(request)
    oid = _oid(user_id)
    query = {"userId": oid} if oid is not None else {"userId": user_id}
    notifications = await database.db.notifications.find(query).sort("sentAt", -1).to_list(None)
    return {"notifications": [notification_out(n) for n in notifications]}


@app.patch("/api/notifications/{notification_id}/read")
async def mark_notification_read(notification_id: str, request: Request):
    user_id = await require_user(request)
    oid = _oid(notification_id)
    if oid is None:
        raise HTTPException(status_code=404, detail="Notification not found")
    caller_oid = _oid(user_id)
    owner_value = caller_oid if caller_oid is not None else user_id
    result = await database.db.notifications.update_one(
        {"_id": oid, "userId": owner_value}, {"$set": {"readAt": datetime.utcnow()}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Notification not found")
    notification = await database.db.notifications.find_one({"_id": oid, "userId": owner_value})
    return {"notification": notification_out(notification)}
