from __future__ import annotations

import asyncio
import json
import re
import time
import http.client
import ssl
import os
import uuid
import hashlib
import secrets
import hmac
import base64
import ipaddress
import socket
import urllib.parse
from html.parser import HTMLParser
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import jwt
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import (
    create_engine, Column, Integer, String, Boolean, DateTime, Text, ForeignKey,
    UniqueConstraint, JSON, or_, and_, func
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import event as sa_event
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")
FRONTEND_DIR = ROOT / "frontend"
DATA_DIR = ROOT / ".data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", str(DATA_DIR / "uploads")))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'wormakh.db'}")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
if DATABASE_URL.startswith("sqlite"):
    @sa_event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
Base = declarative_base()

SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_THIS_LOCAL_DEVELOPMENT_SECRET_BEFORE_DEPLOYING")
ALGORITHM = "HS256"
TOKEN_HOURS = int(os.getenv("TOKEN_HOURS", "168"))
PBKDF2_ITERATIONS = 310_000

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(40), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    display_name = Column(String(80), nullable=False)
    bio = Column(Text, default="")
    tag = Column(String(100), default="")
    role = Column(String(20), default="member")
    verified = Column(Boolean, default=False)
    avatar_url = Column(String(500), default="")
    settings = Column(JSON, default=dict)
    warning_count = Column(Integer, default=0, nullable=False)
    muted_until = Column(DateTime(timezone=True), nullable=True)
    banned = Column(Boolean, default=False, nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    is_bot = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Chat(Base):
    __tablename__ = "chats"
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, default="")
    kind = Column(String(20), nullable=False, default="group")  # group, channel, direct
    slug = Column(String(140), unique=True, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    invite_code = Column(String(64), nullable=True)
    pinned_message_id = Column(Integer, nullable=True)
    e2ee_enabled = Column(Boolean, default=False, nullable=False)
    linked_channel_id = Column(Integer, ForeignKey("chats.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class ChatMember(Base):
    __tablename__ = "chat_members"
    id = Column(Integer, primary_key=True)
    chat_id = Column(Integer, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    joined_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_read_id = Column(Integer, default=0, nullable=False)
    pinned = Column(Boolean, default=False, nullable=False)
    muted = Column(Boolean, default=False, nullable=False)
    __table_args__ = (UniqueConstraint("chat_id", "user_id", name="uq_chat_member"),)

class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True)
    chat_id = Column(Integer, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    body = Column(Text, nullable=False)
    reply_to_id = Column(Integer, ForeignKey("messages.id"), nullable=True)
    forwarded_from = Column(String(160), default="")
    edited_at = Column(DateTime(timezone=True), nullable=True)
    deleted = Column(Boolean, default=False, nullable=False)
    client_id = Column(String(80), nullable=True)
    attachment = Column(JSON, nullable=True)
    reply_markup = Column(JSON, nullable=True)
    discussion_chat_id = Column(Integer, ForeignKey("chats.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)

class ModerationAction(Base):
    __tablename__ = "moderation_actions"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    actor_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String(30), nullable=False)
    reason = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class CourtCase(Base):
    __tablename__ = "court_cases"
    id = Column(Integer, primary_key=True)
    chat_id = Column(Integer, ForeignKey("chats.id", ondelete="CASCADE"), unique=True, nullable=False)
    judge_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    jury_ids = Column(JSON, default=list)
    assistant_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    lawyer_ids = Column(JSON, default=list)
    client_ids = Column(JSON, default=list)
    current_speaker_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    speaking_mode = Column(String(10), default="text")
    state = Column(String(20), default="open")
    verdict = Column(Text, default="")
    verdict_action = Column(String(20), default="")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

BOTFATHER_USERNAME = "BotFather"

class MessageReaction(Base):
    __tablename__ = "message_reactions"
    id = Column(Integer, primary_key=True)
    message_id = Column(Integer, ForeignKey("messages.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    emoji = Column(String(16), nullable=False)
    __table_args__ = (UniqueConstraint("message_id", "user_id", "emoji", name="uq_reaction"),)

class ChatBan(Base):
    __tablename__ = "chat_bans"
    id = Column(Integer, primary_key=True)
    chat_id = Column(Integer, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    __table_args__ = (UniqueConstraint("chat_id", "user_id", name="uq_chat_ban"),)

class UserSession(Base):
    __tablename__ = "user_sessions"
    id = Column(String(40), primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen = Column(DateTime(timezone=True), nullable=True)
    user_agent = Column(String(200), default="")
    ip = Column(String(60), default="")
    revoked = Column(Boolean, default=False, nullable=False)

class Bot(Base):
    __tablename__ = "bots"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(128), nullable=False)
    webhook_url = Column(String(500), default="")
    webhook_secret = Column(String(256), default="")
    description = Column(Text, default="")
    commands = Column(JSON, default=list)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class E2EEPublicKey(Base):
    __tablename__ = "e2ee_public_keys"
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    public_jwk = Column(JSON, nullable=False)
    fingerprint = Column(String(64), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class BotUpdate(Base):
    __tablename__ = "bot_updates"
    id = Column(Integer, primary_key=True)
    bot_id = Column(Integer, ForeignKey("bots.id", ondelete="CASCADE"), nullable=False, index=True)
    payload = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    attempts = Column(Integer, default=0, nullable=False)
    next_attempt_at = Column(DateTime(timezone=True), nullable=True)
    lease_owner = Column(String(64), default="", nullable=False)
    lease_until = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(String(500), default="", nullable=False)

class PushSubscription(Base):
    __tablename__ = "push_subscriptions"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint = Column(String(500), unique=True, nullable=False)
    p256dh = Column(String(200), nullable=False)
    auth = Column(String(100), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

# Web Push (VAPID) keys: taken from env, or generated once and stored in .data/.
VAPID_SUBJECT = os.getenv("VAPID_SUBJECT", "mailto:admin@wormakh.local")
def _load_vapid():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    env_pem = os.getenv("VAPID_PRIVATE_PEM", "").replace("\\n", "\n")
    if env_pem:
        pem = env_pem.encode()
    else:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        path = DATA_DIR / "vapid_private.pem"
        if not path.exists():
            key = ec.generate_private_key(ec.SECP256R1())
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        pem = path.read_bytes()
    key = serialization.load_pem_private_key(pem, password=None)
    pub = key.public_key().public_bytes(serialization.Encoding.X962,
                                        serialization.PublicFormat.UncompressedPoint)
    return pem.decode(), base64.urlsafe_b64encode(pub).decode().rstrip("=")
try:
    VAPID_PRIVATE_PEM, VAPID_PUBLIC_KEY = _load_vapid()
except Exception as exc:  # push simply stays disabled if key setup fails
    print("Web Push disabled:", exc)
    VAPID_PRIVATE_PEM, VAPID_PUBLIC_KEY = "", ""

Base.metadata.create_all(bind=engine)

# Lightweight additive migration for existing SQLite/PostgreSQL installations.
with engine.begin() as conn:
    existing_user_cols = {c["name"] for c in sa_inspect(engine).get_columns("users")}
    for col, ddl in {
        "warning_count": "INTEGER NOT NULL DEFAULT 0",
        "muted_until": "TIMESTAMP NULL",
        "banned": "BOOLEAN NOT NULL DEFAULT FALSE",
    }.items():
        if col not in existing_user_cols:
            conn.exec_driver_sql(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
    existing_message_cols = {c["name"] for c in sa_inspect(engine).get_columns("messages")}
    for col, ddl in {
        "reply_to_id": "INTEGER NULL",
        "forwarded_from": "VARCHAR(160) DEFAULT ''",
    }.items():
        if col not in existing_message_cols:
            conn.exec_driver_sql(f"ALTER TABLE messages ADD COLUMN {col} {ddl}")
    existing_message_cols = {c["name"] for c in sa_inspect(engine).get_columns("messages")}
    for col, ddl in {
        "edited_at": "TIMESTAMP NULL",
        "deleted": "BOOLEAN NOT NULL DEFAULT FALSE",
    }.items():
        if col not in existing_message_cols:
            conn.exec_driver_sql(f"ALTER TABLE messages ADD COLUMN {col} {ddl}")
    if "last_seen" not in existing_user_cols:
        conn.exec_driver_sql("ALTER TABLE users ADD COLUMN last_seen TIMESTAMP NULL")
    existing_member_cols = {c["name"] for c in sa_inspect(engine).get_columns("chat_members")}
    if "last_read_id" not in existing_member_cols:
        conn.exec_driver_sql("ALTER TABLE chat_members ADD COLUMN last_read_id INTEGER NOT NULL DEFAULT 0")
    _cols = lambda t: {c["name"] for c in sa_inspect(engine).get_columns(t)}
    for table, col, ddl in [
        ("users", "is_bot", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("chat_members", "pinned", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("chat_members", "muted", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("chats", "invite_code", "VARCHAR(64) NULL"),
        ("chats", "pinned_message_id", "INTEGER NULL"),
        ("messages", "client_id", "VARCHAR(80) NULL"),
        ("messages", "attachment", "JSON NULL"),
        ("messages", "reply_markup", "JSON NULL"),
        ("messages", "discussion_chat_id", "INTEGER NULL"),
        ("chats", "e2ee_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("chats", "linked_channel_id", "INTEGER NULL"),
        ("bots", "commands", "JSON NULL"),
        ("bots", "webhook_secret", "VARCHAR(256) DEFAULT ''"),
        ("bot_updates", "attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("bot_updates", "next_attempt_at", "TIMESTAMP NULL"),
        ("bot_updates", "lease_owner", "VARCHAR(64) NOT NULL DEFAULT ''"),
        ("bot_updates", "lease_until", "TIMESTAMP NULL"),
        ("bot_updates", "last_error", "VARCHAR(500) NOT NULL DEFAULT ''"),
    ]:
        if col not in _cols(table):
            conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )

def verify_password(password: str, password_hash: str) -> bool:
    try:
        scheme, iterations, salt_b64, expected_b64 = password_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(expected_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def _aware(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

def create_token(user: User, user_agent: str = "", ip: str = "") -> str:
    now = datetime.now(timezone.utc)
    jti = uuid.uuid4().hex
    with SessionLocal() as s:
        s.add(UserSession(id=jti, user_id=user.id, created_at=now, last_seen=now,
                          user_agent=(user_agent or "")[:200], ip=(ip or "")[:60], revoked=False))
        s.commit()
    payload = {"sub": str(user.id), "iat": now, "exp": now + timedelta(hours=TOKEN_HOURS), "jti": jti}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def get_user_from_token(token: str, db: Session) -> User:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="نشست معتبر نیست؛ دوباره وارد شوید.")
    jti = payload.get("jti")
    if jti:
        sess = db.get(UserSession, jti)
        if not sess or sess.revoked:
            raise HTTPException(status_code=401, detail="این نشست بسته شده است؛ دوباره وارد شوید.")
        now = datetime.now(timezone.utc)
        if _aware(sess.last_seen) is None or now - _aware(sess.last_seen) > timedelta(minutes=5):
            sess.last_seen = now
            db.commit()
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=401, detail="کاربر پیدا نشد.")
    return user

def current_jti(authorization: Optional[str]) -> Optional[str]:
    try:
        token = authorization.split(" ", 1)[1]
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM]).get("jti")
    except Exception:
        return None

from fastapi import Header
def get_current_user(authorization: Optional[str] = Header(default=None), db: Session = Depends(get_db)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="ابتدا وارد حساب شوید.")
    return get_user_from_token(authorization.split(" ", 1)[1], db)

def chat_manager(chat, user) -> bool:
    return is_admin(user) or (chat.created_by is not None and chat.created_by == user.id)

def is_admin(user: User) -> bool:
    return user.role in ("founder", "owner")


# درجات و دارندگان اعلام‌شده برای بخش «مقام‌ها».
# شناسه‌ها با username یا display_name کاربر (بدون حساسیت به بزرگی حروف) تطبیق داده می‌شوند.
USER_RANKS = [
    {"id": "soldier-zero", "title": "سرباز صفر", "insignia": "⚡️⚡️", "members": []},
    {"id": "sergeant", "title": "گروهبان", "insignia": "⚡️⭐️⚡️", "members": []},
    {"id": "first-sergeant", "title": "گروهبان اول", "insignia": "⚡️🌟⚡️", "members": []},
    {"id": "second-lieutenant", "title": "ستوان دوم", "insignia": "⭐️⚡️⭐️", "members": []},
    {"id": "lieutenant", "title": "ستوان", "insignia": "⭐️⭐️⭐️", "members": []},
    {"id": "second-colonel", "title": "کلونل دوم", "insignia": "🌟⚡️🌟", "members": []},
    {"id": "colonel-rank", "title": "کلونل", "insignia": "🌟🌟🌟", "members": []},
    {"id": "general", "title": "ژنرال", "insignia": "✳️✳️", "members": ["sina", "good man", "Aryan"]},
    {"id": "brigadier-general", "title": "بریجدر ژنرال", "insignia": "✳️❇️✳️", "members": []},
    {"id": "second-marshal", "title": "مارشال دوم", "insignia": "✴️✴️", "members": []},
    {"id": "marshal", "title": "مارشال", "insignia": "✴️🌟✴️", "members": []},
    {"id": "field-marshal", "title": "فیلد مارشال", "insignia": "⭐️⭐️⭐️⭐️⭐️", "members": []},
    {"id": "full-field-marshal", "title": "فیلد مارشال تمام", "insignia": "⭐️⭐️🌟🌟⭐️⭐️", "members": ["akbari", "Radvin"]},
    {"id": "reich-marshal", "title": "رایش مارشال", "insignia": "🌟🌟🌟🌟🌟🌟", "members": []},
    {"id": "reich-marshal-chancellor", "title": "رایش مارشال و صدر اعظم", "insignia": "🌟🌟🌟🌟🌟🌟🔶", "members": ["roham", "colonel", "kamyar"]},
    {"id": "leader", "title": "پیشوا", "insignia": "⛎", "members": ["sam"]},
]
PROMOTION_CONDITIONS = [
    "نمره درسی مطالعاتتون عالی باشه و روند رشد گروه رو بالا ببرید",
    "فعالیت کنید تو گروه",
    "با اعتماد باشی خایمالی کسی رو نکنید",
]


def rank_for_user(user: User) -> Optional[dict]:
    names = {str(user.username or "").strip().casefold(), str(user.display_name or "").strip().casefold()}
    for rank in USER_RANKS:
        if any(str(member).strip().casefold() in names for member in rank["members"]):
            return {"id": rank["id"], "title": rank["title"], "insignia": rank["insignia"]}
    return None


def require_admin(user: User):
    if not is_admin(user):
        raise HTTPException(status_code=403, detail="این دسترسی فقط برای Radvin و مالک برنامه است.")
    return user

def _can_view_presence(target: User, viewer_id: Optional[int], db: Optional[Session]) -> bool:
    if viewer_id == target.id:
        return True
    settings = target.settings or {}
    mode = settings.get("online_privacy", settings.get("privacy", "everyone"))
    if mode == "nobody":
        return False
    if mode == "contacts":
        if not db or not viewer_id:
            return False
        shared = (db.query(ChatMember.id)
                  .join(Chat, Chat.id == ChatMember.chat_id)
                  .filter(Chat.kind == "direct", ChatMember.user_id == target.id,
                          ChatMember.chat_id.in_(db.query(ChatMember.chat_id).filter(ChatMember.user_id == viewer_id)))
                  .first())
        return bool(shared)
    return True

def user_payload(user: User, viewer_id: Optional[int] = None, db: Optional[Session] = None,
                 online_ids: Optional[set[int]] = None) -> dict:
    visible = _can_view_presence(user, viewer_id, db)
    is_online = user.id in online_ids if online_ids is not None else bool(presence_sockets.get(user.id))
    return {
        "id": user.id, "username": user.username, "display_name": user.display_name,
        "bio": user.bio or "", "tag": user.tag or "", "role": user.role,
        "verified": bool(user.verified), "avatar_url": user.avatar_url or "",
        "settings": user.settings or {}, "is_admin": is_admin(user),
        "warning_count": int(user.warning_count or 0), "muted_until": user.muted_until.isoformat() if user.muted_until else None,
        "banned": bool(user.banned),
        "is_bot": bool(user.is_bot),
        "rank": rank_for_user(user),
        "online": bool(is_online) if visible else False,
        "last_seen": user.last_seen.isoformat() if visible and user.last_seen else None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }

def chat_payload(chat: Chat, user_id: int, db: Session) -> dict:
    title = chat.name
    if chat.kind == "direct":
        other_member = db.query(ChatMember).filter(
            ChatMember.chat_id == chat.id, ChatMember.user_id != user_id
        ).first()
        if other_member:
            other = db.get(User, other_member.user_id)
            if other:
                title = other.display_name or other.username
    count = db.query(ChatMember).filter(ChatMember.chat_id == chat.id).count()
    last = db.query(Message).filter(Message.chat_id == chat.id).order_by(Message.id.desc()).first()
    return {
        "id": chat.id, "name": title, "original_name": chat.name,
        "description": chat.description or "", "kind": chat.kind,
        "members": count, "last_message": ("🔒 پیام رمزنگاری‌شده" if last and (last.body or "").startswith("E2EE1:") else (last.body[:90] if last else "")),
        "last_message_at": last.created_at.isoformat() if last and last.created_at else None,
        "e2ee_enabled": bool(chat.e2ee_enabled), "linked_channel_id": chat.linked_channel_id,
    }

REACTION_EMOJIS = ["👍", "❤️", "😂", "😮", "😢", "🔥", "🙏", "👎"]
CHAT_TYPE_MAP = {"group": "group", "discussion": "group", "channel": "channel", "direct": "private", "court": "supergroup"}

def reactions_summary(rows: list) -> list:
    by = {}
    for r in rows:
        by.setdefault(r.emoji, []).append(r.user_id)
    return [{"emoji": e, "count": len(u), "users": u} for e, u in by.items()]

def message_payload(m, sender, reply=None, read_count=0, reactions=None) -> dict:
    deleted = bool(m.deleted)
    if reply is None:
        reply_preview = ""
    elif reply.deleted:
        reply_preview = "پیام حذف شده"
    else:
        reply_preview = reply.body[:180]
    return {
        "id": m.id, "chat_id": m.chat_id,
        "body": "" if deleted else m.body,
        "deleted": deleted,
        "edited_at": m.edited_at.isoformat() if m.edited_at else None,
        "reply_to_id": m.reply_to_id,
        "reply_preview": ("🔒 پیام رمزنگاری‌شده" if reply and (reply.body or "").startswith("E2EE1:") else reply_preview),
        "forwarded_from": m.forwarded_from or "",
        "created_at": m.created_at.isoformat() if m.created_at else None,
        "read_count": int(read_count),
        "client_id": m.client_id or "",
        "attachment": None if deleted else (m.attachment or None),
        "reply_markup": None if deleted else (m.reply_markup or None),
        "discussion_chat_id": m.discussion_chat_id,
        "reactions": reactions or [],
        "sender": user_payload(sender) if sender else None,
    }

def message_payloads(db: Session, msgs: list, chat_id: int) -> list:
    if not msgs:
        return []
    users_map = {u.id: u for u in db.query(User).filter(User.id.in_({m.user_id for m in msgs})).all()}
    reply_ids = {m.reply_to_id for m in msgs if m.reply_to_id}
    replies = {r.id: r for r in db.query(Message).filter(Message.id.in_(reply_ids)).all()} if reply_ids else {}
    reads = [(r.user_id, r.last_read_id or 0) for r in db.query(ChatMember).filter_by(chat_id=chat_id).all()]
    rx = {}
    for r in db.query(MessageReaction).filter(MessageReaction.message_id.in_([m.id for m in msgs])).all():
        rx.setdefault(r.message_id, []).append(r)
    out = []
    for m in msgs:
        seen_by = sum(1 for uid, last in reads if uid != m.user_id and last >= m.id)
        out.append(message_payload(m, users_map.get(m.user_id), replies.get(m.reply_to_id), seen_by,
                                   reactions_summary(rx.get(m.id, []))))
    return out

def chats_payload(chats: list, user_id: int, db: Session) -> list:
    if not chats:
        return []
    ids = [c.id for c in chats]
    me_user = db.get(User, user_id)
    counts = dict(db.query(ChatMember.chat_id, func.count(ChatMember.id))
                  .filter(ChatMember.chat_id.in_(ids)).group_by(ChatMember.chat_id).all())
    last_ids = dict(db.query(Message.chat_id, func.max(Message.id))
                    .filter(Message.chat_id.in_(ids)).group_by(Message.chat_id).all())
    last_msgs = {m.id: m for m in db.query(Message).filter(Message.id.in_(list(last_ids.values()))).all()} if last_ids else {}
    dm_ids = [c.id for c in chats if c.kind == "direct"]
    dm_names = {}
    if dm_ids:
        rows = (db.query(ChatMember.chat_id, User).join(User, User.id == ChatMember.user_id)
                .filter(ChatMember.chat_id.in_(dm_ids), ChatMember.user_id != user_id).all())
        for cid, other in rows:
            dm_names[cid] = other.display_name or other.username
    mems = {m.chat_id: m for m in db.query(ChatMember).filter(ChatMember.user_id == user_id,
                                                               ChatMember.chat_id.in_(ids)).all()}
    unread = dict(db.query(Message.chat_id, func.count(Message.id))
                  .join(ChatMember, and_(ChatMember.chat_id == Message.chat_id, ChatMember.user_id == user_id))
                  .filter(Message.chat_id.in_(ids), Message.id > ChatMember.last_read_id,
                          Message.user_id != user_id, Message.deleted == False)  # noqa: E712
                  .group_by(Message.chat_id).all())
    pin_ids = [c.pinned_message_id for c in chats if c.pinned_message_id]
    pins = {m.id: m for m in db.query(Message).filter(Message.id.in_(pin_ids)).all()} if pin_ids else {}
    result = []
    for c in chats:
        last = last_msgs.get(last_ids.get(c.id))
        if last is None:
            last_text, last_at = "", None
        else:
            last_text = "این پیام حذف شد" if last.deleted else ("🔒 پیام رمزنگاری‌شده" if (last.body or "").startswith("E2EE1:") else (last.body[:90] or "📎 پیوست"))
            last_at = last.created_at.isoformat() if last.created_at else None
        mem = mems.get(c.id)
        manager = chat_manager(c, me_user) if me_user else False
        pin = pins.get(c.pinned_message_id)
        result.append({
            "id": c.id, "name": dm_names.get(c.id, c.name) if c.kind == "direct" else c.name,
            "original_name": c.name, "description": c.description or "", "kind": c.kind,
            "members": counts.get(c.id, 0), "last_message": last_text, "last_message_at": last_at,
            "unread": int(unread.get(c.id, 0)),
            "pinned": bool(mem and mem.pinned), "muted": bool(mem and mem.muted),
            "pinned_message_id": c.pinned_message_id,
            "pinned_text": (pin.body[:120] if pin and not pin.deleted else ""),
            "can_manage": manager,
            "invite_code": (c.invite_code if manager else None),
            "e2ee_enabled": bool(c.e2ee_enabled), "linked_channel_id": c.linked_channel_id,
        })
    return result

def add_member(db: Session, chat_id: int, user_id: int):
    exists = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user_id).first()
    if not exists:
        db.add(ChatMember(chat_id=chat_id, user_id=user_id))
        # SessionLocal disables autoflush, so flush to make the new membership
        # visible to a second add_member call in the same transaction.
        db.flush()

def seed_data():
    db = SessionLocal()
    try:
        defaults = [
            ("Radvin", "بنیان‌گذار ورماخ‌رسان", "founder", "بنیان‌گذار"),
            ("Nima", "Nima", "member", "کاربر ویژه"),
            ("sam", "sam", "owner", "مالک گپ"),
            ("sina", "sina", "member", "Survive JC 2011"),
            ("good man", "good man", "member", "لیان بعد از ایران"),
            ("colonel", "colonel", "member", "ژن الفایی بد بخت"),
            ("roham", "roham", "member", "زلیخا کیر سیاه زهی"),
            ("kamyar", "kamyar", "member", "تام کرجی"),
        ]
        for username, display, role, tag in defaults:
            user = db.query(User).filter_by(username=username).first()
            if not user:
                if role in ("founder", "owner"):
                    initial_password = os.getenv("WORMAKH_ADMIN_PASSWORD", "1234")
                else:
                    initial_password = os.getenv("WORMAKH_DEMO_PASSWORD", "1234")
                user = User(
                    username=username, password_hash=hash_password(initial_password),
                    display_name=display, role=role, tag=tag, verified=True,
                    bio=("سازنده و بنیان‌گذار ورماخ‌رسان 👑" if username == "Radvin" else ""),
                    settings={"theme": "dark", "notifications": True, "privacy": "everyone"},
                )
                db.add(user)
        db.commit()
        bf = db.query(User).filter_by(username=BOTFATHER_USERNAME).first()
        if not bf:
            bf = User(username=BOTFATHER_USERNAME, display_name="BotFather", role="system", verified=True,
                      is_bot=True, password_hash=hash_password(secrets.token_urlsafe(32)),
                      tag="ربات رسمی ورماخ‌رسان", bio="ساخت و مدیریت ربات‌ها",
                      settings={"theme": "dark", "notifications": True, "privacy": "everyone"})
            db.add(bf)
            db.commit()
        general = db.query(Chat).filter_by(slug="public-general").first()
        if not general:
            general = Chat(name="اتاق چت عمومی", description="گفت‌وگوی عمومی همه کاربران", kind="group",
                           slug="public-general", created_by=None)
            db.add(general)
            db.commit()
        all_users = db.query(User).all()
        for u in all_users:
            add_member(db, general.id, u.id)
        db.commit()
        if db.query(Message).filter_by(chat_id=general.id).count() == 0:
            founder = db.query(User).filter_by(username="Radvin").first()
            if founder:
                db.add(Message(chat_id=general.id, user_id=founder.id,
                               body="به ورماخ‌رسان خوش اومدید! 🔥 اینجا اتاق چت عمومی شماست."))
                db.commit()
    finally:
        db.close()

seed_data()

app = FastAPI(title="WORMAKH RASAN API", version="2.6.2")
app.add_middleware(
    CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_credentials=True, allow_methods=["*"], allow_headers=["*"]
)
app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")

class LoginIn(BaseModel):
    username: str
    password: str

class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    password: str = Field(min_length=8, max_length=128)
    display_name: Optional[str] = None

class ProfileIn(BaseModel):
    display_name: Optional[str] = Field(default=None, max_length=80)
    bio: Optional[str] = Field(default=None, max_length=500)
    settings: Optional[dict] = None

class PasswordIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=8, max_length=128)

class RoomIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    kind: str

class TagIn(BaseModel):
    tag: str = Field(max_length=100)

class VerifyIn(BaseModel):
    verified: bool

class CourtAssignIn(BaseModel):
    jury_ids: list[int] = Field(default_factory=list, max_length=12)
    assistant_id: Optional[int] = None
    lawyer_ids: list[int] = Field(default_factory=list, max_length=8)
    client_ids: list[int] = Field(default_factory=list, max_length=8)

class CourtTurnIn(BaseModel):
    speaker_id: Optional[int] = None
    mode: str = "text"

class CourtVerdictIn(BaseModel):
    verdict: str = Field(min_length=2, max_length=2000)
    action: str = "close"
    target_user_id: Optional[int] = None

@app.get("/api/health")
def health():
    return {"ok": True, "service": "WORMAKH RASAN", "version": "2.6.2"}

FAILED_LOGINS: dict[str, list[float]] = {}

@app.post("/api/auth/login")
def login(data: LoginIn, request: Request, db: Session = Depends(get_db)):
    key = data.username.strip().lower()
    now_ts = time.time()
    recent = [t for t in FAILED_LOGINS.get(key, []) if now_ts - t < 600]
    FAILED_LOGINS[key] = recent
    if len(recent) >= 5:
        raise HTTPException(status_code=429, detail="تلاش ناموفق زیاد بود؛ ۱۰ دقیقه بعد دوباره امتحان کنید.")
    user = db.query(User).filter(User.username.ilike(data.username.strip())).first()
    if not user or not verify_password(data.password, user.password_hash):
        FAILED_LOGINS[key].append(now_ts)
        raise HTTPException(status_code=401, detail="نام کاربری یا رمز عبور اشتباه است.")
    if user.banned:
        raise HTTPException(status_code=403, detail="این حساب با حکم دادگاه مسدود شده است.")
    FAILED_LOGINS.pop(key, None)
    ua = request.headers.get("user-agent", "")
    ip = request.client.host if request.client else ""
    return {"access_token": create_token(user, ua, ip), "token_type": "bearer", "user": user_payload(user, user.id, db)}

@app.post("/api/auth/register", status_code=201)
def register(data: RegisterIn, db: Session = Depends(get_db)):
    username = data.username.strip()
    if not username or " " in username:
        raise HTTPException(status_code=400, detail="یوزرنیم نباید فاصله داشته باشد.")
    if db.query(User).filter(User.username.ilike(username)).first():
        raise HTTPException(status_code=409, detail="این یوزرنیم قبلاً ثبت شده است.")
    user = User(username=username, display_name=(data.display_name or username).strip(),
                password_hash=hash_password(data.password), role="member", verified=False,
                tag="کاربر جدید", settings={"theme": "dark", "notifications": True, "privacy": "everyone"})
    db.add(user)
    db.commit()
    db.refresh(user)
    general = db.query(Chat).filter_by(slug="public-general").first()
    if general:
        add_member(db, general.id, user.id)
        db.commit()
    return {"access_token": create_token(user), "token_type": "bearer", "user": user_payload(user, user.id, db)}

@app.get("/api/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return user_payload(user, user.id, db)

@app.patch("/api/profile")
def update_profile(data: ProfileIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if data.display_name is not None:
        user.display_name = data.display_name.strip() or user.username
    if data.bio is not None:
        user.bio = data.bio.strip()
    if data.settings is not None:
        allowed = {"theme", "notifications", "privacy", "online_privacy", "enter_to_send"}
        old = user.settings or {}
        old.update({k: v for k, v in data.settings.items() if k in allowed})
        user.settings = old
    db.commit()
    db.refresh(user)
    return user_payload(user, user.id, db)

@app.post("/api/profile/avatar")
async def upload_avatar(file: UploadFile = File(...), user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ext = Path(file.filename or "").suffix.lower()
    if ext not in (".png", ".jpg", ".jpeg", ".webp"):
        raise HTTPException(status_code=400, detail="فقط PNG، JPG و WEBP مجاز هستند.")
    raw = await file.read()
    if len(raw) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="حجم تصویر باید کمتر از ۵ مگابایت باشد.")
    signatures = {".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff", ".webp": b"RIFF"}
    if not raw.startswith(signatures[ext]):
        raise HTTPException(status_code=400, detail="محتوای فایل با پسوند آن مطابقت ندارد.")
    name = f"user_{user.id}_{uuid.uuid4().hex}{ext}"
    (UPLOAD_DIR / name).write_bytes(raw)
    user.avatar_url = f"/uploads/{name}"
    db.commit()
    return user_payload(user, user.id, db)

@app.post("/api/auth/change-password")
def change_password(data: PasswordIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(data.old_password, user.password_hash):
        raise HTTPException(status_code=400, detail="رمز فعلی درست نیست.")
    user.password_hash = hash_password(data.new_password)
    keep = current_jti(request.headers.get("authorization"))
    q = db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.revoked == False)  # noqa: E712
    if keep:
        q = q.filter(UserSession.id != keep)
    q.update({"revoked": True}, synchronize_session=False)
    db.commit()
    return {"ok": True}

@app.get("/api/users")
async def list_users(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.id.asc()).all()
    online_ids = await _online_user_ids()
    return [user_payload(u, user.id, db, online_ids) for u in users]

@app.get("/api/ranks")
def list_ranks(user: User = Depends(get_current_user)):
    return {"ranks": USER_RANKS, "conditions": PROMOTION_CONDITIONS}

@app.get("/api/users/search")
async def search_users(q: str = "", user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # Accept Telegram-style @username and explicit id:123 searches as well as plain IDs.
    term = q.strip()[:80]
    if term.startswith("@"):
        term = term[1:]
    if term.lower().startswith("id:"):
        term = term[3:].strip()
    if not term:
        return []
    online_ids = await _online_user_ids()
    query = db.query(User).filter(User.banned == False)  # noqa: E712
    if term.isdigit():
        predicates = [User.username.ilike(f"%{term}%"), User.display_name.ilike(f"%{term}%")]
        # Avoid oversized integer conversions while keeping exact ID lookup.
        if len(term) <= 18:
            predicates.insert(0, User.id == int(term))
        query = query.filter(or_(*predicates))
    else:
        query = query.filter(or_(User.username.ilike(f"%{term}%"), User.display_name.ilike(f"%{term}%")))
    if term.isdigit() and len(term) <= 18:
        query = query.order_by((User.id == int(term)).desc(), User.is_bot.desc(), User.id.asc())
    else:
        query = query.order_by(User.is_bot.desc(), User.id.asc())
    return [user_payload(u, user.id, db, online_ids) for u in query.limit(50).all()]

@app.get("/api/bots/search")
async def search_bots(q: str = "", user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Search the bot directory from the Bot table, not only the user directory."""
    term = q.strip()[:80]
    if term.startswith("@"):
        term = term[1:]
    if term.lower().startswith("id:"):
        term = term[3:].strip()
    if not term:
        return []

    query = (db.query(User, Bot)
             .join(Bot, Bot.user_id == User.id)
             .filter(User.banned == False))  # noqa: E712
    predicates = [User.username.ilike(f"%{term}%"), User.display_name.ilike(f"%{term}%"),
                  Bot.description.ilike(f"%{term}%")]
    if term.isdigit() and len(term) <= 18:
        predicates.insert(0, User.id == int(term))
    query = query.filter(or_(*predicates))
    if term.isdigit() and len(term) <= 18:
        query = query.order_by((User.id == int(term)).desc(), User.id.asc())
    else:
        query = query.order_by(User.id.asc())
    query = query.limit(50)
    online_ids = await _online_user_ids()
    results = []
    for bot_user, bot in query.all():
        item = user_payload(bot_user, user.id, db, online_ids)
        # A Bot row is authoritative even when an older installation has a stale is_bot flag.
        item["is_bot"] = True
        item.update({"bot_description": bot.description or "", "commands": bot.commands or []})
        results.append(item)
    return results

@app.get("/api/chats")
def list_chats(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    memberships = db.query(ChatMember).filter_by(user_id=user.id).all()
    ids = [m.chat_id for m in memberships]
    chats = db.query(Chat).filter(Chat.id.in_(ids), Chat.kind != "discussion").order_by(Chat.id.asc()).all() if ids else []
    return chats_payload(chats, user.id, db)

@app.post("/api/dm/{username}")
def open_dm(username: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    other = db.query(User).filter(User.username.ilike(username)).first()
    if not other:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    if other.id == user.id:
        raise HTTPException(status_code=400, detail="نمی‌توانید با خودتان گفت‌وگو بسازید.")
    ids = sorted([user.id, other.id])
    slug = f"dm-{ids[0]}-{ids[1]}"
    chat = db.query(Chat).filter_by(slug=slug).first()
    if not chat:
        chat = Chat(name=f"گفت‌وگو", description="گفت‌وگوی خصوصی", kind="direct",
                    slug=slug, created_by=user.id)
        db.add(chat)
        db.commit()
        db.refresh(chat)
        add_member(db, chat.id, user.id)
        add_member(db, chat.id, other.id)
        db.commit()
    return chat_payload(chat, user.id, db)

@app.post("/api/chats")
def create_chat(data: RoomIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(user)
    kind = data.kind.strip().lower()
    if kind not in ("group", "channel", "court"):
        raise HTTPException(status_code=400, detail="نوع اتاق باید گروه، کانال یا دادگاه باشد.")
    slug = f"{kind}-{uuid.uuid4().hex[:12]}"
    chat = Chat(name=data.name.strip(), description=data.description.strip(), kind=kind,
                slug=slug, created_by=user.id)
    db.add(chat)
    db.commit()
    db.refresh(chat)
    for member in db.query(User).all():
        add_member(db, chat.id, member.id)
    db.commit()
    if kind == "court":
        db.add(CourtCase(chat_id=chat.id, judge_id=user.id))
        db.commit()
    return chat_payload(chat, user.id, db)

@app.post("/api/chats/{chat_id}/join")
def join_chat(chat_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.get(Chat, chat_id)
    if not chat:
        raise HTTPException(status_code=404, detail="اتاق پیدا نشد.")
    if chat.kind == "court" or is_banned_from(db, chat_id, user.id):
        raise HTTPException(status_code=403, detail="ورود به این گفت‌وگو مجاز نیست.")
    add_member(db, chat.id, user.id)
    db.commit()
    return {"ok": True}

@app.get("/api/chats/{chat_id}/messages")
def get_messages(chat_id: int, before_id: Optional[int] = None, after_id: Optional[int] = None, limit: int = 60,
                 user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.get(Chat, chat_id)
    if not chat or not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first():
        raise HTTPException(status_code=404, detail="به این گفت‌وگو دسترسی ندارید.")
    q = db.query(Message).filter(Message.chat_id == chat_id)
    if before_id:
        q = q.filter(Message.id < before_id)
    if after_id:
        q = q.filter(Message.id > after_id)
        msgs = q.order_by(Message.id.asc()).limit(100).all()
        return message_payloads(db, msgs, chat_id)
    msgs = q.order_by(Message.id.desc()).limit(max(1, min(limit, 100))).all()
    return message_payloads(db, list(reversed(msgs)), chat_id)

class MessageEditIn(BaseModel):
    body: str = Field(min_length=1, max_length=65536)

class PushKeysIn(BaseModel):
    endpoint: str = Field(min_length=10, max_length=500)
    keys: dict

class PushEndpointIn(BaseModel):
    endpoint: str = Field(min_length=10, max_length=500)

EDIT_WINDOW = timedelta(hours=48)

@app.patch("/api/messages/{message_id}")
async def edit_message(message_id: int, data: MessageEditIn, user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted:
        raise HTTPException(status_code=404, detail="پیام پیدا نشد.")
    if msg.user_id != user.id:
        raise HTTPException(status_code=403, detail="فقط نویسنده پیام می‌تواند آن را ویرایش کند.")
    created = _aware(msg.created_at)
    if created and datetime.now(timezone.utc) - created > EDIT_WINDOW:
        raise HTTPException(status_code=403, detail="مهلت ویرایش این پیام (۴۸ ساعت) گذشته است.")
    new_body = data.body.strip()
    if not new_body:
        raise HTTPException(status_code=400, detail="متن پیام خالی است.")
    chat = db.get(Chat, msg.chat_id)
    if chat and chat.e2ee_enabled and not new_body.startswith("E2EE1:"):
        raise HTTPException(status_code=400, detail="این پیام باید با رمزنگاری سرتاسری ویرایش شود.")
    if len(new_body) > (65536 if new_body.startswith("E2EE1:") else 4000):
        raise HTTPException(status_code=400, detail="متن بیش از حد طولانی است.")
    if chat and not chat.e2ee_enabled and new_body.startswith("E2EE1:"):
        raise HTTPException(status_code=400, detail="رمزنگاری این گفت‌وگو فعال نیست.")
    msg.body = new_body
    msg.edited_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(msg)
    payload = message_payloads(db, [msg], msg.chat_id)[0]
    await broadcast_chat(msg.chat_id, {"type": "message_edited", "message": payload})
    return payload

@app.delete("/api/messages/{message_id}")
async def delete_message(message_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted:
        raise HTTPException(status_code=404, detail="پیام پیدا نشد.")
    chat = db.get(Chat, msg.chat_id)
    if msg.user_id != user.id and not (chat and chat_manager(chat, user)):
        raise HTTPException(status_code=403, detail="فقط نویسنده یا مدیر گفت‌وگو می‌تواند پیام را حذف کند.")
    msg.deleted = True
    msg.body = ""
    msg.attachment = None
    msg.reply_markup = None
    db.commit()
    db.refresh(msg)
    payload = message_payloads(db, [msg], msg.chat_id)[0]
    await broadcast_chat(msg.chat_id, {"type": "message_deleted", "message": payload})
    return payload

class ReactIn(BaseModel):
    emoji: str = Field(min_length=1, max_length=16)

class PrefsIn(BaseModel):
    pinned: Optional[bool] = None
    muted: Optional[bool] = None

class CallbackIn(BaseModel):
    data: str = Field(min_length=1, max_length=64)

@app.post("/api/messages/{message_id}/reactions")
async def toggle_reaction(message_id: int, data: ReactIn, user: User = Depends(get_current_user),
                          db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted:
        raise HTTPException(status_code=404, detail="پیام پیدا نشد.")
    if not db.query(ChatMember).filter_by(chat_id=msg.chat_id, user_id=user.id).first():
        raise HTTPException(status_code=403, detail="دسترسی ندارید.")
    if data.emoji not in REACTION_EMOJIS:
        raise HTTPException(status_code=400, detail="این واکنش مجاز نیست.")
    row = db.query(MessageReaction).filter_by(message_id=msg.id, user_id=user.id, emoji=data.emoji).first()
    if row:
        db.delete(row)
    else:
        db.add(MessageReaction(message_id=msg.id, user_id=user.id, emoji=data.emoji))
    db.commit()
    summary = reactions_summary(db.query(MessageReaction).filter_by(message_id=msg.id).all())
    await broadcast_chat(msg.chat_id, {"type": "reaction_update", "chat_id": msg.chat_id,
                                       "message_id": msg.id, "reactions": summary})
    return {"ok": True, "reactions": summary}

@app.post("/api/messages/{message_id}/pin")
async def pin_message(message_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted:
        raise HTTPException(status_code=404, detail="پیام پیدا نشد.")
    chat = db.get(Chat, msg.chat_id)
    if not chat or not chat_manager(chat, user):
        raise HTTPException(status_code=403, detail="فقط مدیران گفت‌وگو می‌توانند پیام را پین کنند.")
    chat.pinned_message_id = msg.id
    db.commit()
    await broadcast_chat(chat.id, {"type": "pin_update", "chat_id": chat.id,
                                   "pinned_message_id": msg.id, "pinned_text": msg.body[:120]})
    return {"ok": True}

@app.delete("/api/chats/{chat_id}/pin")
async def unpin_message(chat_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.get(Chat, chat_id)
    if not chat or not chat_manager(chat, user):
        raise HTTPException(status_code=403, detail="فقط مدیران گفت‌وگو می‌توانند پین را بردارند.")
    chat.pinned_message_id = None
    db.commit()
    await broadcast_chat(chat.id, {"type": "pin_update", "chat_id": chat.id, "pinned_message_id": None, "pinned_text": ""})
    return {"ok": True}

@app.patch("/api/chats/{chat_id}/prefs")
def chat_prefs(chat_id: int, data: PrefsIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    mem = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first()
    if not mem:
        raise HTTPException(status_code=404, detail="گفت‌وگو پیدا نشد.")
    if data.pinned is not None:
        mem.pinned = data.pinned
    if data.muted is not None:
        mem.muted = data.muted
    db.commit()
    return {"ok": True, "pinned": bool(mem.pinned), "muted": bool(mem.muted)}

@app.get("/api/chats/{chat_id}/search")
def search_messages(chat_id: int, q: str = "", user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first():
        raise HTTPException(status_code=403, detail="دسترسی ندارید.")
    term = q.strip()[:100]
    if len(term) < 2:
        return []
    msgs = (db.query(Message).filter(Message.chat_id == chat_id, Message.deleted == False,  # noqa: E712
                                     Message.body.ilike(f"%{term}%"))
            .order_by(Message.id.desc()).limit(50).all())
    return message_payloads(db, list(reversed(msgs)), chat_id)

# ---------------- uploads (images, voice notes, files) as chat messages
UPLOAD_MIME = {
    "image/png": ("img", ".png"), "image/jpeg": ("img", ".jpg"), "image/webp": ("img", ".webp"), "image/gif": ("img", ".gif"),
    "application/pdf": ("file", ".pdf"), "text/plain": ("file", ".txt"), "application/zip": ("file", ".zip"),
    "audio/webm": ("audio", ".webm"), "audio/ogg": ("audio", ".ogg"), "audio/mpeg": ("audio", ".mp3"), "audio/mp4": ("audio", ".m4a"),
    "video/mp4": ("video", ".mp4"), "video/webm": ("video", ".webm"),
}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024

@app.post("/api/chats/{chat_id}/upload")
async def upload_chat_file(chat_id: int, file: UploadFile = File(...), caption: str = Form(""),
                           user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.get(Chat, chat_id)
    if not chat or not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first():
        raise HTTPException(status_code=403, detail="دسترسی ندارید.")
    if chat.e2ee_enabled:
        raise HTTPException(status_code=400, detail="در گفت‌وگوی رمزنگاری‌شده، ارسال پیوست هنوز پشتیبانی نمی‌شود.")
    if is_banned_from(db, chat_id, user.id) or user.banned:
        raise HTTPException(status_code=403, detail="ارسال در این گفت‌وگو مجاز نیست.")
    if chat.kind == "court":
        raise HTTPException(status_code=400, detail="در دادگاه فقط متن ارسال می‌شود.")
    if chat.kind == "channel" and not chat_manager(chat, user):
        raise HTTPException(status_code=403, detail="ارسال در کانال فقط برای مدیران است.")
    mime = (file.content_type or "").split(";")[0].strip().lower()
    if mime not in UPLOAD_MIME:
        raise HTTPException(status_code=415, detail="این نوع فایل پشتیبانی نمی‌شود.")
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="حجم فایل بیش از ۱۰ مگابایت است.")
    if not data:
        raise HTTPException(status_code=400, detail="فایل خالی است.")
    kind, ext = UPLOAD_MIME[mime]
    folder = UPLOAD_DIR / "chat"
    folder.mkdir(parents=True, exist_ok=True)
    stored = f"{uuid.uuid4().hex}{ext}"
    (folder / stored).write_bytes(data)
    original = Path(file.filename or "file").name[:120] or "file"
    msg = Message(chat_id=chat_id, user_id=user.id, body=caption.strip()[:4000],
                  attachment={"url": f"/uploads/chat/{stored}", "name": original, "mime": mime,
                              "size": len(data), "kind": kind})
    db.add(msg)
    db.commit()
    db.refresh(msg)
    await after_new_message(db, chat, user, msg, None)
    return message_payloads(db, [msg], chat_id)[0]

@app.post("/api/messages/{message_id}/discussion")
def open_message_discussion(message_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted:
        raise HTTPException(status_code=404, detail="پست پیدا نشد.")
    channel = db.get(Chat, msg.chat_id)
    if not channel or channel.kind != "channel":
        raise HTTPException(status_code=400, detail="این پیام متعلق به کانال نیست.")
    if not db.query(ChatMember).filter_by(chat_id=channel.id, user_id=user.id).first():
        raise HTTPException(status_code=403, detail="برای نظر دادن باید عضو کانال باشید.")
    if not msg.discussion_chat_id:
        thread = Chat(name=f"نظرات پست {msg.id}", description=f"بحث زیر پست کانال {channel.name}",
                      kind="discussion", slug=f"discussion-post-{msg.id}", created_by=channel.created_by,
                      linked_channel_id=channel.id)
        db.add(thread)
        db.commit(); db.refresh(thread)
        msg.discussion_chat_id = thread.id
        db.commit()
    else:
        thread = db.get(Chat, msg.discussion_chat_id)
    # Sync current channel members into the post's discussion, then ensure the caller is included.
    channel_members = db.query(ChatMember).filter_by(chat_id=channel.id).all()
    for member in channel_members:
        add_member(db, thread.id, member.user_id)
    add_member(db, thread.id, user.id)
    db.commit()
    return chat_payload(thread, user.id, db)

class E2EEKeyIn(BaseModel):
    public_jwk: dict
    fingerprint: str = Field(min_length=8, max_length=64)

@app.put("/api/e2ee/key")
def publish_e2ee_key(data: E2EEKeyIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if data.public_jwk.get("kty") != "RSA" or data.public_jwk.get("alg") != "RSA-OAEP-256":
        raise HTTPException(status_code=400, detail="کلید عمومی معتبر نیست.")
    row = db.get(E2EEPublicKey, user.id)
    if row:
        row.public_jwk = data.public_jwk
        row.fingerprint = data.fingerprint[:64]
        row.updated_at = datetime.now(timezone.utc)
    else:
        db.add(E2EEPublicKey(user_id=user.id, public_jwk=data.public_jwk, fingerprint=data.fingerprint[:64]))
    db.commit()
    return {"ok": True, "fingerprint": data.fingerprint[:64]}

@app.get("/api/chats/{chat_id}/e2ee/keys")
def e2ee_chat_keys(chat_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first():
        raise HTTPException(status_code=403, detail="دسترسی ندارید.")
    members = db.query(ChatMember.user_id).filter_by(chat_id=chat_id).all()
    ids = [m.user_id for m in members]
    rows = db.query(E2EEPublicKey).filter(E2EEPublicKey.user_id.in_(ids)).all() if ids else []
    return {"members": ids, "keys": [{"user_id": r.user_id, "public_jwk": r.public_jwk, "fingerprint": r.fingerprint} for r in rows]}

@app.post("/api/chats/{chat_id}/e2ee/enable")
def enable_chat_e2ee(chat_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.get(Chat, chat_id)
    if not chat or not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first():
        raise HTTPException(status_code=404, detail="گفت‌وگو پیدا نشد.")
    if chat.kind not in ("direct", "group", "discussion"):
        raise HTTPException(status_code=400, detail="رمزنگاری سرتاسری برای این نوع گفت‌وگو فعال نمی‌شود.")
    bot_member = (db.query(ChatMember.id).join(User, User.id == ChatMember.user_id)
                  .filter(ChatMember.chat_id == chat_id, User.is_bot == True).first())  # noqa: E712
    if bot_member:
        raise HTTPException(status_code=400, detail="برای فعال‌سازی رمزنگاری سرتاسری، ابتدا بات‌ها را از گفت‌وگو خارج کنید.")
    keys_count = db.query(E2EEPublicKey).join(ChatMember, ChatMember.user_id == E2EEPublicKey.user_id).filter(ChatMember.chat_id == chat_id).count()
    members_count = db.query(ChatMember).filter_by(chat_id=chat_id).count()
    if keys_count != members_count:
        raise HTTPException(status_code=409, detail="همه اعضا هنوز کلید امنیتی این دستگاه را ثبت نکرده‌اند. از آن‌ها بخواهید یک بار وارد نسخه جدید شوند.")
    chat.e2ee_enabled = True
    db.commit()
    return {"ok": True, "e2ee_enabled": True}

# ---------------- members, bans, invite links
@app.get("/api/chats/{chat_id}/members")
def chat_members(chat_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.get(Chat, chat_id)
    if not chat or not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=me.id).first():
        raise HTTPException(status_code=404, detail="گفت‌وگو پیدا نشد.")
    rows = (db.query(User, ChatMember).join(ChatMember, ChatMember.user_id == User.id)
            .filter(ChatMember.chat_id == chat_id).all())
    return [{"user": user_payload(u, me.id, db), "creator": u.id == chat.created_by, "pinned": bool(mem.pinned)}
            for u, mem in rows]

class MemberIn(BaseModel):
    username: str = Field(min_length=1, max_length=40)

def _manageable_chat(db, chat_id, me):
    chat = db.get(Chat, chat_id)
    if not chat:
        raise HTTPException(status_code=404, detail="گفت‌وگو پیدا نشد.")
    if not chat_manager(chat, me):
        raise HTTPException(status_code=403, detail="فقط مدیران گفت‌وگو این کار را می‌توانند انجام دهند.")
    if chat.kind == "direct":
        raise HTTPException(status_code=400, detail="در گفت‌وگوی خصوصی نمی‌توان عضو مدیریت کرد.")
    return chat

@app.post("/api/chats/{chat_id}/members")
def add_chat_member(chat_id: int, data: MemberIn, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _manageable_chat(db, chat_id, me)
    target = db.query(User).filter(User.username.ilike(data.username.strip())).first()
    if not target:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    if is_banned_from(db, chat_id, target.id):
        raise HTTPException(status_code=403, detail="این کاربر از گفت‌وگو محروم شده است.")
    if chat.e2ee_enabled:
        raise HTTPException(status_code=409, detail="برای افزودن عضو جدید، ابتدا گفت‌وگوی رمزنگاری‌شده را در یک گفت‌وگوی تازه ادامه دهید.")
    add_member(db, chat_id, target.id)
    db.commit()
    return {"ok": True}

@app.delete("/api/chats/{chat_id}/members/{user_id}")
def remove_chat_member(chat_id: int, user_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = _manageable_chat(db, chat_id, me)
    if user_id == me.id:
        raise HTTPException(status_code=400, detail="خودتان را نمی‌توانید حذف کنید.")
    if user_id == chat.created_by:
        raise HTTPException(status_code=403, detail="سازنده گفت‌وگو قابل حذف نیست.")
    db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user_id).delete()
    db.commit()
    return {"ok": True}

@app.post("/api/chats/{chat_id}/bans/{user_id}")
def ban_chat_member(chat_id: int, user_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = _manageable_chat(db, chat_id, me)
    if user_id == chat.created_by or user_id == me.id:
        raise HTTPException(status_code=403, detail="این کاربر قابل مسدودسازی نیست.")
    db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user_id).delete()
    if not is_banned_from(db, chat_id, user_id):
        db.add(ChatBan(chat_id=chat_id, user_id=user_id))
    db.commit()
    return {"ok": True}

@app.delete("/api/chats/{chat_id}/bans/{user_id}")
def unban_chat_member(chat_id: int, user_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _manageable_chat(db, chat_id, me)
    db.query(ChatBan).filter_by(chat_id=chat_id, user_id=user_id).delete()
    db.commit()
    return {"ok": True}

@app.post("/api/chats/{chat_id}/invite")
def new_invite_link(chat_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = _manageable_chat(db, chat_id, me)
    chat.invite_code = secrets.token_urlsafe(9)
    db.commit()
    return {"code": chat.invite_code}

@app.post("/api/join/{code}")
def join_by_invite(code: str, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.query(Chat).filter_by(invite_code=code).first()
    if not chat or chat.kind == "court":
        raise HTTPException(status_code=404, detail="این لینک دعوت معتبر نیست.")
    if is_banned_from(db, chat.id, me.id):
        raise HTTPException(status_code=403, detail="شما از این گفت‌وگو محروم شده‌اید.")
    add_member(db, chat.id, me.id)
    db.commit()
    return chat_payload(chat, me.id, db)

# ---------------- sessions
@app.get("/api/sessions")
def list_sessions(request: Request, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    keep = current_jti(request.headers.get("authorization"))
    rows = (db.query(UserSession).filter(UserSession.user_id == me.id, UserSession.revoked == False)  # noqa: E712
            .order_by(UserSession.created_at.desc()).limit(50).all())
    return [{"id": x.id, "user_agent": x.user_agent or "", "ip": x.ip or "",
             "created_at": x.created_at.isoformat() if x.created_at else None,
             "last_seen": x.last_seen.isoformat() if x.last_seen else None,
             "current": x.id == keep} for x in rows]

@app.delete("/api/sessions/{session_id}")
def revoke_session(session_id: str, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sess = db.get(UserSession, session_id)
    if not sess or sess.user_id != me.id:
        raise HTTPException(status_code=404, detail="نشست پیدا نشد.")
    sess.revoked = True
    db.commit()
    return {"ok": True}

@app.post("/api/sessions/revoke-others")
def revoke_other_sessions(request: Request, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    keep = current_jti(request.headers.get("authorization"))
    q = db.query(UserSession).filter(UserSession.user_id == me.id, UserSession.revoked == False)  # noqa: E712
    if keep:
        q = q.filter(UserSession.id != keep)
    q.update({"revoked": True}, synchronize_session=False)
    db.commit()
    return {"ok": True}

@app.get("/api/presence")
async def presence_list(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    visible = []
    for uid in await _online_user_ids():
        target = db.get(User, uid)
        if target and _can_view_presence(target, user.id, db):
            visible.append(uid)
    return {"online": visible}

@app.get("/api/push/public-key")
def push_public_key(user: User = Depends(get_current_user)):
    if not VAPID_PUBLIC_KEY:
        raise HTTPException(status_code=503, detail="اعلان Push روی این سرور فعال نیست.")
    return {"key": VAPID_PUBLIC_KEY}

@app.post("/api/push/subscribe")
def push_subscribe(data: PushKeysIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    p256dh = str(data.keys.get("p256dh", ""))
    auth = str(data.keys.get("auth", ""))
    if not p256dh or not auth:
        raise HTTPException(status_code=400, detail="اطلاعات اشتراک Push ناقص است.")
    row = db.query(PushSubscription).filter_by(endpoint=data.endpoint).first()
    if row:
        row.user_id, row.p256dh, row.auth = user.id, p256dh, auth
    else:
        db.add(PushSubscription(user_id=user.id, endpoint=data.endpoint, p256dh=p256dh, auth=auth))
    db.commit()
    return {"ok": True}

@app.post("/api/push/unsubscribe")
def push_unsubscribe(data: PushEndpointIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    db.query(PushSubscription).filter_by(endpoint=data.endpoint, user_id=user.id).delete()
    db.commit()
    return {"ok": True}

@app.get("/api/admin/users")
def admin_users(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(user)
    return [user_payload(u, user.id, db) for u in db.query(User).order_by(User.id.asc()).all()]

@app.patch("/api/admin/users/{user_id}/verify")
def set_verified(user_id: int, data: VerifyIn, actor: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(actor)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    target.verified = data.verified
    db.commit()
    return user_payload(target, actor.id, db)

@app.patch("/api/admin/users/{user_id}/tag")
def set_tag(user_id: int, data: TagIn, actor: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(actor)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    target.tag = data.tag.strip()
    db.commit()
    return user_payload(target, actor.id, db)

# Local WebSocket registries are relayed through Redis when multiple backend replicas are used.
chat_sockets: dict[int, set[WebSocket]] = {}
voice_sockets: dict[int, dict[WebSocket, dict]] = {}
presence_sockets: dict[int, set[WebSocket]] = {}
pending_calls: dict[str, dict] = {}
call_media_sockets: dict[str, dict[int, WebSocket]] = {}
REDIS_URL = os.getenv("REDIS_URL", "").strip()
INSTANCE_ID = uuid.uuid4().hex
redis_client = None
redis_listener_task = None
redis_presence_task = None
REDIS_ONLINE_KEY = "wormakh:online"
REDIS_ONLINE_TTL = 45

@app.patch("/api/admin/users/{user_id}/unban")
def unban_user(user_id: int, actor: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(actor)
    target=db.get(User,user_id)
    if not target:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    target.banned=False; target.muted_until=None; target.warning_count=0
    db.add(ModerationAction(user_id=user_id, actor_id=actor.id, action="unban", reason="رفع مسدودی توسط مدیر"))
    db.commit()
    return {"ok":True}

@app.get("/api/admin/moderation")
def moderation_list(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(user)
    rows = db.query(ModerationAction).order_by(ModerationAction.id.desc()).limit(100).all()
    return [{"id": r.id, "user_id": r.user_id, "actor_id": r.actor_id,
             "action": r.action, "reason": r.reason,
             "created_at": r.created_at.isoformat() if r.created_at else None}
            for r in rows]

@app.post("/api/admin/users/{user_id}/warning")
async def warn_user(user_id: int, data: dict, actor: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    require_admin(actor)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    target.warning_count = int(target.warning_count or 0) + 1
    action = "warning"
    if target.warning_count >= 2:
        target.muted_until = datetime.now(timezone.utc) + timedelta(hours=48)
        action = "mute_48h"
        target.warning_count = 0
    db.add(ModerationAction(user_id=user_id, actor_id=actor.id, action=action,
                            reason=str(data.get("reason", "نقض قوانین"))[:500]))
    db.commit()
    until = target.muted_until.isoformat() if target.muted_until else None
    await send_user_event(user_id, {"type":"moderation", "action":action,
                                    "muted_until":until, "message":
                                    "به دلیل دریافت دو اخطار، ارسال پیام شما تا ۴۸ ساعت در همه گروه‌ها محدود شد."
                                    if action == "mute_48h" else "یک اخطار برای حساب شما ثبت شد."})
    return {"ok": True, "warning_count": target.warning_count, "muted_until": until}

@app.get("/api/chats/{chat_id}/court")
def get_court(chat_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    case = db.query(CourtCase).filter_by(chat_id=chat_id).first()
    if not case or not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first():
        raise HTTPException(status_code=404, detail="پرونده دادگاه پیدا نشد.")
    return {"judge_id":case.judge_id, "jury_ids":case.jury_ids or [],
            "assistant_id":case.assistant_id, "lawyer_ids":case.lawyer_ids or [],
            "client_ids":case.client_ids or [], "current_speaker_id":case.current_speaker_id,
            "speaking_mode":case.speaking_mode, "state":case.state,
            "verdict":case.verdict, "verdict_action":case.verdict_action}

@app.patch("/api/chats/{chat_id}/court/assign")
def court_assign(chat_id: int, data: CourtAssignIn, user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    case = db.query(CourtCase).filter_by(chat_id=chat_id).first()
    if not case or case.judge_id != user.id:
        raise HTTPException(status_code=403, detail="فقط قاضی پرونده می‌تواند نقش‌ها را تعیین کند.")
    valid_ids = set(r[0] for r in db.query(ChatMember.user_id).filter_by(chat_id=chat_id).all())
    ids = set(data.jury_ids + data.lawyer_ids + data.client_ids + ([data.assistant_id] if data.assistant_id else []))
    if not ids.issubset(valid_ids):
        raise HTTPException(status_code=400, detail="همه افراد انتخاب‌شده باید عضو اتاق دادگاه باشند.")
    case.jury_ids=data.jury_ids; case.assistant_id=data.assistant_id
    case.lawyer_ids=data.lawyer_ids; case.client_ids=data.client_ids
    db.commit()
    return {"ok":True}

@app.patch("/api/chats/{chat_id}/court/turn")
async def court_turn(chat_id: int, data: CourtTurnIn, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    case = db.query(CourtCase).filter_by(chat_id=chat_id).first()
    if not case or case.judge_id != user.id:
        raise HTTPException(status_code=403, detail="فقط قاضی می‌تواند نوبت صحبت را تعیین کند.")
    if data.mode not in ("text", "voice"):
        raise HTTPException(status_code=400, detail="حالت صحبت نامعتبر است.")
    if data.speaker_id is not None:
        allowed = {case.assistant_id, *(case.jury_ids or []), *(case.lawyer_ids or []), *(case.client_ids or []), case.judge_id}
        if data.speaker_id not in allowed:
            raise HTTPException(status_code=400, detail="این شخص در جایگاه دادگاه نیست.")
    case.current_speaker_id=data.speaker_id; case.speaking_mode=data.mode
    db.commit()
    for ws, info in list(voice_sockets.get(chat_id, {}).items()):
        try:
            await ws.send_json({"type":"court_turn_changed","speaker_id":data.speaker_id,"mode":data.mode})
        except Exception:
            pass
    return {"ok":True}

@app.post("/api/chats/{chat_id}/court/verdict")
async def court_verdict(chat_id: int, data: CourtVerdictIn, user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    case = db.query(CourtCase).filter_by(chat_id=chat_id).first()
    if not case or case.judge_id != user.id:
        raise HTTPException(status_code=403, detail="فقط قاضی می‌تواند حکم صادر کند.")
    if data.action not in ("close", "mute", "ban"):
        raise HTTPException(status_code=400, detail="نوع حکم نامعتبر است.")
    case.verdict=data.verdict; case.verdict_action=data.action; case.state="closed"
    if data.action == "mute" and data.target_user_id:
        target=db.get(User, data.target_user_id)
        if target:
            target.muted_until=datetime.now(timezone.utc)+timedelta(hours=48)
            db.add(ModerationAction(user_id=target.id, actor_id=user.id, action="court_mute",
                                    reason=data.verdict[:500]))
    elif data.action == "ban" and data.target_user_id:
        target=db.get(User, data.target_user_id)
        if target:
            target.banned=True
            db.add(ModerationAction(user_id=target.id, actor_id=user.id, action="court_ban",
                                    reason=data.verdict[:500]))
    db.commit()
    await broadcast_chat(chat_id, {"type":"court_verdict","verdict":data.verdict,
                                   "action":data.action,"target_user_id":data.target_user_id})
    for ws, info in list(voice_sockets.get(chat_id, {}).items()):
        try:
            await ws.send_json({"type":"court_closed"})
        except Exception:
            pass
    return {"ok":True}

async def _deliver_user_local(user_id: int, payload: dict):
    for ws in list(presence_sockets.get(user_id, set())):
        try: await ws.send_json(payload)
        except Exception: presence_sockets.get(user_id, set()).discard(ws)

async def _deliver_chat_local(chat_id: int, payload: dict):
    for ws in list(chat_sockets.get(chat_id, set())):
        try: await ws.send_json(payload)
        except Exception: chat_sockets.get(chat_id, set()).discard(ws)

async def _redis_publish(kind: str, key: int, payload: dict):
    if not redis_client: return
    try:
        await redis_client.publish("wormakh:realtime", json.dumps({"origin": INSTANCE_ID, "kind": kind,
                                                                      "key": key, "payload": payload}, ensure_ascii=False))
    except Exception as exc:
        print("Redis publish failed:", exc)

async def send_user_event(user_id: int, payload: dict):
    await _deliver_user_local(user_id, payload)
    await _redis_publish("user", user_id, payload)

async def broadcast_chat(chat_id: int, payload: dict):
    await _deliver_chat_local(chat_id, payload)
    await _redis_publish("chat", chat_id, payload)

def _redis_presence_member(user_id: int) -> str:
    return f"{INSTANCE_ID}:{int(user_id)}"

async def _redis_mark_presence(user_id: int, online: bool):
    if not redis_client:
        return
    try:
        member = _redis_presence_member(user_id)
        if online:
            await redis_client.zadd(REDIS_ONLINE_KEY, {member: time.time()})
        else:
            await redis_client.zrem(REDIS_ONLINE_KEY, member)
    except Exception as exc:
        print("Redis presence update failed:", exc)

async def _online_user_ids() -> set[int]:
    if redis_client:
        try:
            now = time.time()
            await redis_client.zremrangebyscore(REDIS_ONLINE_KEY, "-inf", now - REDIS_ONLINE_TTL)
            members = await redis_client.zrangebyscore(REDIS_ONLINE_KEY, now - REDIS_ONLINE_TTL, "+inf")
            return {int(str(member).rsplit(":", 1)[1]) for member in members
                    if str(member).rsplit(":", 1)[-1].isdigit()}
        except Exception as exc:
            print("Redis online snapshot failed:", exc)
    return {uid for uid, sockets in presence_sockets.items() if sockets}

async def _redis_presence_heartbeat():
    while True:
        try:
            if redis_client:
                now = time.time()
                current = {_redis_presence_member(uid): now
                           for uid, sockets in list(presence_sockets.items()) if sockets}
                if current:
                    await redis_client.zadd(REDIS_ONLINE_KEY, current)
                stale = await redis_client.zrangebyscore(REDIS_ONLINE_KEY, "-inf", now - REDIS_ONLINE_TTL)
                if stale:
                    await redis_client.zrem(REDIS_ONLINE_KEY, *stale)
                    expired_ids = set()
                    for member in stale:
                        part = str(member).rsplit(":", 1)[-1]
                        if part.isdigit(): expired_ids.add(int(part))
                    still_online = await _online_user_ids()
                    for uid in expired_ids - still_online:
                        if presence_sockets.get(uid):
                            continue
                        db = SessionLocal()
                        try:
                            target = db.get(User, uid)
                            if target:
                                target.last_seen = datetime.now(timezone.utc)
                                db.commit()
                                await broadcast_presence(uid, False, target.last_seen)
                        finally:
                            db.close()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print("Redis presence heartbeat failed:", exc)
        await asyncio.sleep(12)

async def _redis_listener():
    while redis_client:
        pubsub = redis_client.pubsub()
        try:
            await pubsub.subscribe("wormakh:realtime")
            async for message in pubsub.listen():
                if message.get("type") != "message": continue
                try:
                    event = json.loads(message.get("data", "{}"))
                    if event.get("origin") == INSTANCE_ID: continue
                    if event.get("kind") == "chat":
                        await _deliver_chat_local(int(event["key"]), event["payload"])
                    elif event.get("kind") == "user":
                        await _deliver_user_local(int(event["key"]), event["payload"])
                    elif event.get("kind") == "presence":
                        await _deliver_presence_local(event["payload"])
                except Exception as exc:
                    print("Redis event parse failed:", exc)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print("Redis listener disconnected; retrying:", exc)
        finally:
            try: await pubsub.aclose()
            except Exception: pass
        await asyncio.sleep(2)

async def _deliver_presence_local(payload: dict):
    db = SessionLocal()
    try:
        target = db.get(User, int(payload.get("user_id", 0)))
        if not target: return
        for viewer_id, socks in list(presence_sockets.items()):
            if not _can_view_presence(target, viewer_id, db): continue
            for ws in list(socks):
                try: await ws.send_json(payload)
                except Exception: presence_sockets.get(viewer_id, set()).discard(ws)
    finally: db.close()

@app.on_event("startup")
async def start_redis_realtime():
    global redis_client, redis_listener_task, redis_presence_task
    if not REDIS_URL: return
    try:
        from redis.asyncio import Redis
        redis_client = Redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=3)
        try:
            await redis_client.ping()
            print("Redis realtime relay and cross-instance presence enabled")
        except Exception as exc:
            # Keep the client and start retrying tasks; Redis may come online after the app.
            print("Redis is not ready yet; background reconnect will continue:", exc)
        redis_listener_task = asyncio.create_task(_redis_listener())
        redis_presence_task = asyncio.create_task(_redis_presence_heartbeat())
    except Exception as exc:
        redis_client = None
        print("Redis client initialization failed:", exc)

@app.on_event("shutdown")
async def stop_redis_realtime():
    global redis_client, redis_listener_task, redis_presence_task
    for task in (redis_listener_task, redis_presence_task):
        if task:
            task.cancel()
            try: await task
            except BaseException: pass
    if redis_client:
        await redis_client.aclose()
        redis_client = None

bot_webhook_task = None

@app.on_event("startup")
async def start_bot_webhook_worker():
    global bot_webhook_task
    bot_webhook_task = asyncio.create_task(_bot_webhook_delivery_loop())

@app.on_event("shutdown")
async def stop_bot_webhook_worker():
    global bot_webhook_task
    if bot_webhook_task:
        bot_webhook_task.cancel()
        try: await bot_webhook_task
        except BaseException: pass
        bot_webhook_task = None

@app.websocket("/ws/chat/{chat_id}")
async def chat_ws(websocket: WebSocket, chat_id: int, token: str):
    db = SessionLocal()
    try:
        try:
            user = get_user_from_token(token, db)
            chat = db.get(Chat, chat_id)
            member = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first()
            if not chat or not member or user.banned or is_banned_from(db, chat_id, user.id):
                await websocket.close(code=1008)
                return
        except Exception:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        chat_sockets.setdefault(chat_id, set()).add(websocket)
        await websocket.send_json({"type": "connected", "chat_id": chat_id})
        while True:
            data = await websocket.receive_json()
            db.commit()  # end the previous read snapshot so we see fresh rows
            db.refresh(user)
            if user.banned or is_banned_from(db, chat_id, user.id):
                await websocket.send_json({"type": "error", "message": "شما از این گفت‌وگو محروم شده‌اید."})
                await websocket.close(code=1008)
                break
            kind = data.get("type")
            if kind == "ping":
                continue
            if kind == "typing":
                await broadcast_chat(chat_id, {"type": "typing", "chat_id": chat_id,
                                               "user": {"id": user.id, "display_name": user.display_name}})
                continue
            if kind == "read":
                mid = str(data.get("message_id") or "")
                member_row = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first()
                if mid.isdigit() and member_row:
                    latest = db.query(func.max(Message.id)).filter(Message.chat_id == chat_id).scalar() or 0
                    upto = min(int(mid), latest)
                    if upto > (member_row.last_read_id or 0):
                        member_row.last_read_id = upto
                        db.commit()
                        await broadcast_chat(chat_id, {"type": "read_update", "chat_id": chat_id,
                                                       "user_id": user.id, "last_read_id": upto})
                continue
            body = str(data.get("body", "")).strip()
            if not body:
                continue
            now = datetime.now(timezone.utc)
            if user.muted_until:
                muted_until = _aware(user.muted_until)
                if muted_until > now:
                    await websocket.send_json({"type": "error", "message": f"حساب شما تا {muted_until.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M')} از ارسال پیام در همه گروه‌ها محروم است."})
                    continue
                user.muted_until = None
                db.commit()
            if chat.kind == "court":
                case = db.query(CourtCase).filter_by(chat_id=chat_id).first()
                if case and case.state == "closed":
                    await websocket.send_json({"type": "error", "message": "این پرونده مختومه شده است."})
                    continue
                if case and case.current_speaker_id != user.id and user.id != case.judge_id:
                    await websocket.send_json({"type": "error", "message": "در حال حاضر نوبت صحبت شما نیست؛ فقط قاضی می‌تواند نوبت بدهد."})
                    continue
                if case and case.speaking_mode == "voice":
                    await websocket.send_json({"type": "error", "message": "حالت این نوبت صدای زنده است؛ برای صحبت از دکمه تماس اتاق دادگاه استفاده کنید."})
                    continue
            if chat.kind == "channel" and not chat_manager(chat, user):
                await websocket.send_json({"type": "error", "message": "ارسال پیام در کانال فقط برای مدیران مجاز است."})
                continue
            max_body = 65536 if body.startswith("E2EE1:") else 4000
            if len(body) > max_body:
                await websocket.send_json({"type": "error", "message": "پیام بیش از حد طولانی است."})
                continue
            if chat.e2ee_enabled and not body.startswith("E2EE1:"):
                await websocket.send_json({"type": "error", "message": "این گفت‌وگو رمزنگاری سرتاسری دارد؛ پیام رمزنگاری‌نشده پذیرفته نمی‌شود."})
                continue
            if not chat.e2ee_enabled and body.startswith("E2EE1:"):
                await websocket.send_json({"type": "error", "message": "ابتدا رمزنگاری سرتاسری گفت‌وگو را فعال کنید."})
                continue
            # BotFather setup is a short multi-step flow; don't throttle its own management chat.
            is_botfather_chat = False
            if chat.kind == "direct":
                is_botfather_chat = db.query(ChatMember.id).join(User, User.id == ChatMember.user_id).filter(
                    ChatMember.chat_id == chat_id, User.username == BOTFATHER_USERNAME
                ).first() is not None
            # Anti-spam: 5 messages in 8 seconds or 3 identical messages in 60 seconds.
            recent = db.query(Message).filter(Message.user_id == user.id,
                                              Message.created_at >= now - timedelta(seconds=8)).count()
            duplicate = db.query(Message).filter(Message.user_id == user.id, Message.body == body,
                                                 Message.created_at >= now - timedelta(seconds=60)).count()
            if not is_botfather_chat and (recent >= 5 or duplicate >= 2):
                user.warning_count = int(user.warning_count or 0) + 1
                action = "warning"
                notice = "ارسال پیام‌های تکراری یا سریع شناسایی شد؛ اخطار دریافت کردید."
                if user.warning_count >= 2:
                    user.warning_count = 0
                    user.muted_until = now + timedelta(hours=48)
                    action = "mute_48h"
                    notice = "دو اخطار دریافت کردید؛ ارسال پیام شما تا ۴۸ ساعت در همه گروه‌ها محدود شد."
                db.add(ModerationAction(user_id=user.id, actor_id=None, action=action, reason="تشخیص خودکار ضداسپم"))
                db.commit()
                moderation_payload = {"type": "moderation", "action": action, "message": notice,
                                      "muted_until": user.muted_until.isoformat() if user.muted_until else None}
                await websocket.send_json(moderation_payload)
                await send_user_event(user.id, moderation_payload)
                continue
            client_id = str(data.get("client_id") or "")[:80] or None
            if client_id:
                dup = db.query(Message).filter(Message.user_id == user.id, Message.client_id == client_id,
                                               Message.created_at >= now - timedelta(minutes=10)).first()
                if dup:  # retry of a message that already arrived: just acknowledge it
                    await websocket.send_json({"type": "message", "message": message_payloads(db, [dup], chat_id)[0]})
                    continue
            reply_to_id = data.get("reply_to_id")
            reply_to_id = int(reply_to_id) if str(reply_to_id or "").isdigit() else None
            if reply_to_id and not db.query(Message).filter_by(id=reply_to_id, chat_id=chat_id).first():
                reply_to_id = None
            forwarded_from = str(data.get("forwarded_from", ""))[:160]
            msg = Message(chat_id=chat_id, user_id=user.id, body=body, reply_to_id=reply_to_id,
                          forwarded_from=forwarded_from, client_id=client_id)
            db.add(msg)
            db.commit()
            db.refresh(msg)
            reply_obj = db.get(Message, msg.reply_to_id) if msg.reply_to_id else None
            await after_new_message(db, chat, user, msg, reply_obj)
            await maybe_botfather(db, chat, user, body)
    except WebSocketDisconnect:
        pass
    finally:
        chat_sockets.get(chat_id, set()).discard(websocket)
        db.close()

@app.websocket("/ws/voice/{room_id}")
async def voice_ws(websocket: WebSocket, room_id: int, token: str):
    db = SessionLocal()
    user = None
    try:
        try:
            user = get_user_from_token(token, db)
            member = db.query(ChatMember).filter_by(chat_id=room_id, user_id=user.id).first()
            room_chat = db.get(Chat, room_id)
            if not member or not room_chat or user.banned:
                await websocket.close(code=1008)
                return
            if room_chat.kind == "court":
                case = db.query(CourtCase).filter_by(chat_id=room_id).first()
                if not case or case.state == "closed" or case.speaking_mode != "voice" or (case.current_speaker_id != user.id and case.judge_id != user.id):
                    await websocket.close(code=1008)
                    return
        except Exception:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        room = voice_sockets.setdefault(room_id, {})
        peers = [{"id": info["id"], "username": info["username"]} for ws, info in room.items()]
        room[websocket] = {"id": user.id, "username": user.username}
        await websocket.send_json({"type": "peers", "peers": peers})
        for ws in list(room.keys()):
            if ws is not websocket:
                try:
                    await ws.send_json({"type": "peer_joined", "peer": {"id": user.id, "username": user.username}})
                except Exception:
                    pass
        while True:
            data = await websocket.receive_json()
            db.refresh(user)
            if user.banned:
                await websocket.close(code=1008)
                break
            if room_chat.kind == "court":
                case = db.query(CourtCase).filter_by(chat_id=room_id).first()
                if not case or case.state == "closed" or (case.current_speaker_id != user.id and case.judge_id != user.id):
                    await websocket.send_json({"type":"court_turn_changed","speaker_id":case.current_speaker_id if case else None})
                    continue
            target_id = data.get("target")
            if data.get("type") == "signal" and target_id:
                outgoing = {"type": "signal", "from": user.id, "signal": data.get("signal")}
                for ws, info in list(room.items()):
                    if info["id"] == target_id:
                        await ws.send_json(outgoing)
                        break
    except WebSocketDisconnect:
        pass
    finally:
        room = voice_sockets.get(room_id, {})
        room.pop(websocket, None)
        if user:
            for ws in list(room.keys()):
                try:
                    await ws.send_json({"type": "peer_left", "peer_id": user.id})
                except Exception:
                    pass
        if not room:
            voice_sockets.pop(room_id, None)
        db.close()


@app.websocket("/ws/presence")
async def presence_ws(websocket: WebSocket, token: str):
    db = SessionLocal()
    user = None
    try:
        try:
            user = get_user_from_token(token, db)
        except Exception:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        was_online_here = bool(presence_sockets.get(user.id))
        presence_sockets.setdefault(user.id, set()).add(websocket)
        await _redis_mark_presence(user.id, True)
        await websocket.send_json({"type": "presence_ready", "user_id": user.id})
        visible_online = []
        for uid in await _online_user_ids():
            target = db.get(User, uid)
            if target and _can_view_presence(target, user.id, db):
                visible_online.append(uid)
        await websocket.send_json({"type": "presence_snapshot", "online": visible_online})
        if not was_online_here:
            await broadcast_presence(user.id, True)
        while True:
            data = await websocket.receive_json()
            event = data.get("type")
            if event == "call_request":
                try:
                    target_id = int(data.get("target_user_id"))
                except (TypeError, ValueError):
                    await websocket.send_json({"type": "call_error", "message": "کاربر مقصد معتبر نیست."})
                    continue
                target_user = db.get(User, target_id)
                if target_id == user.id or not target_user or user.banned or target_user.banned:
                    await websocket.send_json({"type": "call_error", "message": "کاربر مقصد پیدا نشد یا دسترسی تماس ندارد."})
                    continue
                if not presence_sockets.get(target_id):
                    await websocket.send_json({"type": "call_error", "message": "این کاربر اکنون آنلاین نیست."})
                    continue
                target_busy = any(
                    c.get("status") in ("ringing", "active") and target_id in (c.get("caller_id"), c.get("callee_id"))
                    for c in pending_calls.values()
                )
                caller_busy = any(
                    c.get("status") in ("ringing", "active") and user.id in (c.get("caller_id"), c.get("callee_id"))
                    for c in pending_calls.values()
                )
                if target_busy or caller_busy:
                    await websocket.send_json({"type": "call_error", "message": "یکی از کاربران در حال مکالمه یا دریافت تماس است."})
                    continue
                call_id = uuid.uuid4().hex
                pending_calls[call_id] = {"caller_id": user.id, "callee_id": target_id, "status": "ringing"}
                target = db.get(User, target_id)
                await send_user_event(target_id, {
                    "type": "incoming_call", "call_id": call_id,
                    "caller": user_payload(user), "video": bool(data.get("video")) ,
                })
                asyncio.create_task(push_to_user(target_id, {"title": "تماس ورودی", "body": f"{user.display_name} با شما تماس می‌گیرد.", "tag": "call", "url": "/"}))
                await websocket.send_json({"type": "call_ringing", "call_id": call_id,
                                           "callee": user_payload(target), "video": bool(data.get("video"))})
            elif event == "call_response":
                call_id = str(data.get("call_id", ""))
                call = pending_calls.get(call_id)
                if not call or call.get("callee_id") != user.id or call.get("status") != "ringing":
                    await websocket.send_json({"type": "call_error", "message": "این درخواست تماس دیگر معتبر نیست."})
                    continue
                accepted = bool(data.get("accepted"))
                caller_id = call["caller_id"]
                if accepted:
                    call["status"] = "active"
                    await send_user_event(caller_id, {"type": "call_accepted", "call_id": call_id,
                                                       "peer": user_payload(user), "role": "caller"})
                    await websocket.send_json({"type": "call_accepted", "call_id": call_id,
                                               "peer": user_payload(db.get(User, caller_id)), "role": "callee"})
                else:
                    await send_user_event(caller_id, {"type": "call_declined", "call_id": call_id,
                                                       "peer": user_payload(user)})
                    await websocket.send_json({"type": "call_declined", "call_id": call_id})
                    pending_calls.pop(call_id, None)
            elif event in ("call_cancel", "call_end"):
                call_id = str(data.get("call_id", ""))
                call = pending_calls.get(call_id)
                if not call or user.id not in (call.get("caller_id"), call.get("callee_id")):
                    continue
                other_id = call["callee_id"] if user.id == call["caller_id"] else call["caller_id"]
                other_event = "call_cancelled" if event == "call_cancel" else "call_ended"
                await send_user_event(other_id, {"type": other_event, "call_id": call_id,
                                                  "by": user_payload(user)})
                pending_calls.pop(call_id, None)
                sockets = call_media_sockets.pop(call_id, {})
                for peer_ws in list(sockets.values()):
                    try:
                        await peer_ws.close(code=1000)
                    except Exception:
                        pass
    except WebSocketDisconnect:
        pass
    finally:
        if user:
            presence_sockets.get(user.id, set()).discard(websocket)
            if not presence_sockets.get(user.id):
                presence_sockets.pop(user.id, None)
                await _redis_mark_presence(user.id, False)
                still_online_elsewhere = user.id in await _online_user_ids()
                if not still_online_elsewhere:
                    user.last_seen = datetime.now(timezone.utc)
                    db.commit()
                    await broadcast_presence(user.id, False, user.last_seen)
                    # End local calls only after the account has gone offline everywhere.
                    for call_id, call in list(pending_calls.items()):
                        if user.id in (call.get("caller_id"), call.get("callee_id")):
                            other_id = call["callee_id"] if user.id == call["caller_id"] else call["caller_id"]
                            await send_user_event(other_id, {"type": "call_ended", "call_id": call_id,
                                                              "reason": "کاربر از برنامه خارج شد."})
                            pending_calls.pop(call_id, None)
                            sockets = call_media_sockets.pop(call_id, {})
                            for peer_ws in list(sockets.values()):
                                try:
                                    await peer_ws.close(code=1000)
                                except Exception:
                                    pass
        db.close()


@app.websocket("/ws/call-media/{call_id}")
async def call_media_ws(websocket: WebSocket, call_id: str, token: str):
    db = SessionLocal()
    user = None
    try:
        try:
            user = get_user_from_token(token, db)
            call = pending_calls.get(call_id)
            if not call or call.get("status") != "active" or user.id not in (call.get("caller_id"), call.get("callee_id")):
                await websocket.close(code=1008)
                return
        except Exception:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        room = call_media_sockets.setdefault(call_id, {})
        room[user.id] = websocket
        if len(room) == 2:
            for peer_ws in list(room.values()):
                await peer_ws.send_json({"type": "peer_ready"})
        while True:
            data = await websocket.receive_json()
            if data.get("type") != "signal":
                continue
            current = pending_calls.get(call_id)
            if not current or current.get("status") != "active":
                continue
            other_id = current["callee_id"] if user.id == current["caller_id"] else current["caller_id"]
            other_ws = call_media_sockets.get(call_id, {}).get(other_id)
            if other_ws:
                await other_ws.send_json({"type": "signal", "from": user.id, "signal": data.get("signal")})
    except WebSocketDisconnect:
        pass
    finally:
        room = call_media_sockets.get(call_id, {})
        if user:
            room.pop(user.id, None)
        if room:
            for peer_ws in list(room.values()):
                try:
                    await peer_ws.send_json({"type": "peer_left"})
                except Exception:
                    pass
        else:
            call_media_sockets.pop(call_id, None)
        db.close()

async def broadcast_presence(user_id: int, online: bool, last_seen=None):
    payload = {"type": "presence", "user_id": user_id, "online": online,
               "last_seen": last_seen.isoformat() if last_seen else None}
    await _deliver_presence_local(payload)
    await _redis_publish("presence", user_id, payload)

def _send_webpush(targets: list, payload_json: str) -> list:
    """Blocking: runs in a worker thread. Returns endpoints that are gone for good."""
    try:
        from pywebpush import webpush, WebPushException
        from py_vapid import Vapid
    except Exception:
        return []
    if not VAPID_PRIVATE_PEM:
        return []
    vapid = Vapid.from_pem(VAPID_PRIVATE_PEM.encode())
    dead = []
    for endpoint, p256dh, auth in targets:
        try:
            webpush(subscription_info={"endpoint": endpoint, "keys": {"p256dh": p256dh, "auth": auth}},
                    data=payload_json, vapid_private_key=vapid,
                    vapid_claims={"sub": VAPID_SUBJECT}, ttl=3600)
        except WebPushException as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (404, 410):
                dead.append(endpoint)
        except Exception:
            pass
    return dead

async def push_to_user(user_id: int, payload: dict):
    """Web Push for users with no open app window (the browser/app is closed)."""
    if user_id in await _online_user_ids():
        return  # app is open on at least one backend replica
    db = SessionLocal()
    try:
        targets = [(s.endpoint, s.p256dh, s.auth)
                   for s in db.query(PushSubscription).filter_by(user_id=user_id).all()]
    finally:
        db.close()
    if not targets:
        return
    dead = await asyncio.to_thread(_send_webpush, targets, json.dumps(payload))
    if dead:
        db = SessionLocal()
        try:
            db.query(PushSubscription).filter(PushSubscription.endpoint.in_(dead)).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()

group_calls: dict[int, dict[int, dict]] = {}
MAX_GROUP_CALL = int(os.getenv("MAX_GROUP_CALL", "8"))

@app.websocket("/ws/group-call/{chat_id}")
async def group_call_ws(websocket: WebSocket, chat_id: int, token: str):
    """Group video call signalling: the server only relays WebRTC offers/answers/candidates (mesh)."""
    db = SessionLocal()
    user = None
    joined = False
    try:
        try:
            user = get_user_from_token(token, db)
            chat = db.get(Chat, chat_id)
            member = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first()
            if not chat or not member or user.banned or chat.kind == "channel":
                await websocket.close(code=1008)
                return
        except Exception:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        room = group_calls.setdefault(chat_id, {})
        if user.id not in room and len(room) >= MAX_GROUP_CALL:
            await websocket.send_json({"type": "error", "message": "ظرفیت این تماس گروهی پر است."})
            await websocket.close(code=1000)
            return
        was_empty = not room
        peer = user_payload(user)
        await websocket.send_json({"type": "room", "peers": [info["peer"] for uid, info in room.items() if uid != user.id]})
        room[user.id] = {"ws": websocket, "peer": peer}
        joined = True
        for uid, info in list(room.items()):
            if uid != user.id:
                try:
                    await info["ws"].send_json({"type": "peer_joined", "peer": peer})
                except Exception:
                    pass
        if was_empty:
            chat_name, by = chat.name, user.display_name
            for m in db.query(ChatMember).filter_by(chat_id=chat_id).all():
                if m.user_id != user.id:
                    asyncio.create_task(send_user_event(m.user_id, {
                        "type": "group_call_invite", "chat_id": chat_id, "chat_name": chat_name, "by": by}))
                    asyncio.create_task(push_to_user(m.user_id, {
                        "title": chat_name, "body": f"{by} تماس تصویری گروهی را شروع کرد.",
                        "tag": f"gc-{chat_id}", "url": "/"}))
        while True:
            data = await websocket.receive_json()
            kind = data.get("type")
            if kind == "signal":
                try:
                    target = int(data.get("target"))
                except (TypeError, ValueError):
                    continue
                info = room.get(target)
                if info:
                    try:
                        await info["ws"].send_json({"type": "signal", "from": user.id, "signal": data.get("signal")})
                    except Exception:
                        pass
            elif kind == "leave":
                break
    except WebSocketDisconnect:
        pass
    finally:
        if joined and user:
            room = group_calls.get(chat_id, {})
            if room.get(user.id, {}).get("ws") is websocket:
                room.pop(user.id, None)
            for info in list(room.values()):
                try:
                    await info["ws"].send_json({"type": "peer_left", "peer_id": user.id})
                except Exception:
                    pass
            if not room:
                group_calls.pop(chat_id, None)
        db.close()

def is_banned_from(db, chat_id: int, user_id: int) -> bool:
    return db.query(ChatBan).filter_by(chat_id=chat_id, user_id=user_id).first() is not None

MENTION_RE = re.compile(r"@([A-Za-z0-9_]{3,40})")

async def after_new_message(db, chat, sender, msg, reply_obj):
    """Single pipeline for every new message: live broadcast, mentions, notifications, bot updates."""
    chat_id = chat.id
    await broadcast_chat(chat_id, {"type": "message", "message": message_payloads(db, [msg], chat_id)[0]})
    members = db.query(ChatMember).filter_by(chat_id=chat_id).all()
    users_by_id = {u.id: u for u in db.query(User).filter(User.id.in_([m.user_id for m in members])).all()}
    by_name = {(u.username or "").lower(): u.id for u in users_by_id.values()}
    mentioned = {by_name[n.lower()] for n in MENTION_RE.findall(msg.body or "") if n.lower() in by_name}
    mentioned.discard(sender.id)
    encrypted = (msg.body or "").startswith("E2EE1:")
    preview = "🔒 پیام رمزنگاری‌شده" if encrypted else ((msg.body or "")[:180] or "📎 پیوست")
    for m in members:
        if m.user_id == sender.id:
            continue
        target = users_by_id.get(m.user_id)
        if not target or target.is_bot:
            continue
        is_mention = m.user_id in mentioned
        if is_mention:
            asyncio.create_task(send_user_event(m.user_id, {"type": "mention", "chat_id": chat_id,
                                                           "chat_name": chat.name, "sender": sender.display_name,
                                                           "body": preview}))
        if m.muted and not is_mention:
            continue
        asyncio.create_task(send_user_event(m.user_id, {"type": "new_message_notification", "chat_id": chat_id,
                                                       "chat_name": chat.name, "sender": sender.display_name,
                                                       "body": preview}))
        asyncio.create_task(push_to_user(m.user_id, {
            "title": chat.name,
            "body": (f"{sender.display_name} شما را منشن کرد" if is_mention else f"پیام جدید از {sender.display_name}"),
            "tag": f"chat-{chat_id}", "url": "/"}))
    if not encrypted:
        await dispatch_to_bots(db, chat, msg, sender)

def telegram_chat(chat) -> dict:
    return {"id": chat.id, "type": CHAT_TYPE_MAP.get(chat.kind, "group"), "title": chat.name}

def telegram_user(u) -> dict:
    return {"id": u.id, "is_bot": bool(u.is_bot), "first_name": u.display_name or u.username, "username": u.username}

def telegram_message(m, sender, chat) -> dict:
    created = _aware(m.created_at)
    d = {"message_id": m.id, "date": int(created.timestamp()) if created else 0,
         "chat": telegram_chat(chat), "from": telegram_user(sender)}
    if m.body:
        d["text"] = m.body
    if m.attachment:
        d["attachment"] = m.attachment
    if m.reply_to_id:
        d["reply_to_message_id"] = m.reply_to_id
    if m.reply_markup:
        d["reply_markup"] = m.reply_markup
    return d

def enqueue_bot_update(db, bot, body: dict):
    # Durable polling queue: never sends to external webhook destinations.
    db.add(BotUpdate(bot_id=bot.id, payload=body))
    db.commit()

async def dispatch_to_bots(db, chat, msg, sender):
    bot_users = (db.query(User).join(ChatMember, ChatMember.user_id == User.id)
                 .filter(ChatMember.chat_id == chat.id, User.is_bot == True, User.id != sender.id).all())  # noqa: E712
    if not bot_users:
        return
    for bot in db.query(Bot).filter(Bot.user_id.in_([u.id for u in bot_users])).all():
        enqueue_bot_update(db, bot, {"message": telegram_message(msg, sender, chat)})

CALLBACK_OWNERS: dict[str, tuple] = {}

def kb(*rows) -> dict:
    return {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in row] for row in rows]}

def get_or_create_dm(db, a_id: int, b_id: int):
    ids = sorted([a_id, b_id])
    slug = f"dm-{ids[0]}-{ids[1]}"
    chat = db.query(Chat).filter_by(slug=slug).first()
    if not chat:
        chat = Chat(name="گفت‌وگو", description="گفت‌وگوی خصوصی", kind="direct", slug=slug, created_by=a_id)
        db.add(chat)
        db.commit()
        db.refresh(chat)
        add_member(db, chat.id, a_id)
        add_member(db, chat.id, b_id)
        db.commit()
    return chat

def create_bot_account(db, owner, display: str, username: str):
    if db.query(User).filter(User.username.ilike(username)).first():
        raise ValueError("این یوزرنیم قبلاً استفاده شده است؛ یک یوزرنیم دیگر بفرستید.")
    bot_user = User(username=username, display_name=display or username,
                    password_hash=hash_password(secrets.token_urlsafe(32)), role="bot", verified=False,
                    tag="ربات", bio="", is_bot=True,
                    settings={"theme": "dark", "notifications": True, "privacy": "everyone"})
    db.add(bot_user)
    db.commit()
    db.refresh(bot_user)
    secret = secrets.token_urlsafe(30)
    bot = Bot(user_id=bot_user.id, owner_id=owner.id, token_hash=hashlib.sha256(secret.encode()).hexdigest(), description="")
    db.add(bot)
    db.commit()
    db.refresh(bot)
    general = db.query(Chat).filter_by(slug="public-general").first()
    if general:
        add_member(db, general.id, bot_user.id)
        db.commit()
    return bot, f"{bot_user.id}:{secret}"

BOT_USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,30}bot$", re.IGNORECASE)
BF_STATE: dict[int, dict] = {}
BF_HELP = ("🤖 BotFather — ساخت و مدیریت ربات‌ها\n\n"
           "/newbot — ساخت ربات جدید\n"
           "/mybots — لیست ربات‌های شما\n"
           "/setcommands — ثبت فهرست دستورات ربات\n"
           "/cancel — لغو عملیات\n\n"
           "بات‌های متعلق به Radvin داخل خود ورماخ‌رسان اجرا می‌شوند و با getUpdates کار می‌کنند. سایر مالک‌ها می‌توانند از getUpdates یا وب‌هوک HTTPS عمومی با retry خودکار استفاده کنند.")

def bf_main_menu():
    return kb([("➕ ساخت ربات جدید", "bf:new")], [("🤖 ربات‌های من", "bf:list")], [("❓ راهنما", "bf:help")])

def bf_bot_menu(bot_id: int):
    return kb([("🔑 توکن", f"bf:token:{bot_id}"), ("♻ توکن جدید", f"bf:revoke:{bot_id}")],
              [("✏ تغییر نام", f"bf:setname:{bot_id}"), ("📝 توضیحات", f"bf:setdesc:{bot_id}")],
              [("📜 دستورات ربات", f"bf:setcommands:{bot_id}")],
              [("🗑 حذف ربات", f"bf:del:{bot_id}"), ("⬅ بازگشت", "bf:list")])

async def bf_say(db, bf, chat, text: str, markup=None):
    msg = Message(chat_id=chat.id, user_id=bf.id, body=text, reply_markup=markup)
    db.add(msg)
    db.commit()
    db.refresh(msg)
    await broadcast_chat(chat.id, {"type": "message", "message": message_payloads(db, [msg], chat.id)[0]})

def bf_owned_bot(db, user, bot_id: int):
    bot = db.get(Bot, bot_id)
    return bot if bot and bot.owner_id == user.id else None

async def bf_list_bots(db, bf, chat, user):
    bots = db.query(Bot).filter(Bot.owner_id == user.id).order_by(Bot.id.asc()).all()
    if not bots:
        await bf_say(db, bf, chat, "هنوز رباتی ندارید. با /newbot یکی بسازید.", bf_main_menu())
        return
    rows = []
    for b in bots:
        bu = db.get(User, b.user_id)
        rows.append([(f"🤖 @{bu.username}", f"bf:bot:{b.id}")])
    rows.append([("➕ ساخت ربات جدید", "bf:new")])
    await bf_say(db, bf, chat, "ربات مورد نظر را انتخاب کنید:", kb(*rows))

async def bf_handle_text(db, user, chat, text: str):
    bf = db.query(User).filter_by(username=BOTFATHER_USERNAME).first()
    t = text.strip()
    low = t.lower()
    if low in ("/cancel", "cancel", "انصراف"):
        BF_STATE.pop(user.id, None)
        return await bf_say(db, bf, chat, "عملیات لغو شد.", bf_main_menu())
    if low.startswith("/start") or low.startswith("/help"):
        BF_STATE.pop(user.id, None)
        return await bf_say(db, bf, chat, BF_HELP, bf_main_menu())
    if low.startswith("/newbot"):
        BF_STATE[user.id] = {"step": "name"}
        return await bf_say(db, bf, chat, "نام نمایشی ربات را بفرستید (مثلاً «ربات یادآور»).")
    if low.startswith("/mybots"):
        return await bf_list_bots(db, bf, chat, user)
    if low.startswith("/setcommands"):
        bots = db.query(Bot).filter(Bot.owner_id == user.id).order_by(Bot.id.asc()).all()
        if not bots:
            return await bf_say(db, bf, chat, "ابتدا با /newbot یک ربات بسازید.", bf_main_menu())
        BF_STATE[user.id] = {"step": "choosecommands"}
        return await bf_say(db, bf, chat, "شناسهٔ ربات را بفرستید تا دستوراتش را تنظیم کنیم:\n" + "\n".join(f"{b.user_id} — @{db.get(User, b.user_id).username}" for b in bots))
    st = BF_STATE.get(user.id)
    if st:
        return await bf_step(db, bf, chat, user, st, t)
    await bf_say(db, bf, chat, "دستور شناخته نشد. /help را بزنید.", bf_main_menu())

async def bf_step(db, bf, chat, user, st: dict, t: str):
    step = st.get("step")
    if step == "name":
        if not t or len(t) > 64:
            return await bf_say(db, bf, chat, "نام باید بین ۱ تا ۶۴ کاراکتر باشد.")
        BF_STATE[user.id] = {"step": "username", "display": t}
        return await bf_say(db, bf, chat, "یوزرنیم ربات را بفرستید. باید با حروف انگلیسی شروع شود و با «bot» تمام شود (مثلاً my_helper_bot).")
    if step == "choosecommands":
        bot = db.query(Bot).join(User, Bot.user_id == User.id).filter(Bot.owner_id == user.id, User.id == (int(t) if t.isdigit() else -1)).first()
        if not bot:
            return await bf_say(db, bf, chat, "شناسهٔ بات معتبر نیست. دوباره شناسه را بفرستید یا /cancel بزنید.")
        BF_STATE[user.id] = {"step": "setcommands", "bot_id": bot.id}
        return await bf_say(db, bf, chat, "دستورات را هر خط به این شکل بفرستید:\nstart - شروع\nhelp - راهنما\nحداکثر ۳۰ دستور. برای پاک کردن فهرست، کلمهٔ clear را بفرستید.")
    if step == "username":
        if not BOT_USERNAME_RE.match(t):
            return await bf_say(db, bf, chat, "یوزرنیم نامعتبر است. فقط حروف انگلیسی، عدد و _ مجاز است و باید با bot تمام شود.")
        try:
            bot, token = create_bot_account(db, user, st.get("display", t), t)
        except ValueError as exc:
            return await bf_say(db, bf, chat, str(exc))
        BF_STATE.pop(user.id, None)
        return await bf_say(db, bf, chat,
                            f"ربات «{st.get('display', t)}» ساخته شد.\n\nتوکن ربات (محرمانه نگه دارید):\n`{token}`\n\nبا این توکن به Bot API وصل شوید.",
                            bf_bot_menu(bot.id))
    if step in ("setname", "setdesc", "setcommands"):
        bot = bf_owned_bot(db, user, st.get("bot_id", 0))
        BF_STATE.pop(user.id, None)
        if not bot:
            return await bf_say(db, bf, chat, "این ربات پیدا نشد یا متعلق به شما نیست.", bf_main_menu())
        if step == "setcommands" and t.strip().lower() in ("clear", "/clearcommands", "/deletecommands", "پاک کردن"):
            bot.commands = []
            db.commit()
            return await bf_say(db, bf, chat, "فهرست دستورات ربات پاک شد.", bf_bot_menu(bot.id))
        if step == "setname":
            bu = db.get(User, bot.user_id)
            bu.display_name = t[:64] or bu.username
            db.commit()
            return await bf_say(db, bf, chat, "نام ربات تغییر کرد.", bf_bot_menu(bot.id))
        if step == "setdesc":
            bot.description = t[:500]
            db.commit()
            return await bf_say(db, bf, chat, "توضیحات ربات ذخیره شد.", bf_bot_menu(bot.id))
        commands = []
        for line in t.splitlines()[:30]:
            if not line.strip():
                continue
            name, sep, desc = line.strip().partition("-")
            name = name.strip().lstrip("/").lower()
            desc = desc.strip()
            if not re.fullmatch(r"[a-z0-9_]{1,32}", name) or not desc or len(desc) > 256:
                return await bf_say(db, bf, chat, "قالب نامعتبر است. نمونه: start - شروع\nنام دستور فقط حروف انگلیسی، عدد و _ باشد.", bf_bot_menu(bot.id))
            commands.append({"command": name, "description": desc})
        bot.commands = commands
        db.commit()
        return await bf_say(db, bf, chat, f"فهرست {len(commands)} دستور ذخیره شد.", bf_bot_menu(bot.id))
    BF_STATE.pop(user.id, None)
    await bf_say(db, bf, chat, "عملیات نامعتبر بود؛ دوباره تلاش کنید.", bf_main_menu())

async def bf_callback(db, user, chat, data: str):
    bf = db.query(User).filter_by(username=BOTFATHER_USERNAME).first()
    parts = data.split(":")
    action = parts[1] if len(parts) > 1 else ""
    bot_id = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
    if data == "bf:new":
        BF_STATE[user.id] = {"step": "name"}
        return await bf_say(db, bf, chat, "نام نمایشی ربات را بفرستید (مثلاً «ربات یادآور»).")
    if data == "bf:list":
        return await bf_list_bots(db, bf, chat, user)
    if data == "bf:help":
        return await bf_say(db, bf, chat, BF_HELP, bf_main_menu())
    if bot_id is None:
        return await bf_say(db, bf, chat, "دکمه نامعتبر است.", bf_main_menu())
    bot = bf_owned_bot(db, user, bot_id)
    if not bot:
        return await bf_say(db, bf, chat, "این ربات پیدا نشد یا متعلق به شما نیست.", bf_main_menu())
    bu = db.get(User, bot.user_id)
    if action == "bot":
        return await bf_say(db, bf, chat, f"مدیریت @{bu.username}", bf_bot_menu(bot.id))
    if action == "token":
        return await bf_say(db, bf, chat, "برای امنیت، توکن فقط هنگام ساخت نمایش داده می‌شود. اگر توکن را گم کرده‌اید، «♻ توکن جدید» را بزنید.", bf_bot_menu(bot.id))
    if action == "revoke":
        secret = secrets.token_urlsafe(30)
        bot.token_hash = hashlib.sha256(secret.encode()).hexdigest()
        db.commit()
        return await bf_say(db, bf, chat, f"توکن جدید:\n`{bu.id}:{secret}`\n\nتوکن قبلی دیگر کار نمی‌کند.", bf_bot_menu(bot.id))
    if action in ("setname", "setdesc", "setcommands"):
        BF_STATE[user.id] = {"step": action, "bot_id": bot.id}
        prompt = {"setname": "نام جدید ربات را بفرستید.", "setdesc": "توضیحات جدید ربات را بفرستید.",
                  "setcommands": "دستورات را هر خط با قالب command - توضیح بفرستید. برای پاک کردن فهرست، clear بفرستید."}[action]
        return await bf_say(db, bf, chat, prompt)
    if action == "del":
        return await bf_say(db, bf, chat, f"ربات @{bu.username} حذف شود؟ این کار برگشت‌پذیر نیست.",
                            kb([("✅ بله، حذف شود", f"bf:delok:{bot.id}")], [("⬅ انصراف", f"bf:bot:{bot.id}")]))
    if action == "delok":
        db.query(BotUpdate).filter_by(bot_id=bot.id).delete()
        db.delete(bot)
        bu.banned = True
        db.commit()
        return await bf_say(db, bf, chat, "ربات حذف شد.", bf_main_menu())
    await bf_say(db, bf, chat, "دکمه نامعتبر است.", bf_main_menu())

async def maybe_botfather(db, chat, user, text: str):
    if chat.kind != "direct":
        return
    bf = db.query(User).filter_by(username=BOTFATHER_USERNAME).first()
    if not bf or user.id == bf.id:
        return
    if not db.query(ChatMember).filter_by(chat_id=chat.id, user_id=bf.id).first():
        return
    await bf_handle_text(db, user, chat, text)

def _bot_from_token(db, token: str):
    try:
        bot_user_id, secret = token.split(":", 1)
        bot_user_id = int(bot_user_id)
    except ValueError:
        return None
    bot = db.query(Bot).filter_by(user_id=bot_user_id).first()
    if not bot or not hmac.compare_digest(bot.token_hash, hashlib.sha256(secret.encode()).hexdigest()):
        return None
    bot_user = db.get(User, bot.user_id)
    if not bot_user or bot_user.banned:
        return None
    return bot, bot_user

def _bot_is_internal(db, bot) -> bool:
    owner = db.get(User, bot.owner_id)
    return bool(owner and owner.username.casefold() == "radvin")

def _resolve_public_webhook(url: str):
    parsed = urllib.parse.urlparse(str(url).strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("وب‌هوک فقط با نشانی HTTPS عمومی و بدون اطلاعات ورود مجاز است.")
    try:
        port = parsed.port or 443
    except ValueError:
        raise ValueError("پورت وب‌هوک نامعتبر است.")
    if port not in (443, 8443):
        raise ValueError("پورت وب‌هوک باید ۴۴۳ یا ۸۴۴۳ باشد.")
    host = parsed.hostname.rstrip(".").lower()
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal", ".lan")):
        raise ValueError("نشانی محلی برای وب‌هوک مجاز نیست.")
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
        except Exception:
            raise ValueError("دامنهٔ وب‌هوک قابل شناسایی نیست.")
    if not addresses or any(not item.is_global for item in addresses):
        raise ValueError("وب‌هوک باید به IP عمومی اشاره کند.")
    return parsed, str(addresses[0]), port

class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str):
        super().__init__(host, port, timeout=4)
        self.pinned_ip = pinned_ip
    def connect(self):
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, pinned_ip: str):
        super().__init__(host, port, timeout=6, context=ssl.create_default_context())
        self.pinned_ip = pinned_ip
    def connect(self):
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)

def _post_bot_webhook(url: str, secret: str, payload: dict) -> tuple[bool, str]:
    connection = None
    try:
        parsed, ip, port = _resolve_public_webhook(url)
        connection = _PinnedHTTPSConnection(parsed.hostname, port, ip)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "WORMAKH-BotAPI/2.6",
                   "Content-Length": str(len(body))}
        if secret:
            headers["X-Telegram-Bot-Api-Secret-Token"] = secret
        connection.request("POST", path, body=body, headers=headers)
        response = connection.getresponse()
        response.read(4096)
        if 200 <= response.status < 300:
            return True, ""
        return False, f"HTTP {response.status} {response.reason}"[:500]
    except Exception as exc:
        return False, (str(exc) or exc.__class__.__name__)[:500]
    finally:
        if connection:
            try: connection.close()
            except Exception: pass

async def deliver_pending_webhook_batch(limit: int = 5) -> int:
    db = SessionLocal()
    claimed = []
    try:
        now = datetime.now(timezone.utc)
        due = (db.query(BotUpdate, Bot)
               .join(Bot, Bot.id == BotUpdate.bot_id)
               .filter(Bot.webhook_url != "",
                       or_(BotUpdate.next_attempt_at.is_(None), BotUpdate.next_attempt_at <= now),
                       or_(BotUpdate.lease_until.is_(None), BotUpdate.lease_until <= now))
               .order_by(BotUpdate.id.asc()).with_for_update(skip_locked=True).limit(limit).all())
        for update, bot in due:
            if _bot_is_internal(db, bot):
                bot.webhook_url = ""
                bot.webhook_secret = ""
                continue
            update.lease_owner = INSTANCE_ID
            update.lease_until = now + timedelta(seconds=90)
            claimed.append((update.id, bot.webhook_url, bot.webhook_secret or "",
                            {**(update.payload or {}), "update_id": update.id}))
        db.commit()
    finally:
        db.close()
    if not claimed:
        return 0
    outcomes = await asyncio.gather(
        *(asyncio.to_thread(_post_bot_webhook, url, secret, payload)
          for _update_id, url, secret, payload in claimed),
        return_exceptions=True,
    )
    result_db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        for (update_id, _url, _secret, _payload), outcome in zip(claimed, outcomes):
            update = result_db.get(BotUpdate, update_id)
            if not update or update.lease_owner != INSTANCE_ID:
                continue
            if isinstance(outcome, tuple) and outcome[0]:
                result_db.delete(update)
            else:
                update.attempts = int(update.attempts or 0) + 1
                error = outcome[1] if isinstance(outcome, tuple) else str(outcome)
                update.last_error = str(error)[:500]
                delay = min(3600, 5 * (2 ** min(update.attempts - 1, 10)))
                update.next_attempt_at = now + timedelta(seconds=delay)
                update.lease_owner = ""
                update.lease_until = None
        result_db.commit()
    finally:
        result_db.close()
    return len(claimed)

async def _bot_webhook_delivery_loop():
    while True:
        try:
            delivered = await deliver_pending_webhook_batch()
            await asyncio.sleep(0.25 if delivered else 1.0)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print("Bot webhook worker error:", exc)
            await asyncio.sleep(2)

def _api_ok(result):
    return JSONResponse({"ok": True, "result": result})

def _api_err(code: int, description: str):
    return JSONResponse({"ok": False, "error_code": code, "description": description}, status_code=code)

class _PreviewParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.title = ""; self.description = ""; self._title = False
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "title": self._title = True
        if tag.lower() == "meta":
            name = (attrs.get("property") or attrs.get("name") or "").lower()
            content = attrs.get("content", "").strip()
            if name in ("og:title", "twitter:title") and content and not self.title: self.title = content
            if name in ("og:description", "description", "twitter:description") and content and not self.description: self.description = content
    def handle_endtag(self, tag):
        if tag.lower() == "title": self._title = False
    def handle_data(self, data):
        if self._title and data.strip() and not self.title: self.title = data.strip()

_LINK_PREVIEW_CACHE = {}
def _public_http_url(raw: str):
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("آدرس نامعتبر است.")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise ValueError("پورت لینک نامعتبر است.")
    allowed_ports = (443, 8443) if parsed.scheme == "https" else (80, 8080)
    if port not in allowed_ports:
        raise ValueError("پورت این لینک پشتیبانی نمی‌شود.")
    host = parsed.hostname.rstrip(".").lower()
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal", ".lan")):
        raise ValueError("دسترسی به آدرس محلی مجاز نیست.")
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
        except Exception:
            raise ValueError("دامنه قابل شناسایی نیست.")
    if not addresses or any(not addr.is_global for addr in addresses):
        raise ValueError("دسترسی به شبکه داخلی مجاز نیست.")
    return parsed, str(addresses[0]), port

@app.get("/api/link-preview")
def link_preview(url: str, user: User = Depends(get_current_user)):
    raw = url.strip()[:2048]
    cached = _LINK_PREVIEW_CACHE.get(raw)
    if cached and time.time() - cached[0] < 3600:
        return cached[1]
    connection = None
    try:
        parsed, pinned_ip, port = _public_http_url(raw)
        # Connect to the resolved public IP directly; do not follow redirects or re-resolve DNS.
        connection_type = _PinnedHTTPSConnection if parsed.scheme == "https" else _PinnedHTTPConnection
        connection = connection_type(parsed.hostname, port, pinned_ip)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection.request("GET", path, headers={"User-Agent": "WORMAKH-LinkPreview/1.0", "Accept": "text/html"})
        response = connection.getresponse()
        if response.status < 200 or response.status >= 300:
            raise ValueError("این لینک صفحهٔ وب قابل دریافت نیست.")
        content_type = response.getheader("Content-Type", "").lower()
        if "text/html" not in content_type:
            raise ValueError("این لینک صفحهٔ وب نیست.")
        data = response.read(512 * 1024)
        parser = _PreviewParser(); parser.feed(data.decode("utf-8", errors="replace"))
        title = (parser.title or parsed.hostname or "لینک")[:180]
        description = (parser.description or "")[:320]
        result = {"url": raw, "title": title, "description": description, "host": parsed.hostname}
        _LINK_PREVIEW_CACHE[raw] = (time.time(), result)
        if len(_LINK_PREVIEW_CACHE) > 500:
            _LINK_PREVIEW_CACHE.pop(next(iter(_LINK_PREVIEW_CACHE)))
        return result
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)[:180] or "پیش‌نمایش این لینک در دسترس نیست.")
    finally:
        if connection:
            try: connection.close()
            except Exception: pass

@app.get("/api/bots/{username}/commands")
def public_bot_commands(username: str, db: Session = Depends(get_db)):
    bot_user = db.query(User).filter(User.username.ilike(username), User.is_bot == True).first()  # noqa: E712
    if not bot_user:
        raise HTTPException(status_code=404, detail="بات پیدا نشد.")
    bot = db.query(Bot).filter_by(user_id=bot_user.id).first()
    if not bot:
        raise HTTPException(status_code=404, detail="بات پیدا نشد.")
    return {"id": bot_user.id, "username": bot_user.username, "display_name": bot_user.display_name,
            "description": bot.description or "", "commands": bot.commands or []}

@app.api_route("/bot{token}/{method}", methods=["GET", "POST"])
async def bot_api(token: str, method: str, request: Request):
    params = dict(request.query_params)
    if request.method == "POST":
        try:
            if "application/json" in request.headers.get("content-type", ""):
                body = await request.json()
                if isinstance(body, dict):
                    params.update(body)
            else:
                form = await request.form()
                params.update({k: v for k, v in form.items() if isinstance(v, str)})
        except Exception:
            pass
    db = SessionLocal()
    try:
        auth = _bot_from_token(db, token)
        if not auth:
            return _api_err(401, "Unauthorized")
        bot, bot_user = auth
        return await _bot_method(db, bot, bot_user, method, params)
    finally:
        db.close()

def _parse_markup(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    return value if isinstance(value, dict) else None

async def _bot_method(db, bot, bot_user, method: str, p: dict):
    def num(key, default=0):
        try:
            return int(p.get(key)) if p.get(key) not in (None, "") else default
        except (TypeError, ValueError):
            return default
    if method == "getMe":
        return _api_ok({"id": bot_user.id, "is_bot": True, "first_name": bot_user.display_name,
                        "username": bot_user.username, "can_join_groups": True})
    if method == "getWebhookInfo":
        internal = _bot_is_internal(db, bot)
        latest_error = (db.query(BotUpdate).filter(BotUpdate.bot_id == bot.id, BotUpdate.attempts > 0)
                        .order_by(BotUpdate.id.desc()).first())
        return _api_ok({"url": "" if internal else (bot.webhook_url or ""),
                        "has_custom_certificate": False,
                        "pending_update_count": db.query(BotUpdate).filter_by(bot_id=bot.id).count(),
                        "last_error_message": (latest_error.last_error if latest_error else ""),
                        "description": "This Radvin-owned bot runs internally; use getUpdates." if internal else "Webhook delivery retries failed destinations."})
    if method == "setWebhook":
        if _bot_is_internal(db, bot):
            return _api_err(400, "Bad Request: Radvin-owned bots run inside WORMAKH; use getUpdates polling instead of a webhook.")
        url = str(p.get("url", "")).strip()
        if len(url) > 500:
            return _api_err(400, "Bad Request: webhook URL must be at most 500 characters.")
        if not url:
            return _api_err(400, "Bad Request: webhook URL is required; use deleteWebhook to remove it.")
        try:
            _resolve_public_webhook(url)
        except ValueError as exc:
            return _api_err(400, f"Bad Request: {exc}")
        secret_token = str(p.get("secret_token", ""))
        if secret_token and not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", secret_token):
            return _api_err(400, "Bad Request: secret_token must contain 1-256 letters, numbers, _ or -.")
        bot.webhook_url = url[:500]
        bot.webhook_secret = secret_token
        if str(p.get("drop_pending_updates", "false")).lower() in ("1", "true", "yes"):
            db.query(BotUpdate).filter_by(bot_id=bot.id).delete(synchronize_session=False)
        db.commit()
        return _api_ok(True)
    if method == "deleteWebhook":
        bot.webhook_url = ""
        bot.webhook_secret = ""
        if str(p.get("drop_pending_updates", "false")).lower() in ("1", "true", "yes"):
            db.query(BotUpdate).filter_by(bot_id=bot.id).delete(synchronize_session=False)
        db.commit()
        return _api_ok(True)
    if method == "getUpdates":
        if bot.webhook_url and not _bot_is_internal(db, bot):
            return _api_err(409, "Conflict: getUpdates is unavailable while a webhook is configured; call deleteWebhook first.")
        offset = num("offset", 0)
        limit = max(1, min(num("limit", 100), 100))
        timeout = max(0, min(num("timeout", 0), 50))
        if offset:
            db.query(BotUpdate).filter(BotUpdate.bot_id == bot.id, BotUpdate.id < offset).delete()
            db.commit()
        deadline = time.time() + timeout
        while True:
            db.commit()  # start a fresh read snapshot each round
            rows = (db.query(BotUpdate).filter(BotUpdate.bot_id == bot.id)
                    .order_by(BotUpdate.id.asc()).limit(limit).all())
            if rows or time.time() >= deadline:
                break
            await asyncio.sleep(1)
        return _api_ok([{"update_id": r.id, **r.payload} for r in rows])
    if method == "setMyCommands":
        commands = p.get("commands", [])
        if isinstance(commands, str):
            try: commands = json.loads(commands)
            except ValueError: commands = []
        if not isinstance(commands, list) or len(commands) > 30:
            return _api_err(400, "Bad Request: commands must be an array with at most 30 items")
        clean = []
        for item in commands:
            if not isinstance(item, dict):
                return _api_err(400, "Bad Request: invalid command")
            name, desc = str(item.get("command", "")).lower(), str(item.get("description", ""))
            if not re.fullmatch(r"[a-z0-9_]{1,32}", name) or not desc or len(desc) > 256:
                return _api_err(400, "Bad Request: command must have a valid name and description")
            clean.append({"command": name, "description": desc})
        bot.commands = clean
        db.commit()
        return _api_ok(True)
    if method == "getMyCommands":
        return _api_ok(bot.commands or [])
    if method == "deleteMyCommands":
        bot.commands = []
        db.commit()
        return _api_ok(True)
    if method == "getChat":
        chat = db.get(Chat, num("chat_id"))
        if not chat or not db.query(ChatMember).filter_by(chat_id=chat.id, user_id=bot_user.id).first():
            return _api_err(400, "Bad Request: chat not found or bot is not a member")
        return _api_ok({**telegram_chat(chat), "member_count": db.query(ChatMember).filter_by(chat_id=chat.id).count()})
    if method == "getChatMember":
        chat_id, user_id = num("chat_id"), num("user_id")
        if not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=bot_user.id).first():
            return _api_err(403, "Forbidden: bot is not a member of the chat")
        member = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user_id).first()
        target = db.get(User, user_id)
        if not member or not target:
            return _api_err(400, "Bad Request: member not found")
        return _api_ok({"user": telegram_user(target), "status": "member"})
    if method == "getChatMembersCount":
        chat_id = num("chat_id")
        if not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=bot_user.id).first():
            return _api_err(403, "Forbidden: bot is not a member of the chat")
        return _api_ok(db.query(ChatMember).filter_by(chat_id=chat_id).count())
    if method == "leaveChat":
        chat_id = num("chat_id")
        if chat_id == db.query(Chat).filter_by(slug="public-general").with_entities(Chat.id).scalar():
            return _api_err(400, "Bad Request: bots cannot leave the public room")
        db.query(ChatMember).filter_by(chat_id=chat_id, user_id=bot_user.id).delete()
        db.commit()
        return _api_ok(True)
    if method == "sendChatAction":
        chat_id = num("chat_id")
        if db.query(ChatMember).filter_by(chat_id=chat_id, user_id=bot_user.id).first():
            await broadcast_chat(chat_id, {"type": "typing", "chat_id": chat_id,
                                           "user": {"id": bot_user.id, "display_name": bot_user.display_name}})
        return _api_ok(True)
    if method == "sendMessage":
        chat_id = num("chat_id")
        text = str(p.get("text", "")).strip()
        if not chat_id or not text:
            return _api_err(400, "Bad Request: chat_id and text are required")
        if len(text) > 4000:
            return _api_err(400, "Bad Request: message is too long")
        chat = db.get(Chat, chat_id)
        if not chat or not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=bot_user.id).first():
            return _api_err(403, "Forbidden: bot is not a member of the chat")
        if chat.e2ee_enabled:
            return _api_err(400, "Bad Request: bots cannot send to end-to-end encrypted chats")
        reply_to = num("reply_to_message_id") or None
        if reply_to and not db.query(Message).filter_by(id=reply_to, chat_id=chat_id).first():
            reply_to = None
        msg = Message(chat_id=chat_id, user_id=bot_user.id, body=text, reply_to_id=reply_to,
                      reply_markup=_parse_markup(p.get("reply_markup")))
        db.add(msg)
        db.commit()
        db.refresh(msg)
        await after_new_message(db, chat, bot_user, msg, None)
        return _api_ok(telegram_message(msg, bot_user, chat))
    if method == "editMessageText":
        msg = db.get(Message, num("message_id"))
        if not msg or msg.deleted or msg.user_id != bot_user.id:
            return _api_err(400, "Bad Request: message can't be edited")
        text = str(p.get("text", "")).strip()
        if text:
            msg.body = text[:4000]
        if "reply_markup" in p:
            msg.reply_markup = _parse_markup(p.get("reply_markup"))
        msg.edited_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(msg)
        await broadcast_chat(msg.chat_id, {"type": "message_edited", "message": message_payloads(db, [msg], msg.chat_id)[0]})
        return _api_ok(telegram_message(msg, bot_user, db.get(Chat, msg.chat_id)))
    if method == "deleteMessage":
        msg = db.get(Message, num("message_id"))
        if not msg or msg.deleted or msg.user_id != bot_user.id:
            return _api_err(400, "Bad Request: message can't be deleted")
        msg.deleted = True
        msg.body = ""
        msg.reply_markup = None
        db.commit()
        db.refresh(msg)
        await broadcast_chat(msg.chat_id, {"type": "message_deleted", "message": message_payloads(db, [msg], msg.chat_id)[0]})
        return _api_ok(True)
    if method == "answerCallbackQuery":
        cq = str(p.get("callback_query_id", ""))
        owner = CALLBACK_OWNERS.get(cq)
        if owner and owner[1] == bot_user.id:
            CALLBACK_OWNERS.pop(cq, None)
            await send_user_event(owner[0], {"type": "callback_answer", "text": str(p.get("text", ""))[:200],
                                             "show_alert": bool(p.get("show_alert"))})
        return _api_ok(True)
    return _api_err(404, "Not Found: method not found")

class CallbackIn(BaseModel):
    data: str = Field(min_length=1, max_length=64)

@app.post("/api/messages/{message_id}/callback")
async def message_callback(message_id: int, data: CallbackIn, user: User = Depends(get_current_user),
                           db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted or not msg.reply_markup:
        raise HTTPException(status_code=404, detail="این پیام دکمه ندارد.")
    chat = db.get(Chat, msg.chat_id)
    if not chat or not db.query(ChatMember).filter_by(chat_id=chat.id, user_id=user.id).first():
        raise HTTPException(status_code=403, detail="دسترسی ندارید.")
    sender = db.get(User, msg.user_id)
    if sender and sender.username == BOTFATHER_USERNAME:
        await bf_callback(db, user, chat, data.data)
        return {"ok": True}
    bot = db.query(Bot).filter_by(user_id=msg.user_id).first()
    if not bot:
        raise HTTPException(status_code=404, detail="ربات این پیام پیدا نشد.")
    cq_id = uuid.uuid4().hex
    CALLBACK_OWNERS[cq_id] = (user.id, bot.user_id)
    enqueue_bot_update(db, bot, {"callback_query": {
        "id": cq_id, "from": telegram_user(user), "message": telegram_message(msg, sender, chat),
        "chat_instance": str(chat.id), "data": data.data}})
    return {"ok": True}

@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")

@app.get("/{asset_path:path}")
def frontend_assets(asset_path: str):
    candidate = (FRONTEND_DIR / asset_path).resolve()
    if candidate.is_file() and FRONTEND_DIR.resolve() in candidate.parents:
        return FileResponse(candidate)
    raise HTTPException(status_code=404, detail="Not found")
