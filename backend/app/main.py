from __future__ import annotations

import asyncio
import json
import os
import uuid
import hashlib
import secrets
import hmac
import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import jwt
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import (
    create_engine, Column, Integer, String, Boolean, DateTime, Text, ForeignKey,
    UniqueConstraint, JSON, or_, func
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
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Chat(Base):
    __tablename__ = "chats"
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, default="")
    kind = Column(String(20), nullable=False, default="group")  # group, channel, direct
    slug = Column(String(140), unique=True, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class ChatMember(Base):
    __tablename__ = "chat_members"
    id = Column(Integer, primary_key=True)
    chat_id = Column(Integer, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    joined_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_read_id = Column(Integer, default=0, nullable=False)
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

def create_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user.id), "iat": now, "exp": now + timedelta(hours=TOKEN_HOURS)}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def get_user_from_token(token: str, db: Session) -> User:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="نشست معتبر نیست؛ دوباره وارد شوید.")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=401, detail="کاربر پیدا نشد.")
    return user

from fastapi import Header
def get_current_user(authorization: Optional[str] = Header(default=None), db: Session = Depends(get_db)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="ابتدا وارد حساب شوید.")
    return get_user_from_token(authorization.split(" ", 1)[1], db)

def is_admin(user: User) -> bool:
    return user.role in ("founder", "owner")

def require_admin(user: User):
    if not is_admin(user):
        raise HTTPException(status_code=403, detail="این دسترسی فقط برای Radvin و مالک برنامه است.")
    return user

def user_payload(user: User) -> dict:
    return {
        "id": user.id, "username": user.username, "display_name": user.display_name,
        "bio": user.bio or "", "tag": user.tag or "", "role": user.role,
        "verified": bool(user.verified), "avatar_url": user.avatar_url or "",
        "settings": user.settings or {}, "is_admin": is_admin(user),
        "warning_count": int(user.warning_count or 0), "muted_until": user.muted_until.isoformat() if user.muted_until else None,
        "banned": bool(user.banned),
        "online": bool(presence_sockets.get(user.id)),
        "last_seen": user.last_seen.isoformat() if user.last_seen else None,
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
        "members": count, "last_message": last.body[:90] if last else "",
        "last_message_at": last.created_at.isoformat() if last and last.created_at else None,
    }

def message_payload(m, sender, reply=None, read_count=0) -> dict:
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
        "reply_preview": reply_preview,
        "forwarded_from": m.forwarded_from or "",
        "created_at": m.created_at.isoformat() if m.created_at else None,
        "read_count": int(read_count),
        "sender": user_payload(sender) if sender else None,
    }

def message_payloads(db: Session, msgs: list, chat_id: int) -> list:
    if not msgs:
        return []
    users_map = {u.id: u for u in db.query(User).filter(User.id.in_({m.user_id for m in msgs})).all()}
    reply_ids = {m.reply_to_id for m in msgs if m.reply_to_id}
    replies = {r.id: r for r in db.query(Message).filter(Message.id.in_(reply_ids)).all()} if reply_ids else {}
    reads = [(r.user_id, r.last_read_id or 0) for r in db.query(ChatMember).filter_by(chat_id=chat_id).all()]
    out = []
    for m in msgs:
        seen_by = sum(1 for uid, last in reads if uid != m.user_id and last >= m.id)
        out.append(message_payload(m, users_map.get(m.user_id), replies.get(m.reply_to_id), seen_by))
    return out

def chats_payload(chats: list, user_id: int, db: Session) -> list:
    if not chats:
        return []
    ids = [c.id for c in chats]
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
    result = []
    for c in chats:
        last = last_msgs.get(last_ids.get(c.id))
        if last is None:
            last_text, last_at = "", None
        else:
            last_text = "این پیام حذف شد" if last.deleted else last.body[:90]
            last_at = last.created_at.isoformat() if last.created_at else None
        result.append({
            "id": c.id, "name": dm_names.get(c.id, c.name) if c.kind == "direct" else c.name,
            "original_name": c.name, "description": c.description or "", "kind": c.kind,
            "members": counts.get(c.id, 0), "last_message": last_text, "last_message_at": last_at,
        })
    return result

def add_member(db: Session, chat_id: int, user_id: int):
    exists = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user_id).first()
    if not exists:
        db.add(ChatMember(chat_id=chat_id, user_id=user_id))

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

app = FastAPI(title="WORMAKH RASAN API", version="2.1.0")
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
    return {"ok": True, "service": "WORMAKH RASAN", "version": "2.3.0"}

@app.post("/api/auth/login")
def login(data: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username.ilike(data.username.strip())).first()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="نام کاربری یا رمز عبور اشتباه است.")
    if user.banned:
        raise HTTPException(status_code=403, detail="این حساب با حکم دادگاه مسدود شده است.")
    return {"access_token": create_token(user), "token_type": "bearer", "user": user_payload(user)}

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
    return {"access_token": create_token(user), "token_type": "bearer", "user": user_payload(user)}

@app.get("/api/me")
def me(user: User = Depends(get_current_user)):
    return user_payload(user)

@app.patch("/api/profile")
def update_profile(data: ProfileIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if data.display_name is not None:
        user.display_name = data.display_name.strip() or user.username
    if data.bio is not None:
        user.bio = data.bio.strip()
    if data.settings is not None:
        allowed = {"theme", "notifications", "privacy", "enter_to_send"}
        old = user.settings or {}
        old.update({k: v for k, v in data.settings.items() if k in allowed})
        user.settings = old
    db.commit()
    db.refresh(user)
    return user_payload(user)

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
    return user_payload(user)

@app.post("/api/auth/change-password")
def change_password(data: PasswordIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(data.old_password, user.password_hash):
        raise HTTPException(status_code=400, detail="رمز فعلی درست نیست.")
    user.password_hash = hash_password(data.new_password)
    db.commit()
    return {"ok": True}

@app.get("/api/users")
def list_users(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.id.asc()).all()
    return [user_payload(u) for u in users]

@app.get("/api/chats")
def list_chats(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    memberships = db.query(ChatMember).filter_by(user_id=user.id).all()
    ids = [m.chat_id for m in memberships]
    chats = db.query(Chat).filter(Chat.id.in_(ids)).order_by(Chat.id.asc()).all() if ids else []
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
    add_member(db, chat.id, user.id)
    db.commit()
    return {"ok": True}

@app.get("/api/chats/{chat_id}/messages")
def get_messages(chat_id: int, before_id: Optional[int] = None, limit: int = 60,
                 user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = db.get(Chat, chat_id)
    if not chat or not db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first():
        raise HTTPException(status_code=404, detail="به این گفت‌وگو دسترسی ندارید.")
    q = db.query(Message).filter(Message.chat_id == chat_id)
    if before_id:
        q = q.filter(Message.id < before_id)
    msgs = q.order_by(Message.id.desc()).limit(max(1, min(limit, 100))).all()
    return message_payloads(db, list(reversed(msgs)), chat_id)

class MessageEditIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)

class PushKeysIn(BaseModel):
    endpoint: str = Field(min_length=10, max_length=500)
    keys: dict

class PushEndpointIn(BaseModel):
    endpoint: str = Field(min_length=10, max_length=500)

@app.patch("/api/messages/{message_id}")
async def edit_message(message_id: int, data: MessageEditIn, user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted:
        raise HTTPException(status_code=404, detail="پیام پیدا نشد.")
    if msg.user_id != user.id:
        raise HTTPException(status_code=403, detail="فقط نویسنده پیام می‌تواند آن را ویرایش کند.")
    new_body = data.body.strip()
    if not new_body:
        raise HTTPException(status_code=400, detail="متن پیام خالی است.")
    msg.body = new_body
    msg.edited_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(msg)
    payload = message_payload(msg, user, db.get(Message, msg.reply_to_id) if msg.reply_to_id else None)
    await broadcast_chat(msg.chat_id, {"type": "message_edited", "message": payload})
    return payload

@app.delete("/api/messages/{message_id}")
async def delete_message(message_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    msg = db.get(Message, message_id)
    if not msg or msg.deleted:
        raise HTTPException(status_code=404, detail="پیام پیدا نشد.")
    if msg.user_id != user.id and not is_admin(user):
        raise HTTPException(status_code=403, detail="فقط نویسنده یا مدیر می‌تواند پیام را حذف کند.")
    msg.deleted = True
    msg.body = ""
    db.commit()
    db.refresh(msg)
    sender = db.get(User, msg.user_id)
    payload = message_payload(msg, sender, None)
    await broadcast_chat(msg.chat_id, {"type": "message_deleted", "message": payload})
    return payload

@app.get("/api/presence")
def presence_list(user: User = Depends(get_current_user)):
    return {"online": [uid for uid, socks in presence_sockets.items() if socks]}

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
    return [user_payload(u) for u in db.query(User).order_by(User.id.asc()).all()]

@app.patch("/api/admin/users/{user_id}/verify")
def set_verified(user_id: int, data: VerifyIn, actor: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(actor)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    target.verified = data.verified
    db.commit()
    return user_payload(target)

@app.patch("/api/admin/users/{user_id}/tag")
def set_tag(user_id: int, data: TagIn, actor: User = Depends(get_current_user), db: Session = Depends(get_db)):
    require_admin(actor)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="کاربر پیدا نشد.")
    target.tag = data.tag.strip()
    db.commit()
    return user_payload(target)

# In-memory realtime fan-out: suitable for one backend process. Redis pub/sub is needed for multi-worker scale.
chat_sockets: dict[int, set[WebSocket]] = {}
voice_sockets: dict[int, dict[WebSocket, dict]] = {}
presence_sockets: dict[int, set[WebSocket]] = {}
pending_calls: dict[str, dict] = {}
call_media_sockets: dict[str, dict[int, WebSocket]] = {}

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

async def send_user_event(user_id: int, payload: dict):
    dead = []
    for ws in list(presence_sockets.get(user_id, set())):
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        presence_sockets.get(user_id, set()).discard(ws)

async def broadcast_chat(chat_id: int, payload: dict):
    dead = []
    for ws in list(chat_sockets.get(chat_id, set())):
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        chat_sockets.get(chat_id, set()).discard(ws)

@app.websocket("/ws/chat/{chat_id}")
async def chat_ws(websocket: WebSocket, chat_id: int, token: str):
    db = SessionLocal()
    try:
        try:
            user = get_user_from_token(token, db)
            chat = db.get(Chat, chat_id)
            member = db.query(ChatMember).filter_by(chat_id=chat_id, user_id=user.id).first()
            if not chat or not member or user.banned:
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
            db.refresh(user)
            if user.banned:
                await websocket.send_json({"type":"error","message":"این حساب با حکم دادگاه مسدود شده است."})
                await websocket.close(code=1008)
                break
            if data.get("type") == "read":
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
                muted_until = user.muted_until
                if muted_until.tzinfo is None:
                    muted_until = muted_until.replace(tzinfo=timezone.utc)
                if muted_until > now:
                    await websocket.send_json({"type":"error","message":f"حساب شما تا {muted_until.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M')} از ارسال پیام در همه گروه‌ها محروم است."})
                    continue
                user.muted_until = None
                db.commit()
            if chat.kind == "court":
                case = db.query(CourtCase).filter_by(chat_id=chat_id).first()
                if case and case.state == "closed":
                    await websocket.send_json({"type":"error","message":"این پرونده مختومه شده است."})
                    continue
                if case and case.current_speaker_id != user.id and user.id != case.judge_id:
                    await websocket.send_json({"type":"error","message":"در حال حاضر نوبت صحبت شما نیست؛ فقط قاضی می‌تواند نوبت بدهد."})
                    continue
                if case and case.speaking_mode == "voice":
                    await websocket.send_json({"type":"error","message":"حالت این نوبت صدای زنده است؛ برای صحبت از دکمه تماس اتاق دادگاه استفاده کنید."})
                    continue
            if chat.kind == "channel" and not is_admin(user):
                await websocket.send_json({"type": "error", "message": "ارسال پیام در کانال فقط برای مدیران مجاز است."})
                continue
            if len(body) > 4000:
                await websocket.send_json({"type": "error", "message": "پیام بیش از حد طولانی است."})
                continue
            # Rate/duplicate spam detection: 5 messages in 8 seconds or 3 identical messages in 60 seconds.
            recent = db.query(Message).filter(Message.user_id == user.id,
                Message.created_at >= now - timedelta(seconds=8)).count()
            duplicate = db.query(Message).filter(Message.user_id == user.id,
                Message.body == body, Message.created_at >= now - timedelta(seconds=60)).count()
            if recent >= 5 or duplicate >= 2:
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
                moderation_payload={"type":"moderation","action":action,"message":notice,
                    "muted_until":user.muted_until.isoformat() if user.muted_until else None}
                await websocket.send_json(moderation_payload)
                await send_user_event(user.id, moderation_payload)
                continue
            reply_to_id = data.get("reply_to_id")
            reply_to_id = int(reply_to_id) if str(reply_to_id or "").isdigit() else None
            if reply_to_id and not db.query(Message).filter_by(id=reply_to_id, chat_id=chat_id).first():
                reply_to_id = None
            forwarded_from = str(data.get("forwarded_from", ""))[:160]
            msg = Message(chat_id=chat_id, user_id=user.id, body=body,
                          reply_to_id=reply_to_id, forwarded_from=forwarded_from)
            db.add(msg)
            db.commit()
            db.refresh(msg)
            reply_obj = db.get(Message, msg.reply_to_id) if msg.reply_to_id else None
            member_total = db.query(ChatMember).filter_by(chat_id=chat_id).count()
            payload = {"type": "message", "message": message_payload(msg, user, reply_obj, 0)}
            await broadcast_chat(chat_id, payload)
            for member_row in db.query(ChatMember).filter_by(chat_id=chat_id).all():
                if member_row.user_id != user.id:
                    await send_user_event(member_row.user_id, {
                        "type":"new_message_notification", "chat_id":chat_id,
                        "chat_name":chat.name, "sender":user.display_name,
                        "body":body[:180]
                    })
                    asyncio.create_task(push_to_user(member_row.user_id, {
                        "title": chat.name, "body": f"پیام جدید از {user.display_name}",
                        "tag": f"chat-{chat_id}", "url": "/"}))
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
        presence_sockets.setdefault(user.id, set()).add(websocket)
        await websocket.send_json({"type": "presence_ready", "user_id": user.id})
        await websocket.send_json({"type": "presence_snapshot", "online": [uid for uid, socks in presence_sockets.items() if socks]})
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
                user.last_seen = datetime.now(timezone.utc)
                db.commit()
                await broadcast_presence(user.id, False, user.last_seen)
                # End pending/active calls if this user has no remaining signed-in tabs.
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
    for socks in list(presence_sockets.values()):
        for ws in list(socks):
            try:
                await ws.send_json(payload)
            except Exception:
                pass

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
    if presence_sockets.get(user_id):
        return  # app is open: the live websocket already notifies this user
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

@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")

@app.get("/{asset_path:path}")
def frontend_assets(asset_path: str):
    candidate = (FRONTEND_DIR / asset_path).resolve()
    if candidate.is_file() and FRONTEND_DIR.resolve() in candidate.parents:
        return FileResponse(candidate)
    raise HTTPException(status_code=404, detail="Not found")
