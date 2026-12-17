# WORMAKH RASAN 2.3.0

## Added
- **Edit and delete messages.** Authors can edit their own messages (marked "ویرایش‌شده"). Authors and admins can delete; deleted messages show as "این پیام حذف شد" to everyone, live.
- **Online status and last seen.** Green dot on users, "آنلاین" / "آخرین بازدید …" in the user list and in private chat headers. Updates live over the presence socket.
- **Read receipts.** Own messages show ✓ (sent) and ✓✓ (seen by at least one other member). Reading is recorded per chat, so it works for groups too.
- **Background push notifications.** Web Push via VAPID keys (generated once into `.data/vapid_private.pem`, or set with `VAPID_PRIVATE_PEM`). Sent for new messages, incoming calls and group video invites when the user has no open app window. Requires HTTPS (or localhost) and the notification permission in Settings.
- **Group video calls.** 🎥 button in any group, court or private chat. Up to `MAX_GROUP_CALL` people (default 8) in a full-mesh WebRTC call with camera/mic toggles. Other members get an invite banner.

## Performance
- Chat list and message history are built with batched queries instead of several queries per row.
- Message history is rendered through a document fragment (one layout pass).
- SQLite runs in WAL mode; sessions no longer reload objects after each commit.
- Indexes on `messages.user_id` (anti-spam checks) and `messages.created_at`.
- Service worker serves the app shell from cache and refreshes it in the background.

## Upgrade notes
- Additive migration runs automatically (`users.last_seen`, `chat_members.last_read_id`, `messages.edited_at`, `messages.deleted`, new table `push_subscriptions`).
- Install new requirements: `pip install -r backend/requirements.txt` (adds `pywebpush`, `cryptography`).
- Push and camera/mic need HTTPS in production. Set `VAPID_SUBJECT` to a real contact address.
- Group calls over restrictive networks still need a TURN server.
