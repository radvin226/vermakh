# WORMAKH RASAN 2.2.0

## Added
- One-to-one audio/video call mode selection using WebRTC (camera permission is requested only for video calls).
- Automatic anti-spam checks for rapid and repeated messages.
- Persistent warning counter and global 48-hour mute after the second warning.
- Admin warning and unban controls plus moderation history API.
- Court rooms with judge, jury, assistant, lawyers and clients; judge-controlled speaking turns; text/live-audio turn mode; court verdict and case closure.
- Court speaking-turn enforcement for chat messages and live voice-room access.
- Message reply and forwarding controls.
- Expanded emoji picker.
- Browser notifications when enabled and permission is granted.
- Mobile chat navigation: full-screen conversation, back-to-chat-list behavior, and bottom navigation.
- Additive database migration for existing installations.

## Notes
- Video calling and live voice depend on browser camera/microphone permissions and a secure HTTPS origin.
- WebRTC deployments across restrictive networks may need a TURN server in addition to the included STUN server.
- Browser notifications require the user to enable notifications in settings and grant browser permission. This is not a background push service when the browser is fully closed.
- The court voice turn model disconnects non-speaking participants when the judge changes the active speaker. Voice mode requires participants to join the court voice room during their turn.
