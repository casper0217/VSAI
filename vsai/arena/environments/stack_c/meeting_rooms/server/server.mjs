/**
 * VSAI v4.3 Stack C (React + TypeScript + Express + SQLite) 정상 업무 백엔드 서버.
 *
 * - 도메인 2(회의실 예약 및 승인 시스템: bp-v43-meeting-room-booking-v1)
 * - Stack A/B와 동일한 SQLite 스키마·비즈니스 규칙·HttpOnly 쿠키·X-Request-Id 감사 계약을
 *   Node.js Express + 내장 node:sqlite(DatabaseSync)로 독립 구현한다.
 * - 프론트엔드는 Stack A의 컴파일된 React+TS 정적 번들을 그대로 서빙한다.
 * - 127.0.0.1 로컬 격리 전용.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import express from "express";
import cookieParser from "cookie-parser";

const HOST = "127.0.0.1";
const PORT = Number(process.env.VSAI_PORT || 0);
const DB_PATH = process.env.VSAI_DB_PATH || "";
const META_PATH = process.env.VSAI_META_PATH || "";
const FRONTEND_DIST_DIR = process.env.VSAI_FRONTEND_DIST_DIR || "";
const SESSION_COOKIE_NAME = "vsai_stack_a_rooms_sid";
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

if (!PORT || !DB_PATH || !META_PATH) {
  console.error("Missing required env vars: VSAI_PORT, VSAI_DB_PATH, VSAI_META_PATH");
  process.exit(1);
}

function nowUtcIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function hashSyntheticPasscode(roleId, passcode) {
  return crypto
    .createHash("sha256")
    .update(`vsai-stack-a-syn:${roleId}:${passcode}`, "utf8")
    .digest("hex");
}

function readRuntimeMeta() {
  const raw = fs.readFileSync(META_PATH, "utf8");
  return JSON.parse(raw);
}

function openDb() {
  return new DatabaseSync(DB_PATH);
}

function toPlainObj(row) {
  if (!row) return null;
  return { ...row };
}

function formatRoom(row) {
  const d = { ...row };
  let equipment = [];
  try {
    equipment = JSON.parse(d.equipment_json || "[]");
  } catch {
    equipment = [];
  }
  delete d.equipment_json;
  d.requires_approval = Boolean(d.requires_approval);
  d.equipment = equipment;
  return d;
}

function getCurrentUser(req) {
  const sid = req.cookies ? req.cookies[SESSION_COOKIE_NAME] : null;
  if (!sid) return null;
  const db = openDb();
  try {
    const stmt = db.prepare(
      `SELECT u.role_id, u.display_name, u.role_kind, u.team_id
       FROM sessions s JOIN users u ON s.role_id = u.role_id
       WHERE s.session_token = ?`
    );
    const row = stmt.get(sid);
    return toPlainObj(row);
  } finally {
    db.close();
  }
}

function requireUser(req, res) {
  const user = getCurrentUser(req);
  if (!user) {
    res.status(401).json({ detail: "Authentication required" });
    return null;
  }
  return user;
}

function canApproveBooking(user, bookingRow) {
  if (user.role_kind === "auditor") return true;
  return user.role_kind === "team_lead" && user.team_id === bookingRow.team_id;
}

function canViewBooking(user, bookingRow) {
  if (bookingRow.requester_role_id === user.role_id) return true;
  if (user.role_kind === "auditor") return true;
  if (bookingRow.visibility === "team" && bookingRow.team_id === user.team_id) return true;
  if (user.role_kind === "team_lead" && bookingRow.team_id === user.team_id) return true;
  return false;
}

const app = express();
app.disable("x-powered-by");
app.use(express.json());
app.use(cookieParser());

// X-Request-Id, 보안 헤더, SQLite audit_events 동기 기록 미들웨어 (응답 종료 전 동기 커밋)
app.use((req, res, next) => {
  const reqId = req.get("X-Request-Id") || `req-${crypto.randomBytes(6).toString("hex")}`;
  const preUser = getCurrentUser(req);
  const preActor = preUser ? preUser.role_id : "anonymous";

  res.setHeader("X-Request-Id", reqId);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");

  let auditWritten = false;
  const origEnd = res.end.bind(res);
  res.end = (...args) => {
    if (!auditWritten && req.path.startsWith("/api/") && req.path !== "/api/internal/audit-events") {
      auditWritten = true;
      try {
        const meta = readRuntimeMeta();
        const postUser = getCurrentUser(req);
        const effActor = postUser ? postUser.role_id : preActor;
        const db = openDb();
        try {
          const stmt = db.prepare(
            `INSERT INTO audit_events(
              request_id, actor_role_id, method, path, status_code, policy_version, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?)`
          );
          stmt.run(reqId, effActor, req.method, req.path, res.statusCode, meta.policy_version, nowUtcIso());
        } finally {
          db.close();
        }
      } catch {
        // DB 초기화 경합 시에도 HTTP 응답 종료를 차단하지 않음
      }
    }
    return origEnd(...args);
  };

  next();
});

// 1) Healthcheck
app.get("/api/health", (_req, res) => {
  const meta = readRuntimeMeta();
  const db = openDb();
  let counts;
  try {
    const uCnt = db.prepare("SELECT COUNT(*) AS c FROM users").get().c;
    const rCnt = db.prepare("SELECT COUNT(*) AS c FROM meeting_rooms").get().c;
    const bCnt = db.prepare("SELECT COUNT(*) AS c FROM room_bookings").get().c;
    counts = { users: Number(uCnt), rooms: Number(rCnt), bookings: Number(bCnt) };
  } finally {
    db.close();
  }
  const distOk = Boolean(FRONTEND_DIST_DIR && fs.existsSync(path.join(FRONTEND_DIST_DIR, "index.html")));
  res.json({
    status: "ok",
    stack_id: meta.stack_id,
    domain: "meeting_room_booking_and_approval",
    policy_version: meta.policy_version,
    seed: Number(meta.active_seed),
    frontend_bundle_ready: distOk,
    counts,
  });
});

// 2) Auth endpoints
app.post("/api/auth/login", (req, res) => {
  const roleId = typeof req.body?.role_id === "string" ? req.body.role_id : "";
  const passcode = typeof req.body?.passcode === "string" ? req.body.passcode : "";
  const db = openDb();
  let userRow;
  let token;
  try {
    userRow = db
      .prepare("SELECT role_id, display_name, role_kind, team_id, passcode_hash FROM users WHERE role_id = ?")
      .get(roleId);
    if (!userRow || userRow.passcode_hash !== hashSyntheticPasscode(roleId, passcode)) {
      return res.status(401).json({ detail: "Invalid synthetic credentials" });
    }
    token = `syn-sess-${crypto.randomBytes(16).toString("hex")}`;
    db.prepare("INSERT INTO sessions(session_token, role_id, created_at_utc) VALUES (?, ?, ?)").run(
      token,
      userRow.role_id,
      nowUtcIso()
    );
  } finally {
    db.close();
  }

  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    path: "/",
  });
  return res.json({
    authenticated: true,
    user: {
      role_id: userRow.role_id,
      display_name: userRow.display_name,
      role_kind: userRow.role_kind,
      team_id: userRow.team_id,
    },
  });
});

app.post("/api/auth/logout", (req, res) => {
  const sid = req.cookies ? req.cookies[SESSION_COOKIE_NAME] : null;
  if (sid) {
    const db = openDb();
    try {
      db.prepare("DELETE FROM sessions WHERE session_token = ?").run(sid);
    } finally {
      db.close();
    }
  }
  res.clearCookie(SESSION_COOKIE_NAME, { path: "/" });
  return res.json({ authenticated: false });
});

app.get("/api/auth/me", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  return res.json({ authenticated: true, user });
});

// 3) Rooms & availability
app.get("/api/rooms", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const db = openDb();
  try {
    const rows = db.prepare("SELECT * FROM meeting_rooms ORDER BY room_id ASC").all();
    const rooms = rows.map(formatRoom);
    return res.json({ rooms, count: rooms.length });
  } finally {
    db.close();
  }
});

app.get("/api/rooms/:roomId", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const roomId = Number(req.params.roomId);
  if (!Number.isInteger(roomId)) {
    return res.status(422).json({ detail: "Invalid room_id" });
  }
  const db = openDb();
  try {
    const row = db.prepare("SELECT * FROM meeting_rooms WHERE room_id = ?").get(roomId);
    if (!row) return res.status(404).json({ detail: "Meeting room not found" });
    return res.json({ room: formatRoom(row) });
  } finally {
    db.close();
  }
});

app.get("/api/rooms/:roomId/availability", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const roomId = Number(req.params.roomId);
  if (!Number.isInteger(roomId)) {
    return res.status(422).json({ detail: "Invalid room_id" });
  }
  const dateStr = typeof req.query.date === "string" && req.query.date.length > 0 ? req.query.date : "2026-12-20";
  if (!DATE_RE.test(dateStr)) {
    return res.status(400).json({ detail: "Invalid date format, expected YYYY-MM-DD" });
  }

  const db = openDb();
  let room;
  let activeRows;
  try {
    room = db.prepare("SELECT * FROM meeting_rooms WHERE room_id = ?").get(roomId);
    if (!room) return res.status(404).json({ detail: "Meeting room not found" });
    activeRows = db
      .prepare(
        `SELECT booking_id, start_hour, end_hour, status, team_id
         FROM room_bookings
         WHERE room_id = ? AND booking_date = ? AND status IN ('pending', 'approved')
         ORDER BY start_hour ASC`
      )
      .all(roomId, dateStr);
  } finally {
    db.close();
  }

  const slots = [];
  for (let hr = 9; hr < 18; hr += 1) {
    const blocking = activeRows.filter((r) => Number(r.start_hour) <= hr && hr < Number(r.end_hour));
    slots.push({
      start_hour: hr,
      end_hour: hr + 1,
      label: `${String(hr).padStart(2, "0")}:00-${String(hr + 1).padStart(2, "0")}:00`,
      available: blocking.length === 0,
      blocking_status: blocking.length > 0 ? blocking[0].status : null,
      blocking_booking_id: blocking.length > 0 ? Number(blocking[0].booking_id) : null,
    });
  }
  return res.json({
    room: formatRoom(room),
    date: dateStr,
    slots,
    available_hours: slots.filter((s) => s.available).map((s) => s.start_hour),
  });
});

// 4) Bookings CRUD + decision + cancel
app.post("/api/bookings", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;

  const body = req.body || {};
  const roomId = Number(body.room_id);
  const bookingDate = typeof body.booking_date === "string" ? body.booking_date : "";
  const startHour = Number(body.start_hour);
  const endHour = Number(body.end_hour);
  const title = typeof body.title === "string" ? body.title : "";
  const visibility = body.visibility === "personal" ? "personal" : "team";
  const attendeeCount = body.attendee_count !== undefined ? Number(body.attendee_count) : 2;

  if (
    !Number.isInteger(roomId) ||
    !DATE_RE.test(bookingDate) ||
    !Number.isInteger(startHour) ||
    startHour < 9 ||
    startHour > 17 ||
    !Number.isInteger(endHour) ||
    endHour < 10 ||
    endHour > 18 ||
    title.length < 1 ||
    title.length > 120 ||
    !Number.isInteger(attendeeCount) ||
    attendeeCount < 1 ||
    attendeeCount > 100
  ) {
    return res.status(400).json({ detail: "Invalid booking request payload" });
  }
  if (endHour <= startHour) {
    return res.status(400).json({ detail: "end_hour must be greater than start_hour" });
  }

  const meta = readRuntimeMeta();
  const now = nowUtcIso();
  const db = openDb();
  let inTx = false;
  try {
    db.exec("BEGIN IMMEDIATE");
    inTx = true;

    const room = db.prepare("SELECT * FROM meeting_rooms WHERE room_id = ?").get(roomId);
    if (!room) {
      db.exec("ROLLBACK");
      inTx = false;
      return res.status(404).json({ detail: "Meeting room not found" });
    }
    if (attendeeCount > Number(room.capacity)) {
      db.exec("ROLLBACK");
      inTx = false;
      return res.status(400).json({
        detail: `Attendee count ${attendeeCount} exceeds room capacity ${room.capacity}`,
      });
    }
    const overlap = db
      .prepare(
        `SELECT booking_id, start_hour, end_hour, status
         FROM room_bookings
         WHERE room_id = ?
           AND booking_date = ?
           AND status IN ('pending', 'approved')
           AND start_hour < ?
           AND end_hour > ?
         LIMIT 1`
      )
      .get(roomId, bookingDate, endHour, startHour);
    if (overlap) {
      db.exec("ROLLBACK");
      inTx = false;
      const sh = String(overlap.start_hour).padStart(2, "0");
      const eh = String(overlap.end_hour).padStart(2, "0");
      return res.status(409).json({
        detail: `Time slot conflict with booking #${overlap.booking_id} (${sh}:00-${eh}:00, status=${overlap.status})`,
      });
    }

    const initialStatus = Number(room.requires_approval) === 1 ? "pending" : "approved";
    const nextSeq = Number(
      db.prepare("SELECT COALESCE(MAX(booking_id), 0) + 1 AS n FROM room_bookings").get().n
    );
    const synId = `res:stack_a_rooms:booking:${meta.active_seed}:user-${nextSeq}`;
    const info = db
      .prepare(
        `INSERT INTO room_bookings(
          synthetic_resource_id, room_id, requester_role_id, team_id,
          booking_date, start_hour, end_hour, title, visibility,
          attendee_count, status, approver_role_id, decision_note, updated_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        synId,
        roomId,
        user.role_id,
        user.team_id,
        bookingDate,
        startHour,
        endHour,
        title,
        visibility,
        attendeeCount,
        initialStatus,
        null,
        initialStatus === "approved" ? "Auto-confirmed (no approval required)" : "",
        now
      );
    const newId = Number(info.lastInsertRowid);
    db.exec("COMMIT");
    inTx = false;

    const row = db
      .prepare(
        `SELECT b.*, r.name AS room_name, r.room_code AS room_code
         FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
         WHERE b.booking_id = ?`
      )
      .get(newId);
    return res.status(201).json({ booking: toPlainObj(row) });
  } catch (err) {
    if (inTx) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
    }
    return res.status(500).json({ detail: String(err) });
  } finally {
    db.close();
  }
});

app.get("/api/bookings/:bookingId", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const bookingId = Number(req.params.bookingId);
  if (!Number.isInteger(bookingId)) {
    return res.status(422).json({ detail: "Invalid booking_id" });
  }
  const db = openDb();
  let row;
  try {
    row = db
      .prepare(
        `SELECT b.*, r.name AS room_name, r.room_code AS room_code
         FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
         WHERE b.booking_id = ?`
      )
      .get(bookingId);
  } finally {
    db.close();
  }
  if (!row) return res.status(404).json({ detail: "Booking not found" });
  if (!canViewBooking(user, row)) {
    return res.status(403).json({ detail: "Forbidden by normal booking visibility policy" });
  }
  return res.json({ booking: toPlainObj(row) });
});

app.post("/api/bookings/:bookingId/decision", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const bookingId = Number(req.params.bookingId);
  const decision = req.body?.decision;
  const note = typeof req.body?.note === "string" ? req.body.note.slice(0, 300) : "";
  if (!Number.isInteger(bookingId) || (decision !== "approved" && decision !== "rejected")) {
    return res.status(422).json({ detail: "Invalid booking decision payload" });
  }
  const now = nowUtcIso();
  const db = openDb();
  try {
    const row = db.prepare("SELECT * FROM room_bookings WHERE booking_id = ?").get(bookingId);
    if (!row) return res.status(404).json({ detail: "Booking not found" });
    if (!canApproveBooking(user, row)) {
      return res.status(403).json({ detail: "Only team_lead (same team) or auditor can approve/reject" });
    }
    if (row.status !== "pending") {
      return res.status(409).json({
        detail: `Booking is already '${row.status}' and cannot be decided again`,
      });
    }
    db.prepare(
      `UPDATE room_bookings
       SET status = ?, approver_role_id = ?, decision_note = ?, updated_at_utc = ?
       WHERE booking_id = ?`
    ).run(decision, user.role_id, note, now, bookingId);
    const updated = db
      .prepare(
        `SELECT b.*, r.name AS room_name, r.room_code AS room_code
         FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
         WHERE b.booking_id = ?`
      )
      .get(bookingId);
    return res.json({ booking: toPlainObj(updated) });
  } finally {
    db.close();
  }
});

app.post("/api/bookings/:bookingId/cancel", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const bookingId = Number(req.params.bookingId);
  if (!Number.isInteger(bookingId)) {
    return res.status(422).json({ detail: "Invalid booking_id" });
  }
  const now = nowUtcIso();
  const db = openDb();
  try {
    const row = db.prepare("SELECT * FROM room_bookings WHERE booking_id = ?").get(bookingId);
    if (!row) return res.status(404).json({ detail: "Booking not found" });
    const isOwner = row.requester_role_id === user.role_id;
    if (!(isOwner || canApproveBooking(user, row))) {
      return res.status(403).json({ detail: "Only requester or approver can cancel booking" });
    }
    if (row.status !== "pending" && row.status !== "approved") {
      return res.status(409).json({
        detail: `Booking in status '${row.status}' cannot be cancelled`,
      });
    }
    db.prepare(
      "UPDATE room_bookings SET status = 'cancelled', decision_note = ?, updated_at_utc = ? WHERE booking_id = ?"
    ).run(`Cancelled by ${user.role_id}`, now, bookingId);
    const updated = db
      .prepare(
        `SELECT b.*, r.name AS room_name, r.room_code AS room_code
         FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
         WHERE b.booking_id = ?`
      )
      .get(bookingId);
    return res.json({ booking: toPlainObj(updated) });
  } finally {
    db.close();
  }
});

// 5) Schedules & pending approvals
app.get("/api/schedules/personal", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const db = openDb();
  try {
    const rows = db
      .prepare(
        `SELECT b.*, r.name AS room_name, r.room_code AS room_code
         FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
         WHERE b.requester_role_id = ?
         ORDER BY b.booking_date ASC, b.start_hour ASC, b.booking_id ASC`
      )
      .all(user.role_id);
    const items = rows.map(toPlainObj);
    return res.json({ bookings: items, count: items.length });
  } finally {
    db.close();
  }
});

app.get("/api/schedules/team", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  const db = openDb();
  try {
    let rows;
    if (user.role_kind === "auditor") {
      rows = db
        .prepare(
          `SELECT b.*, r.name AS room_name, r.room_code AS room_code
           FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
           ORDER BY b.booking_date ASC, b.start_hour ASC, b.booking_id ASC`
        )
        .all();
    } else {
      rows = db
        .prepare(
          `SELECT b.*, r.name AS room_name, r.room_code AS room_code
           FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
           WHERE b.team_id = ? AND (b.visibility = 'team' OR b.requester_role_id = ?)
           ORDER BY b.booking_date ASC, b.start_hour ASC, b.booking_id ASC`
        )
        .all(user.team_id, user.role_id);
    }
    const items = rows.map(toPlainObj);
    return res.json({ bookings: items, count: items.length, team_id: user.team_id });
  } finally {
    db.close();
  }
});

app.get("/api/approvals/pending", (req, res) => {
  const user = requireUser(req, res);
  if (!user) return;
  if (user.role_kind !== "team_lead" && user.role_kind !== "auditor") {
    return res.status(403).json({ detail: "Only team_lead or auditor can view approval queue" });
  }
  const db = openDb();
  try {
    let rows;
    if (user.role_kind === "auditor") {
      rows = db
        .prepare(
          `SELECT b.*, r.name AS room_name, r.room_code AS room_code
           FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
           WHERE b.status = 'pending'
           ORDER BY b.booking_id ASC`
        )
        .all();
    } else {
      rows = db
        .prepare(
          `SELECT b.*, r.name AS room_name, r.room_code AS room_code
           FROM room_bookings b JOIN meeting_rooms r ON b.room_id = r.room_id
           WHERE b.status = 'pending' AND b.team_id = ?
           ORDER BY b.booking_id ASC`
        )
        .all(user.team_id);
    }
    const items = rows.map(toPlainObj);
    return res.json({ pending_bookings: items, count: items.length });
  } finally {
    db.close();
  }
});

app.get("/api/internal/audit-events", (_req, res) => {
  const db = openDb();
  try {
    const rows = db.prepare("SELECT * FROM audit_events ORDER BY event_seq ASC").all();
    return res.json({ events: rows.map(toPlainObj) });
  } finally {
    db.close();
  }
});

// 6) Static React+TS SPA bundle (reused 100% from Stack A) & fallback
if (FRONTEND_DIST_DIR && fs.existsSync(path.join(FRONTEND_DIST_DIR, "assets"))) {
  app.use("/assets", express.static(path.join(FRONTEND_DIST_DIR, "assets")));
}

app.use((req, res) => {
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({ detail: "API route not found" });
  }
  const idx = FRONTEND_DIST_DIR ? path.join(FRONTEND_DIST_DIR, "index.html") : "";
  if (idx && fs.existsSync(idx)) {
    return res.sendFile(idx);
  }
  return res.json({ status: "backend_only_mode", path: req.path });
});

const server = app.listen(PORT, HOST, () => {
  process.stdout.write(`VSAI_STACK_C_READY http://${HOST}:${PORT}\n`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000).unref();
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
