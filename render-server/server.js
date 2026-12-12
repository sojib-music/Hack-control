const express = require("express");
const cors = require("cors");
const crypto = require("node:crypto");
const path = require("node:path");
const fs = require("node:fs");
const admin = require("firebase-admin");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const { getAuth } = require("firebase-admin/auth");

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "l2-fdd35";
const DATABASE_ID =
  process.env.FIRESTORE_DATABASE_ID ||
  "ai-studio-android-expartro-8b883bfd-f913-44c4-bcd7-8222eecb369d";
const MAIN_ADMIN_EMAIL = (process.env.MAIN_ADMIN_EMAIL || "sojib.music09@gmail.com")
  .trim()
  .toLowerCase();
const PORT = Number(process.env.PORT || 10000);

function parseServiceAccountJson(raw) {
  const cred = JSON.parse(raw);
  if (typeof cred.private_key === "string") {
    cred.private_key = cred.private_key.replace(/\\n/g, "\n");
  }
  return cred;
}

function initFirebaseAdmin() {
  if (admin.apps.length > 0) return admin.app();

  const rawJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  const rawBase64 = process.env.FIREBASE_SERVICE_ACCOUNT_BASE64;
  if (rawJson && rawJson.trim().startsWith("{")) {
    const cred = parseServiceAccountJson(rawJson);
    return admin.initializeApp({
      credential: admin.credential.cert(cred),
      projectId: cred.project_id || PROJECT_ID,
    });
  }
  if (rawBase64 && rawBase64.trim().length > 0) {
    const decoded = Buffer.from(rawBase64.trim(), "base64").toString("utf8");
    const cred = parseServiceAccountJson(decoded);
    return admin.initializeApp({
      credential: admin.credential.cert(cred),
      projectId: cred.project_id || PROJECT_ID,
    });
  }
  return admin.initializeApp({
    credential: admin.credential.applicationDefault(),
    projectId: PROJECT_ID,
  });
}

const firebaseApp = initFirebaseAdmin();
const db = getFirestore(firebaseApp, DATABASE_ID);
const auth = getAuth(firebaseApp);

const app = express();
app.use(cors({ origin: process.env.ALLOWED_ORIGINS || "*" }));
app.use(express.json({ limit: "1mb" }));

// Serve the self-contained Web Admin panel from same origin when deployed on Render
app.get(["/", "/admin", "/admin.html"], (_req, res) => {
  const candidates = [
    path.resolve(__dirname, "../WEB_ADMIN_DOWNLOAD/admin.html"),
    path.resolve(__dirname, "../web-admin/admin.html"),
    path.resolve(__dirname, "./public/admin.html"),
    path.resolve(__dirname, "../index.html"),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (found) {
    res.sendFile(found);
  } else {
    res.status(404).send("EXPART ROOT Admin HTML not found.");
  }
});

// Simple per-IP in-memory rate limiter for device preview/connect endpoints
const rateBuckets = new Map();
function checkRateLimit(key, maxHits = 30, windowMs = 60_000) {
  const now = Date.now();
  const entry = rateBuckets.get(key) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count += 1;
  rateBuckets.set(key, entry);
  return entry.count <= maxHits;
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input)).digest("hex");
}

function sanitizeId(raw, fallbackPrefix = "id") {
  const cleaned = String(raw || "")
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "");
  if (cleaned.length >= 4 && cleaned.length <= 128) return cleaned;
  return `${fallbackPrefix}_${crypto.randomBytes(10).toString("hex")}`;
}

function normalizeReferralCode(raw) {
  return String(raw || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9-]/g, "");
}

function isValidEmailFormat(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || "").trim());
}

function generateCandidateReferralCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(6);
  let suffix = "";
  for (let i = 0; i < 6; i++) {
    suffix += alphabet[bytes[i] % alphabet.length];
  }
  return `EXP-${suffix}`;
}

async function allocateUniqueReferralCode(tx) {
  for (let attempt = 0; attempt < 12; attempt++) {
    const candidate = generateCandidateReferralCode();
    const ref = db.collection("referral_codes").doc(candidate);
    const snap = await tx.get(ref);
    if (!snap.exists) return { code: candidate, ref };
  }
  throw new Error("Unable to allocate unique referral code without collision.");
}

async function verifyBearerUser(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    const err = new Error("Missing Authorization Bearer token.");
    err.status = 401;
    throw err;
  }
  const token = header.slice(7).trim();
  const decoded = await auth.verifyIdToken(token);
  return decoded;
}

function isMainAdminToken(decoded) {
  return (
    decoded &&
    decoded.email_verified === true &&
    String(decoded.email || "").trim().toLowerCase() === MAIN_ADMIN_EMAIL
  );
}

async function assertMainAdmin(req) {
  const decoded = await verifyBearerUser(req);
  if (!isMainAdminToken(decoded)) {
    const err = new Error("Main Admin authority required.");
    err.status = 403;
    throw err;
  }
  const docRef = db.collection("main_admin").doc(decoded.uid);
  const snap = await docRef.get();
  if (!snap.exists) {
    await docRef.set({
      uid: decoded.uid,
      email: MAIN_ADMIN_EMAIL,
      displayName: decoded.name || "Main Admin",
      role: "MAIN_ADMIN",
      immutable: true,
      createdAt: FieldValue.serverTimestamp(),
      lastLoginAt: FieldValue.serverTimestamp(),
    });
  } else {
    await docRef.update({ lastLoginAt: FieldValue.serverTimestamp() });
  }
  return decoded;
}

async function assertMainOrActiveSubAdmin(req) {
  const decoded = await verifyBearerUser(req);
  if (isMainAdminToken(decoded)) {
    return { decoded, role: "MAIN_ADMIN", subAdmin: null };
  }
  const subSnap = await db.collection("sub_admins").doc(decoded.uid).get();
  if (!subSnap.exists) {
    const err = new Error("Account is not registered as an administrator.");
    err.status = 403;
    throw err;
  }
  const sub = subSnap.data();
  if (sub.approvalStatus !== "APPROVED" || sub.accountStatus !== "ACTIVE") {
    const err = new Error(
      `Sub Admin access denied (approval=${sub.approvalStatus}, status=${sub.accountStatus}).`
    );
    err.status = 403;
    throw err;
  }
  return { decoded, role: "SUB_ADMIN", subAdmin: sub };
}

async function recountGroupMetrics(subAdminId, groupId) {
  const [usersSnap, devicesSnap] = await Promise.all([
    db.collection("users").where("groupId", "==", groupId).get(),
    db.collection("devices").where("groupId", "==", groupId).get(),
  ]);
  const connectedUsers = usersSnap.docs.filter(
    (d) => d.data().connectionStatus !== "DISCONNECTED"
  ).length;
  const connectedDevices = devicesSnap.docs.filter(
    (d) => d.data().connectionStatus === "CONNECTED"
  ).length;

  await Promise.all([
    db.collection("sub_admins").doc(subAdminId).update({
      connectedUserCount: connectedUsers,
      connectedDeviceCount: connectedDevices,
      lastActivity: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    }),
    db.collection("user_groups").doc(groupId).update({
      userCount: connectedUsers,
      deviceCount: connectedDevices,
      updatedAt: FieldValue.serverTimestamp(),
    }),
  ]);
}

app.get("/api/health", async (_req, res) => {
  try {
    const mainSnap = await db.collection("main_admin").limit(1).get();
    res.json({
      ok: true,
      projectId: PROJECT_ID,
      databaseId: DATABASE_ID,
      mainAdminInitialized: !mainSnap.empty,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 1. Bootstrap or inspect admin role for Google Sign-In users (Main Admin or Sub Admin)
app.post("/api/auth/bootstrap-admin", async (req, res) => {
  try {
    const decoded = await verifyBearerUser(req);
    const email = String(decoded.email || "").trim().toLowerCase();
    const displayName = String(decoded.name || req.body?.name || email.split("@")[0] || "Admin").slice(0, 120);

    if (isMainAdminToken(decoded)) {
      const mainRef = db.collection("main_admin").doc(decoded.uid);
      const snap = await mainRef.get();
      if (!snap.exists) {
        await mainRef.set({
          uid: decoded.uid,
          email: MAIN_ADMIN_EMAIL,
          displayName,
          role: "MAIN_ADMIN",
          immutable: true,
          createdAt: FieldValue.serverTimestamp(),
          lastLoginAt: FieldValue.serverTimestamp(),
        });
      } else {
        await mainRef.update({ lastLoginAt: FieldValue.serverTimestamp() });
      }
      return res.json({
        ok: true,
        role: "MAIN_ADMIN",
        email: MAIN_ADMIN_EMAIL,
        uid: decoded.uid,
        displayName,
      });
    }

    const subSnap = await db.collection("sub_admins").doc(decoded.uid).get();
    if (!subSnap.exists) {
      return res.json({
        ok: true,
        role: "UNREGISTERED",
        uid: decoded.uid,
        email,
        displayName,
      });
    }

    const data = subSnap.data();
    await subSnap.ref.update({ lastActivity: FieldValue.serverTimestamp() });
    return res.json({
      ok: true,
      role: "SUB_ADMIN",
      profile: data,
    });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 2. Any verified Google account (not Main Admin) can apply for Sub Admin access
app.post("/api/sub-admin/apply", async (req, res) => {
  try {
    const decoded = await verifyBearerUser(req);
    if (isMainAdminToken(decoded)) {
      return res.status(400).json({ ok: false, error: "Main Admin cannot apply as a Sub Admin." });
    }
    if (!decoded.email || decoded.email_verified !== true) {
      return res.status(403).json({ ok: false, error: "Verified Google email is required to apply as a Sub Admin." });
    }

    const uid = decoded.uid;
    const email = String(decoded.email).trim().toLowerCase();
    const name = String(req.body?.name || decoded.name || email.split("@")[0]).trim().slice(0, 120);
    const note = String(req.body?.note || "Requested EXPART ROOT Sub Admin access").trim().slice(0, 300);

    const subRef = db.collection("sub_admins").doc(uid);
    const reqRef = db.collection("approval_requests").doc(uid);

    await db.runTransaction(async (tx) => {
      const existing = await tx.get(subRef);
      if (existing.exists) {
        const cur = existing.data();
        if (cur.approvalStatus === "APPROVED" && cur.accountStatus === "ACTIVE") {
          throw Object.assign(new Error("Your Sub Admin account is already approved and active."), { status: 409 });
        }
        if (cur.approvalStatus === "APPROVED" && cur.accountStatus === "DEACTIVATED") {
          throw Object.assign(new Error("Your Sub Admin account is deactivated. Contact Main Admin for reactivation."), { status: 403 });
        }
      }
      tx.set(subRef, {
        subAdminId: uid,
        name,
        email,
        registrationDate: existing.exists && existing.data().registrationDate ? existing.data().registrationDate : FieldValue.serverTimestamp(),
        approvalStatus: "PENDING",
        accountStatus: "PENDING",
        referralCodeId: "",
        referralCode: "",
        groupId: "",
        connectedUserCount: 0,
        connectedDeviceCount: 0,
        lastActivity: FieldValue.serverTimestamp(),
        approvedBy: "",
        updatedAt: FieldValue.serverTimestamp(),
      });
      tx.set(reqRef, {
        requestId: uid,
        subAdminId: uid,
        name,
        email,
        status: "PENDING",
        note,
        reviewedBy: "",
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      });
    });

    await db.collection("security_events").add({
      ownerUid: uid,
      deviceId: "ADMIN_PORTAL",
      subAdminId: uid,
      groupId: "",
      eventType: "SUB_ADMIN_APPLICATION_SUBMITTED",
      severity: "INFO",
      description: `Sub Admin application submitted by ${name} (${email})`,
      actorUid: uid,
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ ok: true, approvalStatus: "PENDING", accountStatus: "PENDING" });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 3. Main Admin Sub Admin & Referral Code Control
app.post("/api/main-admin/sub-admin/:subAdminId/action", async (req, res) => {
  try {
    const mainDecoded = await assertMainAdmin(req);
    const subAdminId = sanitizeId(req.params.subAdminId, "sub");
    const action = String(req.body?.action || "").trim().toUpperCase();
    const validActions = [
      "APPROVE",
      "REJECT",
      "ACTIVATE",
      "DEACTIVATE",
      "REACTIVATE",
      "GENERATE_REFERRAL_CODE",
      "REGENERATE_REFERRAL_CODE",
      "DISABLE_REFERRAL_CODE",
      "REACTIVATE_REFERRAL_CODE",
    ];
    if (!validActions.includes(action)) {
      return res.status(400).json({ ok: false, error: `Unsupported action: ${action}` });
    }

    const subRef = db.collection("sub_admins").doc(subAdminId);
    const reqRef = db.collection("approval_requests").doc(subAdminId);
    let resultPayload = {};

    await db.runTransaction(async (tx) => {
      const subSnap = await tx.get(subRef);
      if (!subSnap.exists) {
        throw Object.assign(new Error("Sub Admin record not found."), { status: 404 });
      }
      const sub = subSnap.data();
      const groupId = sub.groupId || `grp_${subAdminId}`;
      const groupRef = db.collection("user_groups").doc(groupId);
      const groupSnap = await tx.get(groupRef);
      const oldCode = sub.referralCode || "";
      const oldCodeRef = oldCode ? db.collection("referral_codes").doc(oldCode) : null;
      const oldCodeSnap = oldCodeRef ? await tx.get(oldCodeRef) : null;

      if (action === "APPROVE") {
        let activeCode = oldCode;
        if (!activeCode || !oldCodeSnap?.exists) {
          const allocated = await allocateUniqueReferralCode(tx);
          activeCode = allocated.code;
          tx.set(allocated.ref, {
            codeId: activeCode,
            code: activeCode,
            subAdminId,
            subAdminName: sub.name,
            subAdminEmail: sub.email,
            groupId,
            status: "ACTIVE",
            usageCount: 0,
            createdBy: mainDecoded.uid,
            createdAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp(),
          });
        } else {
          tx.update(oldCodeRef, {
            status: "ACTIVE",
            updatedAt: FieldValue.serverTimestamp(),
          });
        }

        if (!groupSnap.exists) {
          tx.set(groupRef, {
            groupId,
            subAdminId,
            subAdminName: sub.name,
            subAdminEmail: sub.email,
            referralCode: activeCode,
            status: "ACTIVE",
            userCount: sub.connectedUserCount || 0,
            deviceCount: sub.connectedDeviceCount || 0,
            createdAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp(),
          });
        } else {
          tx.update(groupRef, {
            status: "ACTIVE",
            referralCode: activeCode,
            updatedAt: FieldValue.serverTimestamp(),
          });
        }

        tx.update(subRef, {
          approvalStatus: "APPROVED",
          accountStatus: "ACTIVE",
          groupId,
          referralCodeId: activeCode,
          referralCode: activeCode,
          approvedBy: mainDecoded.uid,
          approvedAt: FieldValue.serverTimestamp(),
          updatedAt: FieldValue.serverTimestamp(),
        });
        tx.set(
          reqRef,
          {
            status: "APPROVED",
            reviewedBy: mainDecoded.uid,
            reviewedAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp(),
          },
          { merge: true }
        );
        resultPayload = { approvalStatus: "APPROVED", accountStatus: "ACTIVE", referralCode: activeCode, groupId };
      } else if (action === "REJECT") {
        tx.update(subRef, {
          approvalStatus: "REJECTED",
          accountStatus: "DEACTIVATED",
          updatedAt: FieldValue.serverTimestamp(),
        });
        if (oldCodeSnap?.exists) {
          tx.update(oldCodeRef, { status: "DISABLED", updatedAt: FieldValue.serverTimestamp() });
        }
        if (groupSnap.exists) {
          tx.update(groupRef, { status: "DEACTIVATED", updatedAt: FieldValue.serverTimestamp() });
        }
        tx.set(
          reqRef,
          {
            status: "REJECTED",
            reviewedBy: mainDecoded.uid,
            reviewedAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp(),
          },
          { merge: true }
        );
        resultPayload = { approvalStatus: "REJECTED", accountStatus: "DEACTIVATED" };
      } else if (action === "DEACTIVATE") {
        // Immediately revoke access & stop new referral connections while preserving all user/device data
        tx.update(subRef, {
          accountStatus: "DEACTIVATED",
          updatedAt: FieldValue.serverTimestamp(),
        });
        if (groupSnap.exists) {
          tx.update(groupRef, { status: "DEACTIVATED", updatedAt: FieldValue.serverTimestamp() });
        }
        if (oldCodeSnap?.exists && oldCodeSnap.data().status === "ACTIVE") {
          tx.update(oldCodeRef, { status: "DISABLED", updatedAt: FieldValue.serverTimestamp() });
        }
        resultPayload = { accountStatus: "DEACTIVATED" };
      } else if (action === "ACTIVATE" || action === "REACTIVATE") {
        if (sub.approvalStatus !== "APPROVED") {
          throw Object.assign(new Error("Approve Sub Admin application before activating."), { status: 400 });
        }
        tx.update(subRef, {
          accountStatus: "ACTIVE",
          updatedAt: FieldValue.serverTimestamp(),
        });
        if (groupSnap.exists) {
          tx.update(groupRef, { status: "ACTIVE", updatedAt: FieldValue.serverTimestamp() });
        }
        if (oldCodeSnap?.exists && oldCodeSnap.data().status === "DISABLED") {
          tx.update(oldCodeRef, { status: "ACTIVE", updatedAt: FieldValue.serverTimestamp() });
        }
        resultPayload = { accountStatus: "ACTIVE" };
      } else if (action === "GENERATE_REFERRAL_CODE" || action === "REGENERATE_REFERRAL_CODE") {
        if (sub.approvalStatus !== "APPROVED") {
          throw Object.assign(new Error("Sub Admin must be approved before generating a Referral Code."), { status: 400 });
        }
        const allocated = await allocateUniqueReferralCode(tx);
        if (oldCodeSnap?.exists) {
          tx.update(oldCodeRef, { status: "REVOKED", updatedAt: FieldValue.serverTimestamp() });
        }
        tx.set(allocated.ref, {
          codeId: allocated.code,
          code: allocated.code,
          subAdminId,
          subAdminName: sub.name,
          subAdminEmail: sub.email,
          groupId,
          status: sub.accountStatus === "ACTIVE" ? "ACTIVE" : "DISABLED",
          usageCount: 0,
          createdBy: mainDecoded.uid,
          createdAt: FieldValue.serverTimestamp(),
          updatedAt: FieldValue.serverTimestamp(),
        });
        tx.update(subRef, {
          referralCodeId: allocated.code,
          referralCode: allocated.code,
          updatedAt: FieldValue.serverTimestamp(),
        });
        if (groupSnap.exists) {
          tx.update(groupRef, { referralCode: allocated.code, updatedAt: FieldValue.serverTimestamp() });
        }
        resultPayload = { referralCode: allocated.code };
      } else if (action === "DISABLE_REFERRAL_CODE") {
        if (!oldCodeSnap?.exists) {
          throw Object.assign(new Error("No Referral Code assigned to this Sub Admin."), { status: 404 });
        }
        tx.update(oldCodeRef, { status: "DISABLED", updatedAt: FieldValue.serverTimestamp() });
        resultPayload = { referralCodeStatus: "DISABLED" };
      } else if (action === "REACTIVATE_REFERRAL_CODE") {
        if (sub.approvalStatus !== "APPROVED" || sub.accountStatus !== "ACTIVE") {
          throw Object.assign(new Error("Sub Admin must be APPROVED and ACTIVE to reactivate Referral Code."), { status: 400 });
        }
        if (!oldCodeSnap?.exists) {
          throw Object.assign(new Error("No Referral Code assigned to this Sub Admin."), { status: 404 });
        }
        tx.update(oldCodeRef, { status: "ACTIVE", updatedAt: FieldValue.serverTimestamp() });
        resultPayload = { referralCodeStatus: "ACTIVE" };
      }
    });

    await db.collection("security_events").add({
      ownerUid: subAdminId,
      deviceId: "MAIN_ADMIN_CONSOLE",
      subAdminId,
      groupId: resultPayload.groupId || `grp_${subAdminId}`,
      eventType: `SUB_ADMIN_${action}`,
      severity: action === "DEACTIVATE" || action === "REJECT" ? "HIGH" : "INFO",
      description: `Main Admin executed ${action} on Sub Admin ${subAdminId}`,
      actorUid: mainDecoded.uid,
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ ok: true, action, ...resultPayload });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 4. Preview Referral Code for transparent Device Connect Consent (NO Google Sign-In / NO Email OTP)
app.post("/api/device/preview", async (req, res) => {
  try {
    const ip = req.ip || "unknown";
    if (!checkRateLimit(`preview:${ip}`, 40, 60_000)) {
      return res.status(429).json({ ok: false, error: "Too many verification attempts. Please wait a minute." });
    }

    const code = normalizeReferralCode(req.body?.referralCode);
    if (!code || code.length < 4) {
      return res.status(400).json({ ok: false, error: "Please enter a valid Referral Code." });
    }

    const codeSnap = await db.collection("referral_codes").doc(code).get();
    if (!codeSnap.exists) {
      return res.status(404).json({ ok: false, error: "Invalid Referral Code. Check with your Sub Admin." });
    }
    const codeData = codeSnap.data();
    if (codeData.status !== "ACTIVE") {
      return res.status(403).json({ ok: false, error: "This Referral Code is disabled or revoked." });
    }

    const subSnap = await db.collection("sub_admins").doc(codeData.subAdminId).get();
    if (!subSnap.exists) {
      return res.status(403).json({ ok: false, error: "Associated Sub Admin account not found." });
    }
    const subData = subSnap.data();
    if (subData.approvalStatus !== "APPROVED" || subData.accountStatus !== "ACTIVE") {
      return res.status(403).json({ ok: false, error: "This Sub Admin account is currently deactivated and cannot accept new devices." });
    }

    res.json({
      ok: true,
      referralCode: code,
      subAdminId: codeData.subAdminId,
      subAdminName: subData.name || codeData.subAdminName || "Authorized Sub Admin",
      groupId: codeData.groupId,
      recoveryInfo: "You can inspect connected admin details and use Disconnect Device from the dashboard whenever the device is unlocked.",
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 5. Connect Normal User Device using Name + Gmail + Referral Code (NO Google Sign-In / NO Email Verification)
app.post("/api/device/connect", async (req, res) => {
  try {
    const ip = req.ip || "unknown";
    if (!checkRateLimit(`connect:${ip}`, 20, 60_000)) {
      return res.status(429).json({ ok: false, error: "Too many connection attempts. Please wait a minute." });
    }

    const name = String(req.body?.name || "").trim().slice(0, 120);
    const gmail = String(req.body?.gmail || "").trim().toLowerCase().slice(0, 200);
    const code = normalizeReferralCode(req.body?.referralCode);
    const requestedDeviceId = sanitizeId(req.body?.deviceId, "dev");
    const deviceInfo = req.body?.deviceInfo || {};

    if (!name || name.length < 2) {
      return res.status(400).json({ ok: false, error: "Please enter your Name." });
    }
    if (!isValidEmailFormat(gmail)) {
      return res.status(400).json({ ok: false, error: "Please enter a valid Gmail address." });
    }
    if (!code || code.length < 4) {
      return res.status(400).json({ ok: false, error: "Please enter a valid Referral Code." });
    }

    const deviceUid = `device_${requestedDeviceId}`;
    const deviceSecret = crypto.randomBytes(32).toString("hex");
    const deviceSecretHash = sha256Hex(deviceSecret);

    let registration = {};

    await db.runTransaction(async (tx) => {
      const codeRef = db.collection("referral_codes").doc(code);
      const codeSnap = await tx.get(codeRef);
      if (!codeSnap.exists) {
        throw Object.assign(new Error("Invalid Referral Code. No matching group found."), { status: 404 });
      }
      const codeData = codeSnap.data();
      if (codeData.status !== "ACTIVE") {
        throw Object.assign(new Error("This Referral Code is disabled and cannot accept connections."), { status: 403 });
      }

      const subRef = db.collection("sub_admins").doc(codeData.subAdminId);
      const subSnap = await tx.get(subRef);
      if (!subSnap.exists) {
        throw Object.assign(new Error("Associated Sub Admin not found."), { status: 403 });
      }
      const subData = subSnap.data();
      if (subData.approvalStatus !== "APPROVED" || subData.accountStatus !== "ACTIVE") {
        throw Object.assign(new Error("Sub Admin is deactivated or pending approval. Connection rejected."), { status: 403 });
      }

      const groupId = codeData.groupId;
      const groupRef = db.collection("user_groups").doc(groupId);
      const groupSnap = await tx.get(groupRef);
      if (groupSnap.exists && groupSnap.data().status !== "ACTIVE") {
        throw Object.assign(new Error("This Sub Admin group is deactivated."), { status: 403 });
      }

      const userId = `usr_${sha256Hex(`${groupId}:${gmail}`).slice(0, 20)}`;
      const userRef = db.collection("users").doc(userId);
      const deviceRef = db.collection("devices").doc(requestedDeviceId);
      const credRef = db.collection("device_credentials").doc(requestedDeviceId);

      const [userSnap, deviceSnap] = await Promise.all([tx.get(userRef), tx.get(deviceRef)]);
      if (
        deviceSnap.exists &&
        deviceSnap.data().connectionStatus === "CONNECTED" &&
        deviceSnap.data().groupId &&
        deviceSnap.data().groupId !== groupId
      ) {
        throw Object.assign(
          new Error("This device is already connected to another group. Disconnect it first before switching Referral Codes."),
          { status: 409 }
        );
      }

      const existingUserDevices = userSnap.exists && Array.isArray(userSnap.data().deviceIds)
        ? userSnap.data().deviceIds
        : [];
      const mergedDeviceIds = existingUserDevices.includes(requestedDeviceId)
        ? existingUserDevices
        : [...existingUserDevices, requestedDeviceId];

      tx.set(
        userRef,
        {
          userId,
          name,
          gmail,
          referralCode: code,
          subAdminId: codeData.subAdminId,
          groupId,
          deviceIds: mergedDeviceIds,
          connectionStatus: "CONNECTED",
          createdAt: userSnap.exists && userSnap.data().createdAt ? userSnap.data().createdAt : FieldValue.serverTimestamp(),
          lastSeen: FieldValue.serverTimestamp(),
        },
        { merge: true }
      );

      const manufacturer = String(deviceInfo.manufacturer || "Android").slice(0, 100);
      const model = String(deviceInfo.model || "Device").slice(0, 100);
      const deviceName = String(deviceInfo.deviceName || `${manufacturer} ${model}`.trim()).slice(0, 120);

      tx.set(
        deviceRef,
        {
          deviceId: requestedDeviceId,
          deviceUid,
          ownerUid: deviceUid,
          userId,
          userName: name,
          userGmail: gmail,
          ownerEmail: gmail,
          referralCode: code,
          subAdminId: codeData.subAdminId,
          subAdminName: subData.name || codeData.subAdminName || "Sub Admin",
          groupId,
          deviceName,
          manufacturer,
          model,
          androidVersion: String(deviceInfo.androidVersion || "Unknown").slice(0, 40),
          sdkVersion: Number(deviceInfo.sdkVersion || 30),
          batteryPercentage: Number(deviceInfo.batteryPercentage ?? -1),
          chargingStatus: String(deviceInfo.chargingStatus || "UNKNOWN").slice(0, 40),
          storageInformation: String(deviceInfo.storageInformation || "").slice(0, 100),
          networkStatus: String(deviceInfo.networkStatus || "ONLINE").slice(0, 40),
          wifiStatus: String(deviceInfo.wifiStatus || "UNKNOWN").slice(0, 40),
          connectionType: String(deviceInfo.connectionType || "NONE").slice(0, 40),
          deviceOwnerStatus: String(deviceInfo.deviceOwnerStatus || "NOT_PROVISIONED").slice(0, 40),
          deviceAdminStatus: String(deviceInfo.deviceAdminStatus || "INACTIVE").slice(0, 40),
          kioskStatus: String(deviceInfo.kioskStatus || "INACTIVE").slice(0, 40),
          permissionStatus: String(deviceInfo.permissionStatus || "DEVICE_ADMIN_INACTIVE").slice(0, 120),
          lockStatus: deviceSnap.exists && deviceSnap.data().lockStatus ? deviceSnap.data().lockStatus : "UNLOCKED",
          connectionStatus: "CONNECTED",
          appVersion: String(deviceInfo.appVersion || "1.0").slice(0, 40),
          commandVersion: deviceSnap.exists ? Number(deviceSnap.data().commandVersion || 0) : 0,
          configVersion: deviceSnap.exists ? Number(deviceSnap.data().configVersion || 0) : 0,
          configurationVersion: deviceSnap.exists ? Number(deviceSnap.data().configurationVersion || deviceSnap.data().configVersion || 0) : 0,
          backgroundServiceEnabled: typeof deviceInfo.backgroundServiceEnabled === "boolean"
            ? deviceInfo.backgroundServiceEnabled
            : deviceSnap.exists ? Boolean(deviceSnap.data().backgroundServiceEnabled) : false,
          backgroundServiceRunning: typeof deviceInfo.backgroundServiceRunning === "boolean"
            ? deviceInfo.backgroundServiceRunning
            : false,
          onlineStatus: "ONLINE",
          lastHeartbeat: FieldValue.serverTimestamp(),
          lastSyncTime: FieldValue.serverTimestamp(),
          pendingSyncCount: Number(deviceInfo.pendingSyncCount || 0),
          batteryOptimizationIgnored: Boolean(deviceInfo.batteryOptimizationIgnored),
          serviceHealthError: "",
          backgroundRequestId: deviceSnap.exists ? deviceSnap.data().backgroundRequestId || "" : "",
          backgroundRequestAction: deviceSnap.exists ? deviceSnap.data().backgroundRequestAction || "" : "",
          backgroundRequestStatus: deviceSnap.exists ? deviceSnap.data().backgroundRequestStatus || "" : "",
          passwordHash: deviceSnap.exists ? deviceSnap.data().passwordHash || "" : "",
          passwordSalt: deviceSnap.exists ? deviceSnap.data().passwordSalt || "" : "",
          releaseApproved: deviceSnap.exists ? Boolean(deviceSnap.data().releaseApproved) : false,
          createdAt: deviceSnap.exists && deviceSnap.data().createdAt ? deviceSnap.data().createdAt : FieldValue.serverTimestamp(),
          lastSeen: FieldValue.serverTimestamp(),
        },
        { merge: true }
      );

      tx.set(credRef, {
        deviceId: requestedDeviceId,
        deviceUid,
        deviceSecretHash,
        subAdminId: codeData.subAdminId,
        groupId,
        userId,
        status: "CONNECTED",
        updatedAt: FieldValue.serverTimestamp(),
      });

      if (!deviceSnap.exists || deviceSnap.data().connectionStatus !== "CONNECTED") {
        tx.update(codeRef, {
          usageCount: FieldValue.increment(1),
          updatedAt: FieldValue.serverTimestamp(),
        });
      }

      registration = {
        deviceId: requestedDeviceId,
        deviceUid,
        userId,
        subAdminId: codeData.subAdminId,
        subAdminName: subData.name || codeData.subAdminName || "Sub Admin",
        groupId,
        referralCode: code,
      };
    });

    await recountGroupMetrics(registration.subAdminId, registration.groupId);

    const customToken = await auth.createCustomToken(registration.deviceUid, {
      role: "DEVICE",
      deviceId: registration.deviceId,
      subAdminId: registration.subAdminId,
      groupId: registration.groupId,
    });

    await Promise.all([
      db.collection("device_logs").add({
        ownerUid: registration.deviceUid,
        deviceId: registration.deviceId,
        subAdminId: registration.subAdminId,
        groupId: registration.groupId,
        eventType: "DEVICE_CONNECTED",
        message: `Connected via Referral Code ${registration.referralCode} by ${name} (${gmail})`,
        details: `Group ${registration.groupId}`,
        createdAt: FieldValue.serverTimestamp(),
      }),
      db.collection("security_events").add({
        ownerUid: registration.deviceUid,
        deviceId: registration.deviceId,
        subAdminId: registration.subAdminId,
        groupId: registration.groupId,
        eventType: "DEVICE_REGISTERED",
        severity: "INFO",
        description: `Device ${registration.deviceId} joined group ${registration.groupId}`,
        actorUid: registration.userId,
        createdAt: FieldValue.serverTimestamp(),
      }),
    ]);

    res.json({
      ok: true,
      ...registration,
      customToken,
      deviceSecret,
    });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 6. Silent device token refresh across app restarts/reboots (NO user login prompt)
app.post("/api/device/reconnect", async (req, res) => {
  try {
    const deviceId = sanitizeId(req.body?.deviceId, "");
    const deviceSecret = String(req.body?.deviceSecret || "").trim();
    if (!deviceId || !deviceSecret) {
      return res.status(400).json({ ok: false, error: "deviceId and deviceSecret are required." });
    }

    const [credSnap, devSnap] = await Promise.all([
      db.collection("device_credentials").doc(deviceId).get(),
      db.collection("devices").doc(deviceId).get(),
    ]);
    if (!credSnap.exists || !devSnap.exists) {
      return res.status(404).json({ ok: false, error: "Device registration not found." });
    }
    const cred = credSnap.data();
    const dev = devSnap.data();
    if (cred.status !== "CONNECTED" || dev.connectionStatus !== "CONNECTED") {
      return res.status(403).json({ ok: false, error: "Device was disconnected." });
    }
    if (sha256Hex(deviceSecret) !== cred.deviceSecretHash) {
      return res.status(403).json({ ok: false, error: "Invalid device credential." });
    }

    const customToken = await auth.createCustomToken(cred.deviceUid, {
      role: "DEVICE",
      deviceId,
      subAdminId: dev.subAdminId,
      groupId: dev.groupId,
    });
    await devSnap.ref.update({ lastSeen: FieldValue.serverTimestamp() });

    res.json({
      ok: true,
      customToken,
      deviceId,
      subAdminId: dev.subAdminId,
      subAdminName: dev.subAdminName,
      groupId: dev.groupId,
      referralCode: dev.referralCode,
      connectionStatus: dev.connectionStatus,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 7. Disconnect Device (only allowed when unlocked)
app.post("/api/device/disconnect", async (req, res) => {
  try {
    const deviceId = sanitizeId(req.body?.deviceId, "");
    const deviceSecret = String(req.body?.deviceSecret || "").trim();
    if (!deviceId || !deviceSecret) {
      return res.status(400).json({ ok: false, error: "deviceId and deviceSecret required." });
    }

    const [credSnap, devSnap] = await Promise.all([
      db.collection("device_credentials").doc(deviceId).get(),
      db.collection("devices").doc(deviceId).get(),
    ]);
    if (!credSnap.exists || !devSnap.exists) {
      return res.status(404).json({ ok: false, error: "Device not found." });
    }
    const cred = credSnap.data();
    const dev = devSnap.data();
    if (sha256Hex(deviceSecret) !== cred.deviceSecretHash) {
      return res.status(403).json({ ok: false, error: "Invalid device credential." });
    }
    if (dev.lockStatus === "LOCKED") {
      return res.status(403).json({ ok: false, error: "Device is currently LOCKED by administrator and cannot disconnect." });
    }

    await Promise.all([
      devSnap.ref.update({
        connectionStatus: "DISCONNECTED",
        onlineStatus: "OFFLINE",
        backgroundServiceRunning: false,
        disconnectedAt: FieldValue.serverTimestamp(),
        lastSeen: FieldValue.serverTimestamp(),
      }),
      credSnap.ref.update({
        status: "DISCONNECTED",
        updatedAt: FieldValue.serverTimestamp(),
      }),
      db.collection("security_events").add({
        ownerUid: dev.deviceUid || dev.ownerUid,
        deviceId,
        subAdminId: dev.subAdminId || "",
        groupId: dev.groupId || "",
        eventType: "DEVICE_DISCONNECTED",
        severity: "INFO",
        description: `User disconnected device ${deviceId} from group ${dev.groupId}`,
        actorUid: dev.userId || deviceId,
        createdAt: FieldValue.serverTimestamp(),
      }),
    ]);

    if (dev.subAdminId && dev.groupId) {
      await recountGroupMetrics(dev.subAdminId, dev.groupId);
    }

    res.json({ ok: true, connectionStatus: "DISCONNECTED" });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// 8. Admin Command Dispatch (Enforces group boundary for Sub Admins)
app.post("/api/commands/dispatch", async (req, res) => {
  try {
    const actor = await assertMainOrActiveSubAdmin(req);
    const deviceId = sanitizeId(req.body?.deviceId, "");
    const commandType = String(req.body?.commandType || "").trim().toUpperCase();
    const allowed = [
      "LOCK",
      "UNLOCK",
      "UPDATE_PASSWORD",
      "UPDATE_WARNING",
      "UPDATE_EMERGENCY_CONTACT",
      "RELEASE_DEVICE",
      "REFRESH_SYNC",
      "ENABLE_BACKGROUND_SERVICE",
      "DISABLE_BACKGROUND_SERVICE",
    ];
    if (!deviceId || !allowed.includes(commandType)) {
      return res.status(400).json({ ok: false, error: "Valid deviceId and commandType required." });
    }

    const devSnap = await db.collection("devices").doc(deviceId).get();
    if (!devSnap.exists) {
      return res.status(404).json({ ok: false, error: "Target device not found." });
    }
    const dev = devSnap.data();

    if (actor.role === "SUB_ADMIN" && dev.subAdminId !== actor.decoded.uid) {
      return res.status(403).json({ ok: false, error: "Sub Admins can only dispatch commands to their own group devices." });
    }

    let passwordHash = String(req.body?.passwordHash || "");
    let passwordSalt = String(req.body?.passwordSalt || "");
    if (commandType === "UPDATE_PASSWORD" && typeof req.body?.rawPassword === "string") {
      if (req.body.rawPassword.length < 6) {
        return res.status(400).json({ ok: false, error: "Password must be at least 6 characters." });
      }
      const salt = crypto.randomBytes(16);
      const derived = crypto.pbkdf2Sync(req.body.rawPassword, salt, 10000, 32, "sha256");
      passwordHash = derived.toString("hex");
      passwordSalt = salt.toString("hex");
    }

    const cmdId = `cmd_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
    const nextVersion = Math.max(Number(dev.commandVersion || 0) + 1, Date.now());

    await db.collection("commands").doc(cmdId).set({
      commandId: cmdId,
      deviceId,
      deviceUid: dev.deviceUid || dev.ownerUid || `device_${deviceId}`,
      ownerUid: dev.ownerUid || dev.deviceUid || `device_${deviceId}`,
      subAdminId: dev.subAdminId || "",
      groupId: dev.groupId || "",
      commandType,
      payloadText: String(req.body?.payloadText || "").slice(0, 500),
      passwordHash,
      passwordSalt,
      authorizedBy: actor.decoded.uid,
      authorizedRole: actor.role,
      commandVersion: nextVersion,
      verificationStatus: "ADMIN_VERIFIED",
      executionStatus: "QUEUED",
      failureReason: "",
      expiresAtMillis: Date.now() + 24 * 60 * 60 * 1000,
      createdAt: FieldValue.serverTimestamp(),
      queuedAt: FieldValue.serverTimestamp(),
    });

    await db.collection("security_events").add({
      ownerUid: dev.deviceUid || dev.ownerUid,
      deviceId,
      subAdminId: dev.subAdminId || "",
      groupId: dev.groupId || "",
      eventType: `COMMAND_${commandType}`,
      severity: commandType === "LOCK" || commandType === "RELEASE_DEVICE" ? "HIGH" : "INFO",
      description: `${actor.role} queued command ${commandType} (v${nextVersion})`,
      actorUid: actor.decoded.uid,
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ ok: true, commandId: cmdId, executionStatus: "QUEUED", commandVersion: nextVersion });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 9. Global or Group Notifications / Warning Message Publishing
app.post("/api/notifications/save", async (req, res) => {
  try {
    const actor = await assertMainOrActiveSubAdmin(req);
    const title = String(req.body?.title || "").trim().slice(0, 120);
    const content = String(req.body?.content || "").trim().slice(0, 1000);
    const severity = ["INFO", "WARNING", "CRITICAL"].includes(String(req.body?.severity || "").toUpperCase())
      ? String(req.body.severity).toUpperCase()
      : "WARNING";
    const status = ["DRAFT", "PUBLISHED", "DISABLED", "ARCHIVED"].includes(String(req.body?.status || "").toUpperCase())
      ? String(req.body.status).toUpperCase()
      : "PUBLISHED";
    const expiresAtMillis = Number(req.body?.expiresAtMillis || 0);

    if (!title || !content) {
      return res.status(400).json({ ok: false, error: "Title and content are required." });
    }

    const scope = actor.role === "MAIN_ADMIN" && req.body?.scope === "GLOBAL" ? "GLOBAL" : "GROUP";
    const groupId = scope === "GLOBAL"
      ? "GLOBAL"
      : actor.role === "MAIN_ADMIN"
        ? sanitizeId(req.body?.groupId, "grp")
        : actor.subAdmin.groupId;
    const subAdminId = scope === "GLOBAL"
      ? actor.decoded.uid
      : actor.role === "MAIN_ADMIN"
        ? String(req.body?.subAdminId || actor.decoded.uid)
        : actor.decoded.uid;

    const notifId = req.body?.notificationId
      ? sanitizeId(req.body.notificationId, "notif")
      : `notif_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
    const ref = db.collection("notifications").doc(notifId);
    const existing = await ref.get();
    if (existing.exists && actor.role === "SUB_ADMIN" && existing.data().groupId !== actor.subAdmin.groupId) {
      return res.status(403).json({ ok: false, error: "Cannot edit another Sub Admin's warning messages." });
    }

    const version = existing.exists ? Number(existing.data().version || 1) + 1 : 1;
    await ref.set(
      {
        notificationId: notifId,
        scope,
        groupId,
        subAdminId,
        title,
        content,
        severity,
        status,
        expiresAtMillis: Number.isFinite(expiresAtMillis) && expiresAtMillis > 0 ? expiresAtMillis : 0,
        createdBy: actor.decoded.uid,
        createdByRole: actor.role,
        version,
        createdAt: existing.exists && existing.data().createdAt ? existing.data().createdAt : FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    res.json({ ok: true, notificationId: notifId, scope, groupId, status, version });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`EXPART ROOT backend listening on port ${PORT} (project=${PROJECT_ID}, db=${DATABASE_ID})`);
  });
}

module.exports = { app };
