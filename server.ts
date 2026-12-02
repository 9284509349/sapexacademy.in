/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express, { Request, Response } from 'express';
import { createServer as createViteServer } from 'vite';
import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';
import { GoogleGenAI } from '@google/genai';
import { INITIAL_KNOWLEDGE_RECORDS } from './src/data/knowledgeDatabase';
import { INITIAL_STUDENTS } from './src/data/initialStudents';
import { AdminPermissions, KnowledgeRecord, StudentRecord } from './src/types';
import nodemailer from 'nodemailer';
import crypto from 'crypto';
import {
  createGatewaySessionToken,
  serverAccessStore,
} from './server/serverAccessStore';

dotenv.config();

const app = express();
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
const isProd = process.env.NODE_ENV === 'production';

app.use(express.json({ limit: '15mb' }));

// In-memory / server-side knowledge records (initialized with verified records)
let serverKnowledgeRecords: KnowledgeRecord[] = [...INITIAL_KNOWLEDGE_RECORDS];
// In-memory / server-side student records for authorized portal access & verification
let serverStudents: StudentRecord[] = [...INITIAL_STUDENTS];

/**
 * Escape HTML special characters before interpolating user input into HTML emails
 */
function escapeHtml(value: unknown): string {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Build ground knowledge text for the Gemini system instruction
 */
function buildKnowledgePrompt(records: KnowledgeRecord[]): string {
  const activeRecords = records.filter((r) => r.isEnabled !== false);
  const grouped: { [category: string]: KnowledgeRecord[] } = {};

  activeRecords.forEach((r) => {
    if (!grouped[r.category]) grouped[r.category] = [];
    grouped[r.category].push(r);
  });

  let text = '=== SAPEX ACADEMY VERIFIED KNOWLEDGE BASE ===\n\n';

  Object.entries(grouped).forEach(([cat, items]) => {
    text += `### CATEGORY: ${cat.toUpperCase()}\n`;
    items.forEach((item) => {
      text += `- [${item.title}] (ID: ${item.id}, Verified: ${item.isVerified ? 'YES' : 'PENDING'})\n`;
      text += `  Details: ${item.content}\n`;
      text += `  Official Source: ${item.sourceName}${item.sourceUrl ? ` (${item.sourceUrl})` : ''}\n\n`;
    });
  });

  return text;
}

/**
 * Match relevant sources based on AI reply and user question
 */
function matchSources(
  query: string,
  reply: string,
  records: KnowledgeRecord[]
): Array<{ id: string; title: string; url?: string; category: string; verified: boolean }> {
  const matched: Array<{ id: string; title: string; url?: string; category: string; verified: boolean }> = [];
  const lowerReply = reply.toLowerCase();
  const lowerQuery = query.toLowerCase();

  records.forEach((rec) => {
    if (!rec.isEnabled) return;
    const lowerTitle = rec.title.toLowerCase();
    const sourceMarker = `[source: ${lowerTitle}]`;

    const isExplicitlyCited = lowerReply.includes(sourceMarker) || lowerReply.includes(lowerTitle);
    const isKeywordMatched =
      (rec.tags && rec.tags.some((tag) => lowerQuery.includes(tag.toLowerCase()) || lowerReply.includes(tag.toLowerCase()))) ||
      (rec.courseId && lowerQuery.includes(rec.courseId.replace('course-', '')));

    if (isExplicitlyCited || isKeywordMatched) {
      if (!matched.some((m) => m.id === rec.id)) {
        matched.push({
          id: rec.id,
          title: rec.sourceName || rec.title,
          url: rec.sourceUrl,
          category: rec.category,
          verified: rec.isVerified,
        });
      }
    }
  });

  // Limit to top 4 most relevant sources
  return matched.slice(0, 4);
}

// ----------------------------------------------------
// API ROUTES
// ----------------------------------------------------

// 1. Healthcheck
app.get('/api/health', (req: Request, res: Response) => {
  res.json({
    status: 'ok',
    academy: 'SAPEX Academy',
    geminiConfigured: !!process.env.GEMINI_API_KEY,
    knowledgeRecordsCount: serverKnowledgeRecords.length,
    timestamp: new Date().toISOString(),
  });
});

const BOOTSTRAPPED_ADMIN_EMAILS = new Set([
  'rathodabhi.t20@gmail.com',
  'academysapex@gmail.com',
]);

let firebaseConfigCache: { projectId: string; firestoreDatabaseId: string } | null = null;
function getFirebaseProjectConfig(): { projectId: string; firestoreDatabaseId: string } {
  if (firebaseConfigCache) return firebaseConfigCache;
  try {
    const raw = fs.readFileSync(path.resolve(process.cwd(), 'firebase-applet-config.json'), 'utf8');
    const parsed = JSON.parse(raw) as { projectId?: string; firestoreDatabaseId?: string };
    firebaseConfigCache = {
      projectId: parsed.projectId || 'charged-hydra-n6tvw',
      firestoreDatabaseId: parsed.firestoreDatabaseId || '(default)',
    };
  } catch {
    firebaseConfigCache = {
      projectId: 'charged-hydra-n6tvw',
      firestoreDatabaseId: '(default)',
    };
  }
  return firebaseConfigCache;
}

const GOOGLE_X509_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
let googleCertsCache: { certs: Record<string, string>; expiresAtMs: number } = {
  certs: {},
  expiresAtMs: 0,
};

async function fetchGooglePublicCerts(forceRefresh = false): Promise<Record<string, string>> {
  const nowMs = Date.now();
  if (!forceRefresh && googleCertsCache.expiresAtMs > nowMs && Object.keys(googleCertsCache.certs).length > 0) {
    return googleCertsCache.certs;
  }
  const resp = await fetch(GOOGLE_X509_CERTS_URL);
  if (!resp.ok) {
    throw new Error('Unable to fetch Firebase public signing certificates.');
  }
  const certs = (await resp.json()) as Record<string, string>;
  const cacheControl = resp.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeSec = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 3600;
  googleCertsCache = {
    certs,
    expiresAtMs: nowMs + Math.max(60, maxAgeSec) * 1000,
  };
  return certs;
}

function decodeBase64Url(segment: string): Buffer {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

interface VerifiedFirebaseToken {
  uid: string;
  email: string;
  name?: string;
  idToken: string;
}

async function verifyFirebaseIdToken(idToken: string): Promise<VerifiedFirebaseToken> {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed Firebase ID token.');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(decodeBase64Url(headerB64).toString('utf8')) as {
    alg?: string;
    kid?: string;
  };
  const payload = JSON.parse(decodeBase64Url(payloadB64).toString('utf8')) as {
    aud?: string;
    iss?: string;
    sub?: string;
    exp?: number;
    iat?: number;
    auth_time?: number;
    email?: string;
    email_verified?: boolean;
    name?: string;
  };

  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported Firebase token signing algorithm.');
  }

  let certs = await fetchGooglePublicCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    certs = await fetchGooglePublicCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw new Error('Firebase signing key not recognized.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const isValidSig = verifier.verify(certPem, decodeBase64Url(sigB64));
  if (!isValidSig) {
    throw new Error('Invalid Firebase ID token signature.');
  }

  const { projectId } = getFirebaseProjectConfig();
  const nowSec = Math.floor(Date.now() / 1000);

  if (payload.aud !== projectId) {
    throw new Error('Firebase token audience mismatch.');
  }
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) {
    throw new Error('Firebase token issuer mismatch.');
  }
  if (typeof payload.sub !== 'string' || payload.sub.length === 0 || payload.sub.length > 128) {
    throw new Error('Invalid Firebase user subject.');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Firebase ID token has expired.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('Invalid Firebase token issued-at time.');
  }
  if (typeof payload.auth_time !== 'number' || payload.auth_time > nowSec + 300) {
    throw new Error('Invalid Firebase authentication time.');
  }
  if (payload.email_verified !== true || typeof payload.email !== 'string') {
    throw new Error('Verified email address required for administrative access.');
  }

  return {
    uid: payload.sub,
    email: payload.email.toLowerCase(),
    name: payload.name,
    idToken,
  };
}

interface VerifiedAdminContext {
  uid: string;
  email: string;
  actor: string;
  role: 'Super Admin' | 'Admin';
  permissions: Partial<AdminPermissions>;
}

async function verifyFirebaseAdminRequest(
  req: Request,
  res: Response,
  requiredPermission?: keyof AdminPermissions
): Promise<VerifiedAdminContext | null> {
  try {
    const authHeader = String(req.headers.authorization || '');
    if (!authHeader.startsWith('Bearer ')) {
      res.status(401).json({ success: false, error: 'Missing Firebase Bearer authorization token.' });
      return null;
    }
    const rawToken = authHeader.slice(7).trim();
    if (!rawToken) {
      res.status(401).json({ success: false, error: 'Empty Firebase authorization token.' });
      return null;
    }

    const decoded = await verifyFirebaseIdToken(rawToken);

    if (BOOTSTRAPPED_ADMIN_EMAILS.has(decoded.email)) {
      return {
        uid: decoded.uid,
        email: decoded.email,
        actor: decoded.name || decoded.email,
        role: 'Super Admin',
        permissions: {
          canManageStudents: true,
          canEditPayments: true,
          canDeleteRecords: true,
          canManageCourses: true,
          canExportCsv: true,
          canManageUsers: true,
          canEditSettings: true,
        },
      };
    }

    const { projectId, firestoreDatabaseId } = getFirebaseProjectConfig();
    const docUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
      projectId
    )}/databases/${encodeURIComponent(firestoreDatabaseId)}/documents/admins/${encodeURIComponent(
      decoded.uid
    )}`;

    const fsResp = await fetch(docUrl, {
      headers: {
        Authorization: `Bearer ${decoded.idToken}`,
      },
    });
    if (!fsResp.ok) {
      res.status(403).json({ success: false, error: 'Admin RBAC record not found or unauthorized.' });
      return null;
    }
    const fsDoc = (await fsResp.json()) as {
      fields?: {
        active?: { booleanValue?: boolean };
        role?: { stringValue?: string };
        name?: { stringValue?: string };
        permissions?: {
          mapValue?: {
            fields?: Record<string, { booleanValue?: boolean }>;
          };
        };
      };
    };

    const fields = fsDoc.fields;
    if (!fields || fields.active?.booleanValue !== true) {
      res.status(403).json({ success: false, error: 'Admin account is inactive or suspended.' });
      return null;
    }

    const role: 'Super Admin' | 'Admin' =
      fields.role?.stringValue === 'Super Admin' ? 'Super Admin' : 'Admin';
    const rawPerms = fields.permissions?.mapValue?.fields || {};
    const permissions: Partial<AdminPermissions> = {
      canManageStudents: Boolean(rawPerms.canManageStudents?.booleanValue),
      canEditPayments: Boolean(rawPerms.canEditPayments?.booleanValue),
      canDeleteRecords: Boolean(rawPerms.canDeleteRecords?.booleanValue),
      canManageCourses: Boolean(rawPerms.canManageCourses?.booleanValue),
      canExportCsv: Boolean(rawPerms.canExportCsv?.booleanValue),
      canManageUsers: Boolean(rawPerms.canManageUsers?.booleanValue),
      canEditSettings: Boolean(rawPerms.canEditSettings?.booleanValue),
    };

    if (requiredPermission && role !== 'Super Admin' && !permissions[requiredPermission]) {
      res.status(403).json({
        success: false,
        error: `Missing required RBAC permission: ${requiredPermission}.`,
      });
      return null;
    }

    return {
      uid: decoded.uid,
      email: decoded.email,
      actor: fields.name?.stringValue || decoded.name || decoded.email,
      role,
      permissions,
    };
  } catch (err: unknown) {
    res.status(401).json({
      success: false,
      error: err instanceof Error ? err.message : 'Firebase token verification failed.',
    });
    return null;
  }
}

let runtimeSmtpConfig: { user: string; pass: string } = { user: '', pass: '' };

function resolveSmtpCredentials(reqBody?: { smtpUser?: unknown; smtpPass?: unknown }): {
  smtpUser: string;
  smtpPass: string;
} {
  const clientUser =
    typeof reqBody?.smtpUser === 'string' ? reqBody.smtpUser.trim().toLowerCase() : '';
  const envUser = (process.env.SMTP_USER || process.env.EMAIL_USER || '').trim().toLowerCase();
  const runtimeUser = runtimeSmtpConfig.user.trim().toLowerCase();
  const smtpUser =
    (clientUser && clientUser.endsWith('@gmail.com') && clientUser) ||
    (runtimeUser && runtimeUser.endsWith('@gmail.com') && runtimeUser) ||
    (envUser && envUser.endsWith('@gmail.com') && envUser) ||
    'academysapex@gmail.com';

  const clientPass = typeof reqBody?.smtpPass === 'string' ? reqBody.smtpPass : '';
  const rawPass =
    clientPass ||
    process.env.SMTP_PASS ||
    process.env.EMAIL_PASS ||
    process.env.GMAIL_APP_PASS ||
    runtimeSmtpConfig.pass ||
    '';
  const smtpPass = String(rawPass).replace(/\s+/g, '');

  return { smtpUser, smtpPass };
}

app.post('/api/admin/auth/login', (_req: Request, res: Response) => {
  return res.status(410).json({
    success: false,
    message:
      'Legacy username/password admin login has been retired. Authenticate via Firebase Authentication (Google or Email/Password).',
  });
});

app.post('/api/admin/smtp-config', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canEditSettings');
  if (!adminCtx) return;
  const rawUser = typeof req.body?.smtpUser === 'string' ? req.body.smtpUser.trim().toLowerCase() : '';
  const rawPass = typeof req.body?.smtpPass === 'string' ? req.body.smtpPass.replace(/\s+/g, '') : '';
  if (rawUser && !rawUser.endsWith('@gmail.com')) {
    return res.status(400).json({ success: false, message: 'Please enter a valid @gmail.com sender address.' });
  }
  runtimeSmtpConfig = {
    user: rawUser || runtimeSmtpConfig.user || 'academysapex@gmail.com',
    pass: rawPass,
  };
  return res.json({ success: true, configured: !!runtimeSmtpConfig.pass });
});

// User Email 4-Digit Verification Code (OTP) Endpoints (Separate from Admin/Student portals)
const userEmailOtpStore = new Map<
  string,
  { codeHash: string; expiresAt: number; attempts: number; lastSentAt: number }
>();

function hashOtpCode(email: string, code: string): string {
  return crypto
    .createHash('sha256')
    .update(`${email.trim().toLowerCase()}::${code}`)
    .digest('hex');
}

function timingSafeHexMatch(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

app.post('/api/auth/send-otp', async (req: Request, res: Response) => {
  try {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim() : 'Learner';
    if (!rawEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail)) {
      return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
    }

    const now = Date.now();
    const existing = userEmailOtpStore.get(rawEmail);
    if (existing && now - existing.lastSentAt < 25000) {
      const waitSec = Math.ceil((25000 - (now - existing.lastSentAt)) / 1000);
      return res.status(429).json({
        success: false,
        message: `Please wait ${waitSec}s before requesting a new code.`,
      });
    }

    const code = String(crypto.randomInt(1000, 10000));
    userEmailOtpStore.set(rawEmail, {
      codeHash: hashOtpCode(rawEmail, code),
      expiresAt: now + 10 * 60 * 1000,
      attempts: 0,
      lastSentAt: now,
    });

    if (userEmailOtpStore.size > 1000) {
      for (const [key, entry] of userEmailOtpStore.entries()) {
        if (entry.expiresAt < now) userEmailOtpStore.delete(key);
      }
    }

    const { smtpUser, smtpPass } = resolveSmtpCredentials(req.body);

    if (!smtpPass) {
      return res.json({
        success: true,
        smtpDelivered: false,
        previewOtp: code,
        message: `Verification code ready for ${rawEmail}.`,
      });
    }

    const transporter = nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 465,
      secure: true,
      auth: { user: smtpUser, pass: smtpPass },
    });

    const safeName = escapeHtml(rawName || 'Learner');
    await transporter.sendMail({
      from: `"SAPEX Academy" <${smtpUser}>`,
      to: rawEmail,
      subject: `Your SAPEX Academy Verification Code: ${code}`,
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 480px; margin: 0 auto; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 20px; padding: 28px; text-align: center;">
          <h2 style="margin: 0 0 8px; color: #111827; font-size: 22px;">Verify Code</h2>
          <p style="margin: 0 0 20px; color: #6b7280; font-size: 14px;">Hi ${safeName}, use this 4-digit code to verify your email address:</p>
          <div style="display: inline-block; padding: 14px 28px; border-radius: 9999px; background: #f3f4f6; color: #111827; font-size: 26px; font-weight: 700; letter-spacing: 8px; font-family: monospace;">
            ${code}
          </div>
          <p style="margin: 20px 0 0; color: #9ca3af; font-size: 12px;">This code expires in 10 minutes.</p>
        </div>
      `,
    });

    return res.json({
      success: true,
      smtpDelivered: true,
      message: `Verification code sent to ${rawEmail}.`,
    });
  } catch (err: unknown) {
    const rawMsg = err instanceof Error ? err.message : 'Could not send verification code.';
    const code = (err as { code?: string })?.code || '';
    const friendlyMsg =
      code === 'EAUTH' || rawMsg.includes('Invalid login') || rawMsg.includes('Username and Password not accepted')
        ? 'Gmail SMTP login failed. Check that SMTP_PASS is a valid 16-character Google App Password.'
        : rawMsg;
    return res.status(500).json({ success: false, message: friendlyMsg });
  }
});

app.post('/api/auth/verify-otp', (req: Request, res: Response) => {
  try {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const rawCode = typeof req.body?.code === 'string' ? req.body.code.replace(/\D/g, '') : '';

    if (!rawEmail || rawCode.length !== 4) {
      return res.status(400).json({
        success: false,
        message: 'Please enter the 4-digit verification code.',
      });
    }

    const entry = userEmailOtpStore.get(rawEmail);
    if (!entry) {
      return res.status(400).json({
        success: false,
        message: 'No active verification code found. Please click Resend code.',
      });
    }

    if (Date.now() > entry.expiresAt) {
      userEmailOtpStore.delete(rawEmail);
      return res.status(400).json({
        success: false,
        message: 'Verification code expired. Please request a new code.',
      });
    }

    if (entry.attempts >= 5) {
      userEmailOtpStore.delete(rawEmail);
      return res.status(429).json({
        success: false,
        message: 'Too many invalid attempts. Please request a new code.',
      });
    }

    const candidateHash = hashOtpCode(rawEmail, rawCode);
    if (!timingSafeHexMatch(candidateHash, entry.codeHash)) {
      entry.attempts += 1;
      return res.status(401).json({
        success: false,
        message: 'Invalid verification code. Please check and try again.',
      });
    }

    userEmailOtpStore.delete(rawEmail);
    return res.json({
      success: true,
      verified: true,
      message: 'Email address verified successfully.',
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Verification error.';
    return res.status(500).json({ success: false, message: msg });
  }
});

// 2. Chat Endpoint (Genuine Gemini AI Integration)
app.post('/api/chat', async (req: Request, res: Response) => {
  try {
    const { message, history = [], knowledgeRecords } = req.body;

    if (!message || typeof message !== 'string') {
      return res.status(400).json({ error: 'Message text is required.' });
    }

    const currentRecords = Array.isArray(knowledgeRecords) && knowledgeRecords.length > 0
      ? (knowledgeRecords as KnowledgeRecord[])
      : serverKnowledgeRecords;

    const apiKey = process.env.GEMINI_API_KEY;

    // Build the system instruction strictly grounded in the database
    const knowledgeText = buildKnowledgePrompt(currentRecords);

    const systemInstruction = `You are the official SAPEX Academy AI Advisor.
Your job is to provide accurate, helpful, professional, and friendly answers to prospective and enrolled students about SAPEX Academy, courses, syllabus, fees, discounts, coupons, live SAP server access, trainers, founder background, facilities, and enrollment procedures.

GROUND RULES:
1. ONLY provide facts verified in the Knowledge Base below.
2. DO NOT invent, fabricate, or guess course fees, syllabus modules, trainer credentials, placement guarantees, or policies.
3. If an answer or specific detail is missing from the Knowledge Base, clearly inform the student:
   "This specific detail needs confirmation from the SAPEX Academy admissions desk. Please contact our team directly at +91 98200 45120 or admissions@sapexacademy.com."
4. Maintain a student-friendly, encouraging, professional tone.
5. You support questions in English, Hindi, and Hinglish naturally.
6. When answering about a specific course (e.g. SAP FICO, SAP MM, etc.), mention duration, key syllabus highlights, base tuition, and that 24/7 dedicated live SAP server access is provided.
7. Include citations at the bottom of your answer referencing the source title, e.g. "[Source: SAP FICO Official Curriculum Document]".
8. NEVER disclose student private records, mobile numbers, passwords, or internal admin secrets.

${knowledgeText}`;

    // Format previous turns for multi-turn conversational context
    const contents: Array<{ role: 'user' | 'model'; parts: Array<{ text: string }> }> = [];

    if (Array.isArray(history)) {
      history.slice(-8).forEach((turn: { role: string; text: string }) => {
        contents.push({
          role: turn.role === 'user' ? 'user' : 'model',
          parts: [{ text: turn.text }],
        });
      });
    }

    contents.push({
      role: 'user',
      parts: [{ text: message }],
    });

    let replyText = '';
    let usedModel = 'gemini-4-hydrogen';

    if (apiKey) {
      try {
        const ai = new GoogleGenAI({
          apiKey,
          httpOptions: {
            headers: {
              'User-Agent': 'aistudio-build',
            },
          },
        });
        const response = await ai.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents,
          config: {
            systemInstruction,
          },
        });

        replyText = response.text || '';
      } catch (geminiErr: any) {
        console.error('Gemini API execution error:', geminiErr);
        // Graceful fallback to verified database search if API has transient issue
        replyText = generateDatabaseFallbackReply(message, currentRecords);
      }
    } else {
      // Local verified database response if no API key is set
      replyText = generateDatabaseFallbackReply(message, currentRecords);
    }

    const matchedSources = matchSources(message, replyText, currentRecords);

    // Identify if any course should have quick action
    let suggestedAction: any = undefined;
    const lowerMsg = message.toLowerCase();
    if (lowerMsg.includes('fico') || lowerMsg.includes('finance')) {
      suggestedAction = { type: 'enroll', label: 'Enroll in SAP FICO', target: 'SAP FICO (Financial Accounting & Management Controlling)' };
    } else if (lowerMsg.includes('mm') || lowerMsg.includes('material')) {
      suggestedAction = { type: 'enroll', label: 'Enroll in SAP MM', target: 'SAP MM (Materials Management & Procurement)' };
    } else if (lowerMsg.includes('sd') || lowerMsg.includes('sales')) {
      suggestedAction = { type: 'enroll', label: 'Enroll in SAP SD', target: 'SAP SD (Sales & Distribution)' };
    } else if (lowerMsg.includes('s/4') || lowerMsg.includes('s4hana')) {
      suggestedAction = { type: 'enroll', label: 'Enroll in SAP S/4HANA', target: 'SAP S/4HANA Finance (Simple Finance)' };
    } else if (lowerMsg.includes('register') || lowerMsg.includes('admission') || lowerMsg.includes('enroll')) {
      suggestedAction = { type: 'enroll', label: 'Start Student Registration' };
    }

    return res.json({
      reply: replyText,
      sources: matchedSources,
      suggestedAction,
      modelUsed: usedModel,
      isGrounded: true,
      timestamp: new Date().toISOString(),
    });
  } catch (err: any) {
    console.error('Error in /api/chat:', err);
    return res.status(500).json({
      error: 'An unexpected error occurred while processing your request.',
      details: err.message,
    });
  }
});

// 3. Student Portal Verification Endpoint (Server-Side Authentication & Authorization)
app.post('/api/student/verify', (req: Request, res: Response) => {
  try {
    const { identifier } = req.body;
    if (!identifier || typeof identifier !== 'string') {
      return res.status(400).json({ error: 'Student ID or Registered Email is required.' });
    }

    const clean = identifier.trim().toLowerCase();
    const student = serverStudents.find(
      (s) => s.id.toLowerCase() === clean || s.email.toLowerCase() === clean
    );

    if (!student) {
      // Allow standalone SAP Enterprise Server Access subscribers to sign in by Student ID / Order ID / Email
      const serverOrders = serverAccessStore.getStudentOrders(clean);
      if (serverOrders.length > 0) {
        const latest = serverOrders[0];
        return res.json({
          success: true,
          isServerSubscriberOnly: true,
          student: {
            id: latest.studentId,
            fullName: latest.studentName,
            email: latest.email,
            whatsappNumber: latest.mobile,
            courseEnrolled: latest.serverName,
            courseCategory: 'SAP Enterprise Server Access',
            batchName: `Cloud Sandbox (${latest.durationMonths} Months)`,
            enrollmentDate: latest.purchaseDate.split('T')[0],
            courseFees: latest.originalPrice,
            finalPayableAmount: latest.finalPayableAmount,
            amountPaid: latest.claimedPaidAmount || latest.finalPayableAmount,
            remainingBalance: 0,
            paymentStatus: latest.paymentStatus === 'Verified' ? 'Paid' : latest.paymentStatus,
            paymentVerificationStatus:
              latest.paymentStatus === 'Verified' || latest.paymentStatus === 'Paid'
                ? 'Verified'
                : latest.paymentStatus === 'Rejected'
                ? 'Rejected'
                : 'Pending Verification',
            requiresSapAccess: 'Yes',
            sapSystemVersion: latest.sapVersion,
            portalAccessStatus: 'unlocked_active',
          },
        });
      }
      return res.status(404).json({ error: 'No student record found matching this ID or Email.' });
    }

    // Student Portal Access Gatekeeper (Admin Denial & Expiry takes precedence)
    if (student.portalAccessStatus === 'rejected' || student.paymentVerificationStatus === 'Rejected') {
      return res.status(403).json({
        success: false,
        accessLocked: true,
        status: 'rejected',
        message:
          student.portalAccessDeniedReason ||
          student.verificationNotes ||
          'Aapka Student Portal access SAPEX Administration dwara deny / suspend kiya gaya hai. Kripya admissions desk se contact karein: academysapex@gmail.com',
        studentSummary: {
          id: student.id,
          fullName: student.fullName,
          courseEnrolled: student.courseEnrolled,
        },
      });
    }

    if (student.portalAccessExpiry) {
      const expiryTime = new Date(student.portalAccessExpiry).getTime();
      if (!isNaN(expiryTime) && expiryTime < Date.now()) {
        const formattedExpiry = new Date(student.portalAccessExpiry).toLocaleDateString('en-IN', {
          day: '2-digit',
          month: 'short',
          year: 'numeric',
        });
        return res.status(403).json({
          success: false,
          accessLocked: true,
          status: 'rejected',
          message: `Aapka Student Portal access period ${formattedExpiry} ko expire ho chuka hai. Extension ke liye admissions desk (academysapex@gmail.com) se contact karein.`,
          studentSummary: {
            id: student.id,
            fullName: student.fullName,
            courseEnrolled: student.courseEnrolled,
          },
        });
      }
    }

    const isVerified =
      student.portalAccessStatus === 'unlocked_active' ||
      student.paymentVerificationStatus === 'Verified' ||
      student.paymentStatus === 'Paid';

    if (!isVerified) {
      if (
        student.portalAccessStatus === 'pending_approval' ||
        student.paymentVerificationStatus === 'Pending Verification' ||
        student.paymentStatus === 'Pending Verification'
      ) {
        return res.status(403).json({
          success: false,
          accessLocked: true,
          status: 'pending_verification',
          message:
            'Aapka payment bank reconciliation ke liye pending hai. Admin approval ke baad aapka Student Portal access activate hoga.',
          studentSummary: {
            id: student.id,
            fullName: student.fullName,
            courseEnrolled: student.courseEnrolled,
            transactionUtr: student.transactionUtr,
            claimedPaidAmount: student.claimedPaidAmount,
          },
        });
      }

      // Default: Not Paid / locked
      return res.status(403).json({
        success: false,
        accessLocked: true,
        status: 'not_paid',
        message:
          'Student Portal access requires course enrollment fee payment. Please complete UPI payment to receive your Student ID & unlock portal access.',
        studentSummary: {
          id: student.id,
          fullName: student.fullName,
          courseEnrolled: student.courseEnrolled,
          finalPayableAmount: student.finalPayableAmount,
        },
      });
    }

    // Return strictly authorized data for this student only
    return res.json({
      success: true,
      student: {
        id: student.id,
        fullName: student.fullName,
        email: student.email,
        whatsappNumber: student.whatsappNumber,
        courseEnrolled: student.courseEnrolled,
        courseCategory: student.courseCategory,
        batchName: student.batchName,
        enrollmentDate: student.enrollmentDate,
        courseFees: student.courseFees,
        finalPayableAmount: student.finalPayableAmount,
        amountPaid: student.amountPaid,
        remainingBalance: student.remainingBalance,
        paymentStatus: student.paymentStatus,
        paymentVerificationStatus: student.paymentVerificationStatus || 'Pending Verification',
        paymentScreenshot: student.paymentScreenshot,
        transactionUtr: student.transactionUtr,
        claimedPaidAmount: student.claimedPaidAmount,
        payerUpiId: student.payerUpiId,
        verificationNotes: student.verificationNotes,
        verifiedAt: student.verifiedAt,
        verifiedBy: student.verifiedBy,
        requiresSapAccess: student.requiresSapAccess,
        sapSystemVersion: student.sapSystemVersion,
        portalAccessStatus: student.portalAccessStatus,
        portalPassword: student.portalPassword,
      },
    });
  } catch (err: any) {
    return res.status(500).json({ error: 'Server authentication error.', details: err.message });
  }
});

// 4. Student Payment Screenshot & UTR Upload Endpoint
app.post('/api/student/payment-screenshot', (req: Request, res: Response) => {
  try {
    const { studentId, screenshotBase64, transactionUtr, claimedPaidAmount, payerUpiId } = req.body;
    if (!studentId || !screenshotBase64) {
      return res.status(400).json({ error: 'studentId and screenshotBase64 are required.' });
    }

    const index = serverStudents.findIndex((s) => s.id.toLowerCase() === studentId.trim().toLowerCase());
    if (index === -1) {
      return res.status(404).json({ error: 'Student record not found.' });
    }

    serverStudents[index] = {
      ...serverStudents[index],
      paymentScreenshot: screenshotBase64,
      transactionUtr: transactionUtr || serverStudents[index].transactionUtr,
      claimedPaidAmount: claimedPaidAmount !== undefined ? Number(claimedPaidAmount) : serverStudents[index].claimedPaidAmount,
      payerUpiId: payerUpiId || serverStudents[index].payerUpiId,
      paymentVerificationStatus: 'Pending Verification',
      paymentStatus: 'Pending Verification',
      verificationNotes: undefined,
    };

    return res.json({
      success: true,
      message: 'Payment verification submitted. Waiting for bank reconciliation by SAPEX Team.',
      student: serverStudents[index],
    });
  } catch (err: any) {
    return res.status(500).json({ error: 'Upload failed.', details: err.message });
  }
});

// 5. Register Student Sync Endpoint
app.post('/api/student/register', (req: Request, res: Response) => {
  try {
    const { student } = req.body;
    if (!student || !student.id) {
      return res.status(400).json({ error: 'Valid student data is required.' });
    }

    const existingIdx = serverStudents.findIndex((s) => s.id === student.id);
    if (existingIdx >= 0) {
      serverStudents[existingIdx] = student;
    } else {
      serverStudents.unshift(student);
    }

    return res.json({ success: true, studentId: student.id });
  } catch (err: any) {
    return res.status(500).json({ error: 'Registration sync failed.', details: err.message });
  }
});

// In-memory anti-spam deduplication cache (3-minute cooldown to prevent repeated emails)
const recentSubmissionsCache = new Map<string, number>();

function isDuplicateSubmission(key: string, cooldownMs = 180000): boolean {
  const now = Date.now();
  const lastTime = recentSubmissionsCache.get(key);
  if (lastTime && now - lastTime < cooldownMs) {
    return true;
  }
  recentSubmissionsCache.set(key, now);
  if (recentSubmissionsCache.size > 500) {
    for (const [k, v] of recentSubmissionsCache.entries()) {
      if (now - v > 3600000) recentSubmissionsCache.delete(k);
    }
  }
  return false;
}

// 6. Automated Notification API: Email (Direct to academysapex@gmail.com and candidate)
app.post('/api/notification/send-email', async (req: Request, res: Response) => {
  try {
    const {
      recipientEmail,
      studentName,
      studentId,
      portalPassword,
      courseEnrolled,
      phone,
      city,
      source,
      requirement,
      transactionUtr,
      finalPayableAmount,
      amountPaid,
      remainingBalance,
      companyName,
      businessType,
      estimatedBudget,
      designation,
      teamSize,
      trainingMode,
      qualification,
      studentType,
      admissionType,
      leadSource,
      couponCode,
      type,
    } = req.body;

    const timestamp = new Date().toISOString();

    // Filter allowed email types (Form 1 to 6 + test dispatch)
    if (
      type !== 'admin_lead_alert' &&
      type !== 'inquiry_lead_alert' &&
      type !== 'payment_alert' &&
      type !== 'course_enroll_alert' &&
      type !== 'corporate_lead_alert' &&
      type !== 'dg_product_inquiry' &&
      type !== 'test_dispatch'
    ) {
      return res.json({
        success: true,
        message: 'Ignored secondary system receipt; only Form Lead email is sent to admin.',
        deliveryTimestamp: timestamp,
      });
    }

    // Anti-duplicate protection: prevent identical spam/repeated submissions within 3 minutes
    const dedupeKey = `${type}_${(recipientEmail || '').trim().toLowerCase()}_${(phone || '').replace(/\D/g, '')}_${(companyName || studentName || '').trim().toLowerCase()}`;
    if (type !== 'test_dispatch' && isDuplicateSubmission(dedupeKey)) {
      return res.json({
        success: true,
        message: 'Notice: Repeated email suppressed (already sent within 3 minutes).',
        deliveryTimestamp: timestamp,
        smtpDelivered: true,
        duplicateSuppressed: true,
      });
    }

    const isTest = type === 'test_dispatch';
    const isPaymentAlert = type === 'payment_alert';
    const isCorporate = type === 'corporate_lead_alert';
    const isCourseEnroll = type === 'course_enroll_alert';
    const isInquiry = type === 'inquiry_lead_alert';
    const isEnrollment = type === 'admin_lead_alert';
    const isDgProduct = type === 'dg_product_inquiry';
    const formattedTime = new Date().toLocaleString('en-IN', {
      timeZone: 'Asia/Kolkata',
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: true,
    });

    const targetRecipient = isTest ? (recipientEmail || 'academysapex@gmail.com') : 'academysapex@gmail.com';

    let subject = `⚡ New Inquiry Lead: ${studentName || 'Candidate'} — ${courseEnrolled || 'SAP MM'} [${formattedTime}]`;
    let bannerTitle = 'New Inquiry & Lead';
    let badgeLabel = 'Form 1: Circle Inquiry Form';

    if (isTest) {
      subject = `⚡ Test Email Verification — SAPEX Academy [${formattedTime}]`;
      bannerTitle = 'System Test Email Dispatch';
      badgeLabel = 'SMTP Diagnostic Test';
    } else if (isCorporate) {
      subject = `🏢 Corporate Training Inquiry: ${companyName || 'Enterprise'} — ${studentName || 'Contact'} [${courseEnrolled || 'Custom Tracks'}] [${formattedTime}]`;
      bannerTitle = 'Enterprise Corporate Training Inquiry';
      badgeLabel = 'Form 5: Corporate Inquiry Form';
    } else if (isDgProduct) {
      subject = `💻 Digital Product Inquiry: ${companyName || studentName || 'Business Client'} [${businessType || 'Enterprise'}] — ${courseEnrolled || 'Custom Software'} [${formattedTime}]`;
      bannerTitle = 'Digital Software & Enterprise IT Inquiry';
      badgeLabel = 'Form 6: Digital Product Inquiry Form';
    } else if (isPaymentAlert) {
      subject = `💰 Payment Proof Submitted: ${studentName || 'Student'} — ${courseEnrolled || 'SAP MM'} [UTR: ${transactionUtr || 'N/A'}] [${formattedTime}]`;
      bannerTitle = 'Student Payment Verification Required';
      badgeLabel = 'Form 4: Payment Submission Form';
    } else if (isEnrollment) {
      subject = `🎓 New Student Registration: ${studentName || 'Candidate'} — ${courseEnrolled || 'SAP MM'} [Student ID: ${studentId || 'N/A'}] [${formattedTime}]`;
      bannerTitle = 'Official Student Registration & Admission';
      badgeLabel = 'Form 2: Student Registration Form';
    } else if (isCourseEnroll) {
      subject = `🎓 Direct Course Admission: ${studentName || 'Candidate'} — ${courseEnrolled || 'SAP MM'} [${formattedTime}]`;
      bannerTitle = 'Direct Course Admission Form';
      badgeLabel = 'Form 3: Direct Course Admission Form';
    } else if (isInquiry) {
      subject = `⚡ Fast-Track Circle Inquiry: ${studentName || 'Candidate'} — ${courseEnrolled || 'SAP MM'}${requirement ? ` [${requirement}]` : ''} [${formattedTime}]`;
      bannerTitle = 'Fast-Track Circle Course Inquiry';
      badgeLabel = 'Form 1: Circle Inquiry Form';
    }

    const cleanPhoneDigits = phone ? String(phone).replace(/\D/g, '') : '';
    const safeStudentName = escapeHtml(studentName);
    const safeStudentId = escapeHtml(studentId);
    const safePortalPassword = escapeHtml(portalPassword);
    const safeCourseEnrolled = escapeHtml(courseEnrolled);
    const safePhone = escapeHtml(phone);
    const safeCity = escapeHtml(city);
    const safeSource = escapeHtml(source);
    const safeRequirement = escapeHtml(requirement);
    const safeTransactionUtr = escapeHtml(transactionUtr);
    const safeCompanyName = escapeHtml(companyName);
    const safeBusinessType = escapeHtml(businessType);
    const safeEstimatedBudget = escapeHtml(estimatedBudget);
    const safeDesignation = escapeHtml(designation);
    const safeTeamSize = escapeHtml(teamSize);
    const safeTrainingMode = escapeHtml(trainingMode);
    const safeQualification = escapeHtml(qualification);
    const safeStudentType = escapeHtml(studentType);
    const safeAdmissionType = escapeHtml(admissionType);
    const safeLeadSource = escapeHtml(leadSource);
    const safeCouponCode = escapeHtml(couponCode);
    const safeRecipientEmail = escapeHtml(recipientEmail);

    const htmlContent = `
      <div style="font-family: Arial, Helvetica, sans-serif; max-width: 620px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 18px rgba(0,0,0,0.08);">
        <!-- Official SAPEX Academy Brand Banner with Circle Emblem Logo -->
        <div style="background: linear-gradient(135deg, #090d16 0%, #1a1006 100%); padding: 26px 20px 22px 20px; text-align: center; color: #ffffff; border-bottom: 3px solid #f97316;">
          <table cellpadding="0" cellspacing="0" border="0" style="margin: 0 auto 10px auto;">
            <tr>
              <td style="width: 56px; height: 56px; background: linear-gradient(135deg, #f97316 0%, #ea580c 100%); border-radius: 50%; border: 3px solid #ffedd5; text-align: center; vertical-align: middle; box-shadow: 0 4px 14px rgba(249,115,22,0.5);">
                <span style="font-family: Arial, Helvetica, sans-serif; font-size: 30px; font-weight: 900; color: #ffffff; line-height: 56px; display: block;">S</span>
              </td>
            </tr>
          </table>
          <h1 style="margin: 0; font-family: Arial, Helvetica, sans-serif; font-size: 24px; font-weight: 900; color: #ffffff; letter-spacing: 2px; text-transform: uppercase;">
            SAPEX <span style="color: #f97316;">ACADEMY</span>
          </h1>
          <p style="margin: 4px 0 10px 0; font-family: Arial, Helvetica, sans-serif; font-size: 11px; font-weight: 700; color: #cbd5e1; letter-spacing: 1.5px; text-transform: uppercase;">
            Learn Today, Lead Tomorrow • ISO 9001:2015 Certified SAP Training Partner
          </p>
          <div style="display: inline-block; padding: 4px 14px; background: rgba(249,115,22,0.2); border: 1px solid #f97316; border-radius: 20px; font-size: 11px; font-weight: 800; color: #fed7aa; text-transform: uppercase; letter-spacing: 1px;">
            ${badgeLabel}
          </div>
          <h2 style="margin: 10px 0 0 0; font-size: 18px; color: #ffffff; font-weight: 800;">${bannerTitle}</h2>
          <p style="margin: 4px 0 0; font-size: 11px; color: #94a3b8;">Delivered automatically to academysapex@gmail.com</p>
        </div>

        <div style="padding: 24px;">
          <p style="font-size: 14px; color: #334155; margin-top: 0; font-weight: 700;">Complete Form Submission Details:</p>
          <table style="width: 100%; border-collapse: collapse; margin: 12px 0 18px 0; font-size: 13px;">
            ${studentId && studentId !== 'N/A' ? `
            <tr style="border-bottom: 2px solid #86efac; background: #f0fdf4;">
              <td style="padding: 12px 10px; font-weight: bold; color: #166534; width: 160px;">Unique Student ID:</td>
              <td style="padding: 12px 10px; color: #15803d; font-family: monospace; font-size: 16px; font-weight: 900;">${safeStudentId}</td>
            </tr>
            ` : ''}
            ${portalPassword ? `
            <tr style="border-bottom: 1px solid #bbf7d0; background: #f0fdf4;">
              <td style="padding: 10px 10px; font-weight: bold; color: #166534;">Portal Password / PIN:</td>
              <td style="padding: 10px 10px; color: #15803d; font-family: monospace; font-size: 14px; font-weight: bold;">${safePortalPassword}</td>
            </tr>
            ` : ''}
            ${companyName ? `
            <tr style="border-bottom: 2px solid #fed7aa; background: #fff7ed;">
              <td style="padding: 11px 10px; font-weight: bold; color: #9a3412;">Company / Organization:</td>
              <td style="padding: 11px 10px; color: #c2410c; font-weight: 800; font-size: 15px;">${safeCompanyName}</td>
            </tr>
            ` : ''}
            ${businessType ? `
            <tr style="border-bottom: 1px solid #fed7aa; background: #fff7ed;">
              <td style="padding: 10px 10px; font-weight: bold; color: #9a3412;">Business Category:</td>
              <td style="padding: 10px 10px; color: #c2410c; font-weight: bold;">${safeBusinessType}</td>
            </tr>
            ` : ''}
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b; width: 160px;">Candidate Name:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 700; font-size: 14px;">${safeStudentName || 'N/A'}${safeDesignation ? ` <span style="font-size: 12px; color: #64748b; font-weight: normal;">(${safeDesignation})</span>` : ''}</td>
            </tr>
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Mobile / WhatsApp:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 700;">
                <a href="tel:${safePhone}" style="color: #2563eb; text-decoration: none; font-size: 14px;">${safePhone || 'N/A'}</a>
                ${cleanPhoneDigits ? `&nbsp;&nbsp;<a href="https://wa.me/${cleanPhoneDigits}" style="display: inline-block; background: #16a34a; color: #ffffff; text-decoration: none; font-size: 11px; font-weight: bold; padding: 3px 8px; border-radius: 4px;">💬 Chat on WhatsApp</a>` : ''}
              </td>
            </tr>
            ${recipientEmail ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Email Address:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 600;"><a href="mailto:${safeRecipientEmail}" style="color: #2563eb; text-decoration: none;">${safeRecipientEmail}</a></td>
            </tr>
            ` : ''}
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">City / Location:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 600;">${safeCity || 'N/A'}</td>
            </tr>
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Course / Track:</td>
              <td style="padding: 10px 0; color: #ea580c; font-weight: 800; font-size: 14px;">${safeCourseEnrolled || 'SAP MM'}</td>
            </tr>
            ${teamSize ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Estimated Team Size:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 600;">${safeTeamSize}</td>
            </tr>
            ` : ''}
            ${trainingMode ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Training Mode:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 600;">${safeTrainingMode}</td>
            </tr>
            ` : ''}
            ${qualification ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Qualification:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 600;">${safeQualification}</td>
            </tr>
            ` : ''}
            ${studentType ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Candidate Type:</td>
              <td style="padding: 10px 0; color: #0f172a;">${safeStudentType} ${safeAdmissionType ? `(${safeAdmissionType})` : ''}</td>
            </tr>
            ` : ''}
            ${leadSource ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Lead Source:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 600;">${safeLeadSource}</td>
            </tr>
            ` : ''}
            ${requirement ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Requirement Notes:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 600; background: #fffbeb;">${safeRequirement}</td>
            </tr>
            ` : ''}
            ${transactionUtr ? `
            <tr style="border-bottom: 1px solid #f1f5f9; background: #fff7ed;">
              <td style="padding: 10px 0; font-weight: bold; color: #9a3412;">Transaction UTR / Ref:</td>
              <td style="padding: 10px 0; color: #c2410c; font-family: monospace; font-size: 15px; font-weight: 900;">${safeTransactionUtr}</td>
            </tr>
            ` : ''}
            ${finalPayableAmount !== undefined && finalPayableAmount !== null ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Fee Amount:</td>
              <td style="padding: 10px 0; color: #0f172a; font-weight: 800; font-size: 15px;">₹${Number(finalPayableAmount).toLocaleString('en-IN')}</td>
            </tr>
            ` : ''}
            ${estimatedBudget ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Estimated Budget:</td>
              <td style="padding: 10px 0; color: #16a34a; font-weight: bold;">${safeEstimatedBudget}</td>
            </tr>
            ` : ''}
            ${couponCode ? `
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Coupon Code:</td>
              <td style="padding: 10px 0; color: #16a34a; font-weight: bold; font-family: monospace;">${safeCouponCode}</td>
            </tr>
            ` : ''}
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Form Source:</td>
              <td style="padding: 10px 0; color: #475569; font-weight: 600;">${safeSource || badgeLabel}</td>
            </tr>
            <tr>
              <td style="padding: 10px 0; font-weight: bold; color: #64748b;">Timestamp:</td>
              <td style="padding: 10px 0; color: #475569;">${formattedTime} IST</td>
            </tr>
          </table>

          <div style="background: #fff7ed; border-left: 4px solid #f97316; padding: 12px 14px; border-radius: 6px; font-size: 13px; color: #9a3412; margin-top: 16px;">
            ⚡ <strong>Action Recommended:</strong> Connect with the client/candidate on <strong>${safePhone || 'their mobile'}</strong> via WhatsApp or phone call.
          </div>
        </div>

        <div style="background: #090d16; padding: 18px; text-align: center; font-size: 11px; color: #94a3b8; border-top: 1px solid #1e293b;">
          <p style="margin: 0 0 4px 0; color: #e2e8f0; font-weight: bold;">SAPEX Academy Admissions & Corporate Division</p>
          <p style="margin: 0 0 4px 0;">Official Helpline: +91 97678 18150 | Email: academysapex@gmail.com</p>
          <p style="margin: 0; color: #64748b;">Pune • Bengaluru • Mumbai • Hyderabad | Delivered to academysapex@gmail.com</p>
        </div>
      </div>
    `;

    let realSmtpDelivered = false;
    let smtpErrorDetails: string | null = null;

    // Enforce verified Gmail SMTP credentials from environment or admin settings (never hardcode secrets)
    const { smtpUser, smtpPass } = resolveSmtpCredentials(req.body);

    if (smtpUser && smtpPass) {
      try {
        const transporter = nodemailer.createTransport({
          host: 'smtp.gmail.com',
          port: 465,
          secure: true, // Use SSL
          auth: {
            user: smtpUser,
            pass: smtpPass,
          },
        });

        // 1. Deliver Admin Lead Email to academysapex@gmail.com
        await transporter.sendMail({
          from: `"SAPEX Academy Admissions" <${smtpUser}>`,
          to: targetRecipient,
          subject,
          html: htmlContent,
        });

        // 2. Deliver Professional Candidate Auto-Reply Email
        if (recipientEmail && recipientEmail.includes('@')) {
          try {
            let studentSubject = '';
            let studentHtml = '';

            const brandHeader = `
              <div style="background: linear-gradient(135deg, #090d16 0%, #1a1006 100%); padding: 26px 20px 20px 20px; text-align: center; color: #ffffff; border-bottom: 3px solid #f97316;">
                <table cellpadding="0" cellspacing="0" border="0" style="margin: 0 auto 10px auto;">
                  <tr>
                    <td style="width: 54px; height: 54px; background: linear-gradient(135deg, #f97316 0%, #ea580c 100%); border-radius: 50%; border: 3px solid #ffedd5; text-align: center; vertical-align: middle; box-shadow: 0 4px 14px rgba(249,115,22,0.5);">
                      <span style="font-family: Arial, Helvetica, sans-serif; font-size: 28px; font-weight: 900; color: #ffffff; line-height: 54px; display: block;">S</span>
                    </td>
                  </tr>
                </table>
                <h1 style="margin: 0; font-family: Arial, Helvetica, sans-serif; font-size: 22px; font-weight: 900; color: #ffffff; letter-spacing: 2px; text-transform: uppercase;">
                  SAPEX <span style="color: #f97316;">ACADEMY</span>
                </h1>
                <p style="margin: 3px 0 0 0; font-family: Arial, Helvetica, sans-serif; font-size: 11px; font-weight: 700; color: #cbd5e1; letter-spacing: 1.5px; text-transform: uppercase;">
                  Learn Today, Lead Tomorrow • ISO 9001:2015 Certified
                </p>
              </div>
            `;

            const brandFooter = `
              <div style="background: #090d16; padding: 18px; text-align: center; font-size: 11px; color: #94a3b8; border-top: 1px solid #1e293b;">
                <p style="margin: 0 0 4px 0; color: #e2e8f0; font-weight: bold;">SAPEX Academy Admissions & Corporate Division</p>
                <p style="margin: 0 0 4px 0;">Official Helpline: +91 97678 18150 | Email: academysapex@gmail.com</p>
                <p style="margin: 0; color: #64748b;">Pune • Bengaluru • Mumbai • Hyderabad | www.sapexacademy.com</p>
              </div>
            `;

            if (isCorporate) {
              studentSubject = `🏢 Corporate Training Proposal Request Acknowledged — SAPEX Academy [${formattedTime}]`;
              studentHtml = `
                <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.06);">
                  ${brandHeader}
                  <div style="padding: 24px; color: #1e293b; font-size: 14px; line-height: 1.6;">
                    <p style="font-size: 16px; margin-top: 0;">Dear <strong>${safeStudentName}</strong>,</p>
                    <p>Thank you for submitting a customized corporate training proposal request for <strong>${safeCompanyName || 'your organization'}</strong>.</p>
                    <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; margin: 16px 0; font-size: 13px;">
                      <p style="margin: 5px 0;"><strong>Company / Enterprise:</strong> ${safeCompanyName || 'N/A'}</p>
                      <p style="margin: 5px 0;"><strong>Tracks Selected:</strong> ${safeCourseEnrolled || 'Custom SAP Curriculum'}</p>
                      <p style="margin: 5px 0;"><strong>Target Batch Size:</strong> ${safeTeamSize || 'Corporate Cohort'}</p>
                      <p style="margin: 5px 0;"><strong>Preferred Delivery Mode:</strong> ${safeTrainingMode || 'Enterprise'}</p>
                      ${requirement ? `<p style="margin: 5px 0;"><strong>Custom Scope Notes:</strong> ${safeRequirement}</p>` : ''}
                    </div>
                    <p>Our Corporate Solutions Director is preparing customized training curriculum blueprints, sandbox server specifications, and enterprise commercial pricing. We will connect with you within 24 hours.</p>
                    <div style="background: #fff7ed; border-left: 4px solid #f97316; padding: 12px; border-radius: 4px; font-size: 13px; color: #9a3412; margin-top: 16px;">
                      📞 <strong>Corporate Desk:</strong> academysapex@gmail.com | WhatsApp: <a href="https://wa.me/919767818150" style="color: #ea580c; font-weight: bold; text-decoration: none;">+91 97678 18150</a>
                    </div>
                  </div>
                  ${brandFooter}
                </div>
              `;
            } else if (isDgProduct) {
              studentSubject = `💻 Digital Products & Software Solutions Inquiry Acknowledged — SAPEX Academy [${formattedTime}]`;
              studentHtml = `
                <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.06);">
                  ${brandHeader}
                  <div style="padding: 24px; color: #1e293b; font-size: 14px; line-height: 1.6;">
                    <p style="font-size: 16px; margin-top: 0;">Dear <strong>${safeStudentName}</strong>,</p>
                    <p>Thank you for inquiring about SAPEX Academy digital products and custom enterprise software development for <strong>${safeCompanyName || 'your business'}</strong>.</p>
                    <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; margin: 16px 0; font-size: 13px;">
                      <p style="margin: 5px 0;"><strong>Business / Organization:</strong> ${safeCompanyName || 'N/A'}</p>
                      <p style="margin: 5px 0;"><strong>Business Category:</strong> ${safeBusinessType || 'Enterprise'}</p>
                      <p style="margin: 5px 0;"><strong>Selected Digital Solutions:</strong> <span style="color: #ea580c; font-weight: bold;">${safeCourseEnrolled}</span></p>
                      <p style="margin: 5px 0;"><strong>City / Location:</strong> ${safeCity || 'N/A'}</p>
                      ${estimatedBudget ? `<p style="margin: 5px 0;"><strong>Budget Scope:</strong> ${safeEstimatedBudget}</p>` : ''}
                      ${requirement ? `<p style="margin: 5px 0;"><strong>Project Requirements:</strong> ${safeRequirement}</p>` : ''}
                      <p style="margin: 5px 0;"><strong>Technical Status:</strong> Requirement Received • Assigned to Lead Software Architect</p>
                    </div>
                    <p>Our digital engineering team specializes in production-ready <strong>Web Applications, Mini ERP Systems, Automated Inventory Management, Corporate Websites, and ChatBot Automations</strong> tailored specifically for companies, retailers, and wholesale distributors.</p>
                    <p>Our Lead Technical Consultant will connect with you on <strong>${safePhone || 'your phone number'}</strong> within 2-4 business hours with architectural blueprints, live sandbox demo links, and commercial pricing.</p>
                    <div style="background: #fff7ed; border-left: 4px solid #f97316; padding: 12px; border-radius: 4px; font-size: 13px; color: #9a3412; margin-top: 16px;">
                      📞 <strong>Digital Solutions Desk:</strong> academysapex@gmail.com | WhatsApp: <a href="https://wa.me/919767818150" style="color: #ea580c; font-weight: bold; text-decoration: none;">+91 97678 18150</a>
                    </div>
                  </div>
                  ${brandFooter}
                </div>
              `;
            } else if (isEnrollment) {
              studentSubject = `🎓 Welcome to SAPEX Academy — Official Admission & Student ID: ${studentId} [${formattedTime}]`;
              studentHtml = `
                <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.06);">
                  ${brandHeader}
                  <div style="padding: 24px; color: #1e293b; font-size: 14px; line-height: 1.6;">
                    <p style="font-size: 16px; margin-top: 0;">Dear <strong>${safeStudentName}</strong>,</p>
                    <p>Congratulations! Your admission registration for <strong>${safeCourseEnrolled}</strong> at SAPEX Academy has been officially received.</p>
                    
                    <div style="background: #f0fdf4; border: 2px solid #86efac; border-radius: 10px; padding: 18px; margin: 20px 0;">
                      <h3 style="margin-top: 0; color: #166534; font-size: 15px;">Your Student Portal Login Credentials:</h3>
                      <table style="width: 100%; border-collapse: collapse; font-size: 14px;">
                        <tr>
                          <td style="padding: 6px 0; font-weight: bold; color: #166534; width: 140px;">Student ID:</td>
                          <td style="padding: 6px 0;"><code style="font-size: 16px; color: #15803d; font-weight: 900; background: #dcfce7; padding: 2px 8px; border-radius: 4px;">${safeStudentId}</code></td>
                        </tr>
                        ${portalPassword ? `
                        <tr>
                          <td style="padding: 6px 0; font-weight: bold; color: #166534;">Portal Password:</td>
                          <td style="padding: 6px 0;"><code style="font-size: 15px; color: #15803d; font-weight: bold; background: #dcfce7; padding: 2px 8px; border-radius: 4px;">${safePortalPassword}</code></td>
                        </tr>
                        ` : ''}
                        <tr>
                          <td style="padding: 6px 0; font-weight: bold; color: #166534;">Course Enrolled:</td>
                          <td style="padding: 6px 0; color: #0f172a; font-weight: 600;">${safeCourseEnrolled}</td>
                        </tr>
                      </table>
                    </div>

                    <p>You can use your <strong>Student ID (${safeStudentId})</strong> to log into the <strong>Student Portal</strong> on the SAPEX Academy website to access syllabus modules, class links, server login credentials, and study materials.</p>
                    
                    <div style="background: #fff7ed; border-left: 4px solid #f97316; padding: 12px; border-radius: 4px; font-size: 13px; color: #9a3412; margin-top: 16px;">
                      📞 <strong>Admissions Support:</strong> academysapex@gmail.com | WhatsApp: <a href="https://wa.me/919767818150" style="color: #ea580c; font-weight: bold; text-decoration: none;">+91 97678 18150</a>
                    </div>
                  </div>
                  ${brandFooter}
                </div>
              `;
            } else if (isPaymentAlert) {
              studentSubject = `💰 Payment Submission Acknowledged — SAPEX Academy [ID: ${studentId || 'Admission'}] [${formattedTime}]`;
              studentHtml = `
                <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.06);">
                  ${brandHeader}
                  <div style="padding: 24px; color: #1e293b; font-size: 14px; line-height: 1.6;">
                    <p style="font-size: 16px; margin-top: 0;">Dear <strong>${safeStudentName}</strong>,</p>
                    <p>We have successfully received your payment proof for <strong>${safeCourseEnrolled}</strong>.</p>
                    <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; margin: 16px 0; font-size: 13px;">
                      <p style="margin: 5px 0;"><strong>UTR Reference:</strong> <code style="font-weight: bold; color: #c2410c;">${safeTransactionUtr || 'N/A'}</code></p>
                      <p style="margin: 5px 0;"><strong>Course:</strong> ${safeCourseEnrolled}</p>
                      ${studentId ? `<p style="margin: 5px 0;"><strong>Student ID:</strong> ${safeStudentId}</p>` : ''}
                      <p style="margin: 5px 0;"><strong>Verification Status:</strong> Under Bank Statement Reconciliation (Typically 1-2 hours)</p>
                    </div>
                    <p>As soon as our admissions team verifies the bank deposit, your Student Portal login and SAP server access will be unlocked.</p>
                    <div style="background: #fff7ed; border-left: 4px solid #f97316; padding: 12px; border-radius: 4px; font-size: 13px; color: #9a3412; margin-top: 16px;">
                      📞 <strong>Finance Helpline:</strong> academysapex@gmail.com | WhatsApp: <a href="https://wa.me/919767818150" style="color: #ea580c; font-weight: bold; text-decoration: none;">+91 97678 18150</a>
                    </div>
                  </div>
                  ${brandFooter}
                </div>
              `;
            } else if (isCourseEnroll) {
              studentSubject = `🎓 Course Direct Admission Acknowledgment for ${courseEnrolled} — SAPEX Academy [${formattedTime}]`;
              studentHtml = `
                <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.06);">
                  ${brandHeader}
                  <div style="padding: 24px; color: #1e293b; font-size: 14px; line-height: 1.6;">
                    <p style="font-size: 16px; margin-top: 0;">Dear <strong>${safeStudentName}</strong>,</p>
                    <p>Thank you for initiating your direct course admission for <strong>${safeCourseEnrolled}</strong> at SAPEX Academy.</p>
                    <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; margin: 16px 0; font-size: 13px;">
                      <p style="margin: 5px 0;"><strong>Course:</strong> ${safeCourseEnrolled}</p>
                      <p style="margin: 5px 0;"><strong>City / Location:</strong> ${safeCity || 'N/A'}</p>
                      ${qualification ? `<p style="margin: 5px 0;"><strong>Qualification:</strong> ${safeQualification}</p>` : ''}
                      ${studentType ? `<p style="margin: 5px 0;"><strong>Candidate Type:</strong> ${safeStudentType} ${safeAdmissionType ? `(${safeAdmissionType})` : ''}</p>` : ''}
                      ${finalPayableAmount ? `<p style="margin: 5px 0;"><strong>Course Fee:</strong> ₹${Number(finalPayableAmount).toLocaleString('en-IN')}</p>` : ''}
                      <p style="margin: 5px 0;"><strong>Next Step:</strong> Complete fee payment to receive your Student ID & Live SPRO Server access.</p>
                    </div>
                    <p>Our senior academic coordinator will reach out to you on <strong>${safePhone || 'your mobile'}</strong> to guide you with batch timings, live trainer profile, and curriculum roadmap.</p>
                    <div style="background: #fff7ed; border-left: 4px solid #f97316; padding: 12px; border-radius: 4px; font-size: 13px; color: #9a3412; margin-top: 16px;">
                      📞 <strong>Admissions Desk:</strong> academysapex@gmail.com | WhatsApp: <a href="https://wa.me/919767818150" style="color: #ea580c; font-weight: bold; text-decoration: none;">+91 97678 18150</a>
                    </div>
                  </div>
                  ${brandFooter}
                </div>
              `;
            } else if (isInquiry) {
              studentSubject = `⚡ Inquiry Received for ${courseEnrolled || 'SAP Professional Training'} — SAPEX Academy [${formattedTime}]`;
              studentHtml = `
                <div style="font-family: Arial, Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.06);">
                  ${brandHeader}
                  <div style="padding: 24px; color: #1e293b; font-size: 14px; line-height: 1.6;">
                    <p style="font-size: 16px; margin-top: 0;">Dear <strong>${safeStudentName || 'Candidate'}</strong>,</p>
                    <p>Welcome to SAPEX Academy. Thank you for your inquiry regarding <strong>${safeCourseEnrolled || 'SAP Professional Courses'}</strong>.</p>
                    <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; margin: 16px 0; font-size: 13px;">
                      <p style="margin: 5px 0;"><strong>Course of Interest:</strong> ${safeCourseEnrolled || 'SAP MM S/4HANA'}</p>
                      ${city ? `<p style="margin: 5px 0;"><strong>City:</strong> ${safeCity}</p>` : ''}
                      ${requirement ? `<p style="margin: 5px 0;"><strong>Your Requirement:</strong> ${safeRequirement}</p>` : ''}
                      <p style="margin: 5px 0;"><strong>Status:</strong> Academic Counselor Assigned</p>
                    </div>
                    <p>Our SAPEX admissions team will contact you shortly on <strong>${safePhone || 'your phone number'}</strong> with the complete syllabus brochure, batch timing options, and course fee structures.</p>
                    <div style="background: #fff7ed; border-left: 4px solid #f97316; padding: 12px; border-radius: 4px; font-size: 13px; color: #9a3412; margin-top: 16px;">
                      📞 <strong>Direct Helpdesk:</strong> academysapex@gmail.com | WhatsApp: <a href="https://wa.me/919767818150" style="color: #ea580c; font-weight: bold; text-decoration: none;">+91 97678 18150</a>
                    </div>
                  </div>
                  ${brandFooter}
                </div>
              `;
            }

            if (studentSubject && studentHtml) {
              await transporter.sendMail({
                from: `"SAPEX Academy Admissions" <${smtpUser}>`,
                to: recipientEmail,
                subject: studentSubject,
                html: studentHtml,
              });
              console.log(`[Notification Engine] Candidate auto-reply delivered successfully to ${recipientEmail}`);
            }
          } catch (studentMailErr: any) {
            console.warn(`[Notification Engine] Candidate auto-reply error:`, studentMailErr.message);
          }
        }

        realSmtpDelivered = true;
        console.log(`[Notification Engine] Lead Email dispatched successfully to ${targetRecipient} via Gmail!`);
      } catch (smtpErr: any) {
        smtpErrorDetails = smtpErr.message;
        console.warn(`[Notification Engine] SMTP dispatch notice:`, smtpErr.message);
      }
    } else {
      smtpErrorDetails = 'SMTP App Password not configured.';
    }

    console.log(`[Notification Engine] Email lead processed for ${targetRecipient} (Delivered: ${realSmtpDelivered})`);

    return res.json({
      success: realSmtpDelivered,
      message: realSmtpDelivered
        ? `Lead email successfully delivered to ${targetRecipient} via Gmail SMTP!`
        : `Email queued. ${smtpErrorDetails}`,
      deliveryTimestamp: timestamp,
      recipientEmail: targetRecipient,
      smtpDelivered: realSmtpDelivered,
      smtpError: smtpErrorDetails,
    });
  } catch (err: any) {
    return res.status(500).json({ error: 'Email dispatch failed.', details: err.message });
  }
});

// 7. Automated Notification API: WhatsApp
app.post('/api/notification/send-whatsapp', (req: Request, res: Response) => {
  try {
    const { recipientPhone, studentName, studentId, message } = req.body;
    if (!recipientPhone) {
      return res.status(400).json({ error: 'recipientPhone is required.' });
    }

    const cleanPhone = String(recipientPhone).replace(/\D/g, '');
    const directLink = `https://wa.me/${cleanPhone}?text=${encodeURIComponent(message || `Hello ${studentName}, your SAPEX Academy enrollment [ID: ${studentId}] is confirmed!`)}`;

    console.log(`[Notification Engine] Automated WhatsApp notification prepared for ${recipientPhone} (${studentName})`);

    return res.json({
      success: true,
      message: `Automated WhatsApp notification successfully prepared for ${recipientPhone}.`,
      deliveryTimestamp: new Date().toISOString(),
      directLink,
    });
  } catch (err: any) {
    return res.status(500).json({ error: 'WhatsApp dispatch failed.', details: err.message });
  }
});

// Fallback response engine strictly matching verified database records
function generateDatabaseFallbackReply(query: string, records: KnowledgeRecord[]): string {
  const lower = query.toLowerCase();

  // 1. Fee search
  if (lower.includes('fee') || lower.includes('cost') || lower.includes('price') || lower.includes('tuition')) {
    const feeRec = records.find((r) => r.category === 'fees_discounts');
    if (feeRec) {
      return `Here is the official verified fee schedule for SAPEX Academy courses:\n\n${feeRec.content}\n\n[Source: ${feeRec.sourceName}]`;
    }
  }

  // 2. Coupon search
  if (lower.includes('coupon') || lower.includes('discount') || lower.includes('promo') || lower.includes('offer')) {
    const coupRec = records.find((r) => r.category === 'coupons');
    if (coupRec) {
      return `Here are the currently active and authorized coupon codes at SAPEX Academy:\n\n${coupRec.content}\n\n[Source: ${coupRec.sourceName}]`;
    }
  }

  // 3. SAP System Access search
  if (lower.includes('server') || lower.includes('system') || lower.includes('access') || lower.includes('s/4') || lower.includes('ecc') || lower.includes('sandbox')) {
    const sysRec = records.find((r) => r.category === 'sap_access');
    if (sysRec) {
      return `Here are the details regarding SAP live server access:\n\n${sysRec.content}\n\n[Source: ${sysRec.sourceName}]`;
    }
  }

  // 4. Trainers / Faculty search
  if (lower.includes('trainer') || lower.includes('faculty') || lower.includes('teacher') || lower.includes('instructor')) {
    const trainRec = records.find((r) => r.category === 'trainers');
    if (trainRec) {
      return `Here is the verified information regarding SAPEX Academy instructors:\n\n${trainRec.content}\n\n[Source: ${trainRec.sourceName}]`;
    }
  }

  // 5. Founder search
  if (lower.includes('founder') || lower.includes('director') || lower.includes('who started') || lower.includes('origin')) {
    const foundRec = records.find((r) => r.category === 'founder');
    if (foundRec) {
      return `Here is the background on SAPEX Academy leadership:\n\n${foundRec.content}\n\n[Source: ${foundRec.sourceName}]`;
    }
  }

  // 6. Course specific
  const courseMatch = records.find((r) => r.category === 'courses' && r.tags?.some((t) => lower.includes(t.toLowerCase())));
  if (courseMatch) {
    return `Here is the verified course information:\n\n${courseMatch.content}\n\n[Source: ${courseMatch.sourceName}]`;
  }

  // 7. General search
  const generalMatch = records.find((r) =>
    r.title.toLowerCase().split(' ').some((word) => word.length > 3 && lower.includes(word)) ||
    (r.tags && r.tags.some((t) => lower.includes(t.toLowerCase())))
  );

  if (generalMatch) {
    return `${generalMatch.content}\n\n[Source: ${generalMatch.sourceName}]`;
  }

  return `Thank you for your question. This specific detail needs confirmation from the SAPEX Academy admissions desk. Please contact our admissions team directly at +91 98200 45120 or email admissions@sapexacademy.com, and we will be delighted to assist you!`;
}

// ----------------------------------------------------
// 8. SAP ENTERPRISE SERVER ACCESS APIs
// ----------------------------------------------------

// Admin authorization uses verifyFirebaseAdminRequest(req, res, requiredPermission) above.

async function dispatchServerAccessNotificationEmail(params: {
  eventTitle: string;
  studentName: string;
  studentEmail: string;
  studentId: string;
  studentType?: string;
  mobile: string;
  orderId: string;
  serverName: string;
  sapVersion: string;
  durationMonths: number;
  amount: number;
  paymentMethod?: string;
  transactionUtr?: string;
  couponCode?: string;
  referralCode?: string;
  statusLabel: string;
  notes?: string;
  credentials?: {
    hostAddress: string;
    sapRouter?: string;
    systemId: string;
    systemNumber: string;
    clientNumber: string;
    username: string;
    password: string;
    guiSoftwareLink?: string;
    webGuiUrl?: string;
    fioriUrl?: string;
  } | null;
}) {
  try {
    const { smtpUser, smtpPass } = resolveSmtpCredentials();
    if (!smtpPass) return;

    const transporter = nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 465,
      secure: true,
      auth: { user: smtpUser, pass: smtpPass },
    });

    const formattedTime = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
    const safeOrderId = escapeHtml(params.orderId);
    const safeStudentName = escapeHtml(params.studentName);
    const safeStudentEmail = escapeHtml(params.studentEmail);
    const safeMobile = escapeHtml(params.mobile);
    const safeStudentType = escapeHtml(params.studentType || 'New Student');
    const safeStudentId = escapeHtml(params.studentId);
    const safeServerName = escapeHtml(params.serverName);
    const safeSapVersion = escapeHtml(params.sapVersion);
    const safePaymentMethod = escapeHtml(params.paymentMethod || 'Online');
    const safeUtr = escapeHtml(params.transactionUtr || 'Pending');
    const safeStatusLabel = escapeHtml(params.statusLabel);
    const safeEventTitle = escapeHtml(params.eventTitle);
    const safeNotes = escapeHtml(params.notes);

    const brandHeaderHtml = `
      <div style="background: #000000; color: #ffffff; padding: 22px 24px; border-bottom: 3px solid #f97316;">
        <table cellpadding="0" cellspacing="0" border="0" style="width: 100%;">
          <tr>
            <td style="width: 52px; vertical-align: middle;">
              <div style="width: 44px; height: 44px; border-radius: 50%; background: linear-gradient(135deg, #f97316, #eab308); color: #000000; font-weight: 900; font-size: 22px; text-align: center; line-height: 44px; border: 2px solid #ffffff;">S</div>
            </td>
            <td style="vertical-align: middle; padding-left: 10px;">
              <div style="font-size: 20px; font-weight: 900; letter-spacing: 1px;">
                <span style="color: #ffffff;">SAP</span><span style="color: #ffd000;">EX</span>
                <span style="color: #ff2a2a;">A</span><span style="color: #22c55e;">cademy</span>
              </div>
              <div style="font-size: 12px; color: #fdba74; font-weight: 700; margin-top: 2px;">
                Dedicated Server Access For Practice &amp; Projects Implementation
              </div>
            </td>
          </tr>
        </table>
      </div>
    `;

    const discountCodesLabel = escapeHtml(
      [params.couponCode ? `Coupon: ${params.couponCode}` : '', params.referralCode ? `Referral: ${params.referralCode}` : '']
        .filter(Boolean)
        .join(' | ') || 'None'
    );

    const formSummaryRowsHtml = `
      <table cellpadding="8" cellspacing="0" border="0" style="width: 100%; border-collapse: collapse; font-size: 13px; border: 1px solid #cbd5e1; margin-top: 12px;">
        <tr style="background: #f8fafc;">
          <td style="border: 1px solid #cbd5e1; font-weight: 700; width: 38%;">Order Reference ID</td>
          <td style="border: 1px solid #cbd5e1; font-family: monospace; font-weight: 800;">${safeOrderId}</td>
        </tr>
        <tr>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Student Name</td>
          <td style="border: 1px solid #cbd5e1;">${safeStudentName}</td>
        </tr>
        <tr style="background: #f8fafc;">
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Student Email ID</td>
          <td style="border: 1px solid #cbd5e1;">${safeStudentEmail}</td>
        </tr>
        <tr>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Mobile Number</td>
          <td style="border: 1px solid #cbd5e1;">${safeMobile}</td>
        </tr>
        <tr style="background: #f8fafc;">
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Student Category</td>
          <td style="border: 1px solid #cbd5e1;">${safeStudentType} (${safeStudentId})</td>
        </tr>
        <tr>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Selected Server</td>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">${safeServerName}</td>
        </tr>
        <tr style="background: #f8fafc;">
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">SAP Version</td>
          <td style="border: 1px solid #cbd5e1;">${safeSapVersion}</td>
        </tr>
        <tr>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Access Plan</td>
          <td style="border: 1px solid #cbd5e1;">${Number(params.durationMonths)} Month · Dedicated Server Access</td>
        </tr>
        <tr style="background: #f8fafc;">
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Referral / Coupon Code</td>
          <td style="border: 1px solid #cbd5e1;">${discountCodesLabel}</td>
        </tr>
        <tr>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Payment Method &amp; UTR / Ref</td>
          <td style="border: 1px solid #cbd5e1; font-family: monospace;">${safePaymentMethod} · ${safeUtr}</td>
        </tr>
        <tr style="background: #f8fafc;">
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Paid Amount</td>
          <td style="border: 1px solid #cbd5e1; font-weight: 800; color: #ea580c;">₹${Number(params.amount).toLocaleString('en-IN')}</td>
        </tr>
        <tr>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">Verification Status</td>
          <td style="border: 1px solid #cbd5e1; font-weight: 700;">${safeStatusLabel}</td>
        </tr>
      </table>
    `;

    const credentialsHtmlBlock = params.credentials
      ? `
      <div style="margin-top: 18px; border: 2px solid #f97316; border-radius: 10px; padding: 16px; background: #fff7ed;">
        <h3 style="margin: 0 0 10px; font-size: 14px; color: #9a3412; text-transform: uppercase;">
          Verified SAP Server Credentials &amp; GUI Software Link
        </h3>
        <table cellpadding="6" cellspacing="0" border="0" style="width: 100%; border-collapse: collapse; font-size: 13px; background: #ffffff; border: 1px solid #fed7aa;">
          <tr>
            <td style="border: 1px solid #fed7aa; font-weight: 700; width: 38%;">Server User ID</td>
            <td style="border: 1px solid #fed7aa; font-family: monospace; font-weight: 800;">${escapeHtml(params.credentials.username)}</td>
          </tr>
          <tr>
            <td style="border: 1px solid #fed7aa; font-weight: 700;">Server Password</td>
            <td style="border: 1px solid #fed7aa; font-family: monospace; font-weight: 800;">${escapeHtml(params.credentials.password)}</td>
          </tr>
          <tr>
            <td style="border: 1px solid #fed7aa; font-weight: 700;">Application Server / Host</td>
            <td style="border: 1px solid #fed7aa; font-family: monospace;">${escapeHtml(params.credentials.hostAddress)}</td>
          </tr>
          ${
            params.credentials.sapRouter
              ? `<tr><td style="border: 1px solid #fed7aa; font-weight: 700;">SAP Router String</td><td style="border: 1px solid #fed7aa; font-family: monospace;">${escapeHtml(params.credentials.sapRouter)}</td></tr>`
              : ''
          }
          <tr>
            <td style="border: 1px solid #fed7aa; font-weight: 700;">SID / SysNo / Client</td>
            <td style="border: 1px solid #fed7aa; font-family: monospace;">${escapeHtml(params.credentials.systemId)} / ${escapeHtml(params.credentials.systemNumber)} / ${escapeHtml(params.credentials.clientNumber)}</td>
          </tr>
          ${
            params.credentials.guiSoftwareLink
              ? `<tr>
                  <td style="border: 1px solid #fed7aa; font-weight: 700;">GUI Software Download Link</td>
                  <td style="border: 1px solid #fed7aa;"><a href="${escapeHtml(params.credentials.guiSoftwareLink)}" style="color: #ea580c; font-weight: 700;">${escapeHtml(params.credentials.guiSoftwareLink)}</a></td>
                </tr>`
              : ''
          }
        </table>
      </div>
    `
      : `
      <div style="margin-top: 16px; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; background: #f8fafc; font-size: 13px;">
        <strong>Credential Provisioning Status:</strong> Your Server User ID, Password, and SAP GUI Software Link will be delivered to your email and unlocked inside <strong>Student Portal → MY SERVER ACCESS</strong> as soon as Admin completes payment verification.
      </div>
    `;

    // 1. Admin Email to academysapex@gmail.com
    await transporter.sendMail({
      from: `"SAPEX Academy Server Desk" <${smtpUser}>`,
      to: 'academysapex@gmail.com',
      subject: `SAPEX Server Form & Payment: ${params.orderId} — ${params.serverName} (${params.studentName})`,
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 650px; margin: 0 auto; border: 2px solid #0f172a; border-radius: 12px; overflow: hidden; background: #ffffff;">
          ${brandHeaderHtml}
          <div style="padding: 22px; color: #0f172a;">
            <p style="margin: 0 0 6px; font-size: 14px; font-weight: 800; color: #ea580c; text-transform: uppercase;">${safeEventTitle}</p>
            <p style="margin: 0 0 12px; font-size: 12px; color: #475569;">Submitted on ${formattedTime} IST</p>
            ${formSummaryRowsHtml}
            ${credentialsHtmlBlock}
            ${safeNotes ? `<p style="margin-top: 12px; font-size: 12px; color: #475569;"><strong>Notes:</strong> ${safeNotes}</p>` : ''}
          </div>
        </div>
      `,
    });

    // 2. Student Confirmation Email (with Terms & Conditions at the VERY BOTTOM)
    if (params.studentEmail && params.studentEmail.includes('@')) {
      await transporter.sendMail({
        from: `"SAPEX Academy Server Desk" <${smtpUser}>`,
        to: params.studentEmail,
        subject: `SAPEX Academy — Dedicated Server Access (${params.orderId}: ${params.statusLabel})`,
        html: `
          <div style="font-family: Arial, sans-serif; max-width: 650px; margin: 0 auto; border: 2px solid #0f172a; border-radius: 12px; overflow: hidden; background: #ffffff;">
            ${brandHeaderHtml}
            <div style="padding: 22px; color: #0f172a; font-size: 13px; line-height: 1.6;">
              <p style="margin-top: 0;">Dear <strong>${safeStudentName}</strong>,</p>
              <p>Thank you for submitting your Dedicated SAP Server Access registration &amp; payment details with <strong>SAPEX Academy</strong>. Complete details are recorded below:</p>
              ${formSummaryRowsHtml}
              ${credentialsHtmlBlock}
              <p style="margin-top: 16px;">You can also sign in to <strong>Student Portal → MY SERVER ACCESS</strong> using your Student ID (<strong>${safeStudentId}</strong>) or Email ID to access your server dashboard, renewal options, and technical support.</p>
              <p style="font-size: 12px; color: #475569; margin-bottom: 18px;">SAPEX Technical Support Desk: +91 97678 18150 | academysapex@gmail.com</p>
            </div>
            <div style="background: #f8fafc; border-top: 2px solid #cbd5e1; padding: 16px 22px; font-size: 11px; color: #334155; line-height: 1.55;">
              <div style="font-weight: 800; color: #0f172a; text-transform: uppercase; margin-bottom: 6px; letter-spacing: 0.4px;">
                Terms &amp; Conditions — Dedicated Server Access
              </div>
              <ol style="margin: 0; padding-left: 16px;">
                <li>Dedicated SAP login credentials (User ID &amp; Password) are issued strictly for single-student educational practice and project implementation; sharing or reselling credentials results in immediate suspension without refund.</li>
                <li>Server access validity runs for the subscribed 1 Month dedicated access cycle from the activation date.</li>
                <li>Students must not delete, lock, or alter shared global Best Practice organizational company codes (e.g., 0001 / 1710 / global client settings) or execute unauthorized OS-level jobs.</li>
                <li>All official server credentials and SAP GUI software links are maintained exclusively via SAPEX Academy Admin provisioning.</li>
                <li>Fees once verified and server access provisioned are non-transferable and subject to SAPEX Academy policy.</li>
              </ol>
            </div>
          </div>
        `,
      });
    }
  } catch (err: any) {
    console.warn('[ServerAccessNotification] Mail notice:', err?.message);
  }
}

app.get('/api/server-access/catalog', (_req: Request, res: Response) => {
  try {
    const servers = serverAccessStore.getPublicCatalog();
    const gatewayConfig = serverAccessStore.getGatewayConfig();
    const activeCoupons = serverAccessStore.getPublicActiveCoupons();
    return res.json({ success: true, servers, gatewayConfig, activeCoupons });
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/server-access/validate-code', (req: Request, res: Response) => {
  try {
    const { serverId, durationMonths, selectedVersion, couponCode, referralCode } = req.body;
    const result = serverAccessStore.validateCouponAndReferral({
      serverId,
      durationMonths: durationMonths ? (Number(durationMonths) as any) : 1,
      selectedVersion,
      couponCode,
      referralCode,
    });
    return res.json(result);
  } catch (err: any) {
    return res.status(400).json({ valid: false, error: err.message });
  }
});

app.post('/api/server-access/orders', (req: Request, res: Response) => {
  try {
    const result = serverAccessStore.createOrder(req.body);
    if (!result.success) {
      return res.status(400).json(result);
    }
    return res.json(result);
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/server-access/orders/:orderId/payment-session', (req: Request, res: Response) => {
  try {
    const { orderId } = req.params;
    const overview = serverAccessStore.getAllAdminData();
    const order = overview.orders.find((o) => o.orderId === orderId);
    if (!order) {
      return res.status(404).json({ success: false, error: 'Order not found.' });
    }
    const nonce = crypto.randomBytes(12).toString('hex');
    const signature = createGatewaySessionToken(order.orderId, order.finalPayableAmount, nonce);
    return res.json({
      success: true,
      orderId: order.orderId,
      amount: order.finalPayableAmount,
      nonce,
      signature,
      gatewayConfig: serverAccessStore.getGatewayConfig(),
    });
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/server-access/orders/:orderId/verify-payment', async (req: Request, res: Response) => {
  try {
    const { orderId } = req.params;
    const result = serverAccessStore.verifyAndProcessPayment({
      orderId,
      ...req.body,
    });
    if (!result.success || !result.order) {
      return res.status(400).json(result);
    }

    const order = result.order;
    const verifiedCredentials = result.status === 'activated' ? result.provisionedCredentials || null : null;

    dispatchServerAccessNotificationEmail({
      eventTitle:
        result.status === 'activated'
          ? 'Server Subscription Verified & Activated'
          : 'Server Payment Submitted — Pending Verification',
      studentName: order.studentName,
      studentEmail: order.email,
      studentId: order.studentId,
      studentType: order.studentType,
      mobile: order.mobile,
      orderId: order.orderId,
      serverName: order.serverName,
      sapVersion: order.sapVersion,
      durationMonths: order.durationMonths,
      amount: order.finalPayableAmount,
      paymentMethod: order.paymentMethod,
      transactionUtr: order.transactionUtr,
      couponCode: order.couponCode,
      referralCode: order.referralCode,
      statusLabel:
        result.status === 'activated'
          ? 'Payment Verified & Active'
          : 'Pending Admin Reconciliation',
      notes: order.verificationNotes,
      credentials: verifiedCredentials,
    });

    // Security guarantee: Never expose passwords/credentials in browser-visible payment responses
    const { provisionedCredentials: _hidden, ...publicResponse } = result;
    return res.json(publicResponse);
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/server-access/my-orders', (req: Request, res: Response) => {
  try {
    const { identifier } = req.body;
    if (!identifier) {
      return res.status(400).json({ success: false, orders: [], error: 'Identifier required.' });
    }
    const orders = serverAccessStore.getStudentOrders(String(identifier));
    return res.json({ success: true, orders });
  } catch (err: any) {
    return res.status(500).json({ success: false, orders: [], error: err.message });
  }
});

app.post('/api/server-access/my-credentials', (req: Request, res: Response) => {
  try {
    const { identifier, orderId } = req.body;
    if (!identifier || !orderId) {
      return res.status(400).json({ success: false, error: 'Student identifier and orderId are required.' });
    }
    const result = serverAccessStore.getDecryptedCredentialsForStudent({
      identifier: String(identifier),
      orderId: String(orderId),
    });
    if (!result.success) {
      return res.status(403).json(result);
    }
    return res.json(result);
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.get('/api/server-access/admin/overview', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res);
  if (!adminCtx) return;
  return res.json(serverAccessStore.getAllAdminData());
});

app.post('/api/server-access/admin/servers', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canManageCourses');
  if (!adminCtx) return;
  const { server } = req.body;
  if (!server?.id || !server?.title) {
    return res.status(400).json({ success: false, error: 'Valid server object required.' });
  }
  const saved = serverAccessStore.upsertServer(server, adminCtx.actor);
  return res.json({ success: true, server: saved });
});

app.delete('/api/server-access/admin/servers/:id', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canManageCourses');
  if (!adminCtx) return;
  const deleted = serverAccessStore.deleteServer(req.params.id, adminCtx.actor);
  return res.json({ success: deleted });
});

app.post('/api/server-access/admin/coupons', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canEditPayments');
  if (!adminCtx) return;
  const { coupon } = req.body;
  if (!coupon?.code) {
    return res.status(400).json({ success: false, error: 'Valid coupon code required.' });
  }
  const saved = serverAccessStore.upsertCoupon(coupon, adminCtx.actor);
  return res.json({ success: true, coupon: saved });
});

app.delete('/api/server-access/admin/coupons/:id', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canEditPayments');
  if (!adminCtx) return;
  const deleted = serverAccessStore.deleteCoupon(req.params.id, adminCtx.actor);
  return res.json({ success: deleted });
});

app.post('/api/server-access/admin/referrals', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canEditPayments');
  if (!adminCtx) return;
  const { referral } = req.body;
  if (!referral?.code) {
    return res.status(400).json({ success: false, error: 'Valid referral code required.' });
  }
  const saved = serverAccessStore.upsertReferral(referral, adminCtx.actor);
  return res.json({ success: true, referral: saved });
});

app.delete('/api/server-access/admin/referrals/:id', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canEditPayments');
  if (!adminCtx) return;
  const deleted = serverAccessStore.deleteReferral(req.params.id, adminCtx.actor);
  return res.json({ success: deleted });
});

app.post('/api/server-access/admin/gateway-config', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canEditSettings');
  if (!adminCtx) return;
  const { config } = req.body;
  const updated = serverAccessStore.updateGatewayConfig(config || {}, adminCtx.actor);
  return res.json({ success: true, gatewayConfig: updated });
});

app.post('/api/server-access/admin/orders/:orderId/action', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canEditPayments');
  if (!adminCtx) return;
  const result = serverAccessStore.adminOrderAction({
    orderId: req.params.orderId,
    actor: adminCtx.actor,
    ...req.body,
  });
  if (!result.success) {
    return res.status(400).json(result);
  }
  if (result.order && req.body.action === 'verify_and_activate') {
    const order = result.order;
    dispatchServerAccessNotificationEmail({
      eventTitle: 'Admin Approved & Activated SAP Server Access',
      studentName: order.studentName,
      studentEmail: order.email,
      studentId: order.studentId,
      studentType: order.studentType,
      mobile: order.mobile,
      orderId: order.orderId,
      serverName: order.serverName,
      sapVersion: order.sapVersion,
      durationMonths: order.durationMonths,
      amount: order.finalPayableAmount,
      paymentMethod: order.paymentMethod,
      transactionUtr: order.transactionUtr,
      couponCode: order.couponCode,
      referralCode: order.referralCode,
      statusLabel: 'Active — Credentials & GUI Link Ready',
      notes: order.verificationNotes,
      credentials: result.provisionedCredentials || null,
    });
  }
  const { provisionedCredentials: _hidden, ...publicRes } = result;
  return res.json(publicRes);
});

app.get('/api/server-access/admin/orders/:orderId/credentials', async (req: Request, res: Response) => {
  const adminCtx = await verifyFirebaseAdminRequest(req, res, 'canManageStudents');
  if (!adminCtx) return;
  const credentials = serverAccessStore.getAdminOrderCredentials(req.params.orderId);
  return res.json({ success: true, credentials });
});

app.post('/api/server-access/notify-email', async (req: Request, res: Response) => {
  try {
    const body = req.body || {};
    if (!body.studentEmail || !body.orderId) {
      return res.status(400).json({ success: false, error: 'Missing email payload fields.' });
    }
    await dispatchServerAccessNotificationEmail({
      eventTitle: body.eventTitle || `Server Access Update — ${body.orderId}`,
      studentName: body.studentName || 'Learner',
      studentEmail: body.studentEmail,
      studentId: body.studentId || 'N/A',
      studentType: body.studentType,
      mobile: body.mobile || 'N/A',
      orderId: body.orderId,
      serverName: body.serverName || 'SAP Dedicated Server',
      sapVersion: body.sapVersion || 'SAP S/4HANA',
      durationMonths: Number(body.durationMonths || 1),
      amount: Number(body.amount || 0),
      paymentMethod: body.paymentMethod,
      transactionUtr: body.transactionUtr,
      couponCode: body.couponCode,
      referralCode: body.referralCode,
      statusLabel: body.statusLabel || 'Submitted',
      notes: body.notes,
      credentials: body.credentials || null,
    });
    return res.json({ success: true });
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err?.message || 'Email dispatch error.' });
  }
});

// ----------------------------------------------------
// SERVER STARTUP (VITE MIDDLEWARE IN DEV / STATIC IN PROD)
// ----------------------------------------------------

async function startServer() {
  if (!isProd) {
    // Vite middleware for fast development with HMR
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    // Serve static frontend build in production
    app.use(express.static(path.resolve(process.cwd(), 'dist')));
    app.get('*', (req: Request, res: Response) => {
      res.sendFile(path.resolve(process.cwd(), 'dist/index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[SAPEX Academy] Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
