'use strict';

require('dotenv').config();
const path = require('path');
const fs = require('fs');
const os = require('os');
const zlib = require('zlib');
const crypto = require('crypto');
const express = require('express');

const db = require('./lib/db');
const sec = require('./lib/security');
const ai = require('./lib/ai-security');

const app = express();
const PORT = parseInt(process.env.PORT || '4123', 10);
const HOST = process.env.HOST || '0.0.0.0';
const IDLE_MINUTES = parseInt(process.env.SESSION_IDLE_MINUTES || '30', 10);
const MAX_HOURS = parseInt(process.env.SESSION_MAX_HOURS || '8', 10);
const LOCKOUT_MAX = parseInt(process.env.LOCKOUT_MAX_ATTEMPTS || '5', 10);
const LOCKOUT_MINUTES = parseInt(process.env.LOCKOUT_MINUTES || '15', 10);
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';
const AI_BLOCK_THRESHOLD = parseInt(process.env.AI_RISK_BLOCK_THRESHOLD || '75', 10);
const AI_ALERT_THRESHOLD = parseInt(process.env.AI_RISK_ALERT_THRESHOLD || '50', 10);

app.disable('x-powered-by');
app.set('trust proxy', 1);

function isHttpsRequest(req) {
  if (COOKIE_SECURE || req.secure) return true;
  const xfp = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return xfp === 'https';
}

function getEffectiveOrigin(req) {
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  if (!host) return '';
  const proto = isHttpsRequest(req) ? 'https' : 'http';
  return `${proto}://${host}`;
}

function getLanUrls() {
  const urls = [];
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const info of ifaces[name] || []) {
      if (info.family === 'IPv4' && !info.internal && !info.address.startsWith('169.254.')) {
        urls.push(`http://${info.address}:${PORT}`);
      }
    }
  }
  return urls;
}

// Security headers everywhere
app.use(sec.securityHeaders);

// Built-in Gzip compression (cuts payload size ~75-85% for fast multi-user & mobile loading)
app.use((req, res, next) => {
  const accept = String(req.headers['accept-encoding'] || '');
  if (!accept.includes('gzip') || req.method === 'HEAD') return next();
  const origJson = res.json.bind(res);
  res.json = (body) => {
    const raw = Buffer.from(JSON.stringify(body));
    if (raw.length < 1024) {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return res.send(raw);
    }
    zlib.gzip(raw, (err, zipped) => {
      if (err) return origJson(body);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Encoding', 'gzip');
      res.setHeader('Vary', 'Accept-Encoding');
      res.send(zipped);
    });
  };
  next();
});

// Body parsers with strict size caps (12mb allows 5MB base64 PDF uploads & batch imports)
app.use(express.json({ limit: '12mb' }));
app.use(express.urlencoded({ extended: false, limit: '256kb' }));

// CORS restricted strictly to configured origins + same-host access (localhost, LAN, or tunnel)
const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || `http://localhost:${PORT},http://127.0.0.1:${PORT}`)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

function isOriginAllowed(req, origin) {
  if (!origin) return true;
  if (allowedOrigins.has(origin)) return true;
  const eff = getEffectiveOrigin(req);
  if (eff && origin === eff) return true;
  try {
    const u = new URL(origin);
    const reqHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
    if (reqHost && u.host === reqHost) return true;
  } catch {}
  return false;
}

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && isOriginAllowed(req, origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-DMP-CSRF');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// Rate limiters (generous enough for large CSV/Excel imports, strict on auth)
const apiLimiter = sec.createRateLimiter({ windowMs: 60 * 1000, max: 5000 });
const loginLimiter = sec.createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 30,
  keyFn: (req) => `login:${sec.getClientIp(req)}`
});
const forgotLimiter = sec.createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyFn: (req) => `forgot:${sec.getClientIp(req)}`
});

// IP Blocklist + AI Payload Inspection middleware on all /api routes
app.use('/api', apiLimiter, async (req, res, next) => {
  try {
    const ip = sec.getClientIp(req);

    // 1. Check dynamic IP blocklist
    if (req.path !== '/ping') {
      const blocked = await db.isIpBlocked(ip);
      if (blocked) {
        return res.status(403).json({
          error: 'Access temporarily blocked by AI Security Engine.',
          reason: blocked.reason
        });
      }
    }

    // 2. Inspect URL + body for attack signatures (skip test-scan endpoint and password fields)
    if (req.path !== '/security/test-scan' && !req.path.startsWith('/docs/')) {
      const sanitizedBody = req.body && typeof req.body === 'object' ? { ...req.body } : req.body;
      if (sanitizedBody && typeof sanitizedBody === 'object') {
        delete sanitizedBody.password;
        delete sanitizedBody.oldPassword;
        delete sanitizedBody.newPassword;
        delete sanitizedBody.confirmPassword;
      }
      const scan = ai.inspectPayload(sanitizedBody, req.originalUrl);
      if (scan.score >= AI_ALERT_THRESHOLD) {
        const shouldBlock = scan.score >= AI_BLOCK_THRESHOLD;
        const severity = ai.classifySeverity(scan.score);
        const evt = {
          severity,
          riskScore: scan.score,
          category: scan.categories[0] || 'PAYLOAD_THREAT',
          actionTaken: shouldBlock ? 'BLOCKED' : 'ALERTED',
          username: req.authUser?.username || '',
          ip,
          method: req.method,
          path: req.originalUrl.slice(0, 250),
          reasons: scan.reasons,
          blocked: shouldBlock
        };
        evt.aiSummary = ai.localSummarizeEvent(evt);
        await db.recordSecurityEvent(evt);
        if (shouldBlock) {
          return res.status(403).json({
            error: 'Request blocked by AI Security Engine due to suspicious payload.',
            riskScore: scan.score,
            severity
          });
        }
      }
    }
    next();
  } catch (err) {
    next(err);
  }
});

// Auth helper middleware
async function requireAuth(req, res, next) {
  try {
    const cookies = sec.parseCookies(req);
    const sid = cookies.dmp_sid;
    if (!sid) return res.status(401).json({ error: 'Authentication required. Please sign in.' });
    const tokenHash = sec.sha256(sid);
    const sess = await db.getValidSession(tokenHash, IDLE_MINUTES);
    if (!sess) {
      sec.clearSessionCookie(res, isHttpsRequest(req));
      return res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    }
    req.session = sess;
    req.sessionHash = tokenHash;
    req.authUser = {
      id: sess.user_id,
      username: sess.username,
      name: sess.name,
      role: sess.role,
      phone: sess.phone,
      email: sess.email,
      dept: sess.dept,
      branch: sess.branch,
      parent: sess.parent_id,
      fa: sess.fa_id,
      mustChange: !!sess.must_change_pw,
      active: !!sess.active
    };

    // CSRF protection on state-changing requests
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const csrfHeader = String(req.headers['x-dmp-csrf'] || '');
      const origin = req.headers.origin;
      if (origin && !isOriginAllowed(req, origin)) {
        return res.status(403).json({ error: 'Cross-origin request denied (CSRF protection).' });
      }
      if (!csrfHeader || csrfHeader !== sess.csrf_token) {
        return res.status(403).json({ error: 'Invalid or missing CSRF token. Refresh the page and try again.' });
      }
    }

    next();
  } catch (err) {
    next(err);
  }
}

function requireAdmin(req, res, next) {
  if (!req.authUser || req.authUser.role !== 'Admin') {
    return res.status(403).json({ error: 'Administrator privileges required.' });
  }
  next();
}

// Track action velocity anomalies
async function checkVelocity(req, actionType) {
  const ip = sec.getClientIp(req);
  const username = req.authUser?.username || '';
  const vel = ai.analyzeActionVelocity({ username, ip, actionType });
  if (vel.score >= AI_ALERT_THRESHOLD) {
    const evt = {
      severity: vel.severity,
      riskScore: vel.score,
      category: 'BEHAVIOR_ANOMALY',
      actionTaken: vel.score >= AI_BLOCK_THRESHOLD ? 'ALERT_CRITICAL' : 'ALERTED',
      username,
      ip,
      method: req.method,
      path: req.originalUrl.slice(0, 250),
      reasons: vel.reasons,
      blocked: false
    };
    evt.aiSummary = ai.localSummarizeEvent(evt);
    await db.recordSecurityEvent(evt);
  }
}

// ---------------- Safe Static Serving ----------------
const ROOT_DIR = __dirname;
const VENDOR_DIR = path.join(ROOT_DIR, 'public', 'vendor');
if (fs.existsSync(VENDOR_DIR)) {
  app.use('/vendor', express.static(VENDOR_DIR, { maxAge: '7d' }));
}
app.get('/tata-logo.png', (req, res) => {
  const p = path.join(ROOT_DIR, 'tata-logo.png');
  if (fs.existsSync(p)) {
    res.setHeader('Cache-Control', 'no-cache');
    return res.sendFile(p);
  }
  res.status(204).end();
});
app.get(['/', '/index.html', '/Dealer_Management_Portal_DMP.html'], (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(ROOT_DIR, 'Dealer_Management_Portal_DMP.html'));
});

// ---------------- Health Check ----------------
app.get('/api/ping', async (req, res) => {
  try {
    await db.getPool().query('SELECT 1');
    res.json({
      ok: true,
      mode: 'mysql',
      aiSecurity: true,
      authRequired: true,
      geminiEnabled: Boolean((process.env.GEMINI_API_KEY || '').trim())
    });
  } catch (err) {
    res.status(503).json({ ok: false, error: 'Database unavailable' });
  }
});

// ---------------- Auth Endpoints ----------------
app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({
    user: req.authUser,
    csrfToken: req.session.csrf_token,
    sessionRisk: req.session.risk_score
  });
});

app.post('/api/auth/login', loginLimiter, async (req, res, next) => {
  try {
    const ip = sec.getClientIp(req);
    const ua = String(req.headers['user-agent'] || '');
    const deviceFp = sec.makeDeviceFingerprint(req);
    const username = String(req.body?.username || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const user = await db.getUserByUsername(username);
    const loginStats = await db.getRecentLoginStats(username, ip);
    const profile = await db.getBehaviorProfile(username);

    // Account lockout check
    if (user && user.locked_until && new Date(user.locked_until) > new Date()) {
      const minsLeft = Math.max(1, Math.ceil((new Date(user.locked_until) - new Date()) / 60000));
      await db.recordLoginAttempt({ username, ip, userAgent: ua, success: false, riskScore: 60, reason: 'Account locked' });
      return res.status(423).json({
        error: `Account temporarily locked due to too many failed attempts. Try again in ${minsLeft} minute(s) or contact Admin.`
      });
    }

    // Constant-time password check (always run scrypt to reduce timing leaks)
    const fakeHash = 'scrypt$16384$8$1$00000000000000000000000000000000$' + '0'.repeat(128);
    const pwOk = await sec.verifyPassword(password, user ? user.password_hash : fakeHash);

    if (!user || !pwOk) {
      const analysis = ai.analyzeLoginBehavior({
        username, ip, deviceFp, profile, ...loginStats, success: false
      });
      await db.recordLoginAttempt({
        username, ip, userAgent: ua, success: false,
        riskScore: analysis.score,
        reason: analysis.reasons[0] || 'Invalid credentials'
      });

      if (user) {
        const nextFails = (user.failed_attempts || 0) + 1;
        if (nextFails >= LOCKOUT_MAX) {
          await db.getPool().query(
            'UPDATE users SET failed_attempts = ?, locked_until = DATE_ADD(NOW(), INTERVAL ? MINUTE) WHERE id = ?',
            [nextFails, LOCKOUT_MINUTES, user.id]
          );
          await db.appendAudit({
            username, role: user.role, action: 'Account Locked',
            detail: `Locked for ${LOCKOUT_MINUTES} min after ${nextFails} failed attempts`, ip
          });
        } else {
          await db.getPool().query('UPDATE users SET failed_attempts = ? WHERE id = ?', [nextFails, user.id]);
        }
      }

      if (analysis.score >= 30 || analysis.autoBlockIp) {
        const evt = {
          severity: analysis.severity,
          riskScore: analysis.score,
          category: analysis.autoBlockIp ? 'BRUTE_FORCE_BLOCK' : 'LOGIN_ANOMALY',
          actionTaken: analysis.autoBlockIp ? 'IP_BLOCKED' : 'ALERTED',
          username, ip, method: 'POST', path: '/api/auth/login',
          reasons: analysis.reasons,
          blocked: analysis.autoBlockIp
        };
        evt.aiSummary = ai.localSummarizeEvent(evt);
        await db.recordSecurityEvent(evt);
        if (analysis.autoBlockIp) {
          await db.blockIp({
            ip,
            reason: `AI Auto-Block: ${analysis.reasons.join('; ')}`,
            source: 'AI_AUTO',
            minutes: 30,
            createdBy: 'ai-engine'
          });
        }
      }

      return res.status(401).json({ error: 'Wrong username or password.' });
    }

    if (!user.active) {
      await db.recordLoginAttempt({ username, ip, userAgent: ua, success: false, riskScore: 30, reason: 'Account disabled' });
      return res.status(403).json({ error: 'This account is disabled. Please contact the Administrator.' });
    }

    // Successful login — analyze behavior for anomaly alerts
    const analysis = ai.analyzeLoginBehavior({
      username, ip, deviceFp, profile, ...loginStats, success: true
    });

    await db.getPool().query(
      'UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = NOW(), last_login_ip = ? WHERE id = ?',
      [ip, user.id]
    );
    await db.recordLoginAttempt({
      username, ip, userAgent: ua, success: true,
      riskScore: analysis.score,
      reason: analysis.reasons.length ? analysis.reasons.join('; ') : 'Normal login'
    });
    await db.updateBehaviorProfile(username, deviceFp, ip);

    if (analysis.score >= AI_ALERT_THRESHOLD) {
      const evt = {
        severity: analysis.severity,
        riskScore: analysis.score,
        category: 'UNUSUAL_LOGIN',
        actionTaken: 'LOGGED',
        username, ip, method: 'POST', path: '/api/auth/login',
        reasons: analysis.reasons,
        blocked: false
      };
      evt.aiSummary = ai.localSummarizeEvent(evt);
      await db.recordSecurityEvent(evt);
    }

    // Create opaque server-side session token + CSRF token
    const rawToken = sec.randomToken(32);
    const tokenHash = sec.sha256(rawToken);
    const csrfToken = sec.randomToken(24);
    await db.createSession({
      tokenHash, user, csrfToken, ip, userAgent: ua, deviceFp,
      riskScore: analysis.score, maxHours: MAX_HOURS
    });
    sec.setSessionCookie(res, rawToken, MAX_HOURS * 3600, isHttpsRequest(req));

    await db.appendAudit({
      username: user.username, role: user.role, action: 'Login',
      detail: `Signed in successfully (risk ${analysis.score}/100)`, ip
    });

    res.json({
      user: db.mapPublicUser(user),
      csrfToken,
      riskScore: analysis.score,
      securityNotice: analysis.reasons.length ? analysis.reasons : []
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/logout', requireAuth, async (req, res, next) => {
  try {
    await db.revokeSession(req.sessionHash, 'User logout');
    await db.appendAudit({
      username: req.authUser.username,
      role: req.authUser.role,
      action: 'Logout',
      detail: 'Session closed',
      ip: sec.getClientIp(req)
    });
    sec.clearSessionCookie(res, isHttpsRequest(req));
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/change-password', requireAuth, async (req, res, next) => {
  try {
    const oldPassword = String(req.body?.oldPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    const confirmPassword = String(req.body?.confirmPassword || '');
    const phone = String(req.body?.phone || '').trim();

    if (!oldPassword || !newPassword) {
      return res.status(400).json({ error: 'Old and new passwords are required.' });
    }
    if (confirmPassword && newPassword !== confirmPassword) {
      return res.status(400).json({ error: 'New password and Confirm password do not match.' });
    }
    if (phone && phone.replace(/\D/g, '').length < 10) {
      return res.status(400).json({ error: 'Enter a valid 10-digit mobile number.' });
    }

    const user = await db.getUserById(req.authUser.id);
    if (!user) return res.status(404).json({ error: 'User not found.' });

    const okOld = await sec.verifyPassword(oldPassword, user.password_hash);
    if (!okOld) return res.status(400).json({ error: 'Old password is wrong.' });
    if (oldPassword === newPassword) {
      return res.status(400).json({ error: 'New password must be different from the old password.' });
    }

    const policy = sec.evaluatePasswordPolicy(newPassword, user.username);
    if (!policy.valid) {
      return res.status(400).json({ error: policy.issues.join(' '), issues: policy.issues, score: policy.score });
    }

    // Prevent reuse of last 3 passwords
    const [hist] = await db.getPool().query(
      'SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY created_at DESC LIMIT 3',
      [user.id]
    );
    for (const row of hist) {
      if (await sec.verifyPassword(newPassword, row.password_hash)) {
        return res.status(400).json({ error: 'Cannot reuse one of your last 3 passwords.' });
      }
    }

    const newHash = await sec.hashPassword(newPassword);
    const nextPhone = phone || user.phone || '';
    await db.getPool().query(
      'UPDATE users SET password_hash = ?, password_algo = ?, must_change_pw = 0, phone = ?, pw_changed_at = NOW() WHERE id = ?',
      [newHash, 'scrypt', nextPhone, user.id]
    );
    await db.getPool().query('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', [user.id, newHash]);
    // Revoke all other sessions for safety
    await db.revokeUserSessions(user.id, 'Password changed', req.sessionHash);
    await db.appendAudit({
      username: user.username, role: user.role, action: 'Password changed',
      detail: `Password strength score ${policy.score}/100`, ip: sec.getClientIp(req)
    });

    const updated = await db.getUserById(user.id);
    res.json({ ok: true, user: db.mapPublicUser(updated), strengthScore: policy.score });
  } catch (err) {
    next(err);
  }
});

app.post('/api/auth/forgot-password', forgotLimiter, async (req, res, next) => {
  try {
    const username = String(req.body?.username || '').trim().toLowerCase();
    const contact = String(req.body?.contact || '').trim().slice(0, 120);
    const note = String(req.body?.note || '').trim().slice(0, 240);
    const ip = sec.getClientIp(req);
    if (username && sec.isValidUsername(username)) {
      const id = 'rst_' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
      await db.getPool().query(
        'INSERT INTO password_resets (id, username, contact, note, ip_address) VALUES (?, ?, ?, ?, ?)',
        [id, username, contact, note, ip]
      );
      await db.appendAudit({
        username, role: 'Guest', action: 'Password reset requested',
        detail: `Reset request submitted from ${ip}`, ip
      });
    }
    // Always return generic message (prevents username enumeration)
    res.json({
      ok: true,
      message: 'If that username exists, a password reset request has been sent to the Administrator.'
    });
  } catch (err) {
    next(err);
  }
});

// Password reset request management (Admin only)
app.get('/api/resets', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const [rows] = await db.getPool().query(
      'SELECT id, username, contact, note, ip_address AS ip, status, resolved_by AS resolvedBy, resolved_at AS resolvedAt, created_at AS createdAt FROM password_resets ORDER BY created_at DESC LIMIT 100'
    );
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

app.put('/api/resets/:id', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const status = req.body?.status === 'RESOLVED' ? 'RESOLVED' : 'DISMISSED';
    await db.getPool().query(
      'UPDATE password_resets SET status = ?, resolved_by = ?, resolved_at = NOW() WHERE id = ?',
      [status, req.authUser.username, req.params.id]
    );
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ---------------- Users API ----------------
app.get('/api/users', requireAuth, async (req, res, next) => {
  try {
    const all = await db.listPublicUsers();
    if (req.authUser.role === 'Admin') return res.json(all);
    // Non-admins get only minimal directory fields (for parent/authority lookups)
    res.json(all.map((u) => ({
      id: u.id, username: u.username, name: u.name, role: u.role,
      dept: u.dept, branch: u.branch, parent: u.parent, fa: u.fa, active: u.active
    })));
  } catch (err) {
    next(err);
  }
});

app.post('/api/users', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const body = sec.sanitizeObject(req.body || {});
    const username = String(body.username || '').trim().toLowerCase();
    if (!sec.isValidUsername(username)) {
      return res.status(400).json({ error: 'User ID must be 3-60 lowercase letters, numbers, dot, underscore or dash.' });
    }
    const existing = await db.getUserByUsername(username);
    if (existing) return res.status(409).json({ error: 'This User ID already exists.' });

    const phone = String(body.phone || '').trim();
    if (phone && phone.replace(/\D/g, '').length < 10) {
      return res.status(400).json({ error: 'Enter a valid 10-digit mobile number.' });
    }

    let plainPw = String(body.password || '').trim();
    let generated = false;
    if (!plainPw) {
      plainPw = sec.generateStrongPassword(12);
      generated = true;
    } else {
      const check = sec.evaluatePasswordPolicy(plainPw, username);
      if (!check.valid) return res.status(400).json({ error: check.issues.join(' ') });
    }

    const id = body.id && sec.isValidId(body.id) ? body.id : ('u_' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'));
    const hash = await sec.hashPassword(plainPw);
    await db.getPool().query(
      `INSERT INTO users (id, username, name, role, dept, branch, parent_id, fa_id, gm, utype, phone, email, password_hash, password_algo, must_change_pw, active, pw_changed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'scrypt', 1, 1, NOW())`,
      [
        id, username,
        String(body.name || username).slice(0, 160),
        String(body.role || 'DSE').slice(0, 80),
        String(body.dept || '').slice(0, 120),
        String(body.branch || '').slice(0, 120),
        String(body.parent || '').slice(0, 64),
        String(body.fa || '').slice(0, 64),
        String(body.gm || '').slice(0, 160),
        String(body.utype || '').slice(0, 64),
        phone.slice(0, 40),
        String(body.email || '').slice(0, 160),
        hash
      ]
    );
    await db.getPool().query('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', [id, hash]);
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'User created', detail: `${username} (${body.role || 'DSE'})`, ip: sec.getClientIp(req)
    });

    const created = await db.getUserById(id);
    res.status(201).json({
      user: db.mapPublicUser(created),
      temporaryPassword: plainPw,
      generated
    });
  } catch (err) {
    next(err);
  }
});

app.put('/api/users/:id', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = req.params.id;
    if (!sec.isValidId(id)) return res.status(400).json({ error: 'Invalid user ID.' });
    const cur = await db.getUserById(id);
    if (!cur) return res.status(404).json({ error: 'User not found.' });

    const body = sec.sanitizeObject(req.body || {});
    const isSelfOrRoot = cur.id === req.authUser.id || cur.id === 'u-admin';
    const nextRole = isSelfOrRoot ? cur.role : String(body.role || cur.role).slice(0, 80);
    const nextActive = isSelfOrRoot ? 1 : (body.active === false ? 0 : (body.active === true ? 1 : cur.active));

    await db.getPool().query(
      `UPDATE users SET name = ?, role = ?, dept = ?, branch = ?, parent_id = ?, fa_id = ?, gm = ?, phone = ?, email = ?, active = ?
       WHERE id = ?`,
      [
        String(body.name ?? cur.name).slice(0, 160),
        nextRole,
        String(body.dept ?? cur.dept).slice(0, 120),
        String(body.branch ?? cur.branch).slice(0, 120),
        String(body.parent ?? cur.parent_id).slice(0, 64),
        String(body.fa ?? cur.fa_id).slice(0, 64),
        String(body.gm ?? cur.gm).slice(0, 160),
        String(body.phone ?? cur.phone).slice(0, 40),
        String(body.email ?? cur.email).slice(0, 160),
        nextActive,
        id
      ]
    );
    if (!nextActive) await db.revokeUserSessions(id, 'Account disabled by Admin');
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'User updated', detail: cur.username, ip: sec.getClientIp(req)
    });
    const updated = await db.getUserById(id);
    res.json({ user: db.mapPublicUser(updated) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/users/:id/reset-password', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = req.params.id;
    const cur = await db.getUserById(id);
    if (!cur) return res.status(404).json({ error: 'User not found.' });

    let newPw = String(req.body?.newPassword || '').trim();
    let generated = false;
    if (!newPw) {
      newPw = sec.generateStrongPassword(12);
      generated = true;
    } else {
      const check = sec.evaluatePasswordPolicy(newPw, cur.username);
      if (!check.valid) return res.status(400).json({ error: check.issues.join(' ') });
    }

    const hash = await sec.hashPassword(newPw);
    await db.getPool().query(
      'UPDATE users SET password_hash = ?, password_algo = ?, must_change_pw = 1, failed_attempts = 0, locked_until = NULL, pw_changed_at = NOW() WHERE id = ?',
      [hash, 'scrypt', cur.id]
    );
    await db.getPool().query('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', [cur.id, hash]);
    await db.revokeUserSessions(cur.id, 'Password reset by Admin');
    await db.getPool().query("UPDATE password_resets SET status = 'RESOLVED', resolved_by = ?, resolved_at = NOW() WHERE username = ? AND status = 'PENDING'", [req.authUser.username, cur.username]);
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'Password reset', detail: cur.username, ip: sec.getClientIp(req)
    });
    res.json({ ok: true, temporaryPassword: generated ? newPw : undefined });
  } catch (err) {
    next(err);
  }
});

app.post('/api/users/:id/unlock', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const cur = await db.getUserById(req.params.id);
    if (!cur) return res.status(404).json({ error: 'User not found.' });
    await db.getPool().query('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [cur.id]);
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'Account unlocked', detail: cur.username, ip: sec.getClientIp(req)
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = req.params.id;
    if (id === req.authUser.id || id === 'u-admin') {
      return res.status(400).json({ error: 'Cannot delete the active Admin or root administrator account.' });
    }
    const cur = await db.getUserById(id);
    if (!cur) return res.status(404).json({ error: 'User not found.' });
    await db.revokeUserSessions(id, 'User deleted');
    await db.getPool().query('DELETE FROM users WHERE id = ?', [id]);
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'User deleted', detail: cur.username, ip: sec.getClientIp(req)
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ---------------- Audit Trail API (Hash-Chained) ----------------
app.get('/api/audit', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    res.json(await db.listAudit(req.query.limit || 150));
  } catch (err) {
    next(err);
  }
});

app.post('/api/audit', requireAuth, async (req, res, next) => {
  try {
    const action = String(req.body?.a || req.body?.action || '').slice(0, 160);
    const detail = String(req.body?.d || req.body?.detail || '').slice(0, 1000);
    if (!action) return res.status(400).json({ error: 'Action required' });
    const entry = await db.appendAudit({
      username: req.authUser.username,
      role: req.authUser.role,
      action,
      detail,
      ip: sec.getClientIp(req)
    });
    res.status(201).json(entry);
  } catch (err) {
    next(err);
  }
});

app.get('/api/audit/verify', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const result = await db.verifyAuditChain();
    res.json(result);
  } catch (err) {
    next(err);
  }
});

// ---------------- PDF Documents API (MySQL + magic bytes validation) ----------------
app.get('/api/docs/:bookingId', requireAuth, async (req, res, next) => {
  try {
    const bookingId = req.params.bookingId;
    if (!sec.isValidId(bookingId)) return res.status(400).json({ error: 'Invalid booking ID' });
    const [rows] = await db.getPool().query(
      'SELECT doc_type AS type, file_name AS name, size_bytes AS size, sha256_hash AS hash, uploaded_by AS uploadedBy, created_at AS createdAt FROM documents WHERE booking_id = ?',
      [bookingId]
    );
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

app.get('/api/docs/:bookingId/:docType', requireAuth, async (req, res, next) => {
  try {
    const docId = `${req.params.bookingId}|${req.params.docType}`;
    const [rows] = await db.getPool().query('SELECT file_name, mime_type, content FROM documents WHERE id = ? LIMIT 1', [docId]);
    if (!rows.length) return res.status(404).json({ error: 'Document not found' });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', `inline; filename="${String(rows[0].file_name).replace(/[^a-zA-Z0-9._ -]/g, '_')}"`);
    res.send(rows[0].content);
  } catch (err) {
    next(err);
  }
});

app.put('/api/docs/:bookingId/:docType', requireAuth, async (req, res, next) => {
  try {
    const bookingId = req.params.bookingId;
    const docType = String(req.params.docType || '').slice(0, 80);
    if (!sec.isValidId(bookingId)) return res.status(400).json({ error: 'Invalid booking ID' });

    const b64 = String(req.body?.contentBase64 || '');
    const fileName = String(req.body?.fileName || 'document.pdf').replace(/[^a-zA-Z0-9._ -]/g, '_').slice(0, 120);
    if (!b64) return res.status(400).json({ error: 'Missing file content' });

    const buf = Buffer.from(b64, 'base64');
    if (buf.length > 5 * 1024 * 1024) return res.status(413).json({ error: 'PDF exceeds 5 MB limit.' });
    if (buf.slice(0, 5).toString('ascii') !== '%PDF-') {
      return res.status(400).json({ error: 'Security check failed: only valid PDF files are allowed.' });
    }

    const docId = `${bookingId}|${docType}`;
    const hash = sec.sha256(buf);
    await db.getPool().query(
      `INSERT INTO documents (id, booking_id, doc_type, file_name, mime_type, size_bytes, sha256_hash, content, uploaded_by)
       VALUES (?, ?, ?, ?, 'application/pdf', ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE file_name = VALUES(file_name), size_bytes = VALUES(size_bytes), sha256_hash = VALUES(sha256_hash), content = VALUES(content), uploaded_by = VALUES(uploaded_by)`,
      [docId, bookingId, docType, fileName, buf.length, hash, buf, req.authUser.username]
    );
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'Document uploaded', detail: `${bookingId} / ${docType} (${buf.length} bytes)`, ip: sec.getClientIp(req)
    });
    res.json({ ok: true, hash, size: buf.length });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/docs/:bookingId/:docType', requireAuth, async (req, res, next) => {
  try {
    const docId = `${req.params.bookingId}|${req.params.docType}`;
    await db.getPool().query('DELETE FROM documents WHERE id = ?', [docId]);
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'Document deleted', detail: docId, ip: sec.getClientIp(req)
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ---------------- AI Security Center API (Admin Only) ----------------
app.get('/api/security/dashboard', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const pool = db.getPool();
    const [stats, chainResult] = await Promise.all([db.getSecurityStats(), db.verifyAuditChain()]);
    const [events] = await pool.query(
      'SELECT id, severity, risk_score AS riskScore, category, action_taken AS actionTaken, username, ip_address AS ip, method, path, reasons, ai_summary AS aiSummary, blocked, resolved, created_at AS createdAt FROM security_events ORDER BY created_at DESC LIMIT 80'
    );
    const [sessions] = await pool.query(
      'SELECT LEFT(token_hash, 12) AS sidPrefix, token_hash AS tokenHash, username, role, ip_address AS ip, LEFT(user_agent, 120) AS userAgent, risk_score AS riskScore, last_seen_at AS lastSeenAt, expires_at AS expiresAt FROM sessions WHERE revoked = 0 AND expires_at > NOW() ORDER BY last_seen_at DESC'
    );
    const [blocks] = await pool.query(
      'SELECT ip_address AS ip, reason, source, expires_at AS expiresAt, created_by AS createdBy, created_at AS createdAt FROM ip_blocklist WHERE expires_at IS NULL OR expires_at > NOW() ORDER BY created_at DESC'
    );

    const parsedEvents = events.map((e) => ({
      ...e,
      reasons: typeof e.reasons === 'string' ? JSON.parse(e.reasons) : (e.reasons || [])
    }));
    const posture = ai.computeSecurityPosture({ stats, chainResult });

    res.json({
      posture,
      chainResult,
      events: parsedEvents,
      sessions: sessions.map((s) => ({
        ...s,
        isCurrent: s.tokenHash === req.sessionHash
      })),
      blocks,
      lanUrls: getLanUrls(),
      localUrl: `http://localhost:${PORT}`,
      geminiEnabled: Boolean((process.env.GEMINI_API_KEY || '').trim())
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/security/ai-briefing', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const [stats, chainResult] = await Promise.all([db.getSecurityStats(), db.verifyAuditChain()]);
    const [events] = await db.getPool().query(
      'SELECT severity, risk_score, category, blocked, reasons FROM security_events ORDER BY created_at DESC LIMIT 20'
    );
    const posture = ai.computeSecurityPosture({ stats, chainResult });
    const briefing = await ai.generateAiBriefing({ posture, recentEvents: events });
    res.json(briefing);
  } catch (err) {
    next(err);
  }
});

app.post('/api/security/sessions/:hash/revoke', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const h = String(req.params.hash || '');
    if (!/^[a-f0-9]{64}$/.test(h)) return res.status(400).json({ error: 'Invalid session reference.' });
    await db.revokeSession(h, `Revoked by ${req.authUser.username}`);
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'Session revoked', detail: h.slice(0, 12), ip: sec.getClientIp(req)
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/security/events/:id/resolve', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    await db.getPool().query('UPDATE security_events SET resolved = 1 WHERE id = ?', [parseInt(req.params.id, 10) || 0]);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/security/block-ip', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const ip = String(req.body?.ip || '').trim().slice(0, 64);
    const reason = String(req.body?.reason || 'Manually blocked by Admin').slice(0, 200);
    const minutes = parseInt(req.body?.minutes, 10) || 60;
    if (!ip || ip === sec.getClientIp(req)) {
      return res.status(400).json({ error: 'Invalid IP (cannot block your own active IP).' });
    }
    await db.blockIp({ ip, reason, source: 'ADMIN', minutes, createdBy: req.authUser.username });
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'IP blocked', detail: `${ip} (${minutes} min) - ${reason}`, ip: sec.getClientIp(req)
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/security/block-ip/:ip', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const ip = decodeURIComponent(req.params.ip);
    await db.getPool().query('DELETE FROM ip_blocklist WHERE ip_address = ?', [ip]);
    await db.appendAudit({
      username: req.authUser.username, role: req.authUser.role,
      action: 'IP unblocked', detail: ip, ip: sec.getClientIp(req)
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.post('/api/security/test-scan', requireAuth, requireAdmin, (req, res) => {
  const sample = String(req.body?.sample || '');
  const result = ai.inspectPayload({ sample }, sample);
  res.json({
    ...result,
    severity: ai.classifySeverity(result.score),
    wouldBlock: result.score >= AI_BLOCK_THRESHOLD,
    thresholdBlock: AI_BLOCK_THRESHOLD,
    thresholdAlert: AI_ALERT_THRESHOLD
  });
});

// ---------------- Versioned Batched Sync API (low-load, always-fresh multi-user sync) ----------------
app.get('/api/sync', requireAuth, async (req, res, next) => {
  try {
    const version = await db.getSyncVersion();
    const clientVersion = parseInt(req.query.v, 10);
    if (!Number.isNaN(clientVersion) && clientVersion > 0 && clientVersion === version) {
      return res.json({ unchanged: true, version });
    }
    const roles = await db.getCollectionDocs('dmp_roles');
    const result = {};
    const cols = [...sec.ALLOWED_COLLECTIONS];
    await Promise.all(cols.map(async (col) => {
      if (col === 'dmp_audit') {
        result[col] = req.authUser.role === 'Admin' ? await db.listAudit(200) : [];
        return;
      }
      if (!sec.canAccessCollection(req.authUser, col, 'read', roles)) {
        result[col] = [];
        return;
      }
      result[col] = await db.getCollectionDocs(col);
    }));
    const allUsers = await db.listPublicUsers();
    result.dmp_users = req.authUser.role === 'Admin' ? allUsers : allUsers.map((u) => ({
      id: u.id, username: u.username, name: u.name, role: u.role,
      dept: u.dept, branch: u.branch, parent: u.parent, fa: u.fa, active: u.active
    }));
    res.json({ version, unchanged: false, data: result });
  } catch (err) {
    next(err);
  }
});

// ---------------- Recycle Bin (Soft-Deleted Records - Admin Only) ----------------
app.get('/api/trash', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    res.json(await db.listDeletedDocs(req.query.limit || 200));
  } catch (err) {
    next(err);
  }
});

app.post('/api/trash/:collection/:id/restore', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const col = req.params.collection;
    const id = req.params.id;
    if (!sec.ALLOWED_COLLECTIONS.has(col) || !sec.isValidId(id)) {
      return res.status(400).json({ error: 'Invalid collection or record ID.' });
    }
    const ok = await db.restoreDoc(col, id, req.authUser.username);
    if (!ok) return res.status(404).json({ error: 'Deleted record not found.' });
    await db.appendAudit({
      username: req.authUser.username,
      role: req.authUser.role,
      action: 'Record restored',
      detail: `${col}/${id} restored from Recycle Bin`,
      ip: sec.getClientIp(req)
    });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ---------------- Batched Import API (atomic MySQL transaction) ----------------
app.post('/api/:collection/batch', requireAuth, async (req, res, next) => {
  try {
    const col = req.params.collection;
    if (!sec.ALLOWED_COLLECTIONS.has(col) || col === 'dmp_audit' || col === 'dmp_users') {
      return res.status(403).json({ error: 'Batch import is not allowed for this collection.' });
    }
    const roles = await db.getCollectionDocs('dmp_roles');
    if (!sec.canAccessCollection(req.authUser, col, 'write', roles)) {
      return res.status(403).json({ error: 'You do not have write permission for this section.' });
    }
    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    if (!items.length || items.length > 2000) {
      return res.status(400).json({ error: 'Batch must contain between 1 and 2000 items.' });
    }
    const cleanItems = [];
    for (const item of items) {
      if (!item || typeof item !== 'object' || !sec.isValidId(item.id)) continue;
      cleanItems.push(sec.sanitizeObject(item));
    }
    const saved = await db.upsertManyDocs(col, cleanItems, req.authUser.username);
    await db.appendAudit({
      username: req.authUser.username,
      role: req.authUser.role,
      action: 'Batch Import',
      detail: `${col}: saved ${saved} records to MySQL (transaction)`,
      ip: sec.getClientIp(req)
    });
    res.json({ ok: true, saved });
  } catch (err) {
    next(err);
  }
});

// ---------------- Generic Protected DMP Collections API ----------------
// Note: dmp_users is intentionally served via /api/users (never exposes password hashes!)
app.get('/api/:collection', requireAuth, async (req, res, next) => {
  try {
    const col = req.params.collection;
    if (col === 'dmp_users') {
      const all = await db.listPublicUsers();
      return res.json(req.authUser.role === 'Admin' ? all : all.map((u) => ({
        id: u.id, username: u.username, name: u.name, role: u.role,
        dept: u.dept, branch: u.branch, parent: u.parent, fa: u.fa, active: u.active
      })));
    }
    if (col === 'dmp_audit') {
      if (req.authUser.role !== 'Admin') return res.json([]);
      return res.json(await db.listAudit(200));
    }
    if (!sec.ALLOWED_COLLECTIONS.has(col)) {
      return res.status(404).json({ error: 'Unknown collection.' });
    }
    const roles = await db.getCollectionDocs('dmp_roles');
    if (!sec.canAccessCollection(req.authUser, col, 'read', roles)) {
      await db.recordSecurityEvent({
        severity: 'MEDIUM', riskScore: 40, category: 'UNAUTHORIZED_ACCESS',
        actionTaken: 'BLOCKED', username: req.authUser.username, ip: sec.getClientIp(req),
        method: 'GET', path: req.originalUrl, reasons: [`Role "${req.authUser.role}" attempted unauthorized read on "${col}"`],
        aiSummary: `Blocked unauthorized read of ${col} by ${req.authUser.username} (${req.authUser.role}).`, blocked: true
      });
      return res.status(403).json({ error: 'Permission denied for this section.' });
    }
    await checkVelocity(req, 'READ');
    const docs = await db.getCollectionDocs(col);
    res.json(docs);
  } catch (err) {
    next(err);
  }
});

app.put('/api/:collection/:id', requireAuth, async (req, res, next) => {
  try {
    const col = req.params.collection;
    const id = req.params.id;
    if (!sec.isValidId(id)) return res.status(400).json({ error: 'Invalid record ID.' });

    if (col === 'dmp_audit') {
      // Redirect to tamper-evident hash-chained audit table
      const b = req.body || {};
      const entry = await db.appendAudit({
        username: req.authUser.username,
        role: req.authUser.role,
        action: String(b.a || 'Event').slice(0, 160),
        detail: String(b.d || '').slice(0, 1000),
        ip: sec.getClientIp(req)
      });
      return res.json({ ok: true, id: entry.id });
    }

    if (col === 'dmp_users') {
      return res.status(403).json({ error: 'Use /api/users endpoints to manage accounts securely.' });
    }

    if (!sec.ALLOWED_COLLECTIONS.has(col)) {
      return res.status(404).json({ error: 'Unknown collection.' });
    }
    const roles = await db.getCollectionDocs('dmp_roles');
    if (!sec.canAccessCollection(req.authUser, col, 'write', roles)) {
      await db.recordSecurityEvent({
        severity: 'HIGH', riskScore: 60, category: 'PRIVILEGE_ESCALATION',
        actionTaken: 'BLOCKED', username: req.authUser.username, ip: sec.getClientIp(req),
        method: 'PUT', path: req.originalUrl, reasons: [`Role "${req.authUser.role}" attempted unauthorized write on "${col}"`],
        aiSummary: `Blocked unauthorized write to ${col} by ${req.authUser.username} (${req.authUser.role}).`, blocked: true
      });
      return res.status(403).json({ error: 'You do not have write permission for this section.' });
    }

    const clean = sec.sanitizeObject(req.body);
    if (!clean || typeof clean !== 'object' || Array.isArray(clean)) {
      return res.status(400).json({ error: 'Invalid JSON object payload.' });
    }
    const expectedVersion = Number.isInteger(clean._v) && clean._v > 0 ? clean._v : null;
    const newVersion = await db.upsertDoc(col, id, clean, req.authUser.username, expectedVersion);
    await checkVelocity(req, 'WRITE');
    res.json({ ok: true, id, _v: newVersion });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/:collection/:id', requireAuth, async (req, res, next) => {
  try {
    const col = req.params.collection;
    const id = req.params.id;
    if (!sec.isValidId(id)) return res.status(400).json({ error: 'Invalid record ID.' });

    if (col === 'dmp_audit') {
      return res.status(403).json({ error: 'Audit trail is tamper-evident and cannot be deleted via API.' });
    }
    if (col === 'dmp_users') {
      return res.status(403).json({ error: 'Use /api/users/:id endpoint.' });
    }
    if (!sec.ALLOWED_COLLECTIONS.has(col)) {
      return res.status(404).json({ error: 'Unknown collection.' });
    }
    const roles = await db.getCollectionDocs('dmp_roles');
    if (!sec.canAccessCollection(req.authUser, col, 'delete', roles)) {
      await db.recordSecurityEvent({
        severity: 'HIGH', riskScore: 65, category: 'UNAUTHORIZED_DELETE',
        actionTaken: 'BLOCKED', username: req.authUser.username, ip: sec.getClientIp(req),
        method: 'DELETE', path: req.originalUrl, reasons: [`Role "${req.authUser.role}" attempted unauthorized delete on "${col}"`],
        aiSummary: `Blocked unauthorized delete on ${col}/${id} by ${req.authUser.username}.`, blocked: true
      });
      return res.status(403).json({ error: 'You do not have delete permission for this section.' });
    }

    const moved = await db.deleteDoc(col, id, req.authUser.username);
    if (moved) {
      await db.appendAudit({
        username: req.authUser.username,
        role: req.authUser.role,
        action: 'Moved to Recycle Bin',
        detail: `${col}/${id} (recoverable by Admin)`,
        ip: sec.getClientIp(req)
      });
    }
    await checkVelocity(req, 'DELETE');
    res.json({ ok: true, softDeleted: true });
  } catch (err) {
    next(err);
  }
});

// 404 & Error handler (never leak stack traces)
app.use('/api', (req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

app.use((err, req, res, _next) => {
  if (err && err.code === 'VERSION_CONFLICT') {
    return res.status(409).json({ error: err.message, code: 'VERSION_CONFLICT' });
  }
  console.error('[DMP Error]', err.message);
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Malformed JSON body.' });
  }
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Payload too large.' });
  }
  res.status(500).json({ error: 'Internal server error.' });
});

// ---------------- Boot ----------------
async function start() {
  try {
    const info = await db.initDatabase();
    app.listen(PORT, HOST, () => {
      const lanUrls = getLanUrls();
      console.log('=======================================================');
      console.log(' Dealer Management Portal (DMP) v2.0 - ONLINE');
      console.log(` Local URL  : http://localhost:${PORT}`);
      lanUrls.forEach((u) => console.log(` Mobile/LAN : ${u}`));
      console.log(` Database   : MySQL (${info.dbName} @ ${process.env.DB_HOST || '127.0.0.1'}:${process.env.DB_PORT || '3306'})`);
      console.log(' Auth       : scrypt + HttpOnly SameSite=Strict + CSRF');
      console.log(` AI Engine  : Active (local UEBA + payload ML${(process.env.GEMINI_API_KEY || '').trim() ? ' + Gemini AI' : ''})`);
      console.log(' Audit Log  : SHA-256 Hash-Chained (Tamper-Evident)');
      if (info.createdAdminInfo) {
        console.log('-------------------------------------------------------');
        console.log(' INITIAL ADMIN ACCOUNT CREATED:');
        console.log(`   Username : ${info.createdAdminInfo.username}`);
        console.log(`   Password : ${info.createdAdminInfo.initialPw}`);
        if (info.createdAdminInfo.generated) {
          console.log('   (Auto-generated. Change it right after first login!)');
        }
      }
      console.log('=======================================================');
    });
  } catch (err) {
    console.error('\n[FATAL] Could not connect to MySQL or initialize schema.');
    console.error('Reason :', err.message);
    console.error('\nQuick checklist:');
    console.error('  1. Make sure MySQL is running (XAMPP Control Panel -> Start MySQL, OR Windows Services -> MySQL80).');
    console.error('  2. Check DB_HOST, DB_PORT, DB_USER, DB_PASSWORD inside .env');
    console.error('  3. Run: npm.cmd run check-db\n');
    process.exit(1);
  }
}

start();
