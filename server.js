const http = require('node:http');
const fs = require('node:fs');
const { promisify } = require('node:util');
const { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } = require('node:crypto');
const path = require('node:path');
const { isValidBase64 } = require('./base64');
const { decodeDeliveryProof } = require('./delivery-proof');
const { isRateLimited, recordFailure, clearFailures } = require('./login-rate-limit');
const { pool, initializeDatabase, closeDatabase } = require('./db');

const root = __dirname;
const port = Number(process.env.PORT || 4173);
const demoAccountsEnabled = process.env.FAIDROP_DEMO_ACCOUNTS === 'true';
const adminEmail = (process.env.FAIDROP_ADMIN_EMAIL ||
  (demoAccountsEnabled ? 'admin@faidrop.test' : '')).trim().toLowerCase();
const adminUsername = 'admin';
const adminPassword = process.env.FAIDROP_ADMIN_PASSWORD;
const demoPassword = process.env.FAIDROP_DEMO_PASSWORD;
const sellerEmail = process.env.FAIDROP_SELLER_EMAIL?.trim().toLowerCase();
const sellerPassword = process.env.FAIDROP_SELLER_PASSWORD;
const sellerPhone = process.env.FAIDROP_SELLER_PHONE?.trim() || '';
const riderEmail = process.env.FAIDROP_RIDER_EMAIL?.trim().toLowerCase();
const riderPassword = process.env.FAIDROP_RIDER_PASSWORD;
const riderPhone = process.env.FAIDROP_RIDER_PHONE?.trim() || '';
const riderServiceArea = process.env.FAIDROP_RIDER_SERVICE_AREA || 'Catarman';
const dataDirectory = path.resolve(process.env.FAIDROP_DATA_DIR || path.join(root, 'data'));
const privateDataDirectory = path.resolve(dataDirectory);
const allowedDevOrigins = new Set(['http://127.0.0.1:5500', 'http://localhost:5500']);
const applicationLimits = new Map();
const adminLoginLimits = new Map();
const adminPasswordResetLimits = new Map();
const accountLoginLimits = new Map();
const accountRegistrationLimits = new Map();
const riderActivationLimits = new Map();
const adminSessions = new Map();
const accountSessions = new Map();
const maxBodySize = 10 * 1024;
const maxDocumentSize = 5 * 1024 * 1024;
const maxApplicationBodySize = 3 * Math.ceil(maxDocumentSize / 3) * 4 + 64 * 1024;
const maxDeliveryProofSize = 5 * 1024 * 1024;
const maxDeliveryProofBodySize = 4 * Math.ceil(maxDeliveryProofSize / 3) + 64 * 1024;
const serviceAreas = new Set(['Allen', 'Catarman', 'San Isidro', 'Victoria', 'Rosario']);
const riderEarningPerDelivery = 30;
const documentMimeTypes = {
  '.pdf': 'application/pdf',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png'
};
const mimeTypes = {
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

const sendJson = (response, status, value) => {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify(value));
};

const adminSessionMaxAge = 8 * 60 * 60 * 1000;
const adminSessionCookie = 'faidropAdminSession';
const accountSessionMaxAge = 8 * 60 * 60 * 1000;
const accountSessionCookie = 'faidropSession';
const bindAddress = '127.0.0.1';
const scryptAsync = promisify(scrypt);

const isAllowedOrigin = (origin, host) => {
  try {
    return new URL(origin).host === host || allowedDevOrigins.has(origin);
  } catch {
    return false;
  }
};

const setDevCorsHeaders = (response, origin) => {
  if (allowedDevOrigins.has(origin)) {
    response.setHeader('Access-Control-Allow-Origin', origin);
    response.setHeader('Vary', 'Origin');
  }
};

const readJson = async (request, maxSize = maxBodySize) => {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > maxSize) throw new Error('Request is too large.');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
};

const migrateLegacyRiderApplications = async () => {
  const legacyFile = path.join(dataDirectory, 'rider-applications.json');
  let contents;
  try {
    contents = await fs.promises.readFile(legacyFile, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  const applications = JSON.parse(contents);
  if (!Array.isArray(applications)) throw new Error('Legacy rider application data must be an array.');
  for (const application of applications) {
    await pool.query(
      `INSERT INTO rider_applications
         (id, name, email, phone, vehicle, area, documents, confirmation, status, submitted_at, approved_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11)
       ON CONFLICT (id) DO NOTHING`,
      [
        application.id || randomUUID(),
        application.name || 'Rider applicant',
        application.email || '',
        application.phone || '',
        application.vehicle || '',
        application.area || '',
        JSON.stringify(Array.isArray(application.documents) ? application.documents : []),
        application.confirmation || `RA-${randomUUID().replace(/-/g, '').slice(0, 8).toUpperCase()}`,
        application.status === 'approved' ? 'approved' : 'pending',
        application.submittedAt || new Date().toISOString(),
        application.approvedAt || null
      ]
    );
  }
};

const riderApplicationFromRow = row => ({
  id: row.id,
  name: row.name,
  email: row.email,
  phone: row.phone,
  vehicle: row.vehicle,
  area: row.area,
  documents: row.documents,
  confirmation: row.confirmation,
  status: row.status,
  submittedAt: row.submitted_at,
  approvedAt: row.approved_at
});

const consumeRateLimit = (store, key) => {
  const now = Date.now();
  const windowMs = 10 * 60 * 1000;
  const entry = store.get(key);
  if (!entry || now - entry.startedAt >= windowMs) {
    store.set(key, { startedAt: now, count: 1 });
    return true;
  }
  if (entry.count >= 3) return false;
  entry.count += 1;
  return true;
};

const valuesMatch = (left, right) => {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
};

const hashPassword = async password => {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, 64);
  return `${salt.toString('hex')}:${Buffer.from(key).toString('hex')}`;
};

const verifyPassword = async (password, passwordHash) => {
  const [saltHex, keyHex] = passwordHash.split(':');
  if (!/^[a-f0-9]{32}$/i.test(saltHex) || !/^[a-f0-9]{128}$/i.test(keyHex)) return false;
  const actual = Buffer.from(await scryptAsync(password, Buffer.from(saltHex, 'hex'), 64));
  const expected = Buffer.from(keyHex, 'hex');
  return timingSafeEqual(actual, expected);
};

const seedDemoAccounts = async () => {
  if (!demoAccountsEnabled) return;
  if (process.env.NODE_ENV === 'production') {
    throw new Error('Demo accounts cannot be enabled in production.');
  }
  if (!demoPassword || demoPassword.length < 12 || demoPassword.length > 128) {
    throw new Error('FAIDROP_DEMO_PASSWORD must contain 12 to 128 characters when demo accounts are enabled.');
  }

  const demoAccounts = [
    { role: 'customer', email: 'customer@faidrop.test', name: 'Demo Customer', phone: '+639000000001' },
    { role: 'seller', username: 'seller', email: 'seller@faidrop.test', name: 'Demo Seller', phone: '+639000000002' },
    { role: 'rider', username: 'rider', email: 'rider@faidrop.test', name: 'Demo Rider', phone: '+639000000003', vehicle: 'Motorcycle', serviceArea: 'Catarman' }
  ];

  for (const account of demoAccounts) {
    const password = account.role === 'seller'
      ? sellerPassword || demoPassword
      : account.role === 'rider'
        ? riderPassword || demoPassword
        : demoPassword;
    if (password.length < 12 || password.length > 128) {
      throw new Error(`The ${account.role} demo password must contain 12 to 128 characters.`);
    }
    const passwordHash = await hashPassword(password);
    const existing = await pool.query(
      'SELECT id FROM accounts WHERE role = $1 AND lower(email) = $2',
      [account.role, account.email]
    );
    if (existing.rowCount) {
      await pool.query(
        `UPDATE accounts
         SET username = $2, name = $3, phone = $4, vehicle = $5, service_area = $6, password_hash = $7
         WHERE id = $1`,
        [existing.rows[0].id, account.username || null, account.name, account.phone, account.vehicle || '', account.serviceArea || '', passwordHash]
      );
    } else {
      await pool.query(
        `INSERT INTO accounts (id, role, email, username, name, phone, vehicle, service_area, password_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [randomUUID(), account.role, account.email, account.username || null, account.name, account.phone, account.vehicle || '', account.serviceArea || '', passwordHash]
      );
    }
  }
};

const seedConfiguredStaffAccounts = async () => {
  if (demoAccountsEnabled) return;
  const staffAccounts = [
    { role: 'seller', username: 'seller', email: sellerEmail, password: sellerPassword, name: 'Faidrop Seller', phone: sellerPhone },
    { role: 'rider', username: 'rider', email: riderEmail, password: riderPassword, name: 'Faidrop Rider', phone: riderPhone, vehicle: 'Motorcycle', serviceArea: riderServiceArea }
  ];

  for (const account of staffAccounts) {
    if (!account.email && !account.password) {
      if (process.env.NODE_ENV === 'production') {
        throw new Error(`Set FAIDROP_${account.role.toUpperCase()}_EMAIL and FAIDROP_${account.role.toUpperCase()}_PASSWORD in production.`);
      }
      console.log(`${account.role} sign-in is disabled until its email and password are configured.`);
      continue;
    }
    if (!account.email || !account.password ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(account.email) ||
        account.password.length < 12 || account.password.length > 128 ||
        (account.role === 'rider' && !serviceAreas.has(account.serviceArea))) {
      throw new Error(`Configure a valid ${account.role} email, password (12-128 characters), and rider service area where applicable.`);
    }

    const passwordHash = await hashPassword(account.password);
    await pool.query(
      `INSERT INTO accounts (id, role, email, username, name, phone, vehicle, service_area, password_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (role, lower(email)) DO UPDATE
       SET username = EXCLUDED.username, name = EXCLUDED.name, phone = EXCLUDED.phone,
           vehicle = EXCLUDED.vehicle, service_area = EXCLUDED.service_area,
           password_hash = EXCLUDED.password_hash`,
      [
        randomUUID(),
        account.role,
        account.email,
        account.username,
        account.name,
        account.phone,
        account.vehicle || '',
        account.serviceArea || '',
        passwordHash
      ]
    );
  }
};

const getAccountSession = request => {
  const prefix = `${accountSessionCookie}=`;
  const cookie = request.headers.cookie?.split(';').map(value => value.trim()).find(value => value.startsWith(prefix));
  const token = cookie?.slice(prefix.length);
  if (!token) return null;
  const session = accountSessions.get(token);
  if (!session || session.expiresAt <= Date.now()) {
    accountSessions.delete(token);
    return null;
  }
  return session;
};

const setAccountSessionCookie = (response, token, maxAge) => {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  response.setHeader('Set-Cookie', `${accountSessionCookie}=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}${secure}`);
};

const handleAccountApi = async (request, response, requestUrl) => {
  const origin = request.headers.origin;
  if (origin && !isAllowedOrigin(origin, request.headers.host)) {
    sendJson(response, 403, { error: 'Request origin is not allowed.' });
    return;
  }
  if (request.method !== 'GET' && request.method !== 'OPTIONS' && !origin) {
    sendJson(response, 403, { error: 'An allowed request origin is required.' });
    return;
  }
  setDevCorsHeaders(response, origin);
  if (origin && allowedDevOrigins.has(origin)) response.setHeader('Access-Control-Allow-Credentials', 'true');
  if (request.method === 'OPTIONS') {
    response.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    response.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    response.writeHead(204).end();
    return;
  }

  if (requestUrl.pathname === '/api/auth/register' && request.method === 'POST') {
    if (!consumeRateLimit(accountRegistrationLimits, request.socket.remoteAddress || 'unknown')) {
      sendJson(response, 429, { error: 'Too many registration attempts. Please wait and try again.' });
      return;
    }
    let data;
    try {
      data = await readJson(request);
    } catch (error) {
      sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send valid registration details.' });
      return;
    }
    const role = typeof data?.role === 'string' ? data.role : 'customer';
    const email = typeof data?.email === 'string' ? data.email.trim().toLowerCase() : '';
    const password = typeof data?.password === 'string' ? data.password : '';
    const name = typeof data?.name === 'string' ? data.name.trim() : '';
    const phone = typeof data?.phone === 'string' ? data.phone.trim() : '';
    if (role !== 'customer' ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
        password.length < 12 || password.length > 128 ||
        !name || name.length > 120 || !phone || phone.length > 40) {
      sendJson(response, 400, { error: 'Only customer accounts can sign up. Enter a valid name, email, phone number, and password with at least 12 characters.' });
      return;
    }
    try {
      const passwordHash = await hashPassword(password);
      const result = await pool.query(
        `INSERT INTO accounts (id, role, email, name, phone, vehicle, service_area, password_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, role, email, name, phone, vehicle, service_area`,
        [randomUUID(), role, email, name, phone, '', '', passwordHash]
      );
      const user = {
        ...result.rows[0],
        serviceArea: result.rows[0].service_area
      };
      delete user.service_area;
      const token = randomBytes(32).toString('hex');
      accountSessions.set(token, { accountId: user.id, role: user.role, expiresAt: Date.now() + accountSessionMaxAge });
      setAccountSessionCookie(response, token, Math.floor(accountSessionMaxAge / 1000));
      sendJson(response, 201, { authenticated: true, user });
    } catch (error) {
      if (error.code === '23505') {
        sendJson(response, 409, { error: 'An account with this email already exists for this role.' });
        return;
      }
      console.error('Unable to register account:', error.message);
      sendJson(response, 500, { error: 'The account could not be created. Please try again.' });
    }
    return;
  }

  if (requestUrl.pathname === '/api/auth/rider/register' && request.method === 'POST') {
    if (!consumeRateLimit(riderActivationLimits, request.socket.remoteAddress || 'unknown')) {
      sendJson(response, 429, { error: 'Too many account activation attempts. Please wait and try again.' });
      return;
    }
    let data;
    try {
      data = await readJson(request);
    } catch (error) {
      sendJson(response, error.message === 'Request is too large.' ? 413 : 400, {
        error: 'Send a valid email, application reference, and password.'
      });
      return;
    }

    const email = typeof data?.email === 'string' ? data.email.trim().toLowerCase() : '';
    const confirmation = typeof data?.confirmation === 'string' ? data.confirmation.trim().toUpperCase() : '';
    const password = typeof data?.password === 'string' ? data.password : '';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
        !/^RA-[A-F0-9]{8}$/.test(confirmation) || password.length < 12 || password.length > 128) {
      sendJson(response, 400, {
        error: 'Enter the application email and reference, and a password with 12-128 characters.'
      });
      return;
    }

    try {
      const applicationResult = await pool.query(
        `SELECT id, name, email, phone, vehicle, area
         FROM rider_applications
         WHERE lower(email) = $1 AND confirmation = $2 AND status = 'approved'
         LIMIT 1`,
        [email, confirmation]
      );
      const application = applicationResult.rows[0];
      if (!application) {
        sendJson(response, 403, { error: 'No approved application matches that email and reference.' });
        return;
      }

      const passwordHash = await hashPassword(password);
      const result = await pool.query(
        `INSERT INTO accounts (id, role, email, name, phone, vehicle, service_area, password_hash)
         VALUES ($1, 'rider', $2, $3, $4, $5, $6, $7)
         RETURNING email, name`,
        [
          randomUUID(),
          application.email,
          application.name,
          application.phone,
          application.vehicle,
          application.area,
          passwordHash
        ]
      );
      sendJson(response, 201, {
        registered: true,
        message: 'Rider account created. Sign in using your email and new password.',
        user: result.rows[0]
      });
    } catch (error) {
      if (error.code === '23505') {
        sendJson(response, 409, {
          error: 'A rider account already exists for this email. Ask the administrator to reset its password.'
        });
        return;
      }
      console.error('Unable to activate rider account:', error.message);
      sendJson(response, 500, { error: 'The rider account could not be created. Please try again.' });
    }
    return;
  }

  if (requestUrl.pathname === '/api/auth/password-reset/request' && request.method === 'POST') {
    sendJson(response, 503, {
      error: 'Email password resets are unavailable in offline mode.'
    });
    return;
  }

  if (requestUrl.pathname === '/api/auth/password-reset/confirm' && request.method === 'POST') {
    let data;
    try {
      data = await readJson(request);
    } catch (error) {
      sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send a valid password and reset link.' });
      return;
    }
    const token = typeof data?.token === 'string' ? data.token.trim() : '';
    const password = typeof data?.password === 'string' ? data.password : '';
    if (!/^[a-f0-9]{64}$/i.test(token) || password.length < 12 || password.length > 128) {
      sendJson(response, 400, { error: 'Enter a valid reset link and a password with at least 12 characters.' });
      return;
    }
    try {
      const tokenHash = createHash('sha256').update(token).digest('hex');
      const tokenResult = await pool.query(
        `SELECT account_id
         FROM password_reset_tokens
         WHERE token_hash = $1
           AND used_at IS NULL
           AND expires_at > NOW()
         LIMIT 1`,
        [tokenHash]
      );
      const reset = tokenResult.rows[0];
      if (!reset) {
        sendJson(response, 400, { error: 'This password reset link is invalid or has expired.' });
        return;
      }
      const passwordHash = await hashPassword(password);
      await pool.query('UPDATE accounts SET password_hash = $1 WHERE id = $2', [passwordHash, reset.account_id]);
      await pool.query(
        `UPDATE password_reset_tokens SET used_at = NOW()
         WHERE token_hash = $1 OR account_id = $2`,
        [tokenHash, reset.account_id]
      );
      for (const [sessionToken, session] of accountSessions) {
        if (session.accountId === reset.account_id) accountSessions.delete(sessionToken);
      }
      sendJson(response, 200, { reset: true, message: 'Password updated. You can now sign in.' });
    } catch (error) {
      console.error('Unable to confirm password reset:', error.message);
      sendJson(response, 500, { error: 'The password could not be reset. Please try again.' });
    }
    return;
  }

  if (requestUrl.pathname === '/api/auth/login' && request.method === 'POST') {
    const loginKey = request.socket.remoteAddress || 'unknown';
    if (isRateLimited(accountLoginLimits, loginKey)) {
      sendJson(response, 429, { error: 'Too many sign-in attempts. Please wait a few minutes and try again.' });
      return;
    }
    let data;
    try {
      data = await readJson(request);
    } catch (error) {
      sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send valid sign-in details.' });
      return;
    }
    const email = typeof data?.email === 'string' ? data.email.trim().toLowerCase() : '';
    const username = typeof data?.username === 'string' ? data.username.trim().toLowerCase() : '';
    const password = typeof data?.password === 'string' ? data.password : '';
    const role = typeof data?.role === 'string' ? data.role : '';
    const identifier = role === 'customer' ? email : username;
    if (!identifier || !password || !['customer', 'seller', 'rider'].includes(role)) {
      sendJson(response, 400, { error: 'Enter your email or username, password, and account type.' });
      return;
    }
    try {
      const result = role === 'customer'
        ? await pool.query(
          `SELECT id, role, email, name, phone, vehicle, service_area, password_hash
           FROM accounts WHERE role = $1 AND lower(email) = $2`,
          [role, email]
        )
        : role === 'rider'
          ? await pool.query(
            `SELECT id, role, email, name, phone, vehicle, service_area, password_hash
             FROM accounts WHERE role = $1 AND (lower(username) = $2 OR lower(email) = $2)
             ORDER BY COALESCE(lower(username) = $2, false) DESC
             LIMIT 1`,
            [role, username]
          )
        : await pool.query(
          `SELECT id, role, email, name, phone, vehicle, service_area, password_hash
           FROM accounts WHERE role = $1 AND lower(username) = $2`,
          [role, username]
        );
      const account = result.rows[0];
      if (!account || !(await verifyPassword(password, account.password_hash))) {
        recordFailure(accountLoginLimits, loginKey);
        sendJson(response, 401, {
          error: role === 'customer' ? 'Email or password is incorrect.' : 'Username or password is incorrect.'
        });
        return;
      }
      clearFailures(accountLoginLimits, loginKey);
      const token = randomBytes(32).toString('hex');
      accountSessions.set(token, { accountId: account.id, role: account.role, expiresAt: Date.now() + accountSessionMaxAge });
      setAccountSessionCookie(response, token, Math.floor(accountSessionMaxAge / 1000));
      sendJson(response, 200, {
        authenticated: true,
        user: {
          id: account.id,
          role: account.role,
          email: account.email,
          name: account.name,
          phone: account.phone,
          vehicle: account.vehicle,
          serviceArea: account.service_area
        }
      });
    } catch (error) {
      console.error('Unable to sign in:', error.message);
      sendJson(response, 500, { error: 'Sign-in is temporarily unavailable. Please try again.' });
    }
    return;
  }

  if (requestUrl.pathname === '/api/auth/session' && request.method === 'GET') {
    const session = getAccountSession(request);
    if (!session) {
      sendJson(response, 401, { error: 'Sign-in required.' });
      return;
    }
    try {
      const result = await pool.query(
        `SELECT id, role, email, name, phone, vehicle, service_area
         FROM accounts WHERE id = $1`,
        [session.accountId]
      );
      if (!result.rowCount) {
        sendJson(response, 401, { error: 'Sign-in required.' });
        return;
      }
      const user = {
        ...result.rows[0],
        serviceArea: result.rows[0].service_area
      };
      delete user.service_area;
      sendJson(response, 200, { authenticated: true, user });
    } catch (error) {
      console.error('Unable to verify account session:', error.message);
      sendJson(response, 500, { error: 'Account session could not be verified.' });
    }
    return;
  }

  if (requestUrl.pathname === '/api/auth/logout' && request.method === 'POST') {
    const prefix = `${accountSessionCookie}=`;
    const cookie = request.headers.cookie?.split(';').map(value => value.trim()).find(value => value.startsWith(prefix));
    if (cookie) accountSessions.delete(cookie.slice(prefix.length));
    setAccountSessionCookie(response, '', 0);
    sendJson(response, 200, { authenticated: false });
    return;
  }

  sendJson(response, 404, { error: 'Account endpoint not found.' });
};

const getAdminSession = request => {
  const prefix = `${adminSessionCookie}=`;
  const cookie = request.headers.cookie?.split(';').map(value => value.trim()).find(value => value.startsWith(prefix));
  const token = cookie?.slice(prefix.length);
  if (!token) return null;
  const session = adminSessions.get(token);
  if (!session || session.expiresAt <= Date.now()) {
    adminSessions.delete(token);
    return null;
  }
  return session;
};

const setAdminSessionCookie = (response, token, maxAge) => {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  response.setHeader('Set-Cookie', `${adminSessionCookie}=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}${secure}`);
};

const handleAdminApi = async (request, response, requestUrl) => {
  const origin = request.headers.origin;
  if (origin && !isAllowedOrigin(origin, request.headers.host)) {
    sendJson(response, 403, { error: 'Request origin is not allowed.' });
    return;
  }
  if (request.method !== 'GET' && request.method !== 'OPTIONS' && !origin) {
    sendJson(response, 403, { error: 'An allowed request origin is required.' });
    return;
  }
  setDevCorsHeaders(response, origin);
  if (origin && allowedDevOrigins.has(origin)) response.setHeader('Access-Control-Allow-Credentials', 'true');
  if (request.method === 'OPTIONS') {
    response.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    response.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    response.writeHead(204).end();
    return;
  }

  if (requestUrl.pathname === '/api/admin/login' && request.method === 'POST') {
    if (!adminPassword || adminPassword.length < 12 || adminPassword.length > 128) {
      sendJson(response, 503, { error: 'Admin sign-in is not configured on the server.' });
      return;
    }
    const loginKey = request.socket.remoteAddress || 'unknown';
    if (isRateLimited(adminLoginLimits, loginKey)) {
      sendJson(response, 429, { error: 'Too many sign-in attempts. Please wait a few minutes and try again.' });
      return;
    }

    let data;
    try {
      data = await readJson(request);
    } catch (error) {
      sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send valid JSON with your sign-in details.' });
      return;
    }
    if (!data || typeof data.username !== 'string' || typeof data.password !== 'string' ||
        !valuesMatch(data.username.trim().toLowerCase(), adminUsername) ||
        !valuesMatch(data.password, adminPassword)) {
      recordFailure(adminLoginLimits, loginKey);
        sendJson(response, 401, { error: 'Username or password is incorrect.' });
      return;
    }

    clearFailures(adminLoginLimits, loginKey);
    const token = randomBytes(32).toString('hex');
    adminSessions.set(token, { email: adminEmail, expiresAt: Date.now() + adminSessionMaxAge });
    setAdminSessionCookie(response, token, Math.floor(adminSessionMaxAge / 1000));
    sendJson(response, 200, { authenticated: true, email: adminEmail });
    return;
  }

  if (requestUrl.pathname === '/api/admin/session' && request.method === 'GET') {
    const session = getAdminSession(request);
    if (!session) {
      sendJson(response, 401, { error: 'Admin authentication required.' });
      return;
    }
    sendJson(response, 200, { authenticated: true, email: session.email });
    return;
  }

  if (requestUrl.pathname === '/api/admin/logout' && request.method === 'POST') {
    const prefix = `${adminSessionCookie}=`;
    const cookie = request.headers.cookie?.split(';').map(value => value.trim()).find(value => value.startsWith(prefix));
    if (cookie) adminSessions.delete(cookie.slice(prefix.length));
    setAdminSessionCookie(response, '', 0);
    sendJson(response, 200, { authenticated: false });
    return;
  }

  if (requestUrl.pathname === '/api/admin/riders/password-reset' && request.method === 'POST') {
    if (!getAdminSession(request)) {
      sendJson(response, 401, { error: 'Admin authentication required.' });
      return;
    }
    if (!consumeRateLimit(adminPasswordResetLimits, request.socket.remoteAddress || 'unknown')) {
      sendJson(response, 429, { error: 'Too many password reset attempts. Please wait a few minutes and try again.' });
      return;
    }

    let data;
    try {
      data = await readJson(request);
    } catch (error) {
      sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send valid password reset details.' });
      return;
    }
    const email = typeof data?.email === 'string' ? data.email.trim().toLowerCase() : '';
    const password = typeof data?.password === 'string' ? data.password : '';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
        password.length < 12 || password.length > 128) {
      sendJson(response, 400, { error: 'Enter the rider email and a new password with at least 12 characters.' });
      return;
    }

    try {
      const application = await pool.query(
        `SELECT 1 FROM rider_applications
         WHERE lower(email) = $1 AND status = 'approved'
         LIMIT 1`,
        [email]
      );
      if (!application.rowCount) {
        sendJson(response, 404, { error: 'No approved rider application was found for that email.' });
        return;
      }

      const passwordHash = await hashPassword(password);
      const account = await pool.query(
        `UPDATE accounts SET password_hash = $1
         WHERE role = 'rider' AND lower(email) = $2
         RETURNING id`,
        [passwordHash, email]
      );
      if (!account.rowCount) {
        sendJson(response, 404, { error: 'No configured rider login account exists for that email.' });
        return;
      }

      for (const [token, session] of accountSessions) {
        if (session.accountId === account.rows[0].id) accountSessions.delete(token);
      }
      sendJson(response, 200, { reset: true, email });
    } catch (error) {
      console.error('Unable to reset rider password:', error.message);
      sendJson(response, 500, { error: 'The rider password could not be reset. Please try again.' });
    }
    return;
  }

  sendJson(response, 404, { error: 'Admin endpoint not found.' });
};

const offlineRiderNotifications = () => ({
  emailApplicant: 'not_configured',
  emailAdmin: 'not_configured',
  smsApplicant: 'not_configured',
  smsAdmin: 'not_configured'
});

const notifyRiderApplication = async () => offlineRiderNotifications();
const notifyRiderApproval = async () => offlineRiderNotifications();

const shipmentFromRow = row => ({
  id: row.id,
  trackingId: row.tracking_id,
  sellerId: row.seller_id,
  riderId: row.rider_id,
  riderName: row.rider_name || null,
  sender: row.sender_name,
  senderEmail: row.sender_email,
  senderPhone: row.sender_phone,
  recipientName: row.recipient_name,
  recipientEmail: row.recipient_email,
  recipientPhone: row.recipient_phone,
  parcel: row.parcel,
  weight: Number(row.weight),
  pickup: row.pickup,
  delivery: row.delivery,
  option: row.delivery_option,
  payment: row.payment_method,
  amount: Number(row.amount),
  status: row.status,
  deliveryProofAvailable: Boolean(row.delivery_proof_file),
  deliveredAt: row.delivered_at,
  createdAt: row.created_at,
  updatedAt: row.updated_at,
  notificationStatus: row.notification_status
});

const shipmentSelect = `SELECT shipments.*, accounts.name AS sender_name, accounts.email AS sender_email,
                        accounts.phone AS sender_phone, assigned_rider.name AS rider_name
                        FROM shipments
                        JOIN accounts ON accounts.id = shipments.seller_id
                        LEFT JOIN accounts AS assigned_rider ON assigned_rider.id = shipments.rider_id`;

const notifyShipment = async () => Array.from({ length: 3 }, () => ({
  email: 'not_configured',
  sms: 'not_configured'
}));

const handleShipmentApi = async (request, response, requestUrl) => {
  const origin = request.headers.origin;
  if (origin && !isAllowedOrigin(origin, request.headers.host)) {
    sendJson(response, 403, { error: 'Request origin is not allowed.' });
    return;
  }
  if (request.method !== 'GET' && request.method !== 'OPTIONS' && !origin) {
    sendJson(response, 403, { error: 'An allowed request origin is required.' });
    return;
  }
  setDevCorsHeaders(response, origin);
  if (origin && allowedDevOrigins.has(origin)) response.setHeader('Access-Control-Allow-Credentials', 'true');
  if (request.method === 'OPTIONS') {
    response.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    response.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    response.writeHead(204).end();
    return;
  }

  const trackingMatch = requestUrl.pathname.match(/^\/api\/track\/([A-Z0-9-]+)$/i);
  const trackingProofMatch = requestUrl.pathname.match(/^\/api\/track\/([A-Z0-9-]+)\/delivery-proof$/i);
  if (trackingMatch && request.method === 'GET') {
    try {
      const result = await pool.query(`${shipmentSelect} WHERE shipments.tracking_id = $1`, [trackingMatch[1].toUpperCase()]);
      if (!result.rowCount) {
        sendJson(response, 404, { error: 'Shipment not found.' });
        return;
      }
      const shipment = shipmentFromRow(result.rows[0]);
      sendJson(response, 200, {
        shipment: {
          trackingId: shipment.trackingId,
          parcel: shipment.parcel,
          pickup: shipment.pickup,
          delivery: shipment.delivery,
          status: shipment.status,
          deliveryProofAvailable: shipment.deliveryProofAvailable,
          createdAt: shipment.createdAt,
          updatedAt: shipment.updatedAt
        }
      });
    } catch (error) {
      console.error('Unable to look up shipment tracking:', error.message);
      sendJson(response, 500, { error: 'Shipment tracking is temporarily unavailable.' });
    }
    return;
  }

  const session = getAccountSession(request);
  if (!session) {
    sendJson(response, 401, { error: 'Sign-in required.' });
    return;
  }
  try {
    const accountResult = await pool.query(
      'SELECT id, role, email, name, phone FROM accounts WHERE id = $1',
      [session.accountId]
    );
    const account = accountResult.rows[0];
    if (!account || account.role !== session.role) {
      sendJson(response, 401, { error: 'Sign-in required.' });
      return;
    }

    if (requestUrl.pathname === '/api/shipments/available-riders' && request.method === 'GET') {
      if (account.role !== 'seller') {
        sendJson(response, 403, { error: 'Only sellers can view available riders.' });
        return;
      }
      const area = requestUrl.searchParams.get('area');
      if (!serviceAreas.has(area)) {
        sendJson(response, 400, { error: 'Choose a valid delivery municipality.' });
        return;
      }
      const result = await pool.query(
        `SELECT accounts.id, accounts.name, accounts.service_area
         FROM accounts
         WHERE accounts.role = 'rider'
           AND lower(accounts.service_area) = lower($1)
           AND NOT EXISTS (
             SELECT 1 FROM shipments
             WHERE shipments.rider_id = accounts.id
               AND shipments.status IN ('pending_pickup', 'accepted', 'picked_up', 'in_transit')
           )
         ORDER BY lower(accounts.name)`,
        [area]
      );
      sendJson(response, 200, {
        riders: result.rows.map(rider => ({
          id: rider.id,
          name: rider.name,
          serviceArea: rider.service_area
        }))
      });
      return;
    }

    if (trackingProofMatch && request.method === 'GET') {
      const result = await pool.query(
        `SELECT id, seller_id, rider_id, recipient_email, delivery_proof_file, delivery_proof_mime
         FROM shipments WHERE tracking_id = $1`,
        [trackingProofMatch[1].toUpperCase()]
      );
      const row = result.rows[0];
      const canView = row && (
        (account.role === 'seller' && row.seller_id === account.id) ||
        (account.role === 'rider' && row.rider_id === account.id) ||
        (account.role === 'customer' && row.recipient_email.toLowerCase() === account.email.toLowerCase())
      );
      if (!canView || !row.delivery_proof_file) {
        sendJson(response, 404, { error: 'Delivery proof not found.' });
        return;
      }

      const proofPath = path.join(dataDirectory, 'delivery-proofs', row.id, row.delivery_proof_file);
      let contents;
      try {
        contents = await fs.promises.readFile(proofPath);
      } catch (error) {
        console.error('Unable to read stored delivery proof:', error.message);
        sendJson(response, 500, { error: 'The delivery proof could not be loaded.' });
        return;
      }
      response.writeHead(200, {
        'Content-Type': row.delivery_proof_mime,
        'Content-Length': contents.length,
        'Content-Disposition': `inline; filename="${path.basename(row.delivery_proof_file)}"`,
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff'
      });
      response.end(contents);
      return;
    }

    if (requestUrl.pathname === '/api/shipments' && request.method === 'GET') {
      if (account.role === 'seller') {
        const result = await pool.query(
          `${shipmentSelect} WHERE shipments.seller_id = $1 ORDER BY shipments.created_at DESC`,
          [account.id]
        );
        sendJson(response, 200, { shipments: result.rows.map(shipmentFromRow) });
      } else if (account.role === 'rider') {
        const [result, earningsResult] = await Promise.all([
          pool.query(
            `${shipmentSelect}
             WHERE shipments.rider_id = $1 OR (shipments.status = 'pending_pickup' AND shipments.rider_id IS NULL)
             ORDER BY shipments.created_at DESC`,
            [account.id]
          ),
          pool.query(
            `SELECT COUNT(*)::int AS delivery_count
             FROM shipments
             WHERE rider_id = $1
               AND status = 'delivered'
               AND delivered_at >= (date_trunc('day', NOW() AT TIME ZONE 'Asia/Manila') AT TIME ZONE 'Asia/Manila')
               AND delivered_at < ((date_trunc('day', NOW() AT TIME ZONE 'Asia/Manila') + INTERVAL '1 day') AT TIME ZONE 'Asia/Manila')`,
            [account.id]
          )
        ]);
        sendJson(response, 200, {
          shipments: result.rows.map(row => {
            const shipment = shipmentFromRow(row);
            if (!row.rider_id) {
              shipment.senderEmail = '';
              shipment.senderPhone = '';
              shipment.recipientName = '';
              shipment.recipientEmail = '';
              shipment.recipientPhone = '';
            }
            return shipment;
          }),
          earningsToday: Number(earningsResult.rows[0].delivery_count) * riderEarningPerDelivery
        });
      } else if (account.role === 'customer') {
        const result = await pool.query(
          `${shipmentSelect} WHERE lower(shipments.recipient_email) = $1 ORDER BY shipments.created_at DESC`,
          [account.email]
        );
        sendJson(response, 200, { shipments: result.rows.map(shipmentFromRow) });
      } else {
        sendJson(response, 403, { error: 'This account cannot access shipment history.' });
      }
      return;
    }

    const shipmentDetailsMatch = requestUrl.pathname.match(/^\/api\/shipments\/([A-Z0-9-]+)$/i);
    if (shipmentDetailsMatch && request.method === 'GET') {
      const result = await pool.query(
        `${shipmentSelect} WHERE shipments.tracking_id = $1`,
        [shipmentDetailsMatch[1].toUpperCase()]
      );
      const row = result.rows[0];
      const canView = row && (
        (account.role === 'seller' && row.seller_id === account.id) ||
        (account.role === 'rider' && row.rider_id === account.id) ||
        (account.role === 'customer' && row.recipient_email.toLowerCase() === account.email.toLowerCase())
      );
      if (!canView) {
        sendJson(response, 404, { error: 'Shipment not found.' });
        return;
      }
      sendJson(response, 200, { shipment: shipmentFromRow(row) });
      return;
    }

    if (requestUrl.pathname === '/api/shipments' && request.method === 'POST') {
      if (account.role !== 'seller') {
        sendJson(response, 403, { error: 'Only seller accounts can book shipments.' });
        return;
      }
      let data;
      try {
        data = await readJson(request);
      } catch (error) {
        sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send valid shipment details.' });
        return;
      }
      const parcel = typeof data?.parcel === 'string' ? data.parcel.trim() : '';
      const weight = Number(data?.weight);
      const pickup = typeof data?.pickup === 'string' ? data.pickup.trim() : '';
      const delivery = typeof data?.delivery === 'string' ? data.delivery.trim() : '';
      const recipientName = typeof data?.recipientName === 'string' ? data.recipientName.trim() : '';
      const recipientEmail = typeof data?.recipientEmail === 'string' ? data.recipientEmail.trim().toLowerCase() : '';
      const recipientPhone = typeof data?.recipientPhone === 'string' ? data.recipientPhone.replace(/[\s()-]/g, '') : '';
      const option = data?.option === 'express' ? 'express' : data?.option === 'standard' ? 'standard' : '';
      const riderId = typeof data?.riderId === 'string' ? data.riderId.trim() : '';
      const invalidRiderSelection = data?.riderId !== undefined && data.riderId !== null &&
        typeof data.riderId !== 'string';
      const deliveryArea = [...serviceAreas].find(area => delivery.toLowerCase().endsWith(`, ${area.toLowerCase()}`));
      if (!parcel || parcel.length > 200 ||
          !Number.isFinite(weight) || weight < 0.1 || weight > 30 ||
          pickup.length > 240 || !delivery || delivery.length > 240 ||
          !recipientName || recipientName.length > 120 ||
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipientEmail) || recipientEmail.length > 254 ||
          !/^(?:09\d{9}|\+639\d{9})$/.test(recipientPhone) || !option) {
        sendJson(response, 400, { error: 'Check the recipient details, delivery location, parcel weight, and delivery option.' });
        return;
      }
      if (invalidRiderSelection ||
          (riderId && (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(riderId) || !deliveryArea))) {
        sendJson(response, 400, { error: 'Choose a valid available rider, or leave the rider unassigned.' });
        return;
      }
      const amount = Math.round((weight * 28 + (option === 'express' ? 65 : 25) + 10) * 100) / 100;
      const id = randomUUID();
      const trackingId = `FD${randomBytes(16).toString('hex').toUpperCase()}`;
      let client;
      let bookingTransactionOpen = false;
      let assignedRiderName = null;
      let insert;
      try {
        client = await pool.connect();
        await client.query('BEGIN');
        bookingTransactionOpen = true;
        if (riderId) {
          const availableRider = await client.query(
            `SELECT id, name
             FROM accounts
             WHERE id = $1 AND role = 'rider' AND lower(service_area) = lower($2)
               AND NOT EXISTS (
                 SELECT 1 FROM shipments
                 WHERE shipments.rider_id = accounts.id
                   AND shipments.status IN ('pending_pickup', 'accepted', 'picked_up', 'in_transit')
               )
             FOR UPDATE`,
            [riderId, deliveryArea]
          );
          if (!availableRider.rowCount) {
            await client.query('ROLLBACK');
            bookingTransactionOpen = false;
            sendJson(response, 409, { error: 'That rider is no longer available for this delivery area. Choose another rider or leave it unassigned.' });
            return;
          }
          assignedRiderName = availableRider.rows[0].name;
        }
        insert = await client.query(
          `INSERT INTO shipments
             (id, tracking_id, seller_id, rider_id, recipient_name, recipient_email, recipient_phone, parcel,
              weight, pickup, delivery, delivery_option, payment_method, amount)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'Cash on Delivery', $13)
           RETURNING *`,
          [
            id,
            trackingId,
            account.id,
            riderId || null,
            recipientName,
            recipientEmail,
            recipientPhone,
            parcel,
            weight,
            pickup,
            delivery,
            option,
            amount
          ]
        );
        await client.query('COMMIT');
        bookingTransactionOpen = false;
      } catch (error) {
        if (bookingTransactionOpen) {
          try {
            await client.query('ROLLBACK');
          } catch (rollbackError) {
            console.error('Unable to roll back shipment booking:', rollbackError.message);
          }
        }
        throw error;
      } finally {
        if (client) client.release();
      }
      const shipment = shipmentFromRow({
        ...insert.rows[0],
        rider_name: assignedRiderName,
        sender_name: account.name,
        sender_email: account.email,
        sender_phone: account.phone
      });
      const notifications = await notifyShipment(shipment, 'created');
      try {
        await pool.query('UPDATE shipments SET notification_status = $1::jsonb WHERE id = $2', [
          JSON.stringify({ created: notifications }),
          id
        ]);
      } catch (error) {
        console.error('Unable to save shipment notification status:', error.message);
      }
      sendJson(response, 201, { shipment, notifications });
      return;
    }

    const deliveryProofMatch = requestUrl.pathname.match(/^\/api\/shipments\/([0-9a-f-]+)\/deliver$/i);
    if (deliveryProofMatch && request.method === 'POST') {
      if (account.role !== 'rider') {
        sendJson(response, 403, { error: 'Only the assigned rider can confirm delivery.' });
        return;
      }

      let data;
      try {
        data = await readJson(request, maxDeliveryProofBodySize);
      } catch (error) {
        sendJson(response, error.message === 'Request is too large.' ? 413 : 400, {
          error: 'Send a valid delivery photo.'
        });
        return;
      }
      const decodedProof = decodeDeliveryProof(data?.proof);
      if (decodedProof.error) {
        sendJson(response, 400, { error: decodedProof.error });
        return;
      }

      const shipmentId = deliveryProofMatch[1];
      let client;
      let transactionOpen = false;
      let proofFilePath;
      let committed = false;
      let commitStarted = false;
      try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const currentResult = await client.query(
          `SELECT status, rider_id FROM shipments WHERE id = $1 FOR UPDATE`,
          [shipmentId]
        );
        const current = currentResult.rows[0];
        if (!current || current.status !== 'in_transit' || current.rider_id !== account.id) {
          await client.query('ROLLBACK');
          transactionOpen = false;
          sendJson(response, 409, { error: 'Only the assigned rider can confirm an in-transit shipment.' });
          return;
        }
        const proofDirectory = path.join(dataDirectory, 'delivery-proofs', shipmentId);
        const proofFileName = `${randomUUID()}${decodedProof.value.extension}`;
        proofFilePath = path.join(proofDirectory, proofFileName);
        await fs.promises.mkdir(proofDirectory, { recursive: true });
        await fs.promises.writeFile(proofFilePath, decodedProof.value.contents, { flag: 'wx' });
        await client.query(
          `UPDATE shipments
           SET status = 'delivered', updated_at = NOW(), delivered_at = NOW(),
               delivery_proof_file = $1, delivery_proof_mime = $2, delivery_proof_size = $3
           WHERE id = $4 AND status = 'in_transit' AND rider_id = $5`,
          [proofFileName, decodedProof.value.contentType, decodedProof.value.size, shipmentId, account.id]
        );
        commitStarted = true;
        await client.query('COMMIT');
        transactionOpen = false;
        committed = true;
      } catch (error) {
        if (transactionOpen) {
          try {
            await client.query('ROLLBACK');
          } catch (rollbackError) {
            console.error('Unable to roll back delivery confirmation:', rollbackError.message);
          }
        }
        if (proofFilePath && !committed && !commitStarted) {
          try {
            await fs.promises.unlink(proofFilePath);
          } catch (cleanupError) {
            if (cleanupError.code !== 'ENOENT') {
              console.error('Unable to remove incomplete delivery proof:', cleanupError.message);
            }
          }
        }
        throw error;
      } finally {
        if (client) client.release();
      }

      const fullResult = await pool.query(`${shipmentSelect} WHERE shipments.id = $1`, [shipmentId]);
      const shipment = shipmentFromRow(fullResult.rows[0]);
      sendJson(response, 200, { shipment });
      setImmediate(() => {
        notifyShipment(shipment, shipment.status)
          .then(async notifications => {
            try {
              await pool.query('UPDATE shipments SET notification_status = notification_status || $1::jsonb WHERE id = $2', [
                JSON.stringify({ [shipment.status]: notifications }),
                shipment.id
              ]);
            } catch (error) {
              console.error('Unable to save delivery notification status:', error.message);
            }
          })
          .catch(error => {
            console.error('Unable to send delivery notifications:', error.message);
          });
      });
      return;
    }

    const statusMatch = requestUrl.pathname.match(/^\/api\/shipments\/([0-9a-f-]+)\/status$/i);
    if (statusMatch && request.method === 'POST') {
      if (account.role !== 'rider') {
        sendJson(response, 403, { error: 'Only rider accounts can update shipment status.' });
        return;
      }
      let data;
      try {
        data = await readJson(request);
      } catch (error) {
        sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send a valid shipment status.' });
        return;
      }
      const transitions = {
        accepted: { from: 'pending_pickup', riderId: account.id },
        picked_up: { from: 'accepted', riderId: account.id },
        in_transit: { from: 'picked_up', riderId: account.id }
      };
      const transition = transitions[data?.status];
      if (!Object.hasOwn(transitions, data?.status) || !transition) {
        sendJson(response, 400, { error: 'That shipment status transition is not allowed.' });
        return;
      }
      let result;
      if (data.status === 'accepted') {
        result = await pool.query(
          `UPDATE shipments SET status = $1, rider_id = $2, updated_at = NOW()
           WHERE id = $3 AND status = $4 AND (rider_id IS NULL OR rider_id = $2) RETURNING *`,
          [data.status, account.id, statusMatch[1], transition.from]
        );
      } else {
        result = await pool.query(
          `UPDATE shipments SET status = $1, updated_at = NOW()
           WHERE id = $2 AND status = $3 AND rider_id = $4 RETURNING *`,
          [data.status, statusMatch[1], transition.from, account.id]
        );
      }
      if (!result.rowCount) {
        sendJson(response, 409, { error: 'This shipment has already changed or is assigned to another rider.' });
        return;
      }
      const fullResult = await pool.query(`${shipmentSelect} WHERE shipments.id = $1`, [statusMatch[1]]);
      const shipment = shipmentFromRow(fullResult.rows[0]);
      const notifications = await notifyShipment(shipment, shipment.status);
      try {
        await pool.query('UPDATE shipments SET notification_status = notification_status || $1::jsonb WHERE id = $2', [
          JSON.stringify({ [shipment.status]: notifications }),
          shipment.id
        ]);
      } catch (error) {
        console.error('Unable to save shipment status notification:', error.message);
      }
      sendJson(response, 200, { shipment, notifications });
      return;
    }

    sendJson(response, 404, { error: 'Shipment endpoint not found.' });
  } catch (error) {
    console.error('Shipment request failed:', error.message);
    sendJson(response, 500, { error: 'The shipment request could not be completed. Please try again.' });
  }
};

const decodeRiderDocument = (type, document) => {
  if (!document || typeof document !== 'object' ||
      typeof document.name !== 'string' || document.name.length > 255 ||
      typeof document.contentType !== 'string' || typeof document.data !== 'string') {
    return { error: 'Upload a valid ID, driver’s license, and vehicle OR/CR.' };
  }
  const extension = path.extname(path.basename(document.name)).toLowerCase();
  const contentType = documentMimeTypes[extension];
  if (!contentType || document.contentType !== contentType ||
      !isValidBase64(document.data)) {
    return { error: 'Documents must be PDF, JPG, JPEG, or PNG files.' };
  }
  const contents = Buffer.from(document.data, 'base64');
  if (!contents.length || contents.length > maxDocumentSize) {
    return { error: 'Each document must be 5 MB or smaller.' };
  }
  const hasValidSignature = extension === '.pdf'
    ? contents.subarray(0, 5).toString('ascii') === '%PDF-'
    : extension === '.png'
      ? contents.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
      : contents[0] === 0xff && contents[1] === 0xd8 && contents[2] === 0xff;
  if (!hasValidSignature) return { error: 'A document’s file content does not match its file type.' };
  return {
    value: {
      type,
      fileName: `${type}${extension}`,
      contentType,
      size: contents.length,
      contents
    }
  };
};

const handleRiderApplications = async (request, response, requestUrl) => {
  const origin = request.headers.origin;
  if (origin && !isAllowedOrigin(origin, request.headers.host)) {
    sendJson(response, 403, { error: 'Request origin is not allowed.' });
    return;
  }
  setDevCorsHeaders(response, origin);
  if (origin && allowedDevOrigins.has(origin)) response.setHeader('Access-Control-Allow-Credentials', 'true');
  if (request.method === 'OPTIONS') {
    response.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    response.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    response.writeHead(204).end();
    return;
  }

  const documentMatch = requestUrl.pathname.match(/^\/api\/rider-applications\/([0-9a-f-]+)\/documents\/(identity|license|vehicle)$/i);
  if (documentMatch && request.method === 'GET') {
    if (!getAdminSession(request)) {
      sendJson(response, 401, { error: 'Admin authentication required.' });
      return;
    }
    try {
      const documentType = documentMatch[2].toLowerCase();
      const result = await pool.query('SELECT id, documents FROM rider_applications WHERE id = $1', [documentMatch[1]]);
      const application = result.rows[0];
      const document = application?.documents?.find(item => item.type === documentType);
      if (!document) {
        sendJson(response, 404, { error: 'Document not found.' });
        return;
      }
      const extension = path.extname(document.fileName);
      const filePath = path.join(dataDirectory, 'rider-documents', application.id, `${documentType}${extension}`);
      const contents = await fs.promises.readFile(filePath);
      response.writeHead(200, {
        'Content-Type': document.contentType,
        'Content-Disposition': `attachment; filename="${documentType}${extension}"`,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff'
      });
      response.end(contents);
    } catch (error) {
      if (error.code === 'ENOENT') {
        sendJson(response, 404, { error: 'Document not found.' });
        return;
      }
      console.error('Unable to read rider application document:', error.message);
      sendJson(response, 500, { error: 'The document could not be loaded.' });
    }
    return;
  }

  if (requestUrl.pathname === '/api/rider-applications' && request.method === 'GET') {
    if (!getAdminSession(request)) {
      sendJson(response, 401, { error: 'Admin authentication required.' });
      return;
    }
    try {
      const result = await pool.query('SELECT * FROM rider_applications ORDER BY submitted_at DESC');
      sendJson(response, 200, { applications: result.rows.map(riderApplicationFromRow) });
    } catch (error) {
      console.error('Unable to read rider applications:', error.message);
      sendJson(response, 500, { error: 'Rider applications could not be loaded.' });
    }
    return;
  }

  if (requestUrl.pathname === '/api/rider-applications' && request.method === 'POST') {
    if (!consumeRateLimit(applicationLimits, request.socket.remoteAddress || 'unknown')) {
      sendJson(response, 429, { error: 'Too many applications. Please wait a few minutes and try again.' });
      return;
    }

    let data;
    try {
      data = await readJson(request, maxApplicationBodySize);
    } catch (error) {
      sendJson(response, error.message === 'Request is too large.' ? 413 : 400, { error: 'Send valid JSON with your application details.' });
      return;
    }
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      sendJson(response, 400, { error: 'Send valid JSON with your application details.' });
      return;
    }

    const name = typeof data.name === 'string' ? data.name.trim() : '';
    const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
    const phone = typeof data.phone === 'string' ? data.phone.replace(/[\s-]/g, '') : '';
    const vehicle = typeof data.vehicle === 'string' ? data.vehicle.trim() : '';
    const area = typeof data.area === 'string' ? data.area : '';
    const documentInputs = data.documents;
    if (!name || name.length > 120 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
        !/^09\d{9}$/.test(phone) ||
        !vehicle || vehicle.length > 120 ||
        !serviceAreas.has(area) ||
        !documentInputs || typeof documentInputs !== 'object' || Array.isArray(documentInputs)) {
      sendJson(response, 400, { error: 'Application details are missing or invalid.' });
      return;
    }

    const decodedDocuments = [];
    for (const type of ['identity', 'license', 'vehicle']) {
      const decoded = decodeRiderDocument(type, documentInputs[type]);
      if (decoded.error) {
        sendJson(response, 400, { error: decoded.error });
        return;
      }
      decodedDocuments.push(decoded.value);
    }

    const id = randomUUID();
    const confirmation = `RA-${randomUUID().replace(/-/g, '').slice(0, 8).toUpperCase()}`;
    const documentDirectory = path.join(dataDirectory, 'rider-documents', id);
    let application;
    try {
      await fs.promises.mkdir(documentDirectory, { recursive: true });
      for (const document of decodedDocuments) {
        await fs.promises.writeFile(path.join(documentDirectory, document.fileName), document.contents, { flag: 'wx' });
      }
      const result = await pool.query(
        `INSERT INTO rider_applications
           (id, name, email, phone, vehicle, area, documents, confirmation)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
         RETURNING *`,
        [
          id,
          name,
          email,
          phone,
          vehicle,
          area,
          JSON.stringify(decodedDocuments.map(({ type, fileName, contentType, size }) => ({ type, fileName, contentType, size }))),
          confirmation
        ]
      );
      application = riderApplicationFromRow(result.rows[0]);
    } catch (error) {
      try {
        await fs.promises.rm(documentDirectory, { recursive: true, force: true });
      } catch (cleanupError) {
        console.error('Unable to remove incomplete rider application documents:', cleanupError.message);
      }
      console.error('Unable to save rider application:', error.message);
      sendJson(response, 500, { error: 'The application could not be saved. Please try again.' });
      return;
    }
    const notifications = await notifyRiderApplication(application);
    try {
      await pool.query('UPDATE rider_applications SET notification_status = $1::jsonb WHERE id = $2', [
        JSON.stringify(notifications),
        id
      ]);
    } catch (error) {
      console.error('Unable to persist rider application notification status:', error.message);
    }
    sendJson(response, 201, { application, notifications });
    return;
  }

  const approvalMatch = requestUrl.pathname.match(/^\/api\/rider-applications\/([0-9a-f-]+)\/approve$/i);
  if (approvalMatch && request.method === 'POST') {
    if (!getAdminSession(request)) {
      sendJson(response, 401, { error: 'Admin authentication required.' });
      return;
    }
    try {
      const result = await pool.query(
        `UPDATE rider_applications
         SET status = 'approved', approved_at = NOW()
         WHERE id = $1 AND status = 'pending'
         RETURNING *`,
        [approvalMatch[1]]
      );
      if (!result.rowCount) {
        sendJson(response, 404, { error: 'Pending application not found.' });
        return;
      }
      const application = riderApplicationFromRow(result.rows[0]);
      const notifications = await notifyRiderApproval(application);
      try {
        await pool.query('UPDATE rider_applications SET notification_status = notification_status || $1::jsonb WHERE id = $2', [
          JSON.stringify({ approved: notifications }),
          application.id
        ]);
      } catch (error) {
        console.error('Unable to save rider approval notification status:', error.message);
      }
      sendJson(response, 200, { application, notifications });
    } catch (error) {
      console.error('Unable to approve rider application:', error.message);
      sendJson(response, 500, { error: 'The application could not be approved. Please try again.' });
    }
    return;
  }

  sendJson(response, 405, { error: 'Method not allowed.' });
};

const server = http.createServer(async (request, response) => {
  const requestUrl = new URL(request.url, `http://${request.headers.host || 'localhost'}`);
  if (requestUrl.pathname === '/health' && request.method === 'GET') {
    try {
      await pool.query('SELECT 1');
      sendJson(response, 200, { status: 'ok' });
    } catch (error) {
      console.error('Faidrop health check failed:', error.message);
      sendJson(response, 503, { status: 'unavailable' });
    }
    return;
  }
  if (requestUrl.pathname.startsWith('/api/auth/')) {
    await handleAccountApi(request, response, requestUrl);
    return;
  }
  if (requestUrl.pathname.startsWith('/api/admin/')) {
    await handleAdminApi(request, response, requestUrl);
    return;
  }
  if (requestUrl.pathname === '/api/rider-applications' || requestUrl.pathname.startsWith('/api/rider-applications/')) {
    await handleRiderApplications(request, response, requestUrl);
    return;
  }
  if (requestUrl.pathname === '/api/shipments' ||
      requestUrl.pathname.startsWith('/api/shipments/') ||
      requestUrl.pathname.startsWith('/api/track/')) {
    await handleShipmentApi(request, response, requestUrl);
    return;
  }
  if (!['GET', 'HEAD'].includes(request.method)) {
    sendJson(response, 405, { error: 'Method not allowed.' });
    return;
  }

  let pathname;
  try {
    pathname = decodeURIComponent(requestUrl.pathname);
  } catch {
    response.writeHead(400).end('Bad request');
    return;
  }
  if (pathname === '/') pathname = '/index.html';
  const filePath = path.resolve(root, `.${pathname}`);
  if (filePath !== root && !filePath.startsWith(`${root}${path.sep}`)) {
    response.writeHead(403).end('Forbidden');
    return;
  }
  const privateDataRelativePath = path.relative(privateDataDirectory, filePath);
  if (privateDataRelativePath === '' ||
      (privateDataRelativePath !== '..' &&
       !privateDataRelativePath.startsWith(`..${path.sep}`) &&
       !path.isAbsolute(privateDataRelativePath))) {
    response.writeHead(404).end('Not found');
    return;
  }

  fs.stat(filePath, (statError, stats) => {
    if (statError || !stats.isFile()) {
      response.writeHead(404).end('Not found');
      return;
    }
    const extension = path.extname(filePath).toLowerCase();
    response.writeHead(200, {
      'Content-Type': mimeTypes[extension] || 'application/octet-stream',
      'Cache-Control': ['.html', '.js'].includes(extension) ? 'no-store' : 'no-cache',
      'X-Content-Type-Options': 'nosniff'
    });
    if (request.method === 'HEAD') {
      response.end();
      return;
    }
    fs.createReadStream(filePath).pipe(response);
  });
});

const startServer = async () => {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('Faidrop is configured for offline-only use and cannot run in production mode.');
  }
  await initializeDatabase();
  await seedDemoAccounts();
  await seedConfiguredStaffAccounts();
  await migrateLegacyRiderApplications();
  server.listen(port, bindAddress, () => {
    console.log(`Faidrop server running on ${bindAddress}:${port}`);
    if (demoAccountsEnabled) {
      console.log('Demo customer, seller, and rider accounts are enabled.');
    }
    if (!adminPassword || adminPassword.length < 12 || adminPassword.length > 128) {
      console.log('Admin sign-in is disabled until FAIDROP_ADMIN_PASSWORD is configured with 12-128 characters.');
    }
    console.log('Email and SMS notifications are disabled in offline mode.');
  });
};

startServer().catch(async error => {
  console.error('Faidrop could not start:', error.message);
  try {
    await closeDatabase();
  } catch (shutdownError) {
    console.error('Unable to close the local database:', shutdownError.message);
  }
  process.exitCode = 1;
});

process.once('SIGINT', () => {
  server.close(async error => {
    if (error) console.error('Unable to stop the local server cleanly:', error.message);
    try {
      await closeDatabase();
    } catch (shutdownError) {
      console.error('Unable to close the local database:', shutdownError.message);
      process.exitCode = 1;
    }
  });
});

process.once('SIGTERM', () => {
  server.close(async error => {
    if (error) console.error('Unable to stop the local server cleanly:', error.message);
    try {
      await closeDatabase();
    } catch (shutdownError) {
      console.error('Unable to close the local database:', shutdownError.message);
      process.exitCode = 1;
    }
  });
});
