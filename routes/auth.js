const express = require('express');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const { authRateLimit, requireAuth, requireRole, signToken } = require('../middleware/auth');
const { normalizeRole, sanitizeString } = require('../lib/validators');

function audit(db, req, action, target, metadata = {}) {
  const userAgent = typeof req.get === 'function' ? req.get('user-agent') : req.headers?.['user-agent'] || '';
  db.prepare(`
    INSERT INTO audit_log (id, user_id, company_id, action, target, ip_address, user_agent, metadata)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    uuidv4(),
    req.user?.id || null,
    req.user?.company_id || metadata.companyId || null,
    action,
    target || null,
    req.ip,
    userAgent,
    JSON.stringify(metadata)
  );
}

module.exports = function createAuthRouter({ db }) {
  const router = express.Router();

  router.post('/register', authRateLimit, (req, res, next) => {
    try {
      const companyName = sanitizeString(req.body.companyName || req.body.company, 160);
      const domain = sanitizeString(req.body.domain, 180);
      const email = sanitizeString(req.body.email, 254).toLowerCase();
      const password = String(req.body.password || '');

      if (!companyName || !email || password.length < 10) {
        return res.status(400).json({ error: 'Company, email, and a 10+ character password are required.' });
      }

      const companyId = uuidv4();
      const userId = uuidv4();
      const passwordHash = bcrypt.hashSync(password, 12);

      const create = db.transaction(() => {
        db.prepare('INSERT INTO companies (id, name, domain) VALUES (?, ?, ?)').run(companyId, companyName, domain || null);
        db.prepare(`
          INSERT INTO users (id, email, password_hash, role, company_id)
          VALUES (?, ?, ?, 'admin', ?)
        `).run(userId, email, passwordHash, companyId);
      });

      create();
      const user = db.prepare('SELECT id, email, role, company_id, created_at FROM users WHERE id = ?').get(userId);
      audit(db, { ...req, user }, 'auth.register', companyName, { companyId });

      res.status(201).json({ token: signToken(user), user });
    } catch (error) {
      if (String(error.message).includes('UNIQUE')) {
        return res.status(409).json({ error: 'That email is already registered.' });
      }
      next(error);
    }
  });

  router.post('/login', authRateLimit, (req, res, next) => {
    try {
      const email = sanitizeString(req.body.email, 254).toLowerCase();
      const password = String(req.body.password || '');
      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (!user || !bcrypt.compareSync(password, user.password_hash)) {
        return res.status(401).json({ error: 'Invalid email or password.' });
      }

      db.prepare('UPDATE users SET last_login_at = datetime(\'now\') WHERE id = ?').run(user.id);
      audit(db, { ...req, user }, 'auth.login', email);

      res.json({
        token: signToken(user),
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
          company_id: user.company_id,
          created_at: user.created_at
        }
      });
    } catch (error) {
      next(error);
    }
  });

  router.post('/refresh', requireAuth(db), (req, res) => {
    res.json({ token: signToken(req.user), user: req.user });
  });

  router.get('/me', requireAuth(db), (req, res) => {
    const company = db.prepare('SELECT id, name, domain, subscription_tier FROM companies WHERE id = ?').get(req.user.company_id);
    res.json({ user: req.user, company });
  });

  router.post('/invite', requireAuth(db), requireRole('admin'), (req, res, next) => {
    try {
      const email = sanitizeString(req.body.email, 254).toLowerCase();
      const role = normalizeRole(req.body.role);
      const temporaryPassword = String(req.body.temporaryPassword || `AG-${uuidv4().slice(0, 8)}!`);
      if (!email) return res.status(400).json({ error: 'Email is required.' });

      const userId = uuidv4();
      const passwordHash = bcrypt.hashSync(temporaryPassword, 12);
      db.prepare(`
        INSERT INTO users (id, email, password_hash, role, company_id)
        VALUES (?, ?, ?, ?, ?)
      `).run(userId, email, passwordHash, role, req.user.company_id);

      audit(db, req, 'team.invite', email, { role });
      res.status(201).json({
        member: { id: userId, email, role, company_id: req.user.company_id },
        temporaryPassword
      });
    } catch (error) {
      if (String(error.message).includes('UNIQUE')) {
        return res.status(409).json({ error: 'A user with that email already exists.' });
      }
      next(error);
    }
  });

  return router;
};
