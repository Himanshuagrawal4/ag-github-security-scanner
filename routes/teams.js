const express = require('express');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const { requireAuth, requireRole } = require('../middleware/auth');
const { normalizeRole, sanitizeString } = require('../lib/validators');

function audit(db, req, action, target, metadata = {}) {
  db.prepare(`
    INSERT INTO audit_log (id, user_id, company_id, action, target, ip_address, user_agent, metadata)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(uuidv4(), req.user.id, req.user.company_id, action, target, req.ip, req.get('user-agent') || '', JSON.stringify(metadata));
}

module.exports = function createTeamsRouter({ db }) {
  const router = express.Router();
  router.use(requireAuth(db));

  router.get('/members', (req, res) => {
    const members = db.prepare(`
      SELECT id, email, role, created_at, last_login_at
      FROM users
      WHERE company_id = ?
      ORDER BY created_at ASC
    `).all(req.user.company_id);
    res.json({ members });
  });

  router.post('/invite', requireRole('admin'), (req, res, next) => {
    try {
      const email = sanitizeString(req.body.email, 254).toLowerCase();
      const role = normalizeRole(req.body.role);
      const temporaryPassword = String(req.body.temporaryPassword || `AG-${uuidv4().slice(0, 8)}!`);
      if (!email) return res.status(400).json({ error: 'Email is required.' });

      const userId = uuidv4();
      db.prepare(`
        INSERT INTO users (id, email, password_hash, role, company_id)
        VALUES (?, ?, ?, ?, ?)
      `).run(userId, email, bcrypt.hashSync(temporaryPassword, 12), role, req.user.company_id);

      audit(db, req, 'team.invite', email, { role });
      res.status(201).json({
        member: { id: userId, email, role },
        temporaryPassword
      });
    } catch (error) {
      if (String(error.message).includes('UNIQUE')) {
        return res.status(409).json({ error: 'A user with that email already exists.' });
      }
      next(error);
    }
  });

  router.put('/members/:id/role', requireRole('admin'), (req, res) => {
    const role = normalizeRole(req.body.role);
    const memberId = sanitizeString(req.params.id, 80);
    const result = db.prepare(`
      UPDATE users SET role = ?
      WHERE id = ? AND company_id = ? AND id != ?
    `).run(role, memberId, req.user.company_id, req.user.id);
    if (!result.changes) return res.status(404).json({ error: 'Member not found or cannot update yourself.' });
    audit(db, req, 'team.role_update', memberId, { role });
    res.json({ ok: true });
  });

  router.delete('/members/:id', requireRole('admin'), (req, res) => {
    const memberId = sanitizeString(req.params.id, 80);
    const result = db.prepare(`
      DELETE FROM users
      WHERE id = ? AND company_id = ? AND id != ?
    `).run(memberId, req.user.company_id, req.user.id);
    if (!result.changes) return res.status(404).json({ error: 'Member not found or cannot remove yourself.' });
    audit(db, req, 'team.remove', memberId);
    res.json({ ok: true });
  });

  return router;
};
