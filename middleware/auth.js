const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');

const JWT_SECRET = () => process.env.JWT_SECRET || 'development-only-change-me';
const JWT_EXPIRES_IN = () => process.env.JWT_EXPIRES_IN || '8h';

function signToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      role: user.role,
      companyId: user.company_id
    },
    JWT_SECRET(),
    { expiresIn: JWT_EXPIRES_IN() }
  );
}

function verifyToken(token) {
  return jwt.verify(token, JWT_SECRET());
}

function requireAuth(db) {
  return (req, res, next) => {
    try {
      const header = req.headers.authorization || '';
      const token = header.startsWith('Bearer ') ? header.slice(7) : null;
      if (!token) return res.status(401).json({ error: 'Authentication required.' });

      const payload = verifyToken(token);
      const user = db.prepare('SELECT id, email, role, company_id, created_at FROM users WHERE id = ?').get(payload.sub);
      if (!user) return res.status(401).json({ error: 'User no longer exists.' });
      req.user = user;
      next();
    } catch (error) {
      return res.status(401).json({ error: 'Invalid or expired token.' });
    }
  };
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions.' });
    }
    next();
  };
}

const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 50,
  standardHeaders: true,
  legacyHeaders: false
});

const scanRateLimit = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.user?.id || req.ip
});

module.exports = {
  authRateLimit,
  requireAuth,
  requireRole,
  scanRateLimit,
  signToken,
  verifyToken
};
