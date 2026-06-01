const express = require('express');
const { v4: uuidv4 } = require('uuid');
const ReportGenerator = require('../ai/report-generator');
const { requireAuth, requireRole, scanRateLimit } = require('../middleware/auth');
const { SCAN_STATUSES, SCAN_TYPES } = require('../config/constants');
const { normalizeTarget, sanitizeString, validateScanAuthorization } = require('../lib/validators');

function audit(db, req, action, target, metadata = {}) {
  db.prepare(`
    INSERT INTO audit_log (id, user_id, company_id, action, target, ip_address, user_agent, metadata)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(uuidv4(), req.user.id, req.user.company_id, action, target, req.ip, req.get('user-agent') || '', JSON.stringify(metadata));
}

module.exports = function createScansRouter({ db, queue }) {
  const router = express.Router();
  const reports = new ReportGenerator(db);
  router.use(requireAuth(db));

  router.post('/', scanRateLimit, requireRole('admin', 'operator'), (req, res, next) => {
    try {
      const targetInfo = normalizeTarget(req.body.target);
      const scopeStatement = validateScanAuthorization({
        scopeConfirmed: Boolean(req.body.scopeConfirmed || req.body.scope_authorized),
        scopeStatement: req.body.scopeStatement || req.body.scope_statement,
        targetInfo
      });

      const scanType = Object.values(SCAN_TYPES).includes(req.body.scanType) ? req.body.scanType : SCAN_TYPES.QUICK;
      const scannerMode = ['auto', 'node', 'nmap'].includes(req.body.scannerMode) ? req.body.scannerMode : 'auto';
      const intensity = Math.min(5, Math.max(1, Number(req.body.intensity || 2)));
      const scanId = uuidv4();

      db.prepare(`
        INSERT INTO scans (
          id, user_id, company_id, target, normalized_target, scan_type, scanner_mode,
          intensity, status, scope_confirmed, scope_statement, scope_authorized_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, datetime('now'))
      `).run(
        scanId,
        req.user.id,
        req.user.company_id,
        targetInfo.raw,
        targetInfo.normalized,
        scanType,
        scannerMode,
        intensity,
        SCAN_STATUSES.QUEUED,
        scopeStatement
      );

      audit(db, req, 'scan.create', targetInfo.normalized, { scanId, scanType, scannerMode, intensity, scopeStatement });
      queue.enqueue(scanId);
      res.status(201).json({ scanId, status: SCAN_STATUSES.QUEUED });
    } catch (error) {
      next(error);
    }
  });

  router.get('/', (req, res) => {
    const scans = db.prepare(`
      SELECT s.*,
        (SELECT COUNT(*) FROM vulnerabilities v WHERE v.scan_id = s.id) AS finding_count,
        (SELECT COUNT(*) FROM vulnerabilities v WHERE v.scan_id = s.id AND v.severity = 'critical') AS critical_count,
        (SELECT COUNT(*) FROM vulnerabilities v WHERE v.scan_id = s.id AND v.severity = 'high') AS high_count
      FROM scans s
      WHERE s.company_id = ?
      ORDER BY s.created_at DESC
      LIMIT 100
    `).all(req.user.company_id);
    res.json({ scans });
  });

  router.get('/:id', (req, res) => {
    const scanId = sanitizeString(req.params.id, 80);
    const scan = db.prepare('SELECT * FROM scans WHERE id = ? AND company_id = ?').get(scanId, req.user.company_id);
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    const vulnerabilities = db.prepare('SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY cvss_score DESC').all(scanId);
    const logs = db.prepare('SELECT * FROM scan_logs WHERE scan_id = ? ORDER BY timestamp ASC LIMIT 500').all(scanId);
    res.json({ scan, vulnerabilities, logs });
  });

  router.post('/:id/stop', requireRole('admin', 'operator'), (req, res) => {
    const scanId = sanitizeString(req.params.id, 80);
    const scan = db.prepare('SELECT * FROM scans WHERE id = ? AND company_id = ?').get(scanId, req.user.company_id);
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    const stopped = queue.stop(scanId);
    audit(db, req, 'scan.stop', scan.target, { scanId, stopped });
    res.json({ stopped });
  });

  router.get('/:id/report', (req, res) => {
    const scanId = sanitizeString(req.params.id, 80);
    const report = reports.generate(scanId, req.user.company_id);
    if (!report) return res.status(404).json({ error: 'Scan not found.' });
    if (req.query.format === 'html') {
      res.setHeader('content-type', 'text/html; charset=utf-8');
      return res.send(report.html);
    }
    res.json(report);
  });

  router.delete('/:id', requireRole('admin', 'operator'), (req, res) => {
    const scanId = sanitizeString(req.params.id, 80);
    const scan = db.prepare('SELECT * FROM scans WHERE id = ? AND company_id = ?').get(scanId, req.user.company_id);
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    if (scan.status === SCAN_STATUSES.RUNNING) queue.stop(scanId);
    db.prepare('DELETE FROM scans WHERE id = ? AND company_id = ?').run(scanId, req.user.company_id);
    audit(db, req, 'scan.delete', scan.target, { scanId });
    res.json({ ok: true });
  });

  return router;
};
