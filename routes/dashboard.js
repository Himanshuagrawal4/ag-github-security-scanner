const express = require('express');
const { requireAuth } = require('../middleware/auth');

module.exports = function createDashboardRouter({ db }) {
  const router = express.Router();
  router.use(requireAuth(db));

  router.get('/stats', (req, res) => {
    const scanStats = db.prepare(`
      SELECT
        COUNT(*) AS total_scans,
        SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS active_scans,
        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_scans
      FROM scans WHERE company_id = ?
    `).get(req.user.company_id);

    const vulnStats = db.prepare(`
      SELECT
        COUNT(v.id) AS vulnerabilities,
        SUM(CASE WHEN v.severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
        SUM(CASE WHEN v.severity = 'high' THEN 1 ELSE 0 END) AS high_count
      FROM vulnerabilities v
      JOIN scans s ON s.id = v.scan_id
      WHERE s.company_id = ?
    `).get(req.user.company_id);

    res.json({
      totalScans: scanStats.total_scans || 0,
      activeScans: scanStats.active_scans || 0,
      completedScans: scanStats.completed_scans || 0,
      vulnerabilities: vulnStats.vulnerabilities || 0,
      criticalCount: vulnStats.critical_count || 0,
      highCount: vulnStats.high_count || 0
    });
  });

  router.get('/recent', (req, res) => {
    const scans = db.prepare(`
      SELECT id, target, scan_type, status, progress, current_phase, created_at, started_at, completed_at
      FROM scans
      WHERE company_id = ?
      ORDER BY created_at DESC
      LIMIT 12
    `).all(req.user.company_id);
    res.json({ scans });
  });

  router.get('/severity-distribution', (req, res) => {
    const rows = db.prepare(`
      SELECT v.severity, COUNT(*) AS count
      FROM vulnerabilities v
      JOIN scans s ON s.id = v.scan_id
      WHERE s.company_id = ?
      GROUP BY v.severity
    `).all(req.user.company_id);
    res.json({ distribution: rows });
  });

  router.get('/trends', (req, res) => {
    const rows = db.prepare(`
      SELECT substr(v.created_at, 1, 10) AS day, v.severity, COUNT(*) AS count
      FROM vulnerabilities v
      JOIN scans s ON s.id = v.scan_id
      WHERE s.company_id = ?
      GROUP BY day, v.severity
      ORDER BY day ASC
      LIMIT 60
    `).all(req.user.company_id);
    res.json({ trends: rows });
  });

  return router;
};
