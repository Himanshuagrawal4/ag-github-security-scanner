require('dotenv').config();

const { initializeDatabase } = require('../config/database');
const AnalysisEngine = require('../ai/analysis-engine');
const { normalizeTarget } = require('../lib/validators');

const db = initializeDatabase();
const tables = db.prepare(`
  SELECT name FROM sqlite_master
  WHERE type = 'table' AND name IN ('users', 'companies', 'scans', 'vulnerabilities', 'audit_log')
  ORDER BY name
`).all();

const target = normalizeTarget('https://example.com');
const analysis = new AnalysisEngine().analyzeFindings([{
  type: 'missing_security_header',
  severity: 'medium',
  title: 'Test header finding',
  description: 'Smoke test finding',
  evidence: 'unit smoke',
  remediation: 'unit smoke'
}]);

if (tables.length < 5) throw new Error('Database schema did not initialize correctly.');
if (target.hostname !== 'example.com') throw new Error('Target normalization failed.');
if (!analysis[0].cvss_score) throw new Error('Analysis engine did not score finding.');

db.close();
console.log('Smoke check passed.');
