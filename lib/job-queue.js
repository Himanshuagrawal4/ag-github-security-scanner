const { v4: uuidv4 } = require('uuid');
const AnalysisEngine = require('../ai/analysis-engine');
const ApiSecurityScanner = require('../scanners/api-security-scanner');
const DirectoryBruteforceScanner = require('../scanners/directory-bruteforce');
const HeaderScanner = require('../scanners/header-scanner');
const OsintScanner = require('../scanners/osint-scanner');
const PortScanner = require('../scanners/port-scanner');
const SslScanner = require('../scanners/ssl-scanner');
const WebVulnerabilityScanner = require('../scanners/web-vulnerability-scanner');
const { SCAN_STATUSES, SCAN_TYPES, SEVERITY } = require('../config/constants');
const { normalizeTarget } = require('./validators');
const logger = require('./logger');

class JobQueue {
  constructor({ db, broadcaster }) {
    this.db = db;
    this.broadcaster = broadcaster;
    this.queue = [];
    this.active = new Map();
    this.maxConcurrent = Number(process.env.MAX_CONCURRENT_SCANS || 2);
    this.analysis = new AnalysisEngine();
  }

  enqueue(scanId) {
    if (!this.queue.includes(scanId) && !this.active.has(scanId)) {
      this.queue.push(scanId);
      this.log(scanId, 'INFO', 'Scan queued for execution.');
      this.broadcast(scanId, 'scan.queued', { scanId });
    }
    queueMicrotask(() => this.startNext());
  }

  stop(scanId) {
    const active = this.active.get(scanId);
    if (active) {
      active.controller.abort();
      return true;
    }
    const before = this.queue.length;
    this.queue = this.queue.filter((id) => id !== scanId);
    if (before !== this.queue.length) {
      this.db.prepare(`
        UPDATE scans
        SET status = ?, completed_at = datetime('now'), current_phase = 'Stopped before execution'
        WHERE id = ?
      `).run(SCAN_STATUSES.STOPPED, scanId);
      this.log(scanId, 'WARN', 'Queued scan stopped by user.');
      this.broadcast(scanId, 'scan.stopped', { scanId });
      return true;
    }
    return false;
  }

  startNext() {
    while (this.active.size < this.maxConcurrent && this.queue.length) {
      const scanId = this.queue.shift();
      this.runScan(scanId).catch((error) => {
        logger.error('Unhandled scan execution failure', { scanId, error: error.stack || error.message });
      });
    }
  }

  async runScan(scanId) {
    const scan = this.db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId);
    if (!scan || scan.status === SCAN_STATUSES.STOPPED) return;

    const controller = new AbortController();
    this.active.set(scanId, { controller });

    const started = new Date().toISOString();
    this.db.prepare(`
      UPDATE scans
      SET status = ?, started_at = ?, current_phase = 'Initializing', progress = 1
      WHERE id = ?
    `).run(SCAN_STATUSES.RUNNING, started, scanId);
    this.broadcast(scanId, 'scan.started', { scanId, startedAt: started });
    this.log(scanId, 'INFO', 'Authorized scan started.', { target: scan.target, scanType: scan.scan_type });

    try {
      const targetInfo = normalizeTarget(scan.normalized_target || scan.target);
      const scannerClasses = this.resolveScanners(scan.scan_type, targetInfo);
      const rawFindings = [];

      for (let index = 0; index < scannerClasses.length; index += 1) {
        if (controller.signal.aborted) throw stoppedError();
        const ScannerClass = scannerClasses[index];
        const scannerOffset = Math.round((index / scannerClasses.length) * 84) + 5;
        const scannerSpan = Math.max(1, Math.round(84 / scannerClasses.length));

        const scanner = new ScannerClass({
          scan,
          targetInfo,
          intensity: scan.intensity,
          scannerMode: scan.scanner_mode,
          signal: controller.signal,
          onLog: (level, message, meta) => this.log(scanId, level, message, meta),
          onFinding: (finding) => {
            this.broadcast(scanId, 'scan.finding.raw', { scanId, finding });
          },
          onProgress: (percent, phase) => {
            const total = Math.min(92, scannerOffset + Math.round((percent / 100) * scannerSpan));
            this.updateProgress(scanId, total, phase);
          }
        });

        this.updateProgress(scanId, scannerOffset, ScannerClass.name);
        const findings = await scanner.run();
        rawFindings.push(...findings);
      }

      this.updateProgress(scanId, 94, 'Local AI analysis');
      const analyzed = this.analysis.analyzeFindings(rawFindings);
      this.saveFindings(scanId, analyzed);
      this.updateProgress(scanId, 100, 'Completed');

      const completed = new Date().toISOString();
      this.db.prepare(`
        UPDATE scans
        SET status = ?, completed_at = ?, progress = 100, current_phase = 'Completed'
        WHERE id = ?
      `).run(SCAN_STATUSES.COMPLETED, completed, scanId);
      this.log(scanId, 'INFO', `Scan completed with ${analyzed.length} analyzed findings.`);
      this.broadcast(scanId, 'scan.completed', { scanId, completedAt: completed, findings: analyzed.length });
    } catch (error) {
      if (controller.signal.aborted || error.code === 'SCAN_STOPPED') {
        this.db.prepare(`
          UPDATE scans
          SET status = ?, completed_at = datetime('now'), current_phase = 'Stopped'
          WHERE id = ?
        `).run(SCAN_STATUSES.STOPPED, scanId);
        this.log(scanId, 'WARN', 'Scan stopped by user.');
        this.broadcast(scanId, 'scan.stopped', { scanId });
      } else {
        this.db.prepare(`
          UPDATE scans
          SET status = ?, completed_at = datetime('now'), current_phase = 'Failed', error = ?
          WHERE id = ?
        `).run(SCAN_STATUSES.FAILED, error.message, scanId);
        this.log(scanId, 'ERROR', `Scan failed: ${error.message}`, { stack: error.stack });
        this.broadcast(scanId, 'scan.failed', { scanId, error: error.message });
      }
    } finally {
      this.active.delete(scanId);
      this.startNext();
    }
  }

  resolveScanners(scanType, targetInfo) {
    const webCapable = targetInfo.isUrl || targetInfo.isHost;
    const sets = {
      [SCAN_TYPES.QUICK]: [HeaderScanner, SslScanner, PortScanner],
      [SCAN_TYPES.WEB]: [HeaderScanner, SslScanner, WebVulnerabilityScanner, DirectoryBruteforceScanner],
      [SCAN_TYPES.API]: [HeaderScanner, SslScanner, ApiSecurityScanner],
      [SCAN_TYPES.RECON]: [OsintScanner, SslScanner, PortScanner],
      [SCAN_TYPES.FULL]: [OsintScanner, HeaderScanner, SslScanner, PortScanner, WebVulnerabilityScanner, ApiSecurityScanner, DirectoryBruteforceScanner],
      [SCAN_TYPES.CUSTOM]: [HeaderScanner, SslScanner, PortScanner]
    };
    const selected = sets[scanType] || sets[SCAN_TYPES.QUICK];
    if (webCapable) return selected;
    return selected.filter((ScannerClass) => ![HeaderScanner, SslScanner, WebVulnerabilityScanner, ApiSecurityScanner, DirectoryBruteforceScanner].includes(ScannerClass));
  }

  saveFindings(scanId, findings) {
    const insert = this.db.prepare(`
      INSERT INTO vulnerabilities (
        id, scan_id, type, severity, cvss_score, cvss_vector, owasp_category,
        title, description, evidence, remediation, confidence
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const save = this.db.transaction((items) => {
      for (const finding of items) {
        insert.run(
          finding.id || uuidv4(),
          scanId,
          finding.type,
          finding.severity || SEVERITY.INFO,
          finding.cvss_score || 0,
          finding.cvss_vector || null,
          finding.owasp_category || null,
          finding.title,
          finding.description,
          finding.evidence || '',
          finding.remediation || '',
          finding.confidence || 'medium'
        );
      }
    });
    save(findings);
  }

  updateProgress(scanId, progress, phase) {
    this.db.prepare('UPDATE scans SET progress = ?, current_phase = ? WHERE id = ?').run(progress, phase, scanId);
    this.broadcast(scanId, 'scan.progress', { scanId, progress, phase });
  }

  log(scanId, level, message, meta = {}) {
    const normalizedLevel = String(level || 'INFO').toUpperCase();
    logger.scan(scanId, normalizedLevel, message, meta);
    this.db.prepare(`
      INSERT INTO scan_logs (id, scan_id, level, message, meta_json)
      VALUES (?, ?, ?, ?, ?)
    `).run(uuidv4(), scanId, normalizedLevel, message, JSON.stringify(meta || {}));
    this.broadcast(scanId, 'scan.log', { scanId, level: normalizedLevel, message, meta, timestamp: new Date().toISOString() });
  }

  broadcast(scanId, type, payload) {
    const scan = this.db.prepare('SELECT company_id FROM scans WHERE id = ?').get(scanId);
    if (scan) this.broadcaster?.broadcastCompany(scan.company_id, { type, ...payload });
  }
}

function stoppedError() {
  const error = new Error('Scan stopped by user.');
  error.code = 'SCAN_STOPPED';
  return error;
}

module.exports = JobQueue;
