const { SEVERITY } = require('../config/constants');

const SEVERITY_ORDER = [SEVERITY.CRITICAL, SEVERITY.HIGH, SEVERITY.MEDIUM, SEVERITY.LOW, SEVERITY.INFO];

class ReportGenerator {
  constructor(db) {
    this.db = db;
  }

  generate(scanId, companyId) {
    const scan = this.db.prepare(`
      SELECT s.*, u.email AS requested_by
      FROM scans s
      JOIN users u ON u.id = s.user_id
      WHERE s.id = ? AND s.company_id = ?
    `).get(scanId, companyId);
    if (!scan) return null;

    const vulnerabilities = this.db.prepare(`
      SELECT * FROM vulnerabilities
      WHERE scan_id = ?
      ORDER BY
        CASE severity
          WHEN 'critical' THEN 1
          WHEN 'high' THEN 2
          WHEN 'medium' THEN 3
          WHEN 'low' THEN 4
          ELSE 5
        END,
        cvss_score DESC,
        created_at ASC
    `).all(scanId);

    const summary = summarize(vulnerabilities);
    const roadmap = buildRoadmap(vulnerabilities);
    const compliance = buildCompliance(vulnerabilities);

    return {
      scan,
      generatedAt: new Date().toISOString(),
      executiveSummary: executiveSummary(scan, summary),
      summary,
      remediationRoadmap: roadmap,
      compliance,
      vulnerabilities,
      html: renderHtml(scan, summary, vulnerabilities, roadmap, compliance)
    };
  }
}

function summarize(vulnerabilities) {
  const counts = Object.fromEntries(SEVERITY_ORDER.map((severity) => [severity, 0]));
  vulnerabilities.forEach((finding) => { counts[finding.severity] = (counts[finding.severity] || 0) + 1; });
  const maxScore = vulnerabilities.reduce((max, finding) => Math.max(max, finding.cvss_score || 0), 0);
  const posture = maxScore >= 9 ? 'Critical' : maxScore >= 7 ? 'High Risk' : maxScore >= 4 ? 'Elevated' : 'Stable';
  return {
    total: vulnerabilities.length,
    counts,
    maxScore,
    posture
  };
}

function executiveSummary(scan, summary) {
  if (!summary.total) {
    return `AG GitHub Security Scanner completed an authorized ${scan.scan_type} scan for ${scan.target}. No vulnerabilities were recorded by the selected modules.`;
  }
  return `AG GitHub Security Scanner completed an authorized ${scan.scan_type} scan for ${scan.target}. The current posture is ${summary.posture}, with ${summary.total} findings and a maximum CVSS score of ${summary.maxScore}.`;
}

function buildRoadmap(vulnerabilities) {
  return SEVERITY_ORDER
    .map((severity) => {
      const items = vulnerabilities.filter((finding) => finding.severity === severity);
      return {
        severity,
        count: items.length,
        actions: items.slice(0, 5).map((finding) => finding.remediation)
      };
    })
    .filter((item) => item.count);
}

function buildCompliance(vulnerabilities) {
  const owasp = {};
  vulnerabilities.forEach((finding) => {
    const key = finding.owasp_category || 'Unmapped';
    owasp[key] = (owasp[key] || 0) + 1;
  });
  return {
    owaspTop10: Object.entries(owasp).map(([category, count]) => ({ category, count })),
    pciDss: vulnerabilities.some((finding) => ['critical', 'high'].includes(finding.severity))
      ? 'Review PCI-DSS 6.2, 6.4, 11.3, and 12.10 controls for high-risk findings.'
      : 'No high-risk PCI-DSS mapped issues were detected by the selected modules.',
    nist: 'Map remediation to NIST CSF Identify, Protect, Detect, and Respond functions based on affected assets.'
  };
}

function renderHtml(scan, summary, vulnerabilities, roadmap, compliance) {
  const rows = vulnerabilities.map((finding) => `
    <article class="finding ${escapeHtml(finding.severity)}">
      <h3>${escapeHtml(finding.title)}</h3>
      <p><strong>${escapeHtml(finding.severity.toUpperCase())}</strong> | CVSS ${finding.cvss_score} | ${escapeHtml(finding.owasp_category || 'Unmapped')}</p>
      <p>${escapeHtml(finding.description)}</p>
      <pre>${escapeHtml(finding.evidence || 'No evidence captured.')}</pre>
      <p><strong>Remediation:</strong> ${escapeHtml(finding.remediation)}</p>
    </article>
  `).join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>AG GitHub Security Scanner Report - ${escapeHtml(scan.target)}</title>
  <style>
    body { background:#0a0a0f; color:#e8f7ff; font-family:Inter,Arial,sans-serif; margin:0; padding:32px; }
    h1,h2,h3 { color:#00d4ff; }
    .summary { display:flex; gap:12px; flex-wrap:wrap; }
    .metric,.finding { border:1px solid #1f3340; border-radius:8px; padding:16px; background:#10151d; margin:12px 0; }
    pre { white-space:pre-wrap; background:#07090d; padding:12px; border-radius:6px; color:#b9ffcf; }
    .critical { border-color:#ff0040; } .high { border-color:#ff6b00; } .medium { border-color:#ffd166; }
  </style>
</head>
<body>
  <h1>AG GitHub Security Scanner Authorized Scan Report</h1>
  <p>${escapeHtml(executiveSummary(scan, summary))}</p>
  <section class="summary">
    <div class="metric">Total: ${summary.total}</div>
    <div class="metric">Critical: ${summary.counts.critical}</div>
    <div class="metric">High: ${summary.counts.high}</div>
    <div class="metric">Max CVSS: ${summary.maxScore}</div>
  </section>
  <h2>Findings</h2>
  ${rows || '<p>No vulnerabilities recorded.</p>'}
  <h2>Remediation Roadmap</h2>
  <pre>${escapeHtml(JSON.stringify(roadmap, null, 2))}</pre>
  <h2>Compliance Mapping</h2>
  <pre>${escapeHtml(JSON.stringify(compliance, null, 2))}</pre>
</body>
</html>`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

module.exports = ReportGenerator;
