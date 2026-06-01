const { v4: uuidv4 } = require('uuid');
const { OWASP, SEVERITY } = require('../config/constants');
const { DEFAULT_BY_SEVERITY, KNOWLEDGE_BASE } = require('./vulnerability-db');

const SEVERITY_WEIGHT = {
  [SEVERITY.CRITICAL]: 9.4,
  [SEVERITY.HIGH]: 8.1,
  [SEVERITY.MEDIUM]: 5.6,
  [SEVERITY.LOW]: 3.1,
  [SEVERITY.INFO]: 0
};

class AnalysisEngine {
  analyzeFindings(findings) {
    const analyzed = findings.map((finding) => this.enrichFinding(finding));
    const chains = this.buildAttackChains(analyzed);
    return [...analyzed, ...chains];
  }

  enrichFinding(finding) {
    const kb = KNOWLEDGE_BASE[finding.type] || {};
    const severity = finding.severity || SEVERITY.INFO;
    const vector = finding.cvss_vector || kb.vector || DEFAULT_BY_SEVERITY[severity];
    const score = finding.cvss_score || scoreCvssVector(vector, severity);

    return {
      id: uuidv4(),
      type: finding.type || 'security_observation',
      severity,
      cvss_score: score,
      cvss_vector: vector,
      owasp_category: finding.owasp_category || kb.owasp || inferOwasp(finding),
      title: finding.title || 'Security observation',
      description: finding.description || 'The scanner identified a security-relevant observation.',
      evidence: finding.evidence || '',
      remediation: finding.remediation || kb.remediation || 'Review the affected surface and apply a least-privilege, secure-by-default control.',
      confidence: finding.confidence || 'medium'
    };
  }

  buildAttackChains(findings) {
    const hasRiskyService = findings.some((f) => f.type === 'open_risky_service' && ['critical', 'high'].includes(f.severity));
    const hasWebWeakness = findings.some((f) => ['reflected_xss', 'sql_injection_signal', 'directory_traversal'].includes(f.type));
    const hasMisconfig = findings.some((f) => ['missing_security_header', 'cors_misconfiguration', 'insecure_cookie'].includes(f.type));

    if (!(hasRiskyService && (hasWebWeakness || hasMisconfig))) return [];

    return [{
      id: uuidv4(),
      type: 'attack_chain',
      severity: SEVERITY.HIGH,
      cvss_score: 8.4,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:L',
      owasp_category: OWASP.INSECURE_DESIGN,
      title: 'Potential multi-step attack chain',
      description: 'The scan found an exposed sensitive service together with web or configuration weaknesses, increasing the chance that separate issues can be chained.',
      evidence: findings
        .filter((f) => ['open_risky_service', 'reflected_xss', 'sql_injection_signal', 'directory_traversal', 'missing_security_header', 'cors_misconfiguration'].includes(f.type))
        .slice(0, 8)
        .map((f) => `${f.severity.toUpperCase()}: ${f.title}`)
        .join('\n'),
      remediation: 'Prioritize internet-exposed administrative services first, then remediate injection and browser-side controls in the same release window.',
      confidence: 'medium'
    }];
  }
}

function inferOwasp(finding) {
  const text = `${finding.type} ${finding.title} ${finding.description}`.toLowerCase();
  if (/sql|xss|injection/.test(text)) return OWASP.INJECTION;
  if (/tls|cipher|certificate|crypto/.test(text)) return OWASP.CRYPTO_FAILURES;
  if (/auth|idor|bola|access|csrf/.test(text)) return OWASP.BROKEN_ACCESS_CONTROL;
  if (/log|audit/.test(text)) return OWASP.LOGGING_MONITORING;
  return OWASP.SECURITY_MISCONFIGURATION;
}

function scoreCvssVector(vector, fallbackSeverity) {
  const base = SEVERITY_WEIGHT[fallbackSeverity] || 0;
  let score = base;
  if (vector.includes('/C:H')) score += 0.3;
  if (vector.includes('/I:H')) score += 0.3;
  if (vector.includes('/A:H')) score += 0.3;
  if (vector.includes('/UI:N')) score += 0.2;
  return Math.min(10, Number(score.toFixed(1)));
}

module.exports = AnalysisEngine;
