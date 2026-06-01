const BaseScanner = require('./base-scanner');
const { SEVERITY } = require('../config/constants');

const REQUIRED_HEADERS = [
  ['content-security-policy', 'Content Security Policy is missing', SEVERITY.MEDIUM],
  ['x-frame-options', 'Clickjacking protection header is missing', SEVERITY.MEDIUM],
  ['x-content-type-options', 'MIME sniffing protection header is missing', SEVERITY.LOW],
  ['referrer-policy', 'Referrer policy header is missing', SEVERITY.LOW],
  ['permissions-policy', 'Permissions policy header is missing', SEVERITY.LOW]
];

class HeaderScanner extends BaseScanner {
  async run() {
    const url = this.originForHttp('https');
    this.log('INFO', `Checking HTTP security headers at ${url}`);
    this.progress(5, 'HTTP header audit');

    let response;
    try {
      response = await this.fetchWithTimeout(url, { method: 'GET' });
    } catch (error) {
      if (url.startsWith('https://')) {
        const fallback = url.replace('https://', 'http://');
        this.log('WARN', `HTTPS request failed, trying ${fallback}`);
        response = await this.fetchWithTimeout(fallback, { method: 'GET' });
      } else {
        throw error;
      }
    }

    const headers = response.headers;
    REQUIRED_HEADERS.forEach(([header, title, severity]) => {
      if (!headers.has(header)) {
        this.emitFinding({
          type: 'missing_security_header',
          severity,
          title,
          description: `${header} was not present in the HTTP response.`,
          evidence: `GET ${response.url || url} returned status ${response.status} without ${header}.`,
          remediation: `Set a strict ${header} header appropriate for the application.`
        });
      }
    });

    const server = headers.get('server');
    const poweredBy = headers.get('x-powered-by');
    if (server || poweredBy) {
      this.emitFinding({
        type: 'information_disclosure',
        severity: SEVERITY.LOW,
        title: 'Technology disclosure in response headers',
        description: 'Response headers reveal server or framework details that can help an attacker fingerprint the stack.',
        evidence: [`Server: ${server || 'not present'}`, `X-Powered-By: ${poweredBy || 'not present'}`].join('\n'),
        remediation: 'Remove or minimize identifying server and framework headers at the edge proxy or application layer.'
      });
    }

    const cors = headers.get('access-control-allow-origin');
    const credentials = headers.get('access-control-allow-credentials');
    if (cors === '*' && credentials === 'true') {
      this.emitFinding({
        type: 'cors_misconfiguration',
        severity: SEVERITY.HIGH,
        title: 'Permissive CORS with credentials',
        description: 'The server allows any origin while also allowing credentials.',
        evidence: 'Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true',
        remediation: 'Restrict CORS origins to trusted domains and avoid wildcard origins for credentialed requests.'
      });
    }

    const cookies = headers.getSetCookie ? headers.getSetCookie() : splitSetCookie(headers.get('set-cookie'));
    cookies.forEach((cookie) => {
      const lower = cookie.toLowerCase();
      const missing = [];
      if (!lower.includes('httponly')) missing.push('HttpOnly');
      if (!lower.includes('secure')) missing.push('Secure');
      if (!lower.includes('samesite')) missing.push('SameSite');
      if (missing.length) {
        this.emitFinding({
          type: 'insecure_cookie',
          severity: missing.includes('Secure') ? SEVERITY.MEDIUM : SEVERITY.LOW,
          title: 'Cookie missing security attributes',
          description: 'A cookie is missing one or more recommended security attributes.',
          evidence: `${cookie.split(';')[0]} is missing ${missing.join(', ')}.`,
          remediation: 'Set HttpOnly, Secure, and SameSite attributes for session and sensitive cookies.'
        });
      }
    });

    this.progress(100, 'HTTP header audit complete');
    return this.findings;
  }
}

function splitSetCookie(value) {
  if (!value) return [];
  return [value];
}

module.exports = HeaderScanner;
