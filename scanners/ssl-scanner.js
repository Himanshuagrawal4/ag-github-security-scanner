const tls = require('tls');
const BaseScanner = require('./base-scanner');
const { SEVERITY } = require('../config/constants');

class SslScanner extends BaseScanner {
  async run() {
    const host = this.targetInfo.hostname;
    const port = this.targetInfo.port || 443;
    this.log('INFO', `Inspecting TLS on ${host}:${port}`);
    this.progress(8, 'TLS handshake');

    const result = await connectTls(host, port, this.signal).catch((error) => ({ error }));
    if (result.error) {
      this.emitFinding({
        type: 'tls_unavailable',
        severity: port === 443 ? SEVERITY.MEDIUM : SEVERITY.INFO,
        title: 'TLS handshake failed',
        description: 'The scanner could not establish a TLS session for certificate and protocol inspection.',
        evidence: result.error.message,
        remediation: 'Verify that TLS is enabled on the expected HTTPS port and that the certificate chain is valid.'
      });
      return this.findings;
    }

    const { socket, cert } = result;
    const protocol = socket.getProtocol();
    const cipher = socket.getCipher();
    socket.end();

    if (['TLSv1', 'TLSv1.1'].includes(protocol)) {
      this.emitFinding({
        type: 'weak_tls_protocol',
        severity: SEVERITY.HIGH,
        title: 'Deprecated TLS protocol negotiated',
        description: 'The endpoint negotiated an obsolete TLS protocol.',
        evidence: `Negotiated protocol: ${protocol}`,
        remediation: 'Disable TLS 1.0 and TLS 1.1. Require TLS 1.2 or TLS 1.3.'
      });
    }

    if (cipher?.name && /RC4|DES|3DES|NULL|EXPORT/i.test(cipher.name)) {
      this.emitFinding({
        type: 'weak_cipher_suite',
        severity: SEVERITY.HIGH,
        title: 'Weak TLS cipher suite negotiated',
        description: 'The negotiated TLS cipher uses an obsolete or weak algorithm.',
        evidence: JSON.stringify(cipher, null, 2),
        remediation: 'Restrict cipher suites to modern AEAD ciphers such as AES-GCM and ChaCha20-Poly1305.'
      });
    }

    if (cert?.valid_to) {
      const expiresAt = new Date(cert.valid_to);
      const days = Math.ceil((expiresAt.getTime() - Date.now()) / 86400000);
      if (days < 0) {
        this.emitFinding({
          type: 'expired_certificate',
          severity: SEVERITY.HIGH,
          title: 'TLS certificate is expired',
          description: 'The certificate presented by the server has expired.',
          evidence: `Expired on ${cert.valid_to}`,
          remediation: 'Renew and deploy a valid certificate from a trusted certificate authority.'
        });
      } else if (days <= 30) {
        this.emitFinding({
          type: 'expiring_certificate',
          severity: SEVERITY.MEDIUM,
          title: 'TLS certificate expires soon',
          description: 'The certificate is close to expiry.',
          evidence: `Expires on ${cert.valid_to} (${days} days remaining)`,
          remediation: 'Renew the certificate before expiry and confirm automated renewal is working.'
        });
      }
    }

    const subject = cert?.subject?.CN || '';
    const altNames = cert?.subjectaltname || '';
    if (subject && !matchesCertificateName(host, subject, altNames)) {
      this.emitFinding({
        type: 'certificate_name_mismatch',
        severity: SEVERITY.HIGH,
        title: 'TLS certificate name mismatch',
        description: 'The certificate subject or SAN list does not appear to match the target hostname.',
        evidence: `Host: ${host}\nCN: ${subject}\nSAN: ${altNames || 'not present'}`,
        remediation: 'Deploy a certificate containing the exact hostname or an appropriate wildcard SAN.'
      });
    }

    try {
      const response = await this.fetchWithTimeout(`https://${host}${port === 443 ? '' : `:${port}`}`);
      if (!response.headers.has('strict-transport-security')) {
        this.emitFinding({
          type: 'missing_hsts',
          severity: SEVERITY.MEDIUM,
          title: 'HSTS header is missing',
          description: 'HTTPS responses do not include Strict-Transport-Security.',
          evidence: `GET ${response.url} returned ${response.status} without HSTS.`,
          remediation: 'Set Strict-Transport-Security with a suitable max-age after validating HTTPS coverage.'
        });
      }
    } catch (error) {
      this.log('WARN', `Could not verify HSTS: ${error.message}`);
    }

    this.progress(100, 'TLS inspection complete');
    return this.findings;
  }
}

function connectTls(host, port, signal) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port,
      servername: host,
      rejectUnauthorized: false,
      timeout: Number(process.env.SCAN_SOCKET_TIMEOUT_MS || 1200)
    });
    const abort = () => {
      socket.destroy();
      reject(new Error('Scan stopped by user.'));
    };
    signal?.addEventListener('abort', abort, { once: true });
    socket.once('secureConnect', () => {
      signal?.removeEventListener('abort', abort);
      resolve({ socket, cert: socket.getPeerCertificate() });
    });
    socket.once('timeout', () => {
      socket.destroy();
      reject(new Error('TLS connection timed out.'));
    });
    socket.once('error', reject);
  });
}

function matchesCertificateName(host, cn, san) {
  const candidates = [cn, ...String(san).split(',').map((item) => item.replace(/^DNS:/i, '').trim())].filter(Boolean);
  return candidates.some((candidate) => {
    if (candidate.startsWith('*.')) return host.endsWith(candidate.slice(1));
    return candidate.toLowerCase() === host.toLowerCase();
  });
}

module.exports = SslScanner;
