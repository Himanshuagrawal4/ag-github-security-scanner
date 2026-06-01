const SEVERITY = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'info'
});

const SCAN_TYPES = Object.freeze({
  QUICK: 'quick',
  FULL: 'full',
  WEB: 'web',
  API: 'api',
  RECON: 'recon',
  CUSTOM: 'custom'
});

const SCAN_STATUSES = Object.freeze({
  QUEUED: 'queued',
  RUNNING: 'running',
  COMPLETED: 'completed',
  FAILED: 'failed',
  STOPPED: 'stopped'
});

const OWASP = Object.freeze({
  BROKEN_ACCESS_CONTROL: 'A01:2021 Broken Access Control',
  CRYPTO_FAILURES: 'A02:2021 Cryptographic Failures',
  INJECTION: 'A03:2021 Injection',
  INSECURE_DESIGN: 'A04:2021 Insecure Design',
  SECURITY_MISCONFIGURATION: 'A05:2021 Security Misconfiguration',
  VULNERABLE_COMPONENTS: 'A06:2021 Vulnerable and Outdated Components',
  AUTH_FAILURES: 'A07:2021 Identification and Authentication Failures',
  SOFTWARE_DATA_INTEGRITY: 'A08:2021 Software and Data Integrity Failures',
  LOGGING_MONITORING: 'A09:2021 Security Logging and Monitoring Failures',
  SSRF: 'A10:2021 Server-Side Request Forgery'
});

const TOP_PORTS = [
  20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 119, 123, 135, 137,
  138, 139, 143, 161, 162, 389, 443, 445, 465, 514, 587, 636, 873, 902,
  993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2082, 2083, 2181, 2375,
  2376, 3000, 3306, 3389, 4444, 5000, 5060, 5432, 5601, 5672, 5900, 5985,
  5986, 6379, 6443, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 9300, 11211,
  27017
];

const RISKY_PORTS = Object.freeze({
  21: { service: 'FTP', severity: SEVERITY.MEDIUM },
  23: { service: 'Telnet', severity: SEVERITY.HIGH },
  445: { service: 'SMB', severity: SEVERITY.MEDIUM },
  1433: { service: 'MSSQL', severity: SEVERITY.MEDIUM },
  2375: { service: 'Docker API', severity: SEVERITY.CRITICAL },
  3306: { service: 'MySQL', severity: SEVERITY.MEDIUM },
  3389: { service: 'RDP', severity: SEVERITY.MEDIUM },
  5432: { service: 'PostgreSQL', severity: SEVERITY.MEDIUM },
  5900: { service: 'VNC', severity: SEVERITY.HIGH },
  6379: { service: 'Redis', severity: SEVERITY.HIGH },
  9200: { service: 'Elasticsearch', severity: SEVERITY.HIGH },
  11211: { service: 'Memcached', severity: SEVERITY.HIGH },
  27017: { service: 'MongoDB', severity: SEVERITY.HIGH }
});

const HTTP_PORTS = new Set([80, 443, 8000, 8080, 8081, 8443, 8888, 9000, 3000, 5000]);

module.exports = {
  HTTP_PORTS,
  OWASP,
  RISKY_PORTS,
  SCAN_STATUSES,
  SCAN_TYPES,
  SEVERITY,
  TOP_PORTS
};
