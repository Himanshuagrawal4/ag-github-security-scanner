const dns = require('dns').promises;
const net = require('net');

const RESERVED_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata',
  'instance-data'
]);

function sanitizeString(value, max = 500) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, max);
}

function normalizeTarget(input) {
  const raw = sanitizeString(input, 2048);
  if (!raw) throw new Error('Target is required.');

  if (raw.includes('://')) {
    const url = new URL(raw);
    if (!['http:', 'https:'].includes(url.protocol)) {
      throw new Error('Only http and https targets are supported for URL scans.');
    }
    return {
      raw,
      normalized: url.toString(),
      hostname: url.hostname,
      protocol: url.protocol.replace(':', ''),
      port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
      isUrl: true
    };
  }

  const cidrMatch = raw.match(/^([a-zA-Z0-9.-]+|\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (cidrMatch) {
    const prefix = Number(cidrMatch[2]);
    if (prefix < 24 || prefix > 32) {
      throw new Error('CIDR targets are limited to /24 through /32 ranges.');
    }
    return {
      raw,
      normalized: raw.toLowerCase(),
      hostname: cidrMatch[1].toLowerCase(),
      cidrPrefix: prefix,
      isCidr: true
    };
  }

  const host = raw.replace(/\/+$/, '').toLowerCase();
  if (!net.isIP(host) && !/^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$/.test(host)) {
    throw new Error('Target must be a valid URL, domain, IP address, or /24-/32 CIDR.');
  }

  return {
    raw,
    normalized: host,
    hostname: host,
    port: net.isIP(host) ? undefined : 443,
    isHost: true
  };
}

function isLocalHostname(hostname) {
  const host = String(hostname || '').toLowerCase();
  return host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '::1';
}

function isBlockedTarget(targetInfo) {
  const host = String(targetInfo.hostname || '').toLowerCase();
  return RESERVED_HOSTS.has(host);
}

async function resolveTarget(targetInfo) {
  if (!targetInfo.hostname || net.isIP(targetInfo.hostname) || isLocalHostname(targetInfo.hostname)) {
    return [targetInfo.hostname];
  }
  const records = await dns.lookup(targetInfo.hostname, { all: true });
  return records.map((record) => record.address);
}

function validateScanAuthorization({ scopeConfirmed, scopeStatement, targetInfo }) {
  if (!scopeConfirmed) {
    throw new Error('You must confirm ownership or written authorization before starting a scan.');
  }
  const statement = sanitizeString(scopeStatement, 1000);
  if (statement.length < 24) {
    throw new Error('Provide a brief authorization statement describing the approved scope.');
  }
  if (isBlockedTarget(targetInfo)) {
    throw new Error('This target is blocked because it resembles a cloud metadata or instance endpoint.');
  }
  if (isLocalHostname(targetInfo.hostname) && process.env.ALLOW_LOCAL_TARGETS === 'false') {
    throw new Error('Localhost targets are disabled in this environment.');
  }
  return statement;
}

function normalizeRole(role) {
  return ['admin', 'operator', 'viewer'].includes(role) ? role : 'viewer';
}

module.exports = {
  isBlockedTarget,
  isLocalHostname,
  normalizeRole,
  normalizeTarget,
  resolveTarget,
  sanitizeString,
  validateScanAuthorization
};
