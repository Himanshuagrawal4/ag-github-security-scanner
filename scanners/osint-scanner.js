const dns = require('dns').promises;
const BaseScanner = require('./base-scanner');
const { SEVERITY } = require('../config/constants');
const commonSubdomains = require('../lib/payloads/common-subdomains.json');

class OsintScanner extends BaseScanner {
  async run() {
    const host = this.targetInfo.hostname;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host === 'localhost') {
      this.emitFinding({
        type: 'osint_scope',
        severity: SEVERITY.INFO,
        title: 'DNS OSINT skipped for IP or localhost target',
        description: 'DNS enumeration applies to public domain names.',
        evidence: `Target: ${host}`,
        remediation: 'No action required.'
      });
      return this.findings;
    }

    this.log('INFO', `Collecting DNS intelligence for ${host}`);
    await this.collectDns(host);
    await this.enumerateSubdomains(host);
    this.progress(100, 'OSINT complete');
    return this.findings;
  }

  async collectDns(host) {
    const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA'];
    for (let index = 0; index < types.length; index += 1) {
      const type = types[index];
      try {
        const records = await dns.resolve(host, type);
        if (records?.length) {
          this.emitFinding({
            type: 'dns_record',
            severity: SEVERITY.INFO,
            title: `${type} DNS records discovered`,
            description: 'DNS records help map the authorized target surface.',
            evidence: JSON.stringify(records, null, 2),
            remediation: 'Review DNS records for stale hosts, exposed third-party services, and unnecessary metadata.'
          });
        }
      } catch (error) {
        this.log('DEBUG', `${type} lookup failed: ${error.code || error.message}`);
      }
      this.progress(Math.round(((index + 1) / types.length) * 35), 'DNS enumeration');
    }
  }

  async enumerateSubdomains(host) {
    const words = this.intensity >= 4 ? commonSubdomains : commonSubdomains.slice(0, 16);
    const discovered = [];
    await runPool(words, 8, async (word, index) => {
      const name = `${word}.${host}`;
      try {
        const records = await dns.lookup(name, { all: true });
        if (records.length) discovered.push({ name, addresses: records.map((r) => r.address) });
      } catch {
        // Missing subdomains are expected.
      }
      this.progress(35 + Math.round(((index + 1) / words.length) * 60), 'Subdomain enumeration');
    });

    if (discovered.length) {
      this.emitFinding({
        type: 'subdomain_discovery',
        severity: SEVERITY.INFO,
        title: 'Subdomains discovered',
        description: 'Common-name DNS enumeration found additional hostnames in scope.',
        evidence: discovered.map((item) => `${item.name} -> ${item.addresses.join(', ')}`).join('\n'),
        remediation: 'Confirm discovered hosts are owned, patched, monitored, and intentionally exposed.'
      });
    }
  }
}

async function runPool(items, concurrency, worker) {
  let index = 0;
  const workers = Array.from({ length: concurrency }, async () => {
    while (index < items.length) {
      const currentIndex = index;
      index += 1;
      await worker(items[currentIndex], currentIndex);
    }
  });
  await Promise.all(workers);
}

module.exports = OsintScanner;
