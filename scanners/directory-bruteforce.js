const BaseScanner = require('./base-scanner');
const { SEVERITY } = require('../config/constants');
const commonDirs = require('../lib/payloads/common-dirs.json');

class DirectoryBruteforceScanner extends BaseScanner {
  async run() {
    const origin = this.originForHttp('https').replace(/\/$/, '');
    const words = this.intensity >= 4 ? commonDirs : commonDirs.slice(0, 35);
    this.log('INFO', `Checking ${words.length} common paths at ${origin}`);

    let completed = 0;
    await runPool(words, Math.min(8, this.intensity * 2 + 2), async (entry) => {
      this.assertNotStopped();
      const url = `${origin}/${entry.replace(/^\/+/, '')}`;
      try {
        const response = await this.fetchWithTimeout(url, { method: 'GET' }, 4500);
        const status = response.status;
        if ([200, 201, 202, 301, 302, 307, 308, 401, 403].includes(status)) {
          const sensitive = /\.(env|git|bak|old|swp|sql|zip)$/i.test(entry) || entry.includes('.git') || entry.includes('admin');
          this.emitFinding({
            type: sensitive ? 'sensitive_path_exposed' : 'discoverable_path',
            severity: sensitive ? SEVERITY.HIGH : status === 403 ? SEVERITY.LOW : SEVERITY.INFO,
            title: sensitive ? 'Potentially sensitive path is reachable' : 'Common path is reachable',
            description: 'A common path returned an interesting HTTP status during authorized content discovery.',
            evidence: `${url} returned HTTP ${status}.`,
            remediation: sensitive
              ? 'Remove sensitive files from web roots and block access to administrative or backup paths.'
              : 'Confirm the path is intended to be publicly reachable and does not disclose sensitive data.'
          });
        }
      } catch (error) {
        this.log('DEBUG', `Path check failed for ${entry}: ${error.message}`);
      } finally {
        completed += 1;
        this.progress(Math.round((completed / words.length) * 100), 'Content discovery');
      }
    });
    return this.findings;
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

module.exports = DirectoryBruteforceScanner;
