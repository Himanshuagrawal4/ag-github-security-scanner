class BaseScanner {
  constructor({ scan, targetInfo, intensity = 2, scannerMode = 'auto', signal, onLog, onProgress, onFinding }) {
    this.scan = scan;
    this.targetInfo = targetInfo;
    this.intensity = Number(intensity) || 2;
    this.scannerMode = scannerMode || 'auto';
    this.signal = signal;
    this.onLog = onLog || (() => {});
    this.onProgress = onProgress || (() => {});
    this.onFinding = onFinding || (() => {});
    this.findings = [];
  }

  get name() {
    return this.constructor.name;
  }

  assertNotStopped() {
    if (this.signal?.aborted) {
      const error = new Error('Scan stopped by user.');
      error.code = 'SCAN_STOPPED';
      throw error;
    }
  }

  log(level, message, meta = {}) {
    this.onLog(level, `[${this.name}] ${message}`, meta);
  }

  progress(percent, phase) {
    this.onProgress(percent, phase || this.name);
  }

  emitFinding(finding) {
    const enriched = {
      scanner: this.name,
      confidence: finding.confidence || 'medium',
      evidence: finding.evidence || '',
      target: this.scan.target,
      ...finding
    };
    this.findings.push(enriched);
    this.onFinding(enriched);
    return enriched;
  }

  async fetchWithTimeout(url, options = {}, timeoutMs = Number(process.env.SCAN_FETCH_TIMEOUT_MS || 6000)) {
    this.assertNotStopped();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const abortForwarder = () => controller.abort();
    this.signal?.addEventListener('abort', abortForwarder, { once: true });
    try {
      return await fetch(url, {
        redirect: 'manual',
        ...options,
        headers: {
          'user-agent': 'AG GitHub Security Scanner/0.1',
          ...(options.headers || {})
        },
        signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
      this.signal?.removeEventListener('abort', abortForwarder);
    }
  }

  async sleep(ms) {
    if (ms <= 0) return;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(resolve, ms);
      const onAbort = () => {
        clearTimeout(timer);
        const error = new Error('Scan stopped by user.');
        error.code = 'SCAN_STOPPED';
        reject(error);
      };
      this.signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  originForHttp(defaultProtocol = 'https') {
    if (this.targetInfo.isUrl) {
      const url = new URL(this.targetInfo.normalized);
      return `${url.protocol}//${url.host}`;
    }
    const protocol = this.targetInfo.port === 80 ? 'http' : defaultProtocol;
    return `${protocol}://${this.targetInfo.hostname}`;
  }

  async run() {
    throw new Error('Scanner subclasses must implement run().');
  }
}

module.exports = BaseScanner;
