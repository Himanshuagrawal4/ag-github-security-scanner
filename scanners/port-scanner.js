const net = require('net');
const { spawn } = require('child_process');
const BaseScanner = require('./base-scanner');
const { HTTP_PORTS, RISKY_PORTS, SEVERITY, TOP_PORTS } = require('../config/constants');

class PortScanner extends BaseScanner {
  async run() {
    const host = this.targetInfo.hostname;
    const ports = this.selectPorts();
    this.log('INFO', `Scanning ${ports.length} TCP ports on ${host}`);
    this.progress(2, 'Port discovery');

    if (this.scannerMode !== 'node' && process.env.ENABLE_NMAP !== 'false') {
      const nmapResults = await this.tryNmap(host, ports).catch((error) => {
        this.log('WARN', `nmap unavailable or failed: ${error.message}`);
        return null;
      });
      if (nmapResults) return nmapResults;
    }

    const openPorts = [];
    await runPool(ports, Math.min(32, Math.max(8, this.intensity * 8)), async (port, index) => {
      this.assertNotStopped();
      const open = await checkPort(host, port, Number(process.env.SCAN_SOCKET_TIMEOUT_MS || 900), this.signal);
      if (open) {
        openPorts.push(port);
        const banner = await grabBanner(host, port, this.signal).catch(() => '');
        this.log('INFO', `Open TCP port ${port}${banner ? ` (${banner.slice(0, 80)})` : ''}`);
        this.recordOpenPort(port, banner);
      }
      this.progress(Math.round(((index + 1) / ports.length) * 100), 'Port discovery');
    });

    if (!openPorts.length) {
      this.emitFinding({
        type: 'network_surface',
        severity: SEVERITY.INFO,
        title: 'No open TCP ports detected in selected range',
        description: 'The scanner did not identify open ports in the selected profile.',
        evidence: `Checked ${ports.length} ports on ${host}.`,
        remediation: 'No action required. Confirm the selected port profile matches the authorized scope.'
      });
    }
    return this.findings;
  }

  selectPorts() {
    if (this.scan.scan_type === 'quick') return [80, 443, 22, 25, 53, 110, 143, 445, 3389, 8080, 8443];
    if (this.intensity <= 1) return TOP_PORTS.slice(0, 25);
    if (this.intensity >= 4 || this.scan.scan_type === 'full') return TOP_PORTS;
    return TOP_PORTS.slice(0, 45);
  }

  async tryNmap(host, ports) {
    const args = ['-sV', '-T2', '--open', '-oX', '-', '-p', ports.join(','), host];
    const xml = await runNmap(args, this.signal);
    const matches = [...xml.matchAll(/<port protocol="tcp" portid="(\d+)">[\s\S]*?<state state="open"[\s\S]*?(?:<service name="([^"]*)"[^>]*(?:product="([^"]*)")?)?/g)];
    matches.forEach((match) => {
      const port = Number(match[1]);
      const service = [match[2], match[3]].filter(Boolean).join(' ');
      this.recordOpenPort(port, service, 'nmap');
    });
    this.progress(100, 'Port discovery complete');
    return this.findings;
  }

  recordOpenPort(port, banner = '', source = 'node-connect') {
    const risky = RISKY_PORTS[port];
    if (risky) {
      this.emitFinding({
        type: 'open_risky_service',
        severity: risky.severity,
        title: `${risky.service} service exposed`,
        description: `TCP port ${port} is open and commonly exposes sensitive administrative or data-plane services.`,
        evidence: `Port: ${port}\nSource: ${source}\nBanner: ${banner || 'No banner captured'}`,
        remediation: 'Restrict access to trusted networks, require strong authentication, and place administrative services behind a VPN or private network.'
      });
      return;
    }

    this.emitFinding({
      type: 'open_service',
      severity: HTTP_PORTS.has(port) ? SEVERITY.INFO : SEVERITY.LOW,
      title: `Open TCP port ${port}`,
      description: 'An open service was detected during authorized port discovery.',
      evidence: `Port: ${port}\nSource: ${source}\nBanner: ${banner || 'No banner captured'}`,
      remediation: 'Confirm that the service is required, patched, and restricted to its intended audience.'
    });
  }
}

function checkPort(host, port, timeoutMs, signal) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(value);
    };
    const abort = () => finish(false);
    signal?.addEventListener('abort', abort, { once: true });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

function grabBanner(host, port, signal) {
  return new Promise((resolve, reject) => {
    const socket = new net.Socket();
    let data = '';
    const timer = setTimeout(() => {
      socket.end();
      resolve(data.trim());
    }, 450);
    const abort = () => {
      clearTimeout(timer);
      socket.destroy();
      reject(new Error('Scan stopped by user.'));
    };
    signal?.addEventListener('abort', abort, { once: true });
    socket.once('connect', () => {
      if (HTTP_PORTS.has(port)) socket.write('HEAD / HTTP/1.1\r\nHost: ' + host + '\r\nConnection: close\r\n\r\n');
    });
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
      if (data.length > 1024) socket.end();
    });
    socket.once('end', () => {
      clearTimeout(timer);
      resolve(data.trim());
    });
    socket.once('error', reject);
    socket.connect(port, host);
  });
}

function runNmap(args, signal) {
  return new Promise((resolve, reject) => {
    const child = spawn('nmap', args, { windowsHide: true });
    let stdout = '';
    let stderr = '';
    const abort = () => {
      child.kill();
      reject(new Error('Scan stopped by user.'));
    };
    signal?.addEventListener('abort', abort, { once: true });
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.once('error', reject);
    child.once('close', (code) => {
      signal?.removeEventListener('abort', abort);
      if (code === 0) resolve(stdout);
      else reject(new Error(stderr || `nmap exited with code ${code}`));
    });
  });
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

module.exports = PortScanner;
