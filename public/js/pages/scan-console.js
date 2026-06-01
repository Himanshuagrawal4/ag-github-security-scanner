import { Terminal } from '../components/terminal.js';

export function renderScanConsole() {
  return `
    <div class="grid two">
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">New Scan</h2>
          <span class="panel-meta">Authorization required</span>
        </div>
        <form id="scan-form" class="form-grid">
          <div class="field full">
            <label>Target</label>
            <input name="target" placeholder="https://example.com" required>
          </div>
          <div class="field">
            <label>Scan type</label>
            <select name="scanType">
              <option value="quick">Quick Scan</option>
              <option value="web">Web App Scan</option>
              <option value="api">API Scan</option>
              <option value="recon">Recon Only</option>
              <option value="full">Full Pentest</option>
            </select>
          </div>
          <div class="field">
            <label>Scanner mode</label>
            <select name="scannerMode">
              <option value="auto">Auto</option>
              <option value="node">Node TCP fallback</option>
              <option value="nmap">Prefer nmap</option>
            </select>
          </div>
          <div class="field full">
            <label>Intensity</label>
            <input name="intensity" type="range" min="1" max="5" value="2">
          </div>
          <div class="field full">
            <label>Authorization statement</label>
            <textarea name="scopeStatement" required placeholder="I own this system or have written authorization to test this exact target and selected scope."></textarea>
          </div>
          <div class="field full">
            <label class="check-row">
              <input type="checkbox" name="scopeConfirmed" required>
              <span>I confirm that I own or have written authorization to test the target system. I understand the scan will be logged with an audit trail.</span>
            </label>
          </div>
          <div class="field full btn-row">
            <button class="btn primary" type="submit">Launch Scan</button>
          </div>
        </form>
      </section>
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Scan Queue</h2>
          <button class="btn ghost" id="refresh-scans" type="button">Refresh</button>
        </div>
        <div class="scan-list" id="scan-list"></div>
      </section>
    </div>
    <section class="panel" style="margin-top:16px">
      <div class="panel-header">
        <h2 class="panel-title">Live Terminal</h2>
        <span class="panel-meta" id="terminal-scan">All scans</span>
      </div>
      <div class="terminal" id="live-terminal"></div>
    </section>
  `;
}

export function afterScanConsole({ api, notify, onSocket }) {
  const form = document.getElementById('scan-form');
  const list = document.getElementById('scan-list');
  const terminal = new Terminal(document.getElementById('live-terminal'));
  let activeScanId = null;

  async function loadScans() {
    const { scans } = await api('/api/scans');
    list.innerHTML = scans.length ? scans.map(scanItem).join('') : '<div class="item-sub">No scans queued.</div>';
    list.querySelectorAll('[data-scan-id]').forEach((node) => {
      node.addEventListener('click', () => selectScan(node.dataset.scanId));
    });
    list.querySelectorAll('[data-stop]').forEach((button) => {
      button.addEventListener('click', async (event) => {
        event.stopPropagation();
        try {
          await api(`/api/scans/${button.dataset.stop}/stop`, { method: 'POST', body: '{}' });
          notify('Stop requested.', 'success');
          loadScans();
        } catch (error) {
          notify(error.message, 'error');
        }
      });
    });
  }

  async function selectScan(scanId) {
    activeScanId = scanId;
    document.getElementById('terminal-scan').textContent = scanId.slice(0, 8);
    terminal.clear();
    const details = await api(`/api/scans/${scanId}`);
    details.logs.forEach((log) => terminal.line(log.level, log.message, log.timestamp));
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form));
    const body = {
      ...values,
      intensity: Number(values.intensity || 2),
      scopeConfirmed: form.scopeConfirmed.checked
    };
    try {
      const result = await api('/api/scans', { method: 'POST', body: JSON.stringify(body) });
      activeScanId = result.scanId;
      form.reset();
      form.intensity.value = 2;
      terminal.line('INFO', `Queued scan ${result.scanId}`);
      notify('Scan queued.', 'success');
      loadScans();
    } catch (error) {
      notify(error.message, 'error');
    }
  });

  document.getElementById('refresh-scans').addEventListener('click', loadScans);

  const off = onSocket((event) => {
    if (event.type === 'scan.log' && (!activeScanId || activeScanId === event.scanId)) {
      terminal.line(event.level, event.message, event.timestamp);
    }
    if (event.type === 'scan.progress' || event.type === 'scan.completed' || event.type === 'scan.failed' || event.type === 'scan.stopped') {
      loadScans();
    }
  });

  loadScans().catch((error) => notify(error.message, 'error'));
  return () => off();
}

function scanItem(scan) {
  const canStop = ['queued', 'running'].includes(scan.status);
  return `
    <article class="list-item clickable" data-scan-id="${scan.id}">
      <div class="item-main">
        <div>
          <div class="item-title">${escapeHtml(scan.target)}</div>
          <div class="item-sub">${scan.scan_type} | ${scan.current_phase || 'Queued'} | ${scan.finding_count || 0} findings</div>
        </div>
        <div class="btn-row">
          <span class="badge ${scan.status}">${scan.status}</span>
          ${canStop ? `<button class="btn danger" type="button" data-stop="${scan.id}">Stop</button>` : ''}
        </div>
      </div>
      <div class="progress"><span style="--value:${scan.progress || 0}%"></span></div>
    </article>
  `;
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[char]);
}
