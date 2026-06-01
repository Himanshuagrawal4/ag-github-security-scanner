import { drawDonut, drawGauge } from '../components/charts.js';

export function renderReports() {
  return `
    <div class="grid two">
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Scan Reports</h2>
          <button class="btn ghost" id="refresh-reports" type="button">Refresh</button>
        </div>
        <div class="report-list" id="report-list"></div>
      </section>
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Risk Matrix</h2>
          <span class="panel-meta">Selected scan</span>
        </div>
        <div class="chart-box"><canvas class="chart" id="report-donut"></canvas></div>
        <div class="chart-box"><canvas class="chart" id="report-gauge"></canvas></div>
      </section>
    </div>
    <section class="panel" style="margin-top:16px" id="report-detail">
      <div class="item-sub">Select a completed scan.</div>
    </section>
  `;
}

export function afterReports({ api, notify, onSocket }) {
  const list = document.getElementById('report-list');
  const detail = document.getElementById('report-detail');
  let selected = null;

  async function load() {
    const { scans } = await api('/api/scans');
    list.innerHTML = scans.length ? scans.map((scan) => `
      <article class="list-item clickable ${selected === scan.id ? 'active' : ''}" data-report-id="${scan.id}">
        <div class="item-main">
          <div>
            <div class="item-title">${escapeHtml(scan.target)}</div>
            <div class="item-sub">${scan.scan_type} | ${scan.finding_count || 0} findings</div>
          </div>
          <span class="badge ${scan.status}">${scan.status}</span>
        </div>
      </article>
    `).join('') : '<div class="item-sub">No reports yet.</div>';
    list.querySelectorAll('[data-report-id]').forEach((node) => {
      node.addEventListener('click', () => openReport(node.dataset.reportId));
    });
    if (!selected) {
      const completed = scans.find((scan) => scan.status === 'completed');
      if (completed) openReport(completed.id);
    }
  }

  async function openReport(scanId) {
    selected = scanId;
    try {
      const report = await api(`/api/scans/${scanId}/report`);
      detail.innerHTML = renderReport(report);
      drawDonut(document.getElementById('report-donut'), severityRows(report.summary.counts));
      drawGauge(document.getElementById('report-gauge'), report.summary.maxScore || 0);
      document.getElementById('download-html')?.addEventListener('click', () => {
        window.open(`/api/scans/${scanId}/report?format=html`, '_blank');
      });
      document.getElementById('download-json')?.addEventListener('click', () => {
        downloadJson(`ag-security-scanner-${scanId}.json`, report);
      });
      load();
    } catch (error) {
      notify(error.message, 'error');
    }
  }

  document.getElementById('refresh-reports').addEventListener('click', load);
  const off = onSocket((event) => {
    if (event.type === 'scan.completed') load();
  });
  load().catch((error) => notify(error.message, 'error'));
  return () => off();
}

function renderReport(report) {
  return `
    <div class="panel-header">
      <div>
        <h2 class="panel-title">${escapeHtml(report.scan.target)}</h2>
        <div class="panel-meta">${escapeHtml(report.scan.scan_type)} | ${escapeHtml(report.scan.status)} | ${escapeHtml(report.generatedAt)}</div>
      </div>
      <div class="btn-row">
        <button class="btn" id="download-html" type="button">HTML</button>
        <button class="btn" id="download-json" type="button">JSON</button>
      </div>
    </div>
    <p>${escapeHtml(report.executiveSummary)}</p>
    <div class="grid metrics" style="margin:16px 0">
      ${metric('Findings', report.summary.total)}
      ${metric('Critical', report.summary.counts.critical)}
      ${metric('High', report.summary.counts.high)}
      ${metric('Max CVSS', report.summary.maxScore)}
    </div>
    <div class="grid">
      ${report.vulnerabilities.length ? report.vulnerabilities.map(renderFinding).join('') : '<div class="item-sub">No vulnerabilities recorded.</div>'}
    </div>
  `;
}

function renderFinding(finding) {
  return `
    <article class="list-item finding-card ${finding.severity}">
      <div class="item-main">
        <div>
          <div class="item-title">${escapeHtml(finding.title)}</div>
          <div class="item-sub">${escapeHtml(finding.owasp_category || 'Unmapped')} | CVSS ${finding.cvss_score}</div>
        </div>
        <span class="badge ${finding.severity}">${finding.severity}</span>
      </div>
      <p>${escapeHtml(finding.description)}</p>
      <pre>${escapeHtml(finding.evidence || 'No evidence captured.')}</pre>
      <p><strong>Remediation:</strong> ${escapeHtml(finding.remediation)}</p>
    </article>
  `;
}

function metric(label, value) {
  return `
    <article class="metric-card">
      <div class="metric-label">${label}</div>
      <div class="metric-value">${value}</div>
    </article>
  `;
}

function severityRows(counts) {
  return Object.entries(counts || {}).map(([severity, count]) => ({ severity, count }));
}

function downloadJson(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[char]);
}
