import { drawBars, drawDonut, drawGauge } from '../components/charts.js';

export function renderDashboard() {
  return `
    <div class="grid metrics" id="metrics">
      ${metric('Total scans', '0', 'All authorized jobs')}
      ${metric('Active scans', '0', 'Running now')}
      ${metric('Findings', '0', 'Analyzed observations')}
      ${metric('Critical', '0', 'Immediate priority')}
    </div>
    <div class="grid two" style="margin-top:16px">
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Severity Distribution</h2>
          <span class="panel-meta">CVSS weighted</span>
        </div>
        <div class="chart-box"><canvas class="chart" id="severity-chart"></canvas></div>
      </section>
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Threat Level</h2>
          <span class="panel-meta">Max score</span>
        </div>
        <div class="chart-box"><canvas class="chart" id="gauge-chart"></canvas></div>
      </section>
    </div>
    <div class="grid two" style="margin-top:16px">
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Recent Scans</h2>
          <span class="panel-meta">Latest 12</span>
        </div>
        <div class="scan-list" id="recent-scans"></div>
      </section>
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Attack Surface Map</h2>
          <span class="panel-meta">Discovered nodes</span>
        </div>
        <div class="attack-map" id="attack-map"></div>
      </section>
    </div>
    <section class="panel" style="margin-top:16px">
      <div class="panel-header">
        <h2 class="panel-title">Vulnerability Trends</h2>
        <span class="panel-meta">Daily volume</span>
      </div>
      <div class="chart-box"><canvas class="chart" id="trend-chart"></canvas></div>
    </section>
  `;
}

export function afterDashboard({ api, notify, onSocket }) {
  let maxScore = 0;

  async function load() {
    try {
      const [stats, recent, distribution, trends] = await Promise.all([
        api('/api/dashboard/stats'),
        api('/api/dashboard/recent'),
        api('/api/dashboard/severity-distribution'),
        api('/api/dashboard/trends')
      ]);
      renderMetrics(stats);
      renderRecent(recent.scans || []);
      renderAttackMap(recent.scans || [], stats);
      maxScore = estimateScore(distribution.distribution || []);
      drawDonut(document.getElementById('severity-chart'), distribution.distribution || []);
      drawGauge(document.getElementById('gauge-chart'), maxScore);
      drawBars(document.getElementById('trend-chart'), trends.trends || []);
    } catch (error) {
      notify(error.message, 'error');
    }
  }

  const off = onSocket((event) => {
    if (['scan.completed', 'scan.failed', 'scan.progress'].includes(event.type)) load();
  });
  load();
  window.addEventListener('resize', load);
  return () => {
    off();
    window.removeEventListener('resize', load);
  };
}

function metric(label, value, trend) {
  return `
    <article class="metric-card">
      <div class="metric-label">${label}</div>
      <div class="metric-value">${value}</div>
      <div class="metric-trend">${trend}</div>
    </article>
  `;
}

function renderMetrics(stats) {
  document.getElementById('metrics').innerHTML = [
    metric('Total scans', stats.totalScans, 'All authorized jobs'),
    metric('Active scans', stats.activeScans, 'Running now'),
    metric('Findings', stats.vulnerabilities, 'Analyzed observations'),
    metric('Critical', stats.criticalCount, `${stats.highCount} high`)
  ].join('');
}

function renderRecent(scans) {
  const root = document.getElementById('recent-scans');
  root.innerHTML = scans.length ? scans.map((scan) => `
    <article class="list-item">
      <div class="item-main">
        <div>
          <div class="item-title">${escapeHtml(scan.target)}</div>
          <div class="item-sub">${scan.scan_type} | ${scan.current_phase || 'Queued'}</div>
        </div>
        <span class="badge ${scan.status}">${scan.status}</span>
      </div>
      <div class="progress"><span style="--value:${scan.progress || 0}%"></span></div>
    </article>
  `).join('') : '<div class="item-sub">No scans yet.</div>';
}

function renderAttackMap(scans, stats) {
  const root = document.getElementById('attack-map');
  const nodes = scans.slice(0, 21);
  root.innerHTML = (nodes.length ? nodes : Array.from({ length: 14 }, (_, index) => ({ target: `node-${index + 1}`, hot: false }))).map((scan, index) => `
    <div class="asset-node ${(stats.criticalCount && index < stats.criticalCount) ? 'hot' : ''}">${escapeHtml(shortHost(scan.target))}</div>
  `).join('');
}

function estimateScore(rows) {
  const weight = { critical: 9.4, high: 8.1, medium: 5.6, low: 3.1, info: 0.4 };
  return rows.reduce((max, row) => Math.max(max, weight[row.severity] || 0), 0);
}

function shortHost(value) {
  try {
    return new URL(value).hostname.slice(0, 10);
  } catch {
    return String(value || '').slice(0, 10);
  }
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[char]);
}
