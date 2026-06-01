import { renderDashboard, afterDashboard } from './pages/dashboard.js';
import { renderLogin, afterLogin } from './pages/login.js';
import { renderReports, afterReports } from './pages/reports.js';
import { renderScanConsole, afterScanConsole } from './pages/scan-console.js';
import { renderSettings, afterSettings } from './pages/settings.js';
import { notify } from './components/notifications.js';

const app = document.getElementById('app');
const state = {
  token: localStorage.getItem('agss.token') || '',
  user: null,
  company: null,
  socket: null
};

const routes = {
  dashboard: { title: 'Dashboard', kicker: 'Command Center', render: renderDashboard, after: afterDashboard },
  scan: { title: 'Scan Console', kicker: 'Authorized Operations', render: renderScanConsole, after: afterScanConsole },
  reports: { title: 'Reports', kicker: 'AI Analysis', render: renderReports, after: afterReports },
  settings: { title: 'Settings', kicker: 'Team & Policy', render: renderSettings, after: afterSettings }
};

let cleanup = null;
const socketHandlers = new Set();

function routeName() {
  const hash = window.location.hash.replace(/^#\/?/, '');
  return routes[hash] ? hash : 'dashboard';
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      'content-type': 'application/json',
      ...(state.token ? { authorization: `Bearer ${state.token}` } : {}),
      ...(options.headers || {})
    }
  });
  const contentType = response.headers.get('content-type') || '';
  const body = contentType.includes('application/json') ? await response.json() : await response.text();
  if (!response.ok) {
    const message = typeof body === 'object' ? body.error : body;
    throw new Error(message || 'Request failed.');
  }
  return body;
}

function setAuth({ token, user, company }) {
  state.token = token || state.token;
  state.user = user || state.user;
  state.company = company || state.company;
  if (token) localStorage.setItem('agss.token', token);
  connectSocket();
}

function logout() {
  localStorage.removeItem('agss.token');
  state.token = '';
  state.user = null;
  state.company = null;
  if (state.socket) state.socket.close();
  state.socket = null;
  render();
}

function navigate(name) {
  window.location.hash = `#/${name}`;
}

function onSocket(handler) {
  socketHandlers.add(handler);
  return () => socketHandlers.delete(handler);
}

function connectSocket() {
  if (!state.token || state.socket?.readyState === WebSocket.OPEN) return;
  if (state.socket) state.socket.close();

  const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${protocol}//${location.host}/ws?token=${encodeURIComponent(state.token)}`);
  state.socket = ws;
  ws.addEventListener('message', (event) => {
    const payload = JSON.parse(event.data);
    socketHandlers.forEach((handler) => handler(payload));
    if (payload.type === 'scan.completed') notify('Scan completed.', 'success');
    if (payload.type === 'scan.failed') notify(payload.error || 'Scan failed.', 'error');
    if (payload.type === 'scan.finding.raw' && ['critical', 'high'].includes(payload.finding?.severity)) {
      notify(`${payload.finding.severity.toUpperCase()}: ${payload.finding.title}`, 'error');
    }
  });
  ws.addEventListener('close', () => {
    if (state.token) setTimeout(connectSocket, 1600);
  });
}

async function bootstrap() {
  drawMatrix();
  if (state.token) {
    try {
      const me = await api('/api/auth/me');
      state.user = me.user;
      state.company = me.company;
      connectSocket();
    } catch {
      logout();
      return;
    }
  }
  render();
}

function render() {
  if (cleanup) cleanup();
  cleanup = null;
  socketHandlers.clear();

  if (!state.token || !state.user) {
    app.innerHTML = renderLogin();
    cleanup = afterLogin({ api, notify, setAuth, navigate });
    return;
  }

  const name = routeName();
  const route = routes[name];
  app.innerHTML = renderShell(name, route);
  document.getElementById('page-content').innerHTML = route.render({ state });
  document.querySelector('[data-logout]').addEventListener('click', logout);
  cleanup = route.after({ api, notify, state, navigate, onSocket });
}

function renderShell(active, route) {
  return `
    <div class="shell">
      <aside class="sidebar">
        <div class="brand">
            <div class="brand-mark">AG</div>
          <div>
            <div class="brand-title">AG Security Scanner</div>
            <div class="brand-subtitle">${escapeHtml(state.company?.name || 'Local Lab')}</div>
          </div>
        </div>
        <nav class="nav">
          ${navLink('dashboard', '[]', 'Dashboard', active)}
          ${navLink('scan', '>>', 'Scan', active)}
          ${navLink('reports', '{}', 'Reports', active)}
          ${navLink('settings', '..', 'Settings', active)}
        </nav>
        <div class="sidebar-footer">
          <div class="identity">
            <div class="identity-email">${escapeHtml(state.user.email)}</div>
            <div class="identity-role">${escapeHtml(state.user.role)}</div>
          </div>
          <button class="btn ghost" data-logout>Sign out</button>
        </div>
      </aside>
      <main class="main">
        <header class="topbar">
          <div>
            <div class="page-kicker">${route.kicker}</div>
            <h1 class="page-title">${route.title}</h1>
          </div>
          <div class="status-pill"><span class="status-dot"></span> Live telemetry</div>
        </header>
        <section id="page-content"></section>
      </main>
    </div>
  `;
}

function navLink(name, icon, label, active) {
  return `
    <a class="nav-link ${active === name ? 'active' : ''}" href="#/${name}">
      <span class="nav-icon">${icon}</span>
      <span class="nav-label">${label}</span>
    </a>
  `;
}

function drawMatrix() {
  const canvas = document.getElementById('matrix-bg');
  const ctx = canvas.getContext('2d');
  const glyphs = '01ABCDEFAGSTX';
  let columns = [];

  function resize() {
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.floor(window.innerWidth * dpr);
    canvas.height = Math.floor(window.innerHeight * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    columns = Array.from({ length: Math.ceil(window.innerWidth / 18) }, () => Math.random() * window.innerHeight);
  }

  function tick() {
    ctx.fillStyle = 'rgba(5, 6, 10, 0.12)';
    ctx.fillRect(0, 0, window.innerWidth, window.innerHeight);
    ctx.font = '13px JetBrains Mono';
    columns.forEach((y, index) => {
      const char = glyphs[Math.floor(Math.random() * glyphs.length)];
      ctx.fillStyle = index % 5 === 0 ? 'rgba(0, 212, 255, 0.34)' : 'rgba(0, 255, 65, 0.25)';
      ctx.fillText(char, index * 18, y);
      columns[index] = y > window.innerHeight + 30 ? 0 : y + 18;
    });
    requestAnimationFrame(tick);
  }

  window.addEventListener('resize', resize);
  resize();
  tick();
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  })[char]);
}

window.addEventListener('hashchange', render);
bootstrap();
