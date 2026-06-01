export function renderLogin() {
  return `
    <main class="login-wrap">
      <section class="login-panel">
        <div class="login-brand">
          <div class="brand-mark">AG</div>
          <h1>AG GitHub Security Scanner</h1>
          <p>Authorized testing workspace with local analysis, live scan telemetry, audit trails, and zero external AI calls.</p>
          <div class="status-pill"><span class="status-dot"></span> Scope-first scanning</div>
        </div>
        <div class="login-forms">
          <div class="tabs">
            <button class="tab active" data-tab="login">Login</button>
            <button class="tab" data-tab="register">Register</button>
          </div>
          <form id="login-form" class="grid">
            <div class="field">
              <label>Email</label>
              <input name="email" type="email" autocomplete="email" required>
            </div>
            <div class="field">
              <label>Password</label>
              <input name="password" type="password" autocomplete="current-password" required>
            </div>
            <button class="btn primary" type="submit">Enter Console</button>
          </form>
          <form id="register-form" class="grid hidden">
            <div class="field">
              <label>Company</label>
              <input name="companyName" required>
            </div>
            <div class="field">
              <label>Domain</label>
              <input name="domain" placeholder="example.com">
            </div>
            <div class="field">
              <label>Email</label>
              <input name="email" type="email" autocomplete="email" required>
            </div>
            <div class="field">
              <label>Password</label>
              <input name="password" type="password" autocomplete="new-password" minlength="10" required>
            </div>
            <button class="btn primary" type="submit">Create Workspace</button>
          </form>
        </div>
      </section>
    </main>
  `;
}

export function afterLogin({ api, notify, setAuth, navigate }) {
  const tabs = document.querySelectorAll('[data-tab]');
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      tabs.forEach((item) => item.classList.remove('active'));
      tab.classList.add('active');
      loginForm.classList.toggle('hidden', tab.dataset.tab !== 'login');
      registerForm.classList.toggle('hidden', tab.dataset.tab !== 'register');
    });
  });

  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(loginForm));
    try {
      const result = await api('/api/auth/login', { method: 'POST', body: JSON.stringify(data) });
      setAuth(result);
      navigate('dashboard');
      notify('Authenticated.', 'success');
    } catch (error) {
      notify(error.message, 'error');
    }
  });

  registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(registerForm));
    try {
      const result = await api('/api/auth/register', { method: 'POST', body: JSON.stringify(data) });
      setAuth(result);
      navigate('dashboard');
      notify('Workspace created.', 'success');
    } catch (error) {
      notify(error.message, 'error');
    }
  });

  return () => {};
}
