export function renderSettings({ state }) {
  return `
    <div class="grid two">
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Company Profile</h2>
          <span class="panel-meta">${escapeHtml(state.company?.subscription_tier || 'local')}</span>
        </div>
        <div class="grid">
          <div class="field">
            <label>Company</label>
            <input value="${escapeHtml(state.company?.name || '')}" disabled>
          </div>
          <div class="field">
            <label>Domain</label>
            <input value="${escapeHtml(state.company?.domain || '')}" disabled>
          </div>
        </div>
      </section>
      <section class="panel">
        <div class="panel-header">
          <h2 class="panel-title">Scan Policy</h2>
          <span class="panel-meta">Local defaults</span>
        </div>
        <div class="grid">
          <label class="check-row"><input type="checkbox" checked disabled><span>Mandatory written authorization confirmation</span></label>
          <label class="check-row"><input type="checkbox" checked disabled><span>Full scan audit logs</span></label>
          <label class="check-row"><input type="checkbox" checked disabled><span>Local heuristic AI analysis</span></label>
        </div>
      </section>
    </div>
    <section class="panel" style="margin-top:16px">
      <div class="panel-header">
        <h2 class="panel-title">Team Members</h2>
        <button class="btn ghost" id="refresh-team" type="button">Refresh</button>
      </div>
      <div class="team-list" id="team-list"></div>
    </section>
    <section class="panel" style="margin-top:16px">
      <div class="panel-header">
        <h2 class="panel-title">Invite Member</h2>
        <span class="panel-meta">Admin only</span>
      </div>
      <form id="invite-form" class="form-grid">
        <div class="field">
          <label>Email</label>
          <input name="email" type="email" required>
        </div>
        <div class="field">
          <label>Role</label>
          <select name="role">
            <option value="operator">Operator</option>
            <option value="viewer">Viewer</option>
            <option value="admin">Admin</option>
          </select>
        </div>
        <div class="field full">
          <button class="btn primary" type="submit">Invite</button>
        </div>
      </form>
    </section>
  `;
}

export function afterSettings({ api, notify, state }) {
  const teamList = document.getElementById('team-list');

  async function loadTeam() {
    const { members } = await api('/api/teams/members');
    teamList.innerHTML = members.map((member) => `
      <article class="list-item">
        <div class="item-main">
          <div>
            <div class="item-title">${escapeHtml(member.email)}</div>
            <div class="item-sub">Joined ${escapeHtml(member.created_at || '')}</div>
          </div>
          <div class="btn-row">
            <span class="badge">${escapeHtml(member.role)}</span>
            ${state.user.role === 'admin' && member.id !== state.user.id ? `
              <select data-role="${member.id}">
                <option value="admin" ${member.role === 'admin' ? 'selected' : ''}>Admin</option>
                <option value="operator" ${member.role === 'operator' ? 'selected' : ''}>Operator</option>
                <option value="viewer" ${member.role === 'viewer' ? 'selected' : ''}>Viewer</option>
              </select>
              <button class="btn danger" data-remove="${member.id}" type="button">Remove</button>
            ` : ''}
          </div>
        </div>
      </article>
    `).join('');

    teamList.querySelectorAll('[data-role]').forEach((select) => {
      select.addEventListener('change', async () => {
        try {
          await api(`/api/teams/members/${select.dataset.role}/role`, { method: 'PUT', body: JSON.stringify({ role: select.value }) });
          notify('Role updated.', 'success');
          loadTeam();
        } catch (error) {
          notify(error.message, 'error');
        }
      });
    });

    teamList.querySelectorAll('[data-remove]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          await api(`/api/teams/members/${button.dataset.remove}`, { method: 'DELETE' });
          notify('Member removed.', 'success');
          loadTeam();
        } catch (error) {
          notify(error.message, 'error');
        }
      });
    });
  }

  document.getElementById('refresh-team').addEventListener('click', loadTeam);
  document.getElementById('invite-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(event.currentTarget));
    try {
      const result = await api('/api/teams/invite', { method: 'POST', body: JSON.stringify(values) });
      notify(`Invited. Temporary password: ${result.temporaryPassword}`, 'success');
      event.currentTarget.reset();
      loadTeam();
    } catch (error) {
      notify(error.message, 'error');
    }
  });

  loadTeam().catch((error) => notify(error.message, 'error'));
  return () => {};
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[char]);
}
