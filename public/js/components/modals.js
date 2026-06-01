export function confirmAction({ title, body, confirmText = 'Confirm' }) {
  return new Promise((resolve) => {
    const root = document.getElementById('modal-root');
    root.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal card">
          <h2>${escapeHtml(title)}</h2>
          <p>${escapeHtml(body)}</p>
          <div class="btn-row">
            <button class="btn primary" data-confirm>${escapeHtml(confirmText)}</button>
            <button class="btn ghost" data-cancel>Cancel</button>
          </div>
        </div>
      </div>
    `;
    root.querySelector('[data-confirm]').addEventListener('click', () => {
      root.innerHTML = '';
      resolve(true);
    });
    root.querySelector('[data-cancel]').addEventListener('click', () => {
      root.innerHTML = '';
      resolve(false);
    });
  });
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;'
  })[char]);
}
