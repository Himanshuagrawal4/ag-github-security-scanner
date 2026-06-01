export class Terminal {
  constructor(node) {
    this.node = node;
  }

  clear() {
    this.node.innerHTML = '';
  }

  line(level, message, timestamp = new Date().toISOString()) {
    const entry = document.createElement('div');
    entry.className = `terminal-line ${level || 'INFO'}`;
    entry.textContent = `[${new Date(timestamp).toLocaleTimeString()}] ${level || 'INFO'} ${message}`;
    this.node.appendChild(entry);
    this.node.scrollTop = this.node.scrollHeight;
  }
}
