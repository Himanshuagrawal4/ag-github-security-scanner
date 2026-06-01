const palette = {
  critical: '#ff0040',
  high: '#ff6b00',
  medium: '#ffb020',
  low: '#00d4ff',
  info: '#91a8b8',
  primary: '#00ff41',
  purple: '#a855f7'
};

export function fitCanvas(canvas) {
  const rect = canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.max(1, Math.floor(rect.width * dpr));
  canvas.height = Math.max(1, Math.floor(rect.height * dpr));
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, width: rect.width, height: rect.height };
}

export function drawDonut(canvas, rows = []) {
  const { ctx, width, height } = fitCanvas(canvas);
  ctx.clearRect(0, 0, width, height);
  const data = rows.length ? rows : [{ severity: 'info', count: 1 }];
  const total = data.reduce((sum, item) => sum + Number(item.count || 0), 0) || 1;
  const radius = Math.min(width, height) * 0.34;
  const cx = width * 0.42;
  const cy = height * 0.5;
  let start = -Math.PI / 2;

  data.forEach((item) => {
    const value = Number(item.count || 0);
    const end = start + (value / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.arc(cx, cy, radius, start, end);
    ctx.lineWidth = 24;
    ctx.strokeStyle = palette[item.severity] || palette.info;
    ctx.shadowColor = ctx.strokeStyle;
    ctx.shadowBlur = 14;
    ctx.stroke();
    start = end;
  });

  ctx.shadowBlur = 0;
  ctx.fillStyle = '#ecf7ff';
  ctx.font = '700 26px JetBrains Mono';
  ctx.textAlign = 'center';
  ctx.fillText(String(total), cx, cy + 6);
  ctx.fillStyle = '#91a8b8';
  ctx.font = '12px Inter';
  ctx.fillText('findings', cx, cy + 28);

  ctx.textAlign = 'left';
  data.forEach((item, index) => {
    const y = 56 + index * 26;
    ctx.fillStyle = palette[item.severity] || palette.info;
    ctx.fillRect(width * 0.68, y - 10, 10, 10);
    ctx.fillStyle = '#ecf7ff';
    ctx.font = '12px Inter';
    ctx.fillText(`${item.severity}: ${item.count}`, width * 0.68 + 18, y);
  });
}

export function drawGauge(canvas, score = 0) {
  const { ctx, width, height } = fitCanvas(canvas);
  ctx.clearRect(0, 0, width, height);
  const cx = width / 2;
  const cy = height * 0.62;
  const radius = Math.min(width, height) * 0.38;
  const start = Math.PI;
  const end = Math.PI * 2;
  ctx.lineWidth = 18;
  ctx.lineCap = 'round';
  ctx.strokeStyle = '#1b2b35';
  ctx.beginPath();
  ctx.arc(cx, cy, radius, start, end);
  ctx.stroke();
  const ratio = Math.max(0, Math.min(1, score / 10));
  const gradient = ctx.createLinearGradient(cx - radius, cy, cx + radius, cy);
  gradient.addColorStop(0, palette.primary);
  gradient.addColorStop(0.55, palette.medium);
  gradient.addColorStop(1, palette.critical);
  ctx.strokeStyle = gradient;
  ctx.shadowColor = palette.primary;
  ctx.shadowBlur = 14;
  ctx.beginPath();
  ctx.arc(cx, cy, radius, start, start + ratio * Math.PI);
  ctx.stroke();
  ctx.shadowBlur = 0;
  ctx.fillStyle = '#ecf7ff';
  ctx.font = '800 34px JetBrains Mono';
  ctx.textAlign = 'center';
  ctx.fillText(score.toFixed(1), cx, cy - 8);
  ctx.fillStyle = '#91a8b8';
  ctx.font = '12px Inter';
  ctx.fillText('max CVSS', cx, cy + 18);
}

export function drawBars(canvas, trends = []) {
  const { ctx, width, height } = fitCanvas(canvas);
  ctx.clearRect(0, 0, width, height);
  const days = [...new Set(trends.map((item) => item.day))].slice(-14);
  const max = Math.max(1, ...trends.map((item) => Number(item.count || 0)));
  const gap = 8;
  const barWidth = Math.max(8, (width - gap * (days.length + 1)) / Math.max(1, days.length));
  days.forEach((day, index) => {
    const count = trends.filter((item) => item.day === day).reduce((sum, item) => sum + Number(item.count || 0), 0);
    const h = (count / max) * (height - 48);
    const x = gap + index * (barWidth + gap);
    const y = height - 28 - h;
    ctx.fillStyle = index % 2 ? palette.secondary : palette.purple;
    ctx.fillRect(x, y, barWidth, h || 2);
    ctx.fillStyle = '#91a8b8';
    ctx.font = '10px JetBrains Mono';
    ctx.save();
    ctx.translate(x + barWidth / 2, height - 14);
    ctx.rotate(-0.5);
    ctx.textAlign = 'right';
    ctx.fillText(day.slice(5), 0, 0);
    ctx.restore();
  });
}
