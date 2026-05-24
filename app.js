const APP_URL = 'https://modshield-r.modshield-r-dev.devvit.app';
let activeAlerts = [];

async function init() {
  try {
    const res = await fetch(`${APP_URL}/posts/dashboard-data`);
    const data = await res.json();
    activeAlerts = data.alerts ?? [];
    renderAlerts(activeAlerts);
    updateBadge(activeAlerts.length);
    document.getElementById('stat-active').textContent = activeAlerts.length;
    document.getElementById('stat-total').textContent = data.stats?.totalAlerts ?? 0;
  } catch (e) {
    console.error('Init error:', e);
    renderAlerts([]);
  }
}

window.switchTab = function(tab) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  event.target.classList.add('active');
  document.getElementById('view-' + tab).classList.add('active');
}

function timeAgo(timestamp) {
  const diff = Math.floor((Date.now() - timestamp) / 1000);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function renderAlerts(alerts) {
  const container = document.getElementById('alerts-container');
  if (alerts.length === 0) {
    container.innerHTML = `
      <div class="empty">
        <div class="icon">✅</div>
        <h3>All clear</h3>
        <p>No coordinated attack clusters detected.</p>
      </div>`;
    return;
  }
  container.innerHTML = alerts.map(alert => `
    <div class="alert-card" id="alert-${alert.id}">
      <div class="alert-header">
        <span class="alert-type">⚠️ ${alert.contentType} cluster</span>
        <span class="alert-time">${timeAgo(alert.detectedAt)}</span>
      </div>
      <div class="alert-title">${escapeHtml(alert.contentTitle)}</div>
      <div class="alert-meta">
        <span>🚨 ${alert.numReports} reports</span>
        <span>⏱️ ${escapeHtml(alert.velocityMsg || 'Velocity unknown')}</span>
      </div>
      <div class="alert-reason">Reason: ${escapeHtml(alert.reason)}</div>
      <div class="alert-actions">
        <button class="btn btn-secondary" onclick="dismissAlert('${alert.id}')">Dismiss</button>
        <button class="btn btn-primary" onclick="window.open('https://reddit.com/r/${alert.subredditName}/about/modqueue/', '_blank')">Go to Modqueue →</button>
      </div>
    </div>
  `).join('');
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str || '';
  return div.innerHTML;
}

window.dismissAlert = async function(alertId) {
  try {
    await fetch(`${APP_URL}/api/dismiss/${alertId}`, { method: 'POST' });
    activeAlerts = activeAlerts.filter(a => a.id !== alertId);
    renderAlerts(activeAlerts);
    updateBadge(activeAlerts.length);
  } catch (e) {
    console.error('Dismiss error:', e);
  }
}

function updateBadge(count) {
  const badge = document.getElementById('alert-badge');
  if (count > 0) {
    badge.textContent = count;
    badge.classList.remove('hidden');
  } else {
    badge.classList.add('hidden');
  }
}

init();
setInterval(init, 30000);