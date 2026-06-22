async function loadAlerts() {
  const res = await api('/api/alerts');
  document.getElementById('alertsOutput').textContent = JSON.stringify(res.data || [], null, 2);
}
async function clearAlerts() {
  await api('/api/alerts', { method: 'POST' });
  await loadAlerts();
}
loadAlerts();
