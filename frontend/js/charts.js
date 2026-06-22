async function loadAnalyticsRaw() {
  const res = await api('/api/analytics');
  document.getElementById('analyticsOutput').textContent = JSON.stringify(res.data || {}, null, 2);
}
loadAnalyticsRaw();
