async function refreshDashboard() {
  const analytics = await api('/api/analytics');
  if (!analytics.success) return;
  document.getElementById('totalPackets').textContent = analytics.data.total_packets;
  document.getElementById('avgThreat').textContent = analytics.data.avg_threat_score;
  const latest = analytics.data.recent_alerts?.[0];
  document.getElementById('latestAlert').textContent = latest ? `${latest.alert_type} (${latest.severity})` : 'None';

  const traffic = await api('/api/traffic');
  if (traffic.success) {
    const view = traffic.data.slice(0, 10).map((p) => JSON.stringify(p)).join('\n');
    document.getElementById('liveTraffic').textContent = view || 'No traffic yet';
  }
}
setInterval(refreshDashboard, 2000);
refreshDashboard();
