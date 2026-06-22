async function loadTraffic() {
  const res = await api('/api/traffic?history=true');
  document.getElementById('trafficOutput').textContent = JSON.stringify(res.data || [], null, 2);
}
setInterval(loadTraffic, 3000);
loadTraffic();
