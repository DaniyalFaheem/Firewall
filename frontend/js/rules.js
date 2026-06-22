async function loadRules() {
  const res = await api('/api/rules');
  const table = document.getElementById('rulesTableBody');
  table.innerHTML = '';
  if (!res.success) return;
  res.data.forEach((rule) => {
    const row = document.createElement('tr');
    row.innerHTML = `<td>${rule.id}</td><td>${rule.name}</td><td>${rule.action}</td><td>${rule.protocol}</td><td>${rule.enabled ? 'Yes' : 'No'}</td><td><button onclick="deleteRule(${rule.id})">Delete</button></td>`;
    table.appendChild(row);
  });
}

async function createRule() {
  const payload = {
    name: document.getElementById('name').value,
    src_ip: document.getElementById('src_ip').value || null,
    dst_ip: document.getElementById('dst_ip').value || null,
    port_start: document.getElementById('port_start').value ? Number(document.getElementById('port_start').value) : null,
    port_end: document.getElementById('port_end').value ? Number(document.getElementById('port_end').value) : null,
    protocol: document.getElementById('protocol').value,
    action: document.getElementById('action').value,
    enabled: document.getElementById('enabled').checked,
  };
  await api('/api/rules', { method: 'POST', body: JSON.stringify(payload) });
  await loadRules();
}

async function deleteRule(id) {
  await api(`/api/rules/${id}`, { method: 'DELETE' });
  await loadRules();
}

loadRules();
