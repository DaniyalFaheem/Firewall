async function runAttack() {
  const attack_type = document.getElementById('attackType').value;
  const res = await api('/api/simulate', {
    method: 'POST',
    body: JSON.stringify({ attack_type }),
  });
  document.getElementById('simResult').textContent = JSON.stringify(res, null, 2);
}
