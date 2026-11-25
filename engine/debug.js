'use strict';
const $ = id => document.getElementById(id);
const fragment = new URLSearchParams(location.hash.slice(1));
let token = fragment.get('token') || '';
try {
  token = token || sessionStorage.getItem('localproxy-debug-token') || '';
  if (token) sessionStorage.setItem('localproxy-debug-token', token);
} catch (_) { /* The fragment still works when browser storage is unavailable. */ }
if (location.hash) history.replaceState(null, '', location.pathname);
let previous = null;
let pending = false;
let lastRequestFailed = false;
let timer;
let probeRunning = false;
let probeTimer;
let probeSamples = [];
let probeLoss = 0;
let probeSent = 0;
let probeSpikes = 0;

const STAGE_LABELS = [
  ['tcp_dial', 'TCP 외부 연결 (Dial)'],
  ['udp_dial', 'UDP 외부 연결 (Dial)'],
  ['tcp_ttfb', 'TCP 첫 응답 (TTFB)'],
  ['relay_upload_write', '업로드 쓰기 (셀룰러/출구)'],
  ['relay_download_write', '다운로드 쓰기 (gVisor/Wi-Fi)'],
  ['wg_rx_gap', 'WireGuard 수신 간격 (Wi-Fi 스톨)'],
  ['tun_read_copy', 'TUN 읽기 복사'],
  ['tun_write_inject', 'TUN 쓰기 주입']
];
const STAGE_WARN_MS = {
  tcp_dial: 300, udp_dial: 200, tcp_ttfb: 500,
  relay_upload_write: 100, relay_download_write: 100,
  wg_rx_gap: 250, tun_read_copy: 5, tun_write_inject: 5
};
function formatMs(v) {
  if (!Number.isFinite(v) || v <= 0) return '—';
  return v < 1 ? `${(v * 1000).toFixed(0)} µs` : `${v.toFixed(v >= 100 ? 0 : 1)} ms`;
}
function percentileSorted(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * p) - 1));
  return sorted[idx];
}
function renderProbe() {
  const dl = $('probe-summary'); dl.replaceChildren();
  const add = (k, v, warn = false) => {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = k; dd.textContent = v; if (warn) dd.className = 'warn';
    dl.append(dt, dd);
  };
  if (!probeSent) {
    add('Wi-Fi RTT 프로브', '대기 중 (200ms 간격 /api/ping)');
    return;
  }
  const sorted = [...probeSamples].sort((a, b) => a - b);
  const lossPct = probeSent ? (probeLoss / probeSent) * 100 : 0;
  const last = probeSamples.length ? probeSamples[probeSamples.length - 1] : 0;
  const p50 = percentileSorted(sorted, 0.50);
  const p95 = percentileSorted(sorted, 0.95);
  const max = sorted.length ? sorted[sorted.length - 1] : 0;
  add('Wi-Fi RTT (브라우저↔iPhone)', probeRunning ? '측정 중 (200ms)' : '중지됨');
  add('최근 / p50 / p95 / 최대', `${formatMs(last)} / ${formatMs(p50)} / ${formatMs(p95)} / ${formatMs(max)}`, p95 >= 100 || max >= 250);
  add('전송 / 손실 / 100ms+ 스파이크', `${probeSent}회 / ${probeLoss}회 (${lossPct.toFixed(1)}%) / ${probeSpikes}회`, probeLoss > 0 || probeSpikes > 0);
}
async function stepProbe() {
  if (!probeRunning || !token) return;
  probeSent++;
  const t0 = performance.now();
  try {
    const res = await fetch('/api/ping', { headers: { Authorization: `Bearer ${token}` }, cache: 'no-store', signal: AbortSignal.timeout(1500) });
    if (!res.ok) throw new Error(res.status);
    const rtt = performance.now() - t0;
    probeSamples.push(rtt);
    if (probeSamples.length > 300) probeSamples.shift();
    if (rtt >= 100) probeSpikes++;
  } catch (_) {
    probeLoss++;
  }
  renderProbe();
  if (probeRunning) probeTimer = setTimeout(stepProbe, 200);
}
function setProbe(active) {
  probeRunning = active;
  clearTimeout(probeTimer);
  $('probe-toggle').textContent = active ? 'Wi-Fi RTT 프로브 중지' : 'Wi-Fi RTT 프로브 시작';
  if (active) {
    probeSamples = []; probeLoss = 0; probeSent = 0; probeSpikes = 0;
    renderProbe();
    stepProbe();
  } else {
    renderProbe();
  }
}
function renderProfiler(prof) {
  const sum = $('profiler-summary'); sum.replaceChildren();
  const add = (k, v, warn = false) => {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = k; dd.textContent = v; if (warn) dd.className = 'warn';
    sum.append(dt, dd);
  };
  if (!prof) {
    add('프로파일러', '데이터 없음');
    empty($('profiler-stages'), 7, '프로파일러 데이터가 없습니다.');
    empty($('slow-events'), 5, '기록된 지연 이벤트가 없습니다.');
    return;
  }
  const qCap = prof.tunQueueCapacity || 1024;
  add('측정 경과', `${prof.uptimeSeconds || 0}초`);
  add('TUN 큐 깊이 (현재 / 최대)', `${prof.tunQueueDepth || 0} / ${prof.tunQueueMax || 0} (용량 ${qCap})`, (prof.tunQueueMax || 0) >= qCap * 0.8);
  add('동시 Dial (현재 / 최대)', `${prof.activeDials || 0} / ${prof.activeDialsMax || 0}`);
  const t = prof.tcpDialOutcomes || {};
  const u = prof.udpDialOutcomes || {};
  add('TCP Dial 결과', `성공 ${t.ok || 0} · 타임아웃 ${t.timeout || 0} · 대기초과 ${t.waitingTimeout || 0} · 사설차단 ${t.nonPublic || 0} · 오류 ${t.error || 0}`, (t.timeout || 0) + (t.waitingTimeout || 0) > 0);
  add('UDP Dial 결과', `성공 ${u.ok || 0} · 타임아웃 ${u.timeout || 0} · 대기초과 ${u.waitingTimeout || 0} · 사설차단 ${u.nonPublic || 0} · 오류 ${u.error || 0}`, (u.timeout || 0) + (u.waitingTimeout || 0) > 0);

  const stageBody = $('profiler-stages'); stageBody.replaceChildren();
  const stages = prof.stages || {};
  for (const [key, label] of STAGE_LABELS) {
    const s = stages[key] || {};
    const warnThreshold = STAGE_WARN_MS[key] || 200;
    const p95Cell = document.createElement('span');
    p95Cell.textContent = formatMs(s.p95Ms);
    if ((s.p95Ms || 0) >= warnThreshold) p95Cell.className = 'warn';
    const maxCell = document.createElement('span');
    maxCell.textContent = formatMs(s.maxMs);
    if ((s.maxMs || 0) >= warnThreshold * 1.5) maxCell.className = 'warn';
    stageBody.append(row([
      label,
      (s.count || 0).toLocaleString('ko-KR'),
      formatMs(s.avgMs),
      formatMs(s.p50Ms),
      p95Cell,
      formatMs(s.p99Ms),
      maxCell
    ]));
  }

  const events = prof.slowEvents || [];
  const evBody = $('slow-events'); evBody.replaceChildren();
  for (const ev of events) {
    const dur = document.createElement('span');
    dur.textContent = formatMs(ev.durationMs);
    dur.className = 'warn';
    evBody.append(row([ev.time || '—', ev.stage || '—', ev.target || '—', dur, ev.detail || '—']));
  }
  if (!events.length) empty(evBody, 5, '기록된 지연 이벤트가 없습니다.');
  $('slow-count').textContent = `(${events.length})`;
}
function notice(message, error = false, announce = false) {
  $('notice').textContent = message;
  $('notice').dataset.error = String(error);
  if ((error || announce) && $('announcements').textContent !== message) $('announcements').textContent = message;
}
function bytes(value) {
  value = Math.max(0, Number(value) || 0);
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return `${value.toLocaleString('ko-KR', { maximumFractionDigits: 1 })} ${units[unit]}`;
}
function parsePeers(ipc) {
  const peers = [];
  let peer;
  for (const line of ipc.split('\n')) {
    const pos = line.indexOf('=');
    if (pos < 0) continue;
    const name = line.slice(0, pos), value = line.slice(pos + 1);
    if (name === 'public_key') { peer = { key: value, allowed: [] }; peers.push(peer); }
    else if (peer && name === 'allowed_ip') peer.allowed.push(value);
    else if (peer && ['endpoint', 'rx_bytes', 'tx_bytes', 'last_handshake_time_sec'].includes(name)) peer[name] = value;
  }
  return peers;
}
function row(values) {
  const tr = document.createElement('tr');
  for (const value of values) {
    const td = document.createElement('td');
    if (value instanceof Node) td.append(value); else td.textContent = value;
    tr.append(td);
  }
  return tr;
}
function empty(body, columns, message) {
  const tr = row([message]); tr.firstChild.colSpan = columns; body.replaceChildren(tr);
}
function render(data) {
  const now = performance.now();
  const peers = parsePeers(data.wireguard || '');
  const summary = $('summary'); summary.replaceChildren();
  const port = (data.wireguard || '').match(/^listen_port=(\d+)$/m)?.[1];
  for (const [label, value] of [
    ['WireGuard', data.wireguardRunning ? '실행 중' : '중지됨'],
    ['WireGuard 포트', port ? `UDP ${port}` : '—'],
    ['MTU', data.diagnostics.mtu || '—'],
    ['웹 진단 실행 시간', `${data.diagnostics.debugUptimeSeconds}초`]
  ]) {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = label; dd.textContent = value; summary.append(dt, dd);
  }
  const body = $('peers'); body.replaceChildren();
  const elapsed = previous && previous.session === data.session ? (now - previous.time) / 1000 : 0;
  for (const peer of peers) {
    const label = document.createElement('div');
    label.textContent = peer.allowed.join(', ') || '터널 주소 없음';
    const key = document.createElement('span'); key.className = 'key';
    const pairs = peer.key.match(/.{2}/g);
    key.textContent = pairs ? btoa(String.fromCharCode(...pairs.map(v => parseInt(v, 16)))) : peer.key;
    label.append(key);
    const old = previous?.peers.find(p => p.key === peer.key);
    const rate = name => old && elapsed > 0 ? bytes(Math.max(0, Number(peer[name]) - Number(old[name])) / elapsed) + '/s' : '측정 중…';
    const handshake = Number(peer.last_handshake_time_sec);
    const age = Math.max(0, Math.floor(Date.now() / 1000 - handshake));
    const when = handshake > 0 ? `${new Date(handshake * 1000).toLocaleString('ko-KR')} (${age}초 전)` : '아직 없음';
    body.append(row([label, peer.endpoint || '아직 없음', when, `${bytes(peer.rx_bytes)} / ${rate('rx_bytes')}`, `${bytes(peer.tx_bytes)} / ${rate('tx_bytes')}`]));
  }
  if (!peers.length) empty(body, 5, data.wireguardRunning ? '등록된 피어가 없습니다. 앱에서 클라이언트를 추가하세요.' : 'WireGuard 서버를 켜면 피어 상태가 표시됩니다.');
  $('peer-count').textContent = `(${peers.length})`;
  const flows = data.connections || []; $('flows').replaceChildren();
  for (const flow of flows) $('flows').append(row([flow.clientIP, flow.protocol, flow.destination, new Date(flow.startedAt * 1000).toLocaleString('ko-KR')]));
  if (!flows.length) empty($('flows'), 4, '활성 연결이 없습니다. 클라이언트에서 통신을 시작하세요.');
  $('flow-count').textContent = `(${flows.length})`;
  $('logs').textContent = (data.logs || []).join('\n') || '아직 기록된 로그가 없습니다.';
  $('ipc').textContent = data.wireguard || 'WireGuard 서버가 중지되어 있습니다.';
  renderProfiler(data.profiler);
  previous = { time: now, session: data.session, peers };
}
async function request(history = false) {
  const response = await fetch(`/api/status${history ? '?history=1' : ''}`, {
    headers: { Authorization: `Bearer ${token}` }, cache: 'no-store', signal: AbortSignal.timeout(8000)
  });
  if (response.status === 401) {
    token = '';
    try { sessionStorage.removeItem('localproxy-debug-token'); } catch (_) {}
    throw new Error('접속 링크가 만료되었습니다. 앱의 디버그 모드에서 링크를 다시 여세요.');
  }
  if (!response.ok) throw new Error(`서버 응답 오류 (${response.status}). 앱에서 디버그 모드를 확인하세요.`);
  return response.json();
}
function schedule() {
  clearTimeout(timer);
  if ($('auto').checked && token && !document.hidden) timer = setTimeout(refresh, 2000);
}
async function refresh(manual = false) {
  if (pending) return;
  if (!token) { notice('앱의 디버그 모드에 표시된 접속 링크를 여세요.', true); return; }
  pending = true; $('refresh').disabled = true;
  try {
    const data = await request(); render(data); $('download').disabled = false;
    notice(`마지막 갱신 ${new Date().toLocaleTimeString('ko-KR')}`, false, manual || lastRequestFailed);
    lastRequestFailed = false;
  } catch (error) {
    $('download').disabled = true;
    notice(`${error.message} 표시된 데이터는 마지막 수신 상태입니다.`, true);
    lastRequestFailed = true;
  } finally { pending = false; $('refresh').disabled = false; schedule(); }
}
$('refresh').addEventListener('click', () => refresh(true));
$('auto').addEventListener('change', schedule);
$('probe-toggle').addEventListener('click', () => setProbe(!probeRunning));
$('cellular-probe').addEventListener('click', async () => {
  if (!token) return;
  const btn = $('cellular-probe'), out = $('cellular-probe-out');
  btn.disabled = true; out.hidden = false; out.textContent = '셀룰러 경로(nw_connection / BSD IP_BOUND_IF, IPv4/IPv6) 측정 중…';
  try {
    const res = await fetch('/api/cellular-probe', { headers: { Authorization: `Bearer ${token}` }, cache: 'no-store', signal: AbortSignal.timeout(20000) });
    if (!res.ok) throw new Error(`진단 실패 (${res.status})`);
    out.textContent = JSON.stringify(await res.json(), null, 2);
  } catch (error) { out.textContent = error.message; }
  finally { btn.disabled = false; }
});
$('profiler-reset').addEventListener('click', async () => {
  if (!token) return;
  try {
    const res = await fetch('/api/profiler/reset', { method: 'POST', headers: { Authorization: `Bearer ${token}` }, cache: 'no-store' });
    if (!res.ok) throw new Error(`초기화 실패 (${res.status})`);
    probeSamples = []; probeLoss = 0; probeSent = 0; probeSpikes = 0;
    renderProbe();
    refresh(true);
  } catch (error) { notice(error.message, true); }
});
document.addEventListener('visibilitychange', () => document.hidden ? clearTimeout(timer) : refresh());
$('download').addEventListener('click', async () => {
  $('download').disabled = true;
  try {
    const data = await request(true);
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
    const a = document.createElement('a'); a.href = url; a.download = 'localproxy-diagnostics.json'; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { notice(error.message, true); }
  finally { $('download').disabled = !token; }
});
refresh();
