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
  ['dns_upstream', 'DNS 업스트림 질의'],
  ['dns_cache', 'DNS 캐시 응답'],
  ['relay_upload_write', 'TCP 업로드 쓰기 (출구)'],
  ['relay_download_write', 'TCP 다운로드 쓰기 (클라이언트/Wi-Fi)'],
  ['udp_nat_write', 'UDP NAT 송신 쓰기'],
  ['wg_rx_gap', 'WireGuard 수신 간격 (Wi-Fi 스톨)'],
  ['wg_udp_send', 'WireGuard UDP 송신 (Wi-Fi)'],
  ['tun_queue_sojourn', 'TUN 큐 체류 (CoDel)'],
  ['tun_read_copy', 'TUN 읽기 복사'],
  ['tun_write_inject', 'TUN 쓰기 주입']
];
const STAGE_WARN_MS = {
  tcp_dial: 300, udp_dial: 200, tcp_ttfb: 500,
  dns_upstream: 200, dns_cache: 5,
  relay_upload_write: 100, relay_download_write: 100, udp_nat_write: 100,
  wg_rx_gap: 250, wg_udp_send: 20, tun_queue_sojourn: 5, tun_read_copy: 5, tun_write_inject: 5
};
let lastSlowEvents = [];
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
function renderFindings(findings) {
  const list = $('profiler-findings'); list.replaceChildren();
  const items = findings && findings.length ? findings : [{ severity: 'ok', title: '진단 데이터 없음', detail: '프로파일러 응답을 기다리는 중입니다.' }];
  for (const f of items) {
    const li = document.createElement('li');
    const sev = ['ok', 'warn', 'critical'].includes(f.severity) ? f.severity : 'ok';
    li.className = `finding finding-${sev}`;
    const strong = document.createElement('strong');
    strong.textContent = f.title || '진단';
    const span = document.createElement('span');
    span.textContent = f.detail || '';
    li.append(strong, span);
    list.append(li);
  }
}
function sparklineCard(title, latestText, seriesA, seriesB, legendText, formatMax) {
  const card = document.createElement('div');
  card.className = 'chart-card';
  const head = document.createElement('div');
  head.className = 'chart-head';
  const t = document.createElement('span'); t.className = 'chart-title'; t.textContent = title;
  const v = document.createElement('span'); v.className = 'chart-val'; v.textContent = latestText;
  head.append(t, v);
  card.append(head);

  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 240 64');
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('class', 'chart-svg');
  const axis = document.createElementNS(ns, 'line');
  axis.setAttribute('x1', '0'); axis.setAttribute('y1', '63');
  axis.setAttribute('x2', '240'); axis.setAttribute('y2', '63');
  axis.setAttribute('class', 'chart-axis');
  svg.append(axis);

  const all = [...seriesA, ...(seriesB || [])].filter(n => Number.isFinite(n));
  const peak = Math.max(1, ...all);
  const toPoints = vals => {
    if (!vals || !vals.length) return '';
    if (vals.length === 1) {
      const y = 60 - (Math.max(0, vals[0]) / peak) * 56;
      return `0,${y.toFixed(1)} 240,${y.toFixed(1)}`;
    }
    return vals.map((val, i) => {
      const x = (i / (vals.length - 1)) * 240;
      const y = 60 - (Math.max(0, val) / peak) * 56;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
  };
  if (seriesA.length) {
    const pA = document.createElementNS(ns, 'polyline');
    pA.setAttribute('points', toPoints(seriesA));
    pA.setAttribute('class', 'chart-line-a');
    svg.append(pA);
  }
  if (seriesB && seriesB.length) {
    const pB = document.createElementNS(ns, 'polyline');
    pB.setAttribute('points', toPoints(seriesB));
    pB.setAttribute('class', 'chart-line-b');
    svg.append(pB);
  }
  card.append(svg);

  const leg = document.createElement('div');
  leg.className = 'chart-legend';
  const left = document.createElement('span'); left.textContent = legendText;
  const right = document.createElement('span'); right.textContent = `최대 ${formatMax(all.length ? Math.max(...all) : 0)}`;
  leg.append(left, right);
  card.append(leg);
  return card;
}
function renderCharts(timeline) {
  const host = $('profiler-charts'); host.replaceChildren();
  const samples = timeline || [];
  $('timeline-count').textContent = `(${samples.length}샘플)`;
  if (!samples.length) {
    const p = document.createElement('p');
    p.className = 'hint';
    p.textContent = '시계열 샘플을 수집하는 중입니다…';
    host.append(p);
    return;
  }
  const last = samples[samples.length - 1];
  host.append(
    sparklineCard(
      'TUN 처리량 (실선 Rx · 점선 Tx)',
      `${bytes(last.rxBytesPerSec)}/s · ${bytes(last.txBytesPerSec)}/s`,
      samples.map(s => s.rxBytesPerSec || 0),
      samples.map(s => s.txBytesPerSec || 0),
      '최근 60샘플',
      v => `${bytes(v)}/s`
    ),
    sparklineCard(
      'TUN 큐 피크 · 깊이',
      `${last.tunQueueDepth || 0} (피크 ${last.tunQueuePeak || 0})`,
      samples.map(s => s.tunQueuePeak || 0),
      samples.map(s => s.tunQueueDepth || 0),
      '실선 피크 · 점선 현재',
      v => `${Math.round(v)} pkts`
    ),
    sparklineCard(
      'Go 힙 할당 메모리',
      bytes(last.heapAllocBytes || 0),
      samples.map(s => s.heapAllocBytes || 0),
      null,
      'HeapAlloc',
      v => bytes(v)
    ),
    sparklineCard(
      '활성 고루틴 수',
      `${last.goroutines || 0}개`,
      samples.map(s => s.goroutines || 0),
      null,
      'runtime.NumGoroutine',
      v => `${Math.round(v)}개`
    )
  );
}
function renderSlowEvents(events) {
  lastSlowEvents = events || [];
  const filter = $('slow-filter');
  const prevVal = filter.value;
  const stagesSeen = [...new Set(lastSlowEvents.map(e => e.stage).filter(Boolean))];
  filter.replaceChildren();
  const allOpt = document.createElement('option');
  allOpt.value = ''; allOpt.textContent = `전체 구간 (${lastSlowEvents.length})`;
  filter.append(allOpt);
  for (const st of stagesSeen) {
    const opt = document.createElement('option');
    opt.value = st;
    opt.textContent = st;
    filter.append(opt);
  }
  filter.value = stagesSeen.includes(prevVal) ? prevVal : '';

  const active = filter.value;
  const visible = active ? lastSlowEvents.filter(e => e.stage === active) : lastSlowEvents;
  const evBody = $('slow-events'); evBody.replaceChildren();
  for (const ev of visible) {
    const dur = document.createElement('span');
    dur.textContent = formatMs(ev.durationMs);
    dur.className = 'warn';
    evBody.append(row([ev.time || '—', ev.stage || '—', ev.target || '—', dur, ev.detail || '—']));
  }
  if (!visible.length) empty(evBody, 5, '기록된 지연 이벤트가 없습니다.');
  $('slow-count').textContent = active ? `(${visible.length}/${lastSlowEvents.length})` : `(${lastSlowEvents.length})`;
}
function renderProfiler(prof) {
  const sum = $('profiler-summary'); sum.replaceChildren();
  const rtSum = $('runtime-summary'); rtSum.replaceChildren();
  const addTo = (dl, k, v, warn = false) => {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = k; dd.textContent = v; if (warn) dd.className = 'warn';
    dl.append(dt, dd);
  };
  if (!prof) {
    addTo(rtSum, '런타임', '데이터 없음');
    addTo(sum, '프로파일러', '데이터 없음');
    renderFindings([]);
    renderCharts([]);
    empty($('profiler-stages'), 8, '프로파일러 데이터가 없습니다.');
    renderSlowEvents([]);
    return;
  }
  renderFindings(prof.findings);

  const rt = prof.runtime || {};
  const tp = prof.throughput || {};
  const memLimit = rt.memoryLimitBytes || 0;
  const memPct = memLimit > 0 ? ((rt.heapInuseBytes || 0) / memLimit) * 100 : 0;
  const memLimitText = memLimit > 0 ? ` / 한도 ${bytes(memLimit)} (${memPct.toFixed(0)}%)` : '';
  addTo(rtSum, 'Go 힙 메모리 (Alloc / Inuse)', `${bytes(rt.heapAllocBytes || 0)} / ${bytes(rt.heapInuseBytes || 0)}${memLimitText} · Sys ${bytes(rt.sysBytes || 0)}`, memLimit > 0 && memPct >= 75);
  addTo(rtSum, '고루틴 · 힙 객체', `${(rt.goroutines || 0).toLocaleString('ko-KR')}개 · ${(rt.heapObjects || 0).toLocaleString('ko-KR')}객체`);
  addTo(rtSum, 'GC 통계', `누적 ${rt.numGC || 0}회 · 최근 ${formatMs(rt.lastGCPauseMs)} · 최대 ${formatMs(rt.maxGCPauseMs)} · 합계 ${formatMs(rt.gcPauseTotalMs)}`, (rt.maxGCPauseMs || 0) >= 20);
  addTo(rtSum, 'TUN 평균 처리량 (Rx / Tx)', `${bytes(tp.tunRxBytesPerSec || 0)}/s (${(tp.tunRxPktsPerSec || 0).toFixed(1)} pps) / ${bytes(tp.tunTxBytesPerSec || 0)}/s (${(tp.tunTxPktsPerSec || 0).toFixed(1)} pps)`);
  addTo(rtSum, 'TUN 누적 전송량 (Rx / Tx)', `${bytes(tp.tunRxBytes || 0)} (${(tp.tunRxPackets || 0).toLocaleString('ko-KR')} pkts) / ${bytes(tp.tunTxBytes || 0)} (${(tp.tunTxPackets || 0).toLocaleString('ko-KR')} pkts)`);

  const qCap = prof.tunQueueCapacity || 1024;
  addTo(sum, '측정 경과', `${prof.uptimeSeconds || 0}초`);
  const r60 = prof.recent60s || {};
  addTo(
    sum,
    `최근 ${r60.windowSeconds || 60}초 현황`,
    `TUN 드롭 ${r60.tunDrops || 0} (ECN ${r60.tunEcnMarks || 0}) · TCP Dial 성공 ${r60.tcpDialOk || 0} / 실패 ${r60.tcpDialFails || 0} · DNS 성공 ${r60.dnsUpstreamOk || 0} / 오류 ${r60.dnsUpstreamErrors || 0}`,
    (r60.tunDrops || 0) > 0 || (r60.tcpDialFails || 0) > 0 || (r60.dnsUpstreamErrors || 0) > 0
  );
  addTo(sum, 'TUN 큐 깊이 (현재 / 최대)', `${prof.tunQueueDepth || 0} / ${prof.tunQueueMax || 0} (용량 ${qCap})`, (prof.tunQueueMax || 0) >= qCap * 0.8);
  const perFlowDrops = prof.tunQueueDropsPerFlow ?? 0;
  const capacityDrops = prof.tunQueueDropsCapacity ?? 0;
  const coDelDrops = prof.tunQueueDropsCoDel ?? 0;
  const ecnMarks = prof.tunQueueEcnMarks ?? 0;
  addTo(sum, 'TUN 큐 드롭 · ECN', `흐름별 한도 ${perFlowDrops} · 전체 용량 ${capacityDrops} · CoDel ${coDelDrops} · ECN 마킹 ${ecnMarks}`, perFlowDrops > 0 || capacityDrops > 0 || coDelDrops > 0);
  const tb = prof.tunReadBatch || {};
  const sb = prof.wgSendBatch || {};
  const rb = prof.wgRecvBatch || {};
  addTo(sum, '배치 크기 (평균 / 최대)', `TUN 읽기 ${(tb.avg || 0).toFixed(1)}/${tb.max || 0} · WG 송신 ${(sb.avg || 0).toFixed(1)}/${sb.max || 0} · WG 수신 ${(rb.avg || 0).toFixed(1)}/${rb.max || 0}`);
  const udpFlowDrops = prof.udpFlowDrops ?? 0;
  const tcpDialDrops = prof.tcpDialLimitDrops ?? 0;
  const udpNat = prof.udpNat || {};
  addTo(sum, '흐름/슬롯 한도 · UDP NAT', `TCP Dial 슬롯 초과 ${tcpDialDrops.toLocaleString('ko-KR')} · UDP 흐름 초과 ${udpFlowDrops.toLocaleString('ko-KR')} · UDP NAT 세션 ${udpNat.activeSessions || 0}/${udpNat.sessionsMax || 0} (오류 ${udpNat.openErrors || 0})`, udpFlowDrops > 0 || tcpDialDrops > 0 || (udpNat.openErrors || 0) > 0);
  addTo(sum, '클라이언트 백프레셔 (2초+)', `${(prof.relayBackpressureCount || 0).toLocaleString('ko-KR')}회`);
  const doh = prof.doh || {};
  addTo(sum, 'DoH 내부 통계', `헤징 ${doh.hedges || 0} · 재시도 ${doh.retries || 0} · 캐시IP 적중 ${doh.cachedIPHits || 0} · 폴백 ${doh.cachedIPFallbacks || 0}`);
  addTo(sum, '동시 Dial (현재 / 최대)', `${prof.activeDials || 0} / ${prof.activeDialsMax || 0}`);
  const t = prof.tcpDialOutcomes || {};
  addTo(sum, 'TCP Dial 결과', `성공 ${t.ok || 0} · 타임아웃 ${t.timeout || 0} · 대기초과 ${t.waitingTimeout || 0} · 사설차단 ${t.nonPublic || 0} · 오류 ${t.error || 0}`, (t.timeout || 0) + (t.waitingTimeout || 0) > 0);
  const topDialFails = prof.tcpDialFailTargets || [];
  if (topDialFails.length) {
    addTo(sum, 'TCP Dial 실패 상위 목적지', topDialFails.map(x => `${x.target} (${x.count}회)`).join(', '), true);
  }
  const topDNSErrs = prof.dnsErrorReasons || [];
  if (topDNSErrs.length) {
    addTo(sum, 'DNS 오류 유형 상위', topDNSErrs.map(x => `${x.target} (${x.count}회)`).join(', '), true);
  }

  renderCharts(prof.timeline);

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
      formatMs(s.minMs),
      formatMs(s.avgMs),
      formatMs(s.p50Ms),
      p95Cell,
      formatMs(s.p99Ms),
      maxCell
    ]));
  }

  renderSlowEvents(prof.slowEvents || []);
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
function renderDNS(dns) {
  const enabled = Boolean(dns && dns.mode !== 'off');
  $('dns-details').hidden = !enabled;
  $('dns-status').hidden = enabled;
  if (!enabled) {
    $('dns-status').textContent = '비활성 · 클라이언트 DNS 사용';
    return;
  }

  const mode = { doh: 'DoH', dot: 'DoT', plain: '평문' }[dns.mode] ?? dns.mode;
  const hitRate = dns.queries ? dns.cacheHits / dns.queries * 100 : 0;
  const summary = $('dns-summary');
  summary.replaceChildren();
  for (const [label, value] of [
    ['전달 방식', mode],
    ['업스트림 주소', dns.endpoint || '—'],
    ['총 질의', dns.queries],
    ['캐시 적중', `${dns.cacheHits}회 (${hitRate.toFixed(1)}%)`],
    ['오류', dns.errors],
    ['캐시 항목', dns.cacheEntries],
    ['호스트 매핑', dns.hostMappings]
  ]) {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = label; dd.textContent = value; summary.append(dt, dd);
  }

  const recent = dns.recentQueries ?? [];
  const visible = recent.slice(0, 20);
  $('dns-query-count').textContent = `(${recent.length}개 중 ${visible.length}개 표시)`;
  const body = $('dns-queries');
  if (!visible.length) {
    empty(body, 6, '기록된 DNS 질의가 없습니다.');
    return;
  }
  body.replaceChildren(...visible.map(query => row([
    new Date(query.timestamp * 1000).toLocaleTimeString('ko-KR'),
    query.domain, query.type, query.rcode,
    query.cached ? '캐시' : '업스트림', query.latencyMs
  ])));
}
function render(data) {
  const now = performance.now();
  const peers = parsePeers(data.wireguard || '');
  const summary = $('summary'); summary.replaceChildren();
  const port = (data.wireguard || '').match(/^listen_port=(\d+)$/m)?.[1];
  const diag = data.diagnostics || {};
  const cell = diag.cellular || {};
  const cellSummary = cell.unavailable
    ? '비지원 플랫폼'
    : `if=${cell.cellularIndex || 0} · v4=${cell.hasV4 ? '1' : '0'} v6=${cell.hasV6 ? '1' : '0'} · NAT64 ${cell.nat64Prefix || '—'}${cell.nat64Discovered ? ' (탐색됨)' : ''}`;
  const bypassList = Array.isArray(diag.bypassQoSPeers) && diag.bypassQoSPeers.length ? diag.bypassQoSPeers.join(', ') : '없음';
  const statusRows = [
    ['WireGuard', data.wireguardRunning ? '실행 중' : '중지됨'],
    ['WireGuard 포트', port ? `UDP ${port}` : '—'],
    ['인터넷 출구', '셀룰러 전용'],
    ['셀룰러 상태', cellSummary],
    ['MTU · 배치 크기', `${diag.mtu || '—'} · Batch ${diag.batchSize || 1}`],
    ['QoS·큐 분배 우회 피어', bypassList],
    ['웹 진단 실행 시간', `${diag.debugUptimeSeconds ?? 0}초`]
  ];
  if (Number.isFinite(data.sessionBytes)) {
    statusRows.push(['세션 데이터 사용량', bytes(data.sessionBytes)]);
  }
  for (const [label, value, warn] of statusRows) {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = label; dd.textContent = value;
    if (warn) dd.className = 'warn';
    summary.append(dt, dd);
  }
  renderDNS(data.dns);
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
$('slow-filter').addEventListener('change', () => renderSlowEvents(lastSlowEvents));
async function downloadPprof(path, filename, btn, label, timeoutMs = 15000) {
  if (!token) return;
  const status = $('pprof-status');
  btn.disabled = true;
  status.textContent = `${label} 수집 중…`;
  try {
    const res = await fetch(path, { headers: { Authorization: `Bearer ${token}` }, cache: 'no-store', signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) throw new Error(`${label} 실패 (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = filename; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    status.textContent = `${filename} 저장 완료 (${bytes(blob.size)})`;
  } catch (error) {
    status.textContent = error.message;
  } finally {
    btn.disabled = false;
  }
}
$('pprof-cpu').addEventListener('click', () => downloadPprof('/api/pprof/cpu?seconds=10', 'localproxy-cpu.pb.gz', $('pprof-cpu'), 'CPU 프로파일 (10초)', 25000));
$('pprof-heap').addEventListener('click', () => downloadPprof('/api/pprof/heap?gc=1', 'localproxy-heap.pb.gz', $('pprof-heap'), 'Heap 프로파일'));
$('pprof-allocs').addEventListener('click', () => downloadPprof('/api/pprof/allocs', 'localproxy-allocs.pb.gz', $('pprof-allocs'), 'Allocs 프로파일'));
$('pprof-goroutine').addEventListener('click', () => downloadPprof('/api/pprof/goroutine?debug=1', 'localproxy-goroutine.txt', $('pprof-goroutine'), 'Goroutine 덤프'));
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
