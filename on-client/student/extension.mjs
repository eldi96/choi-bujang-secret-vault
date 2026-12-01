// 이 파일은 학생이 같은 프로젝트에서 이어서 구현합니다.
// 제공 UI를 받은 것만으로 단계 완료를 인정하지 않습니다.
// ───── 관제 대시보드형 요약(내 PC 점검 · 서비스 연결 · 취약점 · 이상 징후 근거) ─────
// 값의 종류를 항상 글자로 구분합니다: [실측] 이 PC에서 방금 잰 값 / [예시] 설명용 고정 값 / [확인 불가] 읽지 못했거나 연결 없음.
// 화면에는 textContent 만 쓰고, 버튼을 누를 때만 읽기 전용 api.get 을 부릅니다. 자동 조회·저장·외부 요청은 없습니다.
const PC_PATH = '/api/pc/status';
const TREND_MAX = 10;
const el = (parent, tag, text, className) => {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  parent.appendChild(node);
  return node;
};
const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const gb = (bytes) => `${(bytes / 1024 ** 3).toFixed(1)}GB`;
const kst = (iso) => {
  const ms = typeof iso === 'string' ? Date.parse(iso) : NaN;
  return Number.isFinite(ms) ? new Date(ms).toLocaleString('ko-KR', { timeZone: 'Asia/Seoul' }) : '시각 없음';
};

// PC 응답에서 읽은 항목과 읽지 못한 항목을 나눕니다. 판정(안전·악성)은 만들지 않고 관찰만 뽑습니다.
// 제공 조회기가 돌려주는 「읽지 못한 이유」 코드를 쉬운 말로 바꿉니다. 모르는 코드는 그대로 보여 줍니다.
const REASONS = {
  invalid_response: '응답 값을 확인할 수 없음', invalid_sample: '표본 값이 올바르지 않음', query_failed: '조회에 실패함',
  unsupported: '이 PC에서는 지원하지 않는 항목', permission_denied: '일반 권한으로는 읽을 수 없음(관리자 권한이 필요한 항목일 수 있으며, 이 앱은 권한을 올리지 않습니다)',
  cancelled: '조회가 취소됨', timeout: '시간 안에 응답하지 않음',
};
// 조회가 실패했을 때 화면이 알려 줄 「다음에 할 일」. 예시 값으로 대신하지 않습니다.
const NEXT_STEPS = {
  TIMEOUT: '잠시 뒤 「다시 조회」를 눌러 보세요. 계속되면 앱을 껐다 다시 켜세요.',
  CANCELLED: '조회가 취소됐습니다. 「다시 조회」를 눌러 보세요.',
  NETWORK: '앱이 켜져 있는지 확인하고 「다시 조회」를 눌러 보세요.',
  SERVER_UNAVAILABLE: '앱 서버가 응답하지 않습니다. 실행한 창이 열려 있는지 확인하고 다시 켜세요.',
  NOT_ALLOWED: '이 시작 틀 버전은 이 조회를 허용하지 않습니다. 시작 틀 업데이트 안내를 확인하세요.',
  NO_STUDENT_API: '학생 조회 연결이 없습니다. 앱을 껐다 다시 켠 뒤 새로고침하세요.',
};
const nextStep = (code) => NEXT_STEPS[code] ?? '「다시 조회」를 눌러 보고, 계속되면 오류 코드를 담당자에게 알려 주세요.';
const nextForMissing = (parsed) => {
  const reasons = Object.values(parsed.reasons);
  if (reasons.some((r) => r.startsWith('일반 권한'))) return '관리자 권한이 필요한 항목은 이 앱이 읽지 않습니다. 필요하면 담당자에게 문의하세요. 나머지는 「다시 조회」로 다시 읽을 수 있습니다.';
  return '「다시 조회」를 눌러 다시 읽어 보세요. 계속 같으면 이유 문구를 담당자에게 알려 주세요.';
};
const reasonText = (metric) => REASONS[metric?.reason] ?? (metric?.reason ? `이유 코드: ${metric.reason}` : '응답에 값이 없음');

function readPc(data) {
  const m = data?.metrics ?? {};
  const out = { ok: [], missing: [], reasons: {}, observations: [], reading: null, detail: {} };
  const miss = (name, metric) => { out.missing.push(name); out.reasons[name] = reasonText(metric); };
  const mem = m.memory, disk = m.disk, cpu = m.cpu, fw = m.firewall, ev = m.events, net = m.network;
  if (net?.state === 'ok' && isNum(net.interfaceCount)) {
    out.ok.push(`네트워크 어댑터 ${net.interfaceCount}개`);
    out.detail.network = { adapters: net.interfaceCount, ipv4: isNum(net.ipv4Count) ? net.ipv4Count : null };
  } else miss('네트워크', net);
  const reading = { at: data?.measuredAt };
  if (mem?.state === 'ok' && isNum(mem.usedBytes) && isNum(mem.totalBytes) && mem.totalBytes > 0) {
    reading.mem = Math.round((mem.usedBytes / mem.totalBytes) * 100); reading.memUsed = mem.usedBytes; reading.memTotal = mem.totalBytes;
    out.ok.push(`메모리 ${gb(mem.usedBytes)} / ${gb(mem.totalBytes)} 사용(${reading.mem}%)`);
    if (reading.mem >= 85) out.observations.push({ what: `메모리 사용 ${reading.mem}%`, limit: '사용량만으로 악성코드를 판정하지 않습니다. 어떤 앱이 쓰는지 먼저 봅니다.' });
  } else miss('메모리', mem);
  if (disk?.state === 'ok' && isNum(disk.freeBytes) && isNum(disk.totalBytes) && disk.totalBytes > 0) {
    reading.diskFree = Math.round((disk.freeBytes / disk.totalBytes) * 100); reading.diskFreeBytes = disk.freeBytes; reading.diskTotal = disk.totalBytes;
    out.ok.push(`디스크 여유 ${gb(disk.freeBytes)} / ${gb(disk.totalBytes)}(${reading.diskFree}%)`);
    if (reading.diskFree < 10) out.observations.push({ what: `디스크 여유 ${reading.diskFree}%`, limit: '공간 부족 관찰입니다. 지우기 전에 파일을 확인하세요.' });
  } else miss('디스크', disk);
  if (cpu?.state === 'ok' && isNum(cpu.usagePercent)) {
    reading.cpu = Math.round(cpu.usagePercent); reading.cpuRaw = cpu.usagePercent;
    out.ok.push(`CPU ${cpu.usagePercent}%(짧은 표본 1회)`);
    if (cpu.usagePercent >= 90) out.observations.push({ what: `CPU ${cpu.usagePercent}%`, limit: '짧은 표본입니다. 계속되는지 보기 전에는 원인을 말할 수 없습니다.' });
  } else miss('CPU', cpu);
  if (fw?.state === 'ok' && Array.isArray(fw.profiles) && fw.profiles.length) {
    out.detail.firewall = fw.profiles.map((p) => ({ name: String(p?.name), enabled: p?.enabled === true ? true : p?.enabled === false ? false : null }));
    const off = fw.profiles.filter((p) => p?.enabled === false).map((p) => String(p.name));
    out.ok.push(off.length ? `Windows 방화벽 꺼짐: ${off.join(', ')}` : 'Windows 방화벽 프로필 모두 켜짐');
    if (off.length) out.observations.push({ what: `방화벽 꺼진 프로필: ${off.join(', ')}`, limit: '설정 관찰입니다. 이 앱은 설정을 바꾸지 않습니다.' });
  } else miss('방화벽', fw);
  if (ev?.state === 'ok' && isNum(ev.errorCount) && isNum(ev.warningCount)) {
    out.detail.events = { warning: ev.warningCount, error: ev.errorCount, truncated: ev.truncated === true, since: ev.since, limit: ev.sampleLimit };
    out.ok.push(`Windows 기록 오류 ${ev.errorCount}건 · 경고 ${ev.warningCount}건${ev.truncated ? '(일부 집계)' : ''}`);
    if (ev.errorCount > 0) out.observations.push({ what: `최근 24시간 Windows 오류 기록 ${ev.errorCount}건`, limit: '오류 건수는 침해 판정이 아닙니다. 기록 내용은 이 조회에 들어 있지 않습니다.' });
  } else miss('Windows 기록', ev);
  out.reading = reading;
  return out;
}

// ───── 직전 조회와 비교(설명 기능) ─────
// 제공 조회기가 잰 값만 씁니다. 값마다 잰 시각(한국 시간)과 단위를 붙이고, 읽지 못한 값은 이유와 함께 「확인 불가」로 둡니다.
// 변화가 작다고 보는 기준은 표시용입니다: CPU 1%p 미만, 메모리·디스크 0.1GB 미만. 판정 기준이 아닙니다.
const previousMeasured = (rows, index) => {
  for (let j = index - 1; j >= 0; j -= 1) if (!rows[j].failed) return rows[j];
  return null;
};
const gap = (later, earlier) => {
  const sec = Math.round((Date.parse(later) - Date.parse(earlier)) / 1000);
  if (!Number.isFinite(sec) || sec < 0) return '시간 차이 확인 불가';
  return sec < 60 ? `${sec}초 전` : `${Math.floor(sec / 60)}분 ${sec % 60}초 전`;
};
const signed = (n, digits, unit) => `${n > 0 ? '+' : n < 0 ? '−' : ''}${Math.abs(n).toFixed(digits)}${unit}`;
function compareLines(cur, prev) {
  const lines = [];
  const unreadable = (label, key) => `${label}: [확인 불가] ${cur.reasons?.[key] ?? '읽지 못함'} (정상으로 보지 않았습니다)`;
  const diffText = (value, prevValue, digits, unit, smallLimit) => {
    if (!prev) return '직전 비교: 비교할 이전 값이 없습니다(첫 조회)';
    if (!isNum(prevValue)) return '직전 비교: 직전 조회에서 이 값을 읽지 못해 비교할 수 없습니다';
    const diff = value - prevValue;
    return `직전 대비 ${Math.abs(diff) < smallLimit ? '변화 작음' : signed(diff, digits, unit)} (${gap(cur.at, prev.at)} 측정 대비)`;
  };
  if (isNum(cur.cpuRaw)) lines.push(`CPU 사용률 ${cur.cpuRaw}% [실측 · 200ms 짧은 표본 1회] · ${diffText(cur.cpuRaw, prev?.cpuRaw, 1, '%p', 1)}`);
  else lines.push(unreadable('CPU 사용률', 'CPU'));
  if (isNum(cur.memUsed)) lines.push(`메모리 사용 ${gb(cur.memUsed)} / 전체 ${gb(cur.memTotal)} (${cur.mem}%) [실측] · ${diffText(cur.memUsed / 1024 ** 3, isNum(prev?.memUsed) ? prev.memUsed / 1024 ** 3 : null, 1, 'GB', 0.1)}`);
  else lines.push(unreadable('메모리 사용', '메모리'));
  if (isNum(cur.diskFreeBytes)) lines.push(`디스크 남은 공간 ${gb(cur.diskFreeBytes)} / 전체 ${gb(cur.diskTotal)} (${cur.diskFree}%) [실측] · ${diffText(cur.diskFreeBytes / 1024 ** 3, isNum(prev?.diskFreeBytes) ? prev.diskFreeBytes / 1024 ** 3 : null, 1, 'GB', 0.1)}`);
  else lines.push(unreadable('디스크 남은 공간', '디스크'));
  return lines;
}

// ───── 그림 요소(SVG): 큰 숫자 표시와 추이 선 그래프 ─────
// style 속성과 innerHTML 은 쓰지 않고 SVG 속성만 씁니다. 색만으로 구분하지 않도록 선 모양(실선·파선·점선)과 점 모양(원·네모·세모), 값 글자를 함께 씁니다.
// 그림은 눈으로 보는 보조 수단이며, 같은 값이 글자 목록에도 그대로 있습니다.
const SVG_NS = 'http://www.w3.org/2000/svg';
const svgEl = (parent, tag, attrs = {}, text) => {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, val] of Object.entries(attrs)) node.setAttribute(key, String(val));
  if (text != null) node.textContent = text;
  parent.appendChild(node);
  return node;
};
const STATE_MARK = { 'state-ok': '✓ ', 'state-error': '✕ ', 'state-empty': '? ', 'state-loading': '… ' };
const INK = '#111111';
const SOFT = '#5f6368';
const LINE = '#ececec';

// 큰 숫자 세 개: CPU · 메모리 · 디스크 남은 공간. [실측] 값만 넣습니다.
// 큰 숫자는 일반 글자로 만듭니다(글자 확대·좁은 화면을 그대로 따라갑니다). 막대는 progress 요소라 style 속성이 필요 없습니다.
function figuresBlock(parent, figures, label) {
  const box = el(parent, 'div', null, 'figures');
  box.setAttribute('role', 'group');
  box.setAttribute('aria-label', label);
  figures.forEach((f) => {
    const known = typeof f.value === 'number';
    // 주의 기준은 표시용입니다(판정 아님). 색과 함께 「주의」 글자를 붙입니다.
    const warn = known && (f.low ? f.value < f.limit : f.value >= f.limit);
    const item = el(box, 'div', null, warn ? 'figure figure-warn' : 'figure');
    el(item, 'strong', known ? `${f.value}%` : '확인 불가', known ? 'figure-value' : 'figure-value figure-unknown');
    el(item, 'span', warn ? `${f.label} · 주의` : f.label, 'figure-label');
    const bar = el(item, 'progress');
    bar.max = 100;
    bar.value = known ? f.value : 0;
    bar.setAttribute('aria-hidden', 'true');
  });
  return box;
}

// 추이 선 그래프. 실패한 조회나 읽지 못한 값은 선을 잇지 않고 끊습니다(정상처럼 잇지 않음).
const SERIES = [
  { key: 'cpuRaw', short: 'CPU', name: 'CPU 사용률', unit: '%', dash: '', marker: 'circle', color: '#2563eb', legend: '실선 ●' },
  { key: 'mem', short: '메모리', name: '메모리 사용률', unit: '%', dash: '7 4', marker: 'square', color: '#b45309', legend: '파선 ■' },
  { key: 'diskFree', short: '디스크', name: '디스크 남은 공간', unit: '%', dash: '2 4', marker: 'triangle', color: '#15803d', legend: '점선 ▲' },
];
// 매끈한 곡선(단조 보간: 점 사이에서 실제 값보다 튀어 오르지 않음).
function smoothPath(pts) {
  if (pts.length < 3) return `M${pts.map((p) => p.join(',')).join('L')}`;
  const n = pts.length, d = [], m = [];
  for (let i = 0; i < n - 1; i++) d.push((pts[i + 1][1] - pts[i][1]) / (pts[i + 1][0] - pts[i][0]));
  m[0] = d[0]; m[n - 1] = d[n - 2];
  for (let i = 1; i < n - 1; i++) m[i] = d[i - 1] * d[i] <= 0 ? 0 : (2 * d[i - 1] * d[i]) / (d[i - 1] + d[i]);
  let s = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < n - 1; i++) {
    const h = (pts[i + 1][0] - pts[i][0]) / 3;
    s += `C${pts[i][0] + h},${pts[i][1] + m[i] * h} ${pts[i + 1][0] - h},${pts[i + 1][1] - m[i + 1] * h} ${pts[i + 1][0]},${pts[i + 1][1]}`;
  }
  return s;
}
let trendIntroDone = false;
const fmtClock = (iso) => { const t = Date.parse(iso); return Number.isFinite(t) ? new Date(t).toLocaleTimeString('ko-KR', { timeZone: 'Asia/Seoul', hour12: false }) : ''; };
// 추이 그래프. 강조색 하나(CPU) + 회색 두 개(메모리 파선, 디스크 점선). 선 끝에 이름을 직접 붙입니다.
// 인터랙션: 시점 안내선·축 시각 표시·값 상자(직전 대비 포함), 지표 강조(요약 줄에 마우스), 지표 끄고 켜기(요약 줄 클릭), ←/→/Home/End 키.
function trendSvg(parent, rows) {
  const W = 1000, H = 320, L = 44, R = 112, T = 16, B = 34;
  const svg = svgEl(parent, 'svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', class: trendIntroDone ? 'trend' : 'trend trend-intro',
    'aria-label': `내 PC 추이 그래프. 최근 ${rows.length}회의 CPU 사용률, 메모리 사용률, 디스크 남은 공간(%). 같은 값이 아래 목록에 글자로 있습니다.` });
  trendIntroDone = true;
  const x = (i) => L + (rows.length === 1 ? 0 : (i * (W - L - R)) / (rows.length - 1));
  const y = (v) => T + ((100 - Math.max(0, Math.min(100, v))) * (H - T - B)) / 100;
  const val = (r, s) => { const v = r.failed ? null : r[s.key]; return typeof v === 'number' && Number.isFinite(v) ? v : null; };
  const defs = svgEl(svg, 'defs', {});
  const grad = svgEl(defs, 'linearGradient', { id: 'eldi-trend-grad', x1: 0, y1: 0, x2: 0, y2: 1 });
  svgEl(grad, 'stop', { offset: '0', class: 'grad-top' });
  svgEl(grad, 'stop', { offset: '1', class: 'grad-bottom' });

  for (const g of [0, 25, 50, 75, 100]) {
    svgEl(svg, 'line', { x1: L, x2: W - R, y1: y(g), y2: y(g), class: g === 0 ? 'trend-axis' : 'trend-grid' });
    if (g % 50 === 0) svgEl(svg, 'text', { x: L - 10, y: y(g) + 4, 'text-anchor': 'end', class: 'trend-tick' }, `${g}%`);
  }
  // 측정 시점마다 아주 작은 눈금. 시각 글자는 처음·가운데·끝만(축 숫자는 적게).
  rows.forEach((_, i) => svgEl(svg, 'line', { x1: x(i), x2: x(i), y1: y(0), y2: y(0) + 4, class: 'trend-axis' }));
  const ticks = rows.length > 4 ? [0, Math.floor((rows.length - 1) / 2), rows.length - 1] : rows.map((_, i) => i);
  const axisLabels = svgEl(svg, 'g', { class: 'trend-axis-labels' });
  ticks.forEach((i, k) => svgEl(axisLabels, 'text', { x: x(i), y: H - 8, 'text-anchor': k === 0 && ticks.length > 1 ? 'start' : i === rows.length - 1 && rows.length > 1 ? 'end' : 'middle', class: 'trend-tick' }, fmtClock(rows[i].at)));

  const groups = {};
  const endLabels = [];
  [...SERIES].reverse().forEach((s) => { // CPU를 맨 위에 그리도록 역순
    const si = SERIES.indexOf(s);
    const g = svgEl(svg, 'g', { class: `series series-${si}`, 'data-series': s.key });
    groups[s.key] = g;
    const runs = []; let run = [];
    rows.forEach((r, i) => { const v = val(r, s); if (v == null) { if (run.length) runs.push(run); run = []; return; } run.push([x(i), y(v), v]); });
    if (run.length) runs.push(run);
    runs.forEach((pts) => {
      if (pts.length < 2) { svgEl(g, 'circle', { cx: pts[0][0], cy: pts[0][1], r: 3, fill: s.color }); return; }
      const p = smoothPath(pts.map((q) => [q[0], q[1]]));
      if (si === 0) svgEl(g, 'path', { d: `${p}L${pts[pts.length - 1][0]},${y(0)}L${pts[0][0]},${y(0)}Z`, fill: 'url(#eldi-trend-grad)', class: 'trend-area' });
      svgEl(g, 'path', { d: p, fill: 'none', stroke: s.color, class: 'trend-halo' }); // 선 뒤 바탕색 테두리: 선이 겹쳐도 또렷하게
      svgEl(g, 'path', { d: p, fill: 'none', stroke: s.color, 'stroke-dasharray': s.dash, class: `trend-line${si === 0 ? ' trend-line-main' : ''}` });
    });
    const lastRun = runs[runs.length - 1];
    const last = lastRun ? lastRun[lastRun.length - 1] : null;
    if (last) {
      if (si === 0) svgEl(g, 'circle', { cx: last[0], cy: last[1], r: 5, fill: s.color, class: 'trend-pulse' });
      const a = { fill: s.color, stroke: '#fbf8f4', 'stroke-width': 2, class: 'trend-end' };
      if (s.marker === 'circle') svgEl(g, 'circle', { ...a, cx: last[0], cy: last[1], r: 4.5 });
      else if (s.marker === 'square') svgEl(g, 'rect', { ...a, x: last[0] - 4.5, y: last[1] - 4.5, width: 9, height: 9, rx: 2 });
      else svgEl(g, 'polygon', { ...a, points: `${last[0]},${last[1] - 6} ${last[0] - 5.5},${last[1] + 4.5} ${last[0] + 5.5},${last[1] + 4.5}` });
      endLabels.push({ g, cx: last[0], ty: last[1] + 4, text: `${s.short} ${Math.round(last[2])}%`, main: si === 0 });
    }
  });
  endLabels.sort((a, b) => a.ty - b.ty);
  endLabels.forEach((lab, i) => { if (i > 0 && lab.ty - endLabels[i - 1].ty < 18) lab.ty = endLabels[i - 1].ty + 18; });
  endLabels.forEach((lab) => svgEl(lab.g, 'text', { x: lab.cx + 12, y: lab.ty, class: lab.main ? 'trend-end-label is-main' : 'trend-end-label' }, lab.text));

  // ── 마우스·키보드 인터랙션 ──
  const hover = svgEl(svg, 'g', { class: 'trend-hover', visibility: 'hidden' });
  const band = svgEl(hover, 'rect', { y: T, height: y(0) - T, width: 0, class: 'trend-band' });
  const guide = svgEl(hover, 'line', { y1: T, y2: y(0), class: 'trend-guide' });
  const dots = SERIES.map((s) => svgEl(hover, 'circle', { r: 5, fill: s.color, class: 'trend-dot' }));
  const axisPill = svgEl(hover, 'g', {});
  svgEl(axisPill, 'rect', { x: -52, y: H - 25, width: 104, height: 22, rx: 11, class: 'trend-axis-pill' });
  const axisText = svgEl(axisPill, 'text', { x: 0, y: H - 9, 'text-anchor': 'middle', class: 'trend-axis-pill-text' });
  const tip = svgEl(hover, 'g', { class: 'trend-tipbox' });
  const TW = 138;
  const tipBox = svgEl(tip, 'rect', { width: TW, height: 80, rx: 8, class: 'trend-tip' });
  const tipHead = svgEl(tip, 'text', { x: 10, y: 18, class: 'trend-tip-time' });
  const tipRows = SERIES.map((s) => {
    const row = svgEl(tip, 'g', {});
    svgEl(row, 'line', { x1: 10, x2: 20, y1: -3.5, y2: -3.5, stroke: s.color, 'stroke-width': 2, 'stroke-dasharray': s.dash ? '4 2.5' : '', 'stroke-linecap': 'round' });
    const name = svgEl(row, 'text', { x: 26, y: 0, class: 'trend-tip-name' }, s.short);
    const value = svgEl(row, 'text', { x: 100, y: 0, 'text-anchor': 'end', class: 'trend-tip-text' });
    const delta = svgEl(row, 'text', { x: TW - 10, y: 0, 'text-anchor': 'end', class: 'trend-tip-delta' });
    return { s, row, name, value, delta };
  });
  const hit = svgEl(svg, 'rect', { x: L - 10, y: T, width: W - L - R + 20, height: y(0) - T, fill: 'transparent', class: 'trend-hit' });
  const step = rows.length > 1 ? (W - L - R) / (rows.length - 1) : 0;
  let at = -1;
  const show = (i) => {
    at = Math.max(0, Math.min(rows.length - 1, i));
    const r = rows[at], cx = x(at);
    guide.setAttribute('x1', cx); guide.setAttribute('x2', cx);
    { const bx = Math.max(L, cx - step / 2); band.setAttribute('x', bx); band.setAttribute('width', Math.max(0, Math.min(W - R, cx + step / 2) - bx)); }
    axisPill.setAttribute('transform', `translate(${Math.max(L + 52, Math.min(W - R - 52, cx))},0)`);
    axisText.textContent = fmtClock(r.at);
    axisLabels.setAttribute('opacity', '0.25');
    tipHead.textContent = r.failed ? `${at + 1}/${rows.length}회 · 조회 실패` : fmtClock(r.at);
    let line = 0;
    tipRows.forEach((t, k) => {
      const off = groups[t.s.key].classList.contains('is-off');
      const v = val(r, t.s);
      dots[k].setAttribute('visibility', v != null && !off ? 'inherit' : 'hidden');
      if (v != null) { dots[k].setAttribute('cx', cx); dots[k].setAttribute('cy', y(v)); }
      t.row.setAttribute('visibility', off ? 'hidden' : 'inherit');
      if (off) return;
      t.row.setAttribute('transform', `translate(0,${36 + line * 16})`);
      line += 1;
      t.value.textContent = v == null ? '확인 불가' : `${Math.round(v)}%`;
      const prev = at > 0 ? val(rows[at - 1], t.s) : null;
      const d = v != null && prev != null ? Math.round(v) - Math.round(prev) : null;
      t.delta.textContent = d == null ? '' : d === 0 ? '±0' : `${d > 0 ? '▲' : '▼'}${Math.abs(d)}`;
    });
    tipBox.setAttribute('height', 26 + line * 16);
    const tx = cx + 18 + TW > W ? cx - 18 - TW : cx + 18;
    tip.setAttribute('transform', `translate(${tx},${T + 4})`);
    hover.setAttribute('visibility', 'visible');
    svg.classList.add('is-hovering');
  };
  const hide = () => { hover.setAttribute('visibility', 'hidden'); axisLabels.removeAttribute('opacity'); svg.classList.remove('is-hovering'); };
  hit.addEventListener('pointermove', (e) => { const b = hit.getBoundingClientRect(); show(Math.round(((e.clientX - b.left) / b.width) * (rows.length - 1))); });
  hit.addEventListener('pointerleave', hide);
  if (parent.tabIndex === 0) {
    parent.addEventListener('keydown', (e) => {
      const next = { ArrowLeft: at < 0 ? rows.length - 1 : at - 1, ArrowRight: at < 0 ? rows.length - 1 : at + 1, Home: 0, End: rows.length - 1 }[e.key];
      if (next == null) return;
      e.preventDefault(); show(next);
    });
    parent.addEventListener('blur', hide);
  }
  // 요약 줄과 연결: 지표 강조·끄고 켜기
  svg.eldiFocus = (key) => { if (key) svg.setAttribute('data-focus', key); else svg.removeAttribute('data-focus'); };
  svg.eldiToggle = (key) => {
    const g = groups[key];
    const visible = Object.values(groups).filter((n) => !n.classList.contains('is-off')).length;
    if (!g.classList.contains('is-off') && visible === 1) return true; // 마지막 하나는 끄지 않음
    g.classList.toggle('is-off');
    if (at >= 0 && hover.getAttribute('visibility') === 'visible') show(at);
    return !g.classList.contains('is-off');
  };
  return svg;
}

// ───── 벤토 배치(보여 주는 방식만): 위에서 다 만든 조각과 이미 계산한 값을 칸에 담습니다. 새로 조회하거나 계산하지 않습니다. ─────
const ICONS = {
  refresh: 'M20 11a8 8 0 0 0-14.6-3.5M4 4v4h4M4 13a8 8 0 0 0 14.6 3.5M20 20v-4h-4',
  eye: 'M2.5 12S6 5.5 12 5.5 21.500 12 21.500 12 18 18.500 12 18.500 2.5 12 2.500 12ZM12 9.500a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5Z',
};
const icon = (parent, name) => {
  const svg = svgEl(parent, 'svg', { viewBox: '0 0 24 24', class: `icon icon-${name}`, 'aria-hidden': 'true', focusable: 'false' });
  svgEl(svg, 'path', { d: ICONS[name], fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
};
// 추이 면적 그림: 세로축은 0~100% 고정이라 작은 변화를 크게 부풀리지 않습니다. 읽지 못한 조회에서는 끊습니다.
// 처음 한 번만 선이 왼쪽부터 드러납니다(다시 조회할 때마다 반복하지 않음).
const introDone = new Set();
function areaChart(parent, rows, key, name) {
  const ok = rows.filter((r) => !r.failed && isNum(r[key]));
  if (ok.length < 2) { el(parent, 'p', '한 번 더 조회하면 추이가 보입니다', 'viz-empty'); return; }
  const wrap = el(parent, 'div', null, 'area-wrap');
  const svg = svgEl(wrap, 'svg', { viewBox: '0 0 160 52', class: introDone.has(key) ? 'area' : 'area area-intro', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
  introDone.add(key);
  const grad = svgEl(svgEl(svg, 'defs', {}), 'linearGradient', { id: `eldi-grad-${key}`, x1: 0, y1: 0, x2: 0, y2: 1 });
  svgEl(grad, 'stop', { offset: '0', class: 'grad-top' });
  svgEl(grad, 'stop', { offset: '1', class: 'grad-bottom' });
  for (const gy of [14, 26, 38]) svgEl(svg, 'line', { x1: 0, x2: 160, y1: gy, y2: gy, class: 'area-grid', 'vector-effect': 'non-scaling-stroke' });
  const px = (i) => (i * 160) / Math.max(1, rows.length - 1);
  let run = [];
  const flush = () => {
    if (run.length > 1) {
      const line = run.map((p) => p.join(',')).join(' ');
      svgEl(svg, 'polygon', { class: 'area-grad', fill: `url(#eldi-grad-${key})`, points: `${run[0][0]},52 ${line} ${run[run.length - 1][0]},52` });
      svgEl(svg, 'polyline', { class: 'area-line', points: line, 'vector-effect': 'non-scaling-stroke' });
    }
    run = [];
  };
  rows.forEach((r, i) => {
    if (r.failed || !isNum(r[key])) { flush(); return; }
    run.push([px(i), 50 - (Math.max(0, Math.min(100, r[key])) * 48) / 100]);
  });
  flush();

  // 인터랙션: 마우스·키보드(←/→)로 측정 시점을 고르면 안내선과 그 시점 값이 글자로 나옵니다. 값은 이미 읽은 것만 씁니다.
  const cross = svgEl(svg, 'line', { x1: 0, x2: 0, y1: 0, y2: 52, class: 'area-cross', 'vector-effect': 'non-scaling-stroke', visibility: 'hidden' });
  const readout = el(wrap, 'p', '마우스·←/→ 키로 시점별 값 보기', 'area-readout');
  wrap.tabIndex = 0;
  wrap.setAttribute('role', 'group');
  wrap.setAttribute('aria-label', `${name} 추이. ←/→ 키로 측정 시점을 고릅니다`);
  readout.setAttribute('aria-live', 'polite');
  let at = -1;
  const show = (i) => {
    at = Math.max(0, Math.min(rows.length - 1, i));
    const r = rows[at];
    cross.setAttribute('x1', px(at)); cross.setAttribute('x2', px(at)); cross.setAttribute('visibility', 'visible');
    const value = r.failed || !isNum(r[key]) ? '확인 불가' : `${Math.round(r[key])}%`;
    readout.textContent = `${at + 1}/${rows.length}회 · ${kst(r.at)} · ${name} ${value}`;
    wrap.classList.add('is-active');
  };
  const hide = () => { cross.setAttribute('visibility', 'hidden'); wrap.classList.remove('is-active'); };
  svg.addEventListener('pointermove', (e) => { const b = svg.getBoundingClientRect(); show(Math.round(((e.clientX - b.left) / b.width) * (rows.length - 1))); });
  svg.addEventListener('pointerleave', hide);
  wrap.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault();
    show(at < 0 ? rows.length - 1 : at + (e.key === 'ArrowRight' ? 1 : -1));
  });
  wrap.addEventListener('blur', hide);
}
// 한 줄 비율 막대. parts: [{ value, tone, label, text }]
function splitBar(parent, parts, label) {
  const total = parts.reduce((n, p) => n + p.value, 0);
  const svg = svgEl(parent, 'svg', { viewBox: '0 0 100 10', class: 'split', preserveAspectRatio: 'none', role: 'img', 'aria-label': label });
  svgEl(svg, 'rect', { x: 0, y: 0, width: 100, height: 10, class: 'tone-empty' });
  let x = 0;
  if (total > 0) parts.forEach((p) => { const w = (p.value * 100) / total; if (w > 0) svgEl(svg, 'rect', { x, y: 0, width: Math.max(0, w - 0.8), height: 10, class: `tone-${p.tone}` }); x += w; });
  const legend = el(parent, 'ul', null, 'legend');
  parts.forEach((p) => { const li = el(legend, 'li'); el(li, 'i', null, `dot tone-${p.tone}`); el(li, 'span', p.label); el(li, 'b', p.text); });
}
// 건수 비교 막대: 오류·경고처럼 서로 다른 종류의 개수를 나란히 비교합니다. 막대 길이는 둘 중 큰 값 기준입니다.
function countBars(parent, items) {
  const max = Math.max(1, ...items.map((it) => it.value));
  const list = el(parent, 'ul', null, 'count-list');
  list.setAttribute('aria-label', items.map((it) => `${it.label} ${it.value}건`).join(', '));
  items.forEach((it) => {
    const li = el(list, 'li', null, `count-row tone-text-${it.tone}`);
    el(li, 'span', it.label, 'count-name');
    el(li, 'b', `${it.value}건`, 'count-num');
    const bar = el(li, 'progress', null, `count-bar count-${it.tone}`);
    bar.max = max; bar.value = it.value; bar.setAttribute('aria-hidden', 'true');
  });
}
function donut(parent, percent, className, centre, label) {
  const svg = svgEl(parent, 'svg', { viewBox: '0 0 100 100', class: `donut ${className}`, role: 'img', 'aria-label': label });
  svgEl(svg, 'circle', { cx: 50, cy: 50, r: 40, class: isNum(percent) ? 'ring-track' : 'ring-track ring-unknown' });
  if (isNum(percent) && percent > 0) svgEl(svg, 'circle', { cx: 50, cy: 50, r: 40, class: 'ring-value', 'stroke-dasharray': `${(251.33 * Math.min(100, percent)) / 100} 251.33`, transform: 'rotate(-90 50 50)' });
  svgEl(svg, 'text', { x: 50, y: 57, class: 'ring-number', 'text-anchor': 'middle' }, centre);
}
// 칸마다 이미 읽은 값을 새로 배치합니다. 위에서 만든 원문 조각은 지우지 않고 「근거 전문」에 접어 둡니다.
function bento(root, { parsed, pc, busy, trend, ctx, showExample, openProof, onProof, onRetry }) {
  const nodes = [...root.children];
  const take = (title) => {
    const start = nodes.findIndex((n) => n.tagName === 'H4' && n.textContent.startsWith(title));
    if (start < 0) return [];
    let end = start + 1;
    while (end < nodes.length && nodes[end].tagName !== 'H4') end += 1;
    return nodes.slice(start, end);
  };
  const sections = { detail: take('PC 조회 상세'), sdp: take('SDP 연결'), trend: take('내 PC 추이'), obs: take('관찰 기록') };
  const [heading, legend, bar, live, core, cards] = nodes;
  const fresh = !busy && parsed;
  const card = (parent, className, title, aside) => {
    const box = el(parent, 'section', null, `panel ${className}`);
    const top = el(box, 'header', null, 'panel-top');
    el(top, 'h4', title);
    if (aside) el(top, 'span', aside, 'panel-aside');
    return box;
  };
  const pill = (parent, tone, text) => el(parent, 'span', text, `pill pill-${tone}`);

  const head = el(root, 'div', null, 'bx-head');
  const titles = el(head, 'div');
  heading.textContent = '내 PC 상태';
  titles.appendChild(heading);
  const meta = el(titles, 'div', null, 'head-meta');
  pill(meta, fresh ? (parsed.missing.length ? 'warn' : 'ok') : pc && !busy ? 'fail' : 'idle',
    fresh ? `실측 ${kst(parsed.reading.at)}` : busy ? '… 조회 중' : pc ? '✕ 조회 실패 · 확인 불가' : '? 아직 조회 전 · 확인 불가');
  el(meta, 'span', '보안 판정이 아닙니다', 'panel-aside');
  live.className = 'sr-only';
  titles.appendChild(live);
  head.appendChild(bar);

  const top = el(root, 'div', null, 'bx-top');
  const brief = card(top, 'bx-brief', '점검 브리핑');
  const list = el(brief, 'ul', null, 'rows');
  const row = (parent, tone, mark, title, text, status) => {
    const li = el(parent, 'li', null, 'item');
    el(li, 'span', mark, `chip chip-${tone}`).setAttribute('aria-hidden', 'true');
    const body = el(li, 'div', null, 'item-body');
    el(body, 'strong', title);
    el(body, 'span', text);
    if (status) pill(li, tone, status);
    return body;
  };
  if (busy) row(list, 'idle', '…', '조회 중', '끝날 때까지 이전 값을 새 값처럼 보이지 않습니다');
  else if (!pc) row(list, 'idle', '?', '아직 조회 전', '「내 PC 실측 확인」을 누르면 이 PC를 읽습니다');
  else if (!parsed) {
    const body = row(list, 'fail', '✕', `내 PC 조회 실패 · ${pc.code}`, `다음에 할 일: ${nextStep(pc.code)}`);
    body.parentNode.setAttribute('role', 'alert');
  } else {
    if (parsed.missing.length) row(list, 'warn', '?', `확인 못 한 항목 ${parsed.missing.length}개`, parsed.missing.map((n) => `${n}: ${parsed.reasons[n]}`).join(' · '));
    parsed.observations.forEach((o) => row(list, 'warn', '!', o.what, o.limit));
    if (!parsed.observations.length) row(list, 'idle', '✓', '기준을 넘은 관찰 없음', '이상이 없다는 보증은 아닙니다');
    if (!parsed.missing.length) row(list, 'ok', '✓', '6개 항목을 모두 읽었습니다', '읽었다는 뜻이며 안전하다는 판정이 아닙니다');
  }
  if (!busy && pc && (!parsed || parsed.missing.length)) {
    const retry = el(brief, 'button', '다시 조회', 'btn');
    retry.type = 'button'; retry.dataset.dash = 'retry-pc';
    retry.addEventListener('click', onRetry);
  }
  const coverage = el(brief, 'div', null, 'coverage');
  const count = fresh ? parsed.ok.length : null;
  donut(coverage, count == null ? null : (count * 100) / 6, 'donut-small', count == null ? '—' : `${count}/6`, count == null ? '읽은 항목 확인 불가' : `6개 중 ${count}개를 읽었습니다`);
  const coverageText = el(coverage, 'div', null, 'item-body');
  el(coverageText, 'strong', '읽은 항목');
  el(coverageText, 'span', '확인 범위이며 안전 점수가 아닙니다');

  const chart = card(top, 'bx-chart', '내 PC 추이', `최근 ${TREND_MAX}회 · 이 화면을 연 동안만`);
  const measured = trend.filter((r) => !r.failed).length;
  if (measured >= 3) {
    // 지표 요약 줄: 선 모양 견본 + 이름 + 마지막 값 + 이 구간의 최저~최고. 범례 역할도 합니다.
    const stats = el(chart, 'ul', null, 'trend-stats');
    SERIES.forEach((s) => {
      const vals = trend.filter((r) => !r.failed && isNum(r[s.key])).map((r) => r[s.key]);
      const li = el(el(stats, 'li'), 'button', null, 'trend-stat');
      li.type = 'button'; li.dataset.series = s.key; li.setAttribute('aria-pressed', 'true');
      li.setAttribute('aria-label', `${s.name} 선 보이기·숨기기`);
      const sw = svgEl(li, 'svg', { viewBox: '0 0 28 8', class: 'trend-swatch', 'aria-hidden': 'true' });
      svgEl(sw, 'line', { x1: 1, x2: 27, y1: 4, y2: 4, stroke: s.color, 'stroke-width': 2.5, 'stroke-dasharray': s.dash, 'stroke-linecap': 'round' });
      el(li, 'span', `${s.name} (${s.legend.split(' ')[0]})`, 'trend-stat-name');
      el(li, 'strong', vals.length ? `${Math.round(vals[vals.length - 1])}%` : '확인 불가', 'trend-stat-value');
      el(li, 'span', vals.length ? `범위 ${Math.round(Math.min(...vals))}–${Math.round(Math.max(...vals))}%` : '', 'trend-stat-range');
    });
    const chartBox = el(chart, 'div', null, 'chart-box');
    chartBox.tabIndex = 0; chartBox.setAttribute('role', 'group'); chartBox.setAttribute('aria-label', '추이 그래프. 좁은 화면에서는 좌우로 밀어 봅니다');
    const tsvg = trendSvg(chartBox, trend);
    stats.querySelectorAll('.trend-stat').forEach((btn) => {
      btn.addEventListener('pointerenter', () => tsvg.eldiFocus(btn.dataset.series));
      btn.addEventListener('pointerleave', () => tsvg.eldiFocus(null));
      btn.addEventListener('focus', () => tsvg.eldiFocus(btn.dataset.series));
      btn.addEventListener('blur', () => tsvg.eldiFocus(null));
      btn.addEventListener('click', () => btn.setAttribute('aria-pressed', String(tsvg.eldiToggle(btn.dataset.series))));
    });
  } else {
    const empty = el(chart, 'div', null, 'chart-empty');
    el(empty, 'strong', `${measured} / 3`);
    el(empty, 'span', '성공한 조회가 3회 쌓이면 추이 그래프를 그립니다');
  }

  const metrics = el(root, 'div', null, 'bx-metrics');
  const reading = fresh ? parsed.reading : {};
  const previous = fresh ? previousMeasured(trend, trend.length - 1) : null;
  // 작은 지표 카드: [제목 · 변화] / [큰 숫자 | 작은 그림] / [얇은 막대·한 줄 범례]
  const metric = (title, number, unit, warn, key, tone) => {
    const box = card(metrics, `metric metric-${tone}${warn ? ' metric-warn' : ''}`, title);
    const top = box.querySelector('.panel-top');
    if (warn) pill(top, 'warn', '! 주의');
    else if (key && number != null && isNum(previous?.[key])) {
      const diff = number - Math.round(previous[key]);
      pill(top, 'idle', diff === 0 ? '직전과 같음' : `${diff > 0 ? '+' : '−'}${Math.abs(diff)}%p`);
    }
    const main = el(box, 'div', null, 'metric-main');
    const line = el(main, 'p', null, 'metric-line');
    el(line, 'strong', number == null ? '확인 불가' : String(number), number == null ? 'metric-value metric-unknown' : 'metric-value');
    if (number != null) el(line, 'span', unit, 'metric-unit');
    return { chart: el(main, 'div', null, 'metric-chart'), foot: el(box, 'div', null, 'viz') };
  };
  const cpu = metric('CPU 사용률', isNum(reading.cpu) ? reading.cpu : null, '%', reading.cpu >= 90, 'cpu', 'cpu');
  areaChart(cpu.chart, trend, 'cpuRaw', 'CPU 사용률');
  el(cpu.foot, 'p', '200ms 짧은 표본 1회씩 · 그래프에 마우스를 올려 시점별 값 보기', 'viz-note');
  const mem = metric('메모리 사용률', isNum(reading.mem) ? reading.mem : null, '%', reading.mem >= 85, 'mem', 'mem');
  areaChart(mem.chart, trend, 'mem', '메모리 사용률');
  if (isNum(reading.memUsed)) splitBar(mem.foot, [{ value: reading.memUsed, tone: 'mem', label: '사용 중', text: gb(reading.memUsed) }, { value: reading.memTotal - reading.memUsed, tone: 'empty', label: '남음', text: gb(reading.memTotal - reading.memUsed) }], `메모리 ${gb(reading.memTotal)} 중 ${gb(reading.memUsed)} 사용`);
  else el(mem.foot, 'p', '읽은 값 없음', 'viz-note');
  const disk = metric('디스크 남은 공간', isNum(reading.diskFree) ? reading.diskFree : null, '%', isNum(reading.diskFree) && reading.diskFree < 10, 'diskFree', 'disk');
  if (isNum(reading.diskFree)) donut(disk.chart, reading.diskFree, 'donut-disk', `${reading.diskFree}%`, `디스크 남은 공간 ${reading.diskFree}%`);
  if (isNum(reading.diskFreeBytes)) splitBar(disk.foot, [{ value: reading.diskFreeBytes, tone: 'disk', label: '남음', text: gb(reading.diskFreeBytes) }, { value: reading.diskTotal - reading.diskFreeBytes, tone: 'empty', label: '사용 중', text: gb(reading.diskTotal - reading.diskFreeBytes) }], `디스크 ${gb(reading.diskTotal)} 중 ${gb(reading.diskFreeBytes)} 남음`);
  else el(disk.foot, 'p', '읽은 값 없음', 'viz-note');
  const events = fresh ? parsed.detail.events : null;
  const ev = metric('Windows 오류 기록', events ? events.error : null, '건 · 24시간', false, null, 'events');
  const eventViz = ev.foot;
  if (events) {
    countBars(ev.chart, [{ label: '오류', value: events.error, tone: 'error' }, { label: '경고', value: events.warning, tone: 'mem' }]);
    splitBar(eventViz, [{ value: events.error, tone: 'error', label: '오류', text: `${events.error}건` }, { value: events.warning, tone: 'mem', label: '경고', text: `${events.warning}건` }], `오류 ${events.error}건, 경고 ${events.warning}건`);
    el(eventViz, 'p', `침해·공격 탐지 결과가 아닙니다${events.truncated ? ' · 일부 집계' : ''}`, 'viz-note');
  } else el(eventViz, 'p', '읽은 값 없음', 'viz-empty');

  const bottom = el(root, 'div', null, 'bx-bottom');
  const checks = card(bottom, 'bx-checks', '점검 항목', '읽기만 하며 설정을 바꾸지 않습니다');
  const checkList = el(checks, 'ul', null, 'rows rows-lined');
  const detail = fresh ? parsed.detail : {};
  const off = detail.firewall?.filter((p) => p.enabled !== true) ?? [];
  if (detail.firewall) row(checkList, off.length ? 'warn' : 'ok', off.length ? '!' : '✓', 'Windows 방화벽', detail.firewall.map((p) => `${p.name} ${p.enabled === true ? '켜짐' : p.enabled === false ? '꺼짐' : '확인 불가'}`).join(' · '), '실측');
  else row(checkList, 'idle', '?', 'Windows 방화벽', '읽은 값 없음', '확인 불가');
  if (detail.network) row(checkList, 'ok', '✓', '네트워크', `어댑터 ${detail.network.adapters}개 · IPv4 주소 ${detail.network.ipv4 ?? '확인 불가'}${detail.network.ipv4 == null ? '' : '개'}`, '실측');
  else row(checkList, 'idle', '?', '네트워크', '읽은 값 없음', '확인 불가');
  if (showExample) row(checkList, 'example', '≈', '서비스 연결', 'GitHub 부분 결과 · 실제 조회가 아닌 설명용 값', '예시');
  else row(checkList, 'idle', '?', '서비스 연결', '이 앱은 서비스 키를 받거나 저장하지 않습니다', '연결 전');
  const mode = ctx?.mode;
  row(checkList, mode === 'disconnected' ? 'fail' : 'idle', mode === 'disconnected' ? '✕' : '?', 'SDP 서버',
    mode === 'disconnected' ? 'PC 조회와 별개입니다. 본인·기기·보안 기록은 읽지 않았습니다' : mode === 'demo' ? '예제 자료로 실행 중이며 실제 연결이 아닙니다' : mode === 'connected' ? '연결 설정됨. 보안 상태가 좋다는 뜻은 아닙니다' : '연결 상태를 확인하지 못했습니다',
    mode === 'disconnected' ? 'SDP 미연결' : mode === 'demo' ? '예제' : mode === 'connected' ? '설정됨' : '확인 불가');
  row(checkList, 'idle', '?', '패키지 취약점', '이 요약은 조회하지 않습니다. 아래 제공 카드를 쓰세요', '조회 안 함');

  const proof = el(root, 'details', null, 'bx-proof');
  proof.open = openProof === true;
  proof.addEventListener('toggle', () => onProof(proof.open));
  el(proof, 'summary', '근거 전문 보기 (측정 시각 · 직전 비교 · 설명 · 한계)');
  const sheet = el(proof, 'div', null, 'proof-sheet');
  [legend, core].forEach((n) => sheet.appendChild(n));
  cards.querySelector('.figures')?.remove();
  cards.querySelectorAll('button').forEach((b) => b.remove()); // 「다시 조회」는 위 브리핑 칸에 있습니다.
  cards.querySelectorAll('[role="alert"]').forEach((n) => n.removeAttribute('role'));
  sheet.appendChild(cards);
  sections.trend.filter((n) => !n.querySelector?.('svg')).concat(sections.detail, sections.sdp, sections.obs).forEach((n) => sheet.appendChild(n));
  sections.trend.filter((n) => n.querySelector?.('svg')).forEach((n) => n.remove()); // 그래프는 위 추이 칸에 한 번만 그립니다.
}

export function createStudentView({ api, onChange } = {}) {
  // 이 화면을 연 동안만 기억합니다(새로고침하면 사라짐). 파일·브라우저 저장소에는 남기지 않습니다.
  const dash = { busy: false, pc: null, trend: [], showExample: false, refocus: null };
  const changed = () => { if (typeof onChange === 'function') onChange(); };
  const call = async (path) => {
    if (!api || typeof api.get !== 'function') return { ok: false, error: { code: 'NO_STUDENT_API' } };
    try { return await api.get(path); } catch { return { ok: false, error: { code: 'CLIENT_ERROR' } }; }
  };
  // 패키지 취약점은 제공 카드가 이미 조회하므로 여기서 다시 조회하지 않습니다(중복 구현 없음).
  async function refresh(focusKey = 'refresh') {
    if (dash.busy) return;
    dash.busy = true; dash.refocus = focusKey; changed();
    const pcRes = await call(PC_PATH);
    const good = pcRes?.ok === true && pcRes.data?.schema === 'aleph.on.pc-status.v1' && pcRes.data?.source === 'local-pc' && Number.isFinite(Date.parse(pcRes.data?.measuredAt));
    dash.pc = good ? { status: 'ok', at: new Date().toISOString(), parsed: readPc(pcRes.data), measuredAt: pcRes.data.measuredAt }
      : { status: 'failed', code: pcRes?.error?.code ?? 'UNKNOWN', at: new Date().toISOString() };
    // 추이에는 성공한 조회와 실패한 조회를 모두 한 줄로 남깁니다(실패를 건너뛰어 정상처럼 보이지 않게).
    const row = good ? { ...dash.pc.parsed.reading, missing: dash.pc.parsed.missing, reasons: dash.pc.parsed.reasons }
      : { at: dash.pc.at, failed: dash.pc.code };
    dash.trend = [...dash.trend, row].slice(-TREND_MAX);
    dash.busy = false; dash.refocus = focusKey; changed();
  }

  // 카드 한 장: 번호 · 제목 · 큰 값 · 상태 문장 · (다음에 할 일 · 다시 조회) · 값의 종류 표시 · 출처/시각
  const tile = (parent, { num, title, value, stateClass, stateText, kind, meta, next, retryKey, figures }) => {
    const card = el(parent, 'section', null, 'card');
    card.setAttribute('aria-label', `${num ? `핵심 ${num}. ` : ''}${title}`);
    el(card, 'h4', `${num ? `${num} ` : ''}${title}`);
    el(card, 'p', value, 'item-title');
    if (figures) figuresBlock(card, figures, `${figures.map((f) => `${f.label} ${f.value == null ? '확인 불가' : `${f.value}%`}`).join(', ')} (${kind})`);
    // 실패는 role="alert"로 바로 알리고, 상태 기호(✓ ✕ ?)를 글자 앞에 붙여 색만으로 구분하지 않습니다.
    const stateBox = el(card, 'p', null, `state ${stateClass}`);
    if (stateClass === 'state-error') stateBox.setAttribute('role', 'alert');
    el(stateBox, 'span', `${STATE_MARK[stateClass] ?? ''}${stateText}`);
    if (next) el(card, 'p', `다음에 할 일: ${next}`);
    if (retryKey && !dash.busy) {
      const retry = el(card, 'button', '다시 조회', 'btn');
      retry.type = 'button'; retry.dataset.dash = retryKey;
      retry.setAttribute('aria-label', `${title} 다시 조회`);
      retry.addEventListener('click', () => refresh(retryKey));
    }
    el(el(card, 'p', null, 'muted'), 'span', `${kind} · ${meta}`);
    return card;
  };

  function dashboard(ctx) {
    const root = document.createElement('section');
    root.setAttribute('aria-label', '관제 대시보드 요약');
    el(root, 'h3', '내 PC 점검 현황');
    el(root, 'p', '[실측]은 이 PC에서 방금 잰 값, [예시]는 설명용 고정 값, [확인 불가]는 읽지 못했거나 연결이 없다는 뜻입니다. 이 요약은 보안 판정이 아닙니다.', 'muted');
    const bar = el(root, 'div', null, 'row');
    // 조회 중에도 버튼을 disabled 로 만들지 않습니다(키보드 초점을 잃지 않게). 대신 aria-disabled 로 알리고 눌러도 무시합니다.
    const refresh_ = el(bar, 'button', dash.busy ? '조회 중…' : dash.pc ? '다시 조회' : '내 PC 실측 확인', 'btn');
    refresh_.type = 'button'; refresh_.dataset.dash = 'refresh';
    icon(refresh_, 'refresh');
    if (dash.busy) refresh_.setAttribute('aria-disabled', 'true');
    refresh_.addEventListener('click', () => refresh('refresh'));
    const ex = el(bar, 'button', dash.showExample ? '예시 숨기기' : '예시 보기', 'btn');
    ex.type = 'button'; ex.dataset.dash = 'example'; ex.setAttribute('aria-pressed', String(dash.showExample));
    icon(ex, 'eye');
    ex.addEventListener('click', () => { dash.showExample = !dash.showExample; dash.refocus = 'example'; changed(); });
    const live = el(root, 'p', null, dash.busy ? 'state state-loading' : 'muted'); live.setAttribute('role', 'status');
    el(root, 'p', '핵심 기능 3가지: ① 내 PC 점검 ② 서비스 연결 ③ 이상 징후 근거. 패키지 취약점은 아래 제공 카드가 조회합니다.', 'muted');

    const cards = el(root, 'div', null, 'dash-cards');
    cards.setAttribute('aria-busy', String(dash.busy));
    const pc = dash.pc;
    const parsed = pc?.status === 'ok' ? pc.parsed : null;
    // 1) 내 PC
    if (dash.busy) tile(cards, { num: '①', title: '내 PC 점검', value: '조회 중…', stateClass: 'state-loading', stateText: '잠시만 기다려 주세요(최대 약 10초). 이전 값을 새 값처럼 보이지 않습니다', kind: '[확인 불가]', meta: '조회가 끝나기 전' });
    else if (!pc) tile(cards, { num: '①', title: '내 PC 점검', value: '아직 조회 전', stateClass: 'state-empty', stateText: '확인 불가 · 「내 PC 실측 확인」을 눌러 주세요', kind: '[확인 불가]', meta: '조회한 값 없음' });
    else if (!parsed) tile(cards, { num: '①', title: '내 PC 점검', value: '조회 실패', stateClass: 'state-error', stateText: `실패한 항목: 내 PC 조회 전체 · 오류 코드 ${pc.code} · 정상으로 바꾸지 않았습니다`, next: nextStep(pc.code), retryKey: 'retry-pc', kind: '[확인 불가]', meta: `조회 시도 ${kst(pc.at)}` });
    else tile(cards, { num: '①', title: '내 PC 점검', value: `실측 ${parsed.ok.length}/6개`, figures: [{ label: 'CPU 사용률', value: parsed.reading.cpu ?? null, limit: 90 }, { label: '메모리 사용률', value: parsed.reading.mem ?? null, limit: 85 }, { label: '디스크 남은 공간', value: parsed.reading.diskFree ?? null, limit: 10, low: true }], stateClass: parsed.missing.length ? 'state-empty' : 'state-ok', stateText: parsed.missing.length ? `실패한 항목 ${parsed.missing.length}개: ${parsed.missing.map((n) => `${n}(${parsed.reasons[n]})`).join(' · ')}` : '조회 성공', next: parsed.missing.length ? nextForMissing(parsed) : null, retryKey: parsed.missing.length ? 'retry-pc' : null, kind: '[실측]', meta: `이 PC · ${kst(parsed.reading.at)}` });
    // 2) 서비스 연결
    if (dash.showExample) tile(cards, { num: '②', title: '서비스 연결', value: 'GitHub: 부분 결과', stateClass: 'state-empty', stateText: '개인 계정 항목만 읽음 · 조직 정책은 권한 부족', kind: '[예시]', meta: '실제 조회가 아닌 설명용 값' });
    else tile(cards, { num: '②', title: '서비스 연결', value: '연결 전', stateClass: 'state-empty', stateText: '확인 불가 · 이 앱은 서비스 키를 받거나 저장하지 않습니다', kind: '[확인 불가]', meta: '연결한 서비스 없음' });
    // 3) 이상 징후 근거
    if (parsed) tile(cards, { num: '③', title: '이상 징후 근거', value: `관찰 ${parsed.observations.length}건`, stateClass: parsed.observations.length ? 'state-empty' : 'state-ok', stateText: parsed.observations.length ? '판정이 아니라 관찰입니다. 아래 기록을 보세요' : '기준을 넘은 관찰 없음 · 이상 없음이라는 뜻은 아닙니다', kind: '[실측]', meta: `내 PC · ${kst(parsed.reading.at)}` });
    else tile(cards, { num: '③', title: '이상 징후 근거', value: '관찰 없음', stateClass: 'state-empty', stateText: '확인 불가 · PC 값을 읽은 뒤에 나옵니다', kind: '[확인 불가]', meta: '조회한 값 없음' });
    // 보조) 패키지 취약점: 제공 카드가 이미 조회하므로 여기서는 조회하지 않고 위치만 안내합니다.
    tile(cards, { title: '패키지 취약점 (보조)', value: '제공 카드에서 확인', stateClass: 'state-empty', stateText: '확인 불가 · 이 요약은 취약점을 조회하지 않습니다. 아래 제공 「패키지 취약점」 카드를 쓰세요', kind: '[확인 불가]', meta: '이 요약에서는 조회하지 않음 · 0건이라는 뜻이 아닙니다' });

    // PC 조회 상세: 네트워크 · 방화벽 · Windows 기록. 모두 읽기 전용 조회 결과이며 설정을 바꾸지 않습니다.
    el(root, 'h4', 'PC 조회 상세 (네트워크 · 방화벽 · Windows 기록)');
    el(root, 'p', '이 칸은 이 PC에서 읽기만 한 값입니다. 방화벽과 보안 설정을 바꾸지 않고, 관리자 권한이 필요한 항목은 권한을 올리지 않고 「확인 불가」로 둡니다. Windows 기록의 경고·오류 건수는 침해나 공격을 탐지한 결과가 아닙니다. 평소에도 생기는 기록입니다.', 'muted');
    const detailList = el(root, 'ul', null, 'plain-list');
    const detailRow = (name, text, kind) => {
      const li = el(detailList, 'li');
      el(li, 'span', name, 'item-title');
      el(li, 'span', `${kind} ${text}`);
    };
    const stamp = parsed ? `${kst(parsed.reading.at)} 측정` : null;
    const d = parsed?.detail ?? {};
    const notRead = (key) => (!pc ? '아직 조회 전입니다' : parsed ? (parsed.reasons[key] ?? '읽지 못함') : `조회 실패(${pc.code})`);
    if (d.network) detailRow('네트워크', `네트워크 어댑터 ${d.network.adapters}개 · IPv4 주소 ${d.network.ipv4 ?? '확인 불가'}${d.network.ipv4 == null ? '' : '개'} · ${stamp} (주소와 어댑터 이름은 제공 조회가 주지 않습니다)`, '[실측]');
    else detailRow('네트워크', `${notRead('네트워크')} (정상으로 보지 않았습니다)`, '[확인 불가]');
    if (d.firewall) detailRow('방화벽', `${d.firewall.map((p) => `${p.name} ${p.enabled === true ? '켜짐' : p.enabled === false ? '꺼짐' : '확인 불가'}`).join(' · ')} · ${stamp} (읽기만 함 · 설정을 바꾸지 않음)`, '[실측]');
    else detailRow('방화벽', `${notRead('방화벽')} (정상으로 보지 않았습니다)`, '[확인 불가]');
    if (d.events) detailRow('Windows 기록(System·Application)', `최근 24시간 경고 ${d.events.warning}건 · 오류 ${d.events.error}건${d.events.truncated ? ` · 일부 집계(최대 ${d.events.limit ?? 5000}건까지 확인)` : ''} · 기록 시작 ${kst(d.events.since)} · ${stamp} · 침해나 공격 탐지 결과가 아닙니다`, '[실측]');
    else detailRow('Windows 기록(System·Application)', `${notRead('Windows 기록')} (정상으로 보지 않았습니다)`, '[확인 불가]');
    if (dash.showExample) {
      detailRow('방화벽', 'Domain 켜짐 · Private 켜짐 · Public 꺼짐 — 설명용 값입니다. 이 PC에서 잰 값이 아닙니다.', '[예시]');
      detailRow('Windows 기록(System·Application)', '경고 12건 · 오류 3건 — 설명용 값입니다. 이 PC에서 잰 값이 아닙니다.', '[예시]');
    }

    // SDP 연결: PC 조회와 별개입니다. PC 값을 읽는 데 성공했다는 것과 섞지 않습니다.
    el(root, 'h4', 'SDP 연결 (PC 조회와 별개)');
    const sdpMode = ctx?.mode;
    const engine = ctx?.diagnostics?.status === 'ok' ? ctx.diagnostics.data?.engine : null;
    const sdpBox = el(root, 'p', null, `state ${sdpMode === 'connected' ? 'state-empty' : 'state-error'}`);
    if (sdpMode === 'disconnected') el(sdpBox, 'span', `SDP 미연결 · 서버 연결이 설정되지 않았습니다${engine?.code ? `(${engine.code})` : ''}. 위의 PC 조회 결과는 SDP와 무관합니다.`);
    else if (sdpMode === 'demo') el(sdpBox, 'span', 'SDP 실제 연결 아님 · 예제 자료로 실행 중입니다.');
    else if (sdpMode === 'connected') el(sdpBox, 'span', 'SDP 연결 설정됨 · 이 요약은 SDP 값을 읽지 않으며, 연결됐다는 것이 보안 상태가 좋다는 뜻은 아닙니다.');
    else el(sdpBox, 'span', 'SDP 연결 상태 확인 불가');
    el(root, 'p', `[확인 불가·연결 없음] 본인·기기·세션·보안 기록은 SDP가 연결돼야 읽습니다. 지금은 읽지 않았습니다.`, 'muted');

    // 추이
    el(root, 'h4',`내 PC 추이 (최근 ${TREND_MAX}회, 이 화면을 연 동안만)`);
    if (!dash.trend.length) el(root, 'p', '아직 쌓인 값이 없습니다. 위 버튼을 누를 때마다 한 줄씩 쌓입니다. 새로고침하면 사라집니다.', 'muted');
    else {
      // 선 그래프: 성공한 조회가 3회 이상일 때만 그립니다. 그 전에는 왜 안 보이는지 알려 줍니다.
      const measuredCount = dash.trend.filter((r) => !r.failed).length;
      if (measuredCount >= 3) {
        const figure = el(root, 'div', null, 'card');
        trendSvg(figure, dash.trend);
        el(figure, 'p', `[실측] ${SERIES.map((s) => `${s.name}(${s.legend})`).join(' · ')} · 선이 끊긴 곳은 그 조회를 읽지 못했다는 뜻이며 정상으로 잇지 않았습니다. 세로축은 0~100%입니다.`, 'muted');
      } else {
        el(root, 'p', `그래프에는 성공한 조회가 3회 이상 필요합니다(지금 ${measuredCount}회). 「다시 조회」를 눌러 값을 더 쌓아 주세요. 값이 적을 때는 아래 글자 목록으로 보세요.`, 'muted');
      }
      el(root, 'p', '값 옆의 시각은 이 PC가 값을 잰 시각(한국 시간)입니다. 「직전 대비」는 바로 앞에서 잰 값과의 차이이며, 원인을 말하지 않습니다.', 'muted');
      const list = el(root, 'ul', null, 'plain-list');
      const rows = dash.trend;
      [...rows].map((r, i) => ({ r, prev: previousMeasured(rows, i) })).reverse().forEach(({ r, prev }) => {
        const li = el(list, 'li');
        if (r.failed) {
          el(li, 'span', `${kst(r.at)} (조회 시도 시각)`, 'muted');
          el(li, 'span', `[확인 불가] 조회에 실패했습니다(${r.failed}). 이전 값을 이 시각의 값으로 보여 주지 않습니다. 다음에 할 일: ${nextStep(r.failed)}`);
          return;
        }
        el(li, 'span', `${kst(r.at)} 측정`, 'muted');
        const box = el(li, 'div');
        compareLines(r, prev).forEach((text) => el(box, 'div', text));
      });
    }
    if (dash.showExample) {
      const li = el(el(root, 'ul', null, 'plain-list'), 'li');
      el(li, 'span', '[예시] 측정 시각 없음', 'muted');
      const box = el(li, 'div');
      el(box, 'div', '[예시] CPU 사용률 31% → 12%: 직전 대비 −19.0%p (예시) — 설명용 값입니다. 이 PC에서 잰 값이 아닙니다.');
      el(box, 'div', '[예시] 디스크 남은 공간: [확인 불가] 일반 권한으로는 읽을 수 없음 — 읽지 못한 값은 이렇게 이유와 함께 보입니다.');
    }
    // 기록
    el(root, 'h4', '관찰 기록');
    if (parsed) {
      if (!parsed.observations.length) el(root, 'p', `[실측] ${kst(parsed.reading.at)} · 정한 기준을 넘은 항목이 없었습니다. 이것은 이상이 없다는 보증이 아닙니다.`, 'muted');
      const list = el(root, 'ul', null, 'plain-list');
      parsed.observations.forEach((o) => {
        const li = el(list, 'li');
        el(li, 'span', `[실측] ${o.what}`, 'item-title');
        el(li, 'span', `말할 수 없는 것: ${o.limit}`, 'muted');
      });
      if (parsed.missing.length) el(root, 'p', `읽지 못한 항목: ${parsed.missing.join(', ')} (정상으로 바꾸지 않았습니다)`, 'muted');
    } else el(root, 'p', '기록할 관찰이 없습니다. 내 PC를 읽기 전에는 어떤 판단도 하지 않습니다.', 'muted');
    if (dash.showExample) {
      const li = el(el(root, 'ul', null, 'plain-list'), 'li');
      el(li, 'span', '[예시] GitHub 2단계 인증 켜짐', 'item-title');
      el(li, 'span', '설명용 값입니다. 실제 계정을 조회한 결과가 아닙니다.', 'muted');
    }
    live.textContent = dash.busy ? '내 PC 값을 확인하는 중입니다.' : pc ? (parsed ? '확인을 마쳤습니다.' : '확인에 실패했습니다.') : '';
    bento(root, { parsed, pc, busy: dash.busy, trend: dash.trend, ctx, showExample: dash.showExample, openProof: dash.proofOpen, onProof: (open) => { dash.proofOpen = open; }, onRetry: () => refresh('retry-pc') });
    // 다시 그린 뒤 방금 누른 버튼으로 초점을 돌려줍니다(키보드 사용자가 위치를 잃지 않게).
    if (dash.refocus) {
      // 조회 중에는 맨 위 버튼으로, 끝난 뒤에는 방금 누른 버튼으로(없으면 맨 위 버튼으로) 초점을 돌려줍니다.
      const find = (key) => root.querySelector(`[data-dash="${key}"]`);
      const target = (dash.busy ? null : find(dash.refocus)) ?? find('refresh');
      if (!dash.busy) dash.refocus = null;
      setTimeout(() => { if (target?.isConnected) target.focus(); }, 0);
    }
    return root;
  }

  return {
    renderStatus(ctx) {
      const root = document.createElement('section');
      root.appendChild(dashboard(ctx));
      const legacy = this.renderLegacyStatus(ctx);
      // 기존 16단계 칸은 그대로 두고 접어 둡니다. 다시 그려도 펼침 상태를 기억합니다.
      const more = el(root, 'details', null, 'dash-more');
      more.open = dash.moreOpen === true;
      more.addEventListener('toggle', () => { dash.moreOpen = more.open; });
      el(more, 'summary', '기기 · 세션 · 알림 · 도움정보 (서버 연결이 필요한 항목)');
      more.appendChild(legacy);
      return root;
    },
    renderIdentity({ me, devices, sessions }) {
      const root = document.createElement('section');
      const deviceStatus = { compliant: '보안 기준 충족', noncompliant: '보안 기준 미충족', unknown: '확인 불가' };
      const sessionStatus = { active: '활성', expired: '만료', revoked: '철회됨', unknown: '확인 불가' };
      const add = (parent, tag, text) => {
        const element = document.createElement(tag);
        element.textContent = text;
        parent.appendChild(element);
        return element;
      };
      const value = (input) => input == null || input === '' ? '확인 불가' : String(input);
      const showDevice = (parent, device) => {
        add(parent, 'p', `기기: ${value(device?.label)} · ID: ${value(device?.id)} · 상태: ${deviceStatus[device?.status] ?? '확인 불가'}`);
      };
      const showSession = (parent, session) => {
        add(parent, 'p', `세션 ID: ${value(session?.id)} · 상태: ${sessionStatus[session?.status] ?? '확인 불가'}`);
      };
      const show = (title, input, renderData) => {
        const section = document.createElement('section');
        root.appendChild(section);
        add(section, 'h3', title);
        const modeText = { demo: '예제 자료', disconnected: '연결 없음', unknown: '확인 불가' }[input?.mode];
        if (modeText) add(section, 'p', modeText);
        if (input?.status === 'loading') {
          add(section, 'p', '불러오는 중');
        } else if (input?.status === 'error') {
          add(section, 'p', `연결 실패: ${value(input.error?.message)}`);
        } else if (input?.status === 'ok') {
          renderData(section, input.data);
        } else {
          add(section, 'p', '확인 불가');
        }
      };
      show('현재 사용자·기기·세션', me, (section, data) => {
        add(section, 'p', `사용자: ${value(data?.user?.label)} · ID: ${value(data?.user?.id)}`);
        showDevice(section, data?.device);
        showSession(section, data?.session);
      });
      show('등록 기기', devices, (section, data) => {
        if (!Array.isArray(data)) add(section, 'p', '기기 목록 확인 불가');
        else if (data.length === 0) add(section, 'p', '등록된 기기 없음');
        else data.forEach((device) => showDevice(section, device));
      });
      show('로그인 세션', sessions, (section, data) => {
        if (!Array.isArray(data)) add(section, 'p', '세션 목록 확인 불가');
        else if (data.length === 0) add(section, 'p', '로그인 세션 없음');
        else data.forEach((session) => showSession(section, session));
      });
      return root;
    },
    renderDecision({ status, mode, data, error, appId }) {
      const root = document.createElement('section');
      const add = (text) => {
        const element = document.createElement('p');
        element.textContent = text;
        root.appendChild(element);
      };
      const value = (input) => input == null || input === '' ? '확인 불가' : String(input);
      if (mode === 'demo') add('예제 자료');
      else if (mode === 'disconnected') add('연결 없음');
      else if (mode === 'unknown') add('확인 불가');
      add(`업무 앱 ID: ${value(status === 'ok' ? data?.appId ?? appId : appId)}`);
      if (status === 'idle') {
        add('앱을 골라 접속을 요청하세요');
      } else if (status === 'loading') {
        add('판정 확인 중');
      } else if (status === 'error') {
        add(`요청 실패: ${value(error?.message)}`);
        add('접근 요청에 실패했습니다. 접근 거부 판정이 아니며, 접근 허용 여부를 확인할 수 없습니다.');
      } else if (status === 'ok') {
        const labels = {
          allow: '접근 허용(allow)',
          deny: '접근 거부(deny)',
          challenge: '추가 인증 또는 확인 필요(challenge)',
          unknown: '판정 확인 불가(unknown)',
        };
        const decision = Object.hasOwn(labels, data?.decision) ? data.decision : 'unknown';
        add(labels[decision]);
        add(`판정 이유: ${value(data?.reason)}`);
        add(`판정 시각: ${value(data?.checkedAt)}`);
        if (decision === 'allow') add('정책상 접근 허용이며, 실제 앱 접속 성공을 보장하지 않습니다.');
        else if (decision === 'challenge') add('이 앱이 추가 인증 또는 확인 절차를 대신 수행하지 않습니다.');
        else if (decision === 'unknown') add('접근 허용 여부를 확인할 수 없습니다.');
      } else {
        add('요청 상태 확인 불가. 접근 허용 여부를 확인할 수 없습니다.');
      }
      return root;
    },
    renderEvents({ status, mode, data, error }) {
      const root = document.createElement('section');
      const add = (parent, tag, text) => {
        const element = document.createElement(tag);
        if (text !== undefined) element.textContent = text;
        parent.appendChild(element);
        return element;
      };
      const value = (input) => input == null || input === '' ? '확인 불가' : String(input);
      const labels = {
        kind: { access: '접속 기록', xdr: 'XDR 경보' },
        access: { allowed: '허용됨', denied: '거부됨', unknown: '확인 불가' },
        session: { active: '활성', expired: '만료', revoked: '철회됨', unknown: '확인 불가' },
        device: { compliant: '보안 기준 충족', noncompliant: '보안 기준 미충족', unknown: '확인 불가' },
      };
      const describe = (type, code) => `${Object.hasOwn(labels[type], code) ? labels[type][code] : '확인 불가'}(${value(code)})`;
      if (mode === 'demo') add(root, 'p', '예제 자료');
      else if (mode === 'disconnected') add(root, 'p', '연결 없음');
      else if (mode === 'unknown') add(root, 'p', '확인 불가');
      add(root, 'p', '조회 범위: 본인의 최근 보안 기록 최대 40건. 전체 직원 이력이나 실시간 전체 위협 탐지가 아닙니다.');
      if (status === 'loading') {
        add(root, 'p', '기록을 불러오는 중');
        return root;
      }
      if (status === 'error') {
        if (error?.code === 'CONTRACT_MISMATCH') add(root, 'p', '기록의 형식을 확인할 수 없습니다.');
        add(root, 'p', `기록을 불러오지 못했습니다: ${value(error?.message)}`);
        return root;
      }
      if (status !== 'ok' || !Array.isArray(data)) {
        add(root, 'p', '기록 조회 상태 확인 불가');
        return root;
      }
      const events = [...data].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
      const filters = {};
      const createFilter = (name, key, getValue) => {
        const label = add(root, 'label', name);
        const select = add(label, 'select');
        const all = add(select, 'option', '전체');
        all.value = 'all';
        for (const optionValue of new Set(events.map(getValue).filter((v) => v != null && v !== ''))) {
          const option = add(select, 'option', key === 'kind' ? describe('kind', optionValue) : key === 'access' ? describe('access', optionValue) : String(optionValue));
          option.value = optionValue;
        }
        select.value = 'all';
        filters[key] = select;
        select.addEventListener('change', () => { detail.replaceChildren(); renderList(); });
      };
      createFilter('기록 종류', 'kind', (event) => event.kind);
      createFilter('업무 앱', 'appId', (event) => event.appId);
      createFilter('접속 상태', 'access', (event) => event.state?.access);
      const count = add(root, 'p');
      count.setAttribute('aria-live', 'polite');
      const list = add(root, 'ul');
      const detail = add(root, 'section');
      detail.setAttribute('aria-live', 'polite');
      const renderDetail = (event) => {
        detail.replaceChildren();
        detail.setAttribute('data-student-event-detail', event.id);
        add(detail, 'h3', `${event.id} 상세`);
        add(detail, 'p', `사건 ID: ${value(event.id)} · 업무 앱: ${value(event.appId)}`);
        for (const [title, entries] of [['근거', event.evidence], ['규칙', event.rules]]) {
          add(detail, 'h4', title);
          if (!Array.isArray(entries)) add(detail, 'p', '확인 불가');
          else if (entries.length === 0) add(detail, 'p', `${title} 없음`);
          else {
            const items = add(detail, 'ul');
            for (const entry of entries) add(items, 'li', `${value(entry.id)}: ${value(entry.text)}`);
          }
        }
        add(detail, 'h4', '상태');
        add(detail, 'p', `접속 상태: ${describe('access', event.state?.access)}`);
        add(detail, 'p', `세션 상태: ${describe('session', event.state?.session)}`);
        add(detail, 'p', `기기 상태: ${describe('device', event.state?.device)}`);
        if (Array.isArray(event.supportedActions) && event.supportedActions.length) {
          add(detail, 'p', '조치 실행 연결은 준비 중입니다. 아직 지원하지 않는 조치입니다.');
          for (const action of event.supportedActions) {
            const button = add(detail, 'button', `${action} 미지원`);
            button.type = 'button';
            button.disabled = true;
          }
        }
      };
      const renderList = () => {
        list.replaceChildren();
        detail.removeAttribute('data-student-event-detail');
        const visible = events.filter((event) =>
          (filters.kind.value === 'all' || event.kind === filters.kind.value) &&
          (filters.appId.value === 'all' || event.appId === filters.appId.value) &&
          (filters.access.value === 'all' || event.state?.access === filters.access.value));
        count.textContent = `표시 ${visible.length}건 / 조회 ${events.length}건`;
        if (visible.length === 0) add(list, 'li', '표시할 기록이 없습니다');
        for (const event of visible) {
          const row = add(list, 'li');
          row.setAttribute('data-student-event-id', event.id);
          add(row, 'p', `사건 ID: ${value(event.id)} · 시각: ${value(event.at)} · 종류: ${describe('kind', event.kind)} · 업무 앱: ${value(event.appId)} · 요약: ${value(event.summary)}`);
          const button = add(row, 'button', `${event.id} 상세`);
          button.type = 'button';
          button.addEventListener('click', () => renderDetail(event));
        }
      };
      renderList();
      return root;
    },
    // 16단계 기존 구현(기기·세션·알림·도움정보). 내용은 바꾸지 않고, 새 renderStatus 가 요약 아래에 붙여 보여 줍니다.
    renderLegacyStatus({ devices, sessions, notifications, diagnostics, mode }) {
      const root = document.createElement('section');
      const add = (parent, tag, text) => { const el = document.createElement(tag); el.textContent = text; parent.appendChild(el); return el; };
      const value = (v) => v == null || v === '' ? '확인 불가' : String(v);
      if (mode === 'demo') add(root, 'p', '예제 자료');
      else if (mode === 'disconnected') add(root, 'p', '연결 없음');
      else if (mode === 'unknown') add(root, 'p', '확인 불가');
      const showList = (title, resource, empty, render) => {
        add(root, 'h3', title);
        if (resource?.status === 'loading') add(root, 'p', '불러오는 중');
        else if (resource?.status === 'error') {
          add(root, 'p', `${title}을 불러오지 못했습니다: ${value(resource.error?.message)} (${value(resource.error?.code)})`);
          add(root, 'p', '연결 상태를 확인하고 다시 시도하려면 위쪽 다시 불러오기 버튼을 직접 누르세요.');
        } else if (resource?.status === 'ok' && Array.isArray(resource.data)) {
          if (!resource.data.length) add(root, 'p', empty);
          else resource.data.forEach(render);
        } else add(root, 'p', `${title} 상태 확인 불가`);
      };
      showList('등록 기기', devices, '등록된 기기가 없음', (d) => add(root, 'p', `기기: ${value(d.label)} · 상태: ${value(d.status)}`));
      add(root, 'p', '세션은 현재 검증된 연결 하나만 표시합니다.');
      showList('현재 세션', sessions, '현재 연결 없음', (s) => add(root, 'p', `세션 ID: ${value(s.id)} · 상태: ${value(s.status)}`));
      add(root, 'h3', '알림');
      if (Array.isArray(notifications) && notifications.length) notifications.forEach((n) => add(root, 'p', `자료: ${value(n.resource)} · 코드: ${value(n.code)} · ${value(n.message)}`));
      else if (Array.isArray(notifications)) add(root, 'p', '주의할 알림이 없습니다');
      else add(root, 'p', '알림 확인 불가');
      add(root, 'h3', '도움정보');
      let help = '';
      if (diagnostics?.status === 'loading') add(root, 'p', '진단 정보를 불러오는 중');
      else if (diagnostics?.status === 'error') {
        add(root, 'p', `진단 정보를 불러오지 못했습니다: ${value(diagnostics.error?.message)} (${value(diagnostics.error?.code)})`);
        add(root, 'p', '다시 시도하려면 위쪽 다시 불러오기 버튼을 직접 누르세요.');
      } else if (diagnostics?.status === 'ok' && diagnostics.data) {
        const d = diagnostics.data;
        help = `requestId: ${value(d.requestId)}\ncomponent: ${value(d.component)}\nversion: ${value(d.version)}\ncheckedAt: ${value(d.checkedAt)}\nengine.mode: ${value(d.engine?.mode)}\nengine.code: ${value(d.engine?.code)}`;
        add(root, 'p', help);
      } else add(root, 'p', '진단 정보 확인 불가');
      add(root, 'p', '도움 요청에 사용할 정보입니다. 확인 후 복사하세요.');
      const button = add(root, 'button', '도움정보 복사');
      button.type = 'button';
      button.disabled = !help;
      const result = add(root, 'p', '');
      button.addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(help); result.textContent = '도움정보를 복사했습니다.'; }
        catch { result.textContent = '복사하지 못했습니다. 도움정보를 직접 선택해 복사하세요.'; }
      });
      return root;
    },
    renderVulnerabilities({ status, mode, data, error }) {
      const root = document.createElement('section');
      const add = (parent, tag, text) => {
        const element = document.createElement(tag);
        element.textContent = text;
        parent.appendChild(element);
        return element;
      };
      const show = (parent, label, value) => {
        if (value != null && value !== '') add(parent, 'p', `${label}: ${String(value)}`);
      };
      if (mode === 'demo') add(root, 'p', '예제 자료');
      else if (mode === 'disconnected') add(root, 'p', '연결 없음');
      else if (mode === 'unknown') add(root, 'p', '연결 상태 확인 불가');
      if (status === 'idle') {
        add(root, 'p', '조회 전(idle)');
        return root;
      }
      if (status === 'loading') {
        add(root, 'p', '조회 중(loading)');
        return root;
      }
      if (status === 'error') {
        add(root, 'p', `조회 실패(error): ${error?.message ?? '오류 내용을 확인할 수 없습니다.'}`);
        return root;
      }
      if (status !== 'ok' || !data) {
        add(root, 'p', '조회 상태 확인 불가');
        return root;
      }
      const overall = {
        complete: '모두 조회(complete)',
        partial: '일부 조회 실패(partial)',
        not_checked: '아직 조회 안 함(not_checked) · 승인된 공개 조회 대상 없음',
        not_configured: '조회 준비 미완료(not_configured) · 조회 대상 프로젝트 설정 필요',
        unverifiable: 'lock 파일 확인 불가(unverifiable)',
      };
      add(root, 'p', Object.hasOwn(overall, data.status) ? overall[data.status] : `전체 조회 상태 확인 불가(${data.status ?? '없음'})`);
      show(root, 'lockfileVersion', data.lockfileVersion);
      show(root, 'lockfileHash', data.lockfileHash);
      show(root, 'checkedAt', data.checkedAt);
      add(root, 'p', '조회가 준비되면 package-lock.json과 설치된 패키지 정보를 대조합니다. 알려진 항목이 없어도 패키지나 앱 전체의 안전이 보장되지는 않습니다.');
      if (!Array.isArray(data.packages)) {
        add(root, 'p', '패키지 목록 확인 불가');
        return root;
      }
      if (!data.packages.length) add(root, 'p', '표시할 패키지 조회 결과가 없습니다.');
      const labels = {
        known_vulnerabilities: '알려진 항목 있음(known_vulnerabilities)',
        none_found: '조회 범위에서 알려진 항목 없음(none_found)',
        unverifiable: '조회 확인 불가(unverifiable)',
      };
      for (const pkg of data.packages) {
        const row = document.createElement('section');
        root.appendChild(row);
        if (pkg?.name != null) row.setAttribute('data-student-package-name', String(pkg.name));
        if (pkg?.version != null) row.setAttribute('data-student-package-version', String(pkg.version));
        show(row, '패키지 name', pkg?.name);
        show(row, '정확한 설치 version', pkg?.version);
        add(row, 'p', Object.hasOwn(labels, pkg?.status) ? labels[pkg.status] : `패키지 조회 상태 확인 불가(${pkg?.status ?? '없음'})`);
        show(row, 'source', pkg?.source);
        show(row, 'checkedAt', pkg?.checkedAt);
        if (pkg?.status === 'unverifiable' && Array.isArray(pkg.vulnerabilities) && pkg.vulnerabilities.length) {
          add(row, 'p', '일부 확인·전체 조회 확인 불가');
        }
        if (Array.isArray(pkg?.vulnerabilities)) {
          for (const vulnerability of pkg.vulnerabilities) {
            const finding = document.createElement('section');
            row.appendChild(finding);
            show(finding, '취약점 ID', vulnerability?.id);
            show(finding, 'modified', vulnerability?.modified);
          }
        }
      }
      return root;
    },
    renderAiConnection({ status, mode, data, error, checkedAt }) {
      const root = document.createElement('section');
      const add = (text) => { const p = document.createElement('p'); p.textContent = text; root.appendChild(p); };
      const value = (v) => v == null || v === '' ? '확인 불가' : String(v);
      if (mode === 'demo') add('예제 응답');
      if (status === 'idle') add('AI 연결 점검 전');
      else if (status === 'loading') add('AI 연결 점검 중');
      else if (status === 'ok') {
        if (data?.audienceAuthorization === 'test') add('시험 연결 점검(test)');
        else if (data?.audienceAuthorization === 'verified') add('앱 권한 확인 후 점검(verified)');
        else add('앱 권한 확인 상태 확인 불가');
        add(`응답 모델 수: ${value(data?.modelCount)} · 점검 시각: ${value(checkedAt)}`);
        add('연결만 점검했습니다. 사건 설명은 아직 실행하지 않았습니다.');
      } else if (status === 'error') {
        const code = error?.code;
        add(`AI 연결 점검 실패: ${value(code)} · ${value(error?.message)}`);
        const guidance = {
          ON_AI_PROVISIONING_PENDING: '권한 준비 중입니다. 담당자에게 계정 연결과 앱 권한을 확인하세요.',
          ON_AI_AUTHORIZATION_CHANGED: '권한이 변경됐습니다. 담당자에게 확인하세요.',
          WB_CLCO_AUTH_REQUIRED: '인증 실패: 계정 연결을 다시 확인하고 담당자에게 문의하세요.',
          WB_CLCO_ACCESS_BLOCKED: '접근 제한: 계정 연결과 이용 권한을 담당자에게 확인하세요.',
          WB_CLCO_COHORT_BUDGET_EXHAUSTED: '반 사용량 소진: 담당자에게 확인하세요.',
          WB_CLCO_LIMIT_REACHED: '이용 한도 도달: 담당자에게 확인하세요.',
          WB_CLCO_SESSION_CLOSED: '현재 이용 시간이 아닙니다. 이용 시간을 확인하세요.',
          WB_CLCO_RATE_LIMITED: '요청이 제한됐습니다. 잠시 뒤 직접 다시 점검하세요.',
          WB_CLCO_TIMEOUT: '시간 초과: 잠시 뒤 직접 다시 점검하세요.', REQUEST_TIMEOUT: '시간 초과: 잠시 뒤 직접 다시 점검하세요.', ENGINE_TIMEOUT: '시간 초과: 잠시 뒤 직접 다시 점검하세요.', TIMEOUT: '시간 초과: 잠시 뒤 직접 다시 점검하세요.',
          WB_CLCO_CANCELLED: '점검이 취소됐습니다. 이전 결과는 현재 결과가 아닙니다.', CANCELLED: '점검이 취소됐습니다. 이전 결과는 현재 결과가 아닙니다.', REQUEST_CANCELLED: '점검이 취소됐습니다. 이전 결과는 현재 결과가 아닙니다.',
          ON_AI_MODEL_LIST_EMPTY: '사용할 수 있는 모델이 없습니다. 담당자에게 모델 허용 설정을 확인하세요.', MODEL_NOT_CONFIGURED: '모델 설정을 담당자에게 확인하세요.',
          AI_REQUEST_UNVERIFIED: '연결 또는 권한을 확인할 수 없습니다. 계정 연결과 앱 권한을 담당자에게 확인하세요.',
        };
        add(guidance[code] ?? '연결 상태와 앱 권한을 담당자에게 확인하세요.');
        add('다시 점검하려면 사용자가 현재 API 연결 점검 버튼을 직접 누르세요.');
      } else add('AI 연결 점검 상태 확인 불가');
      return root;
    },
    renderExplanation({ event, explanation }) {
      const root = document.createElement('section');
      const add = (text) => { const p = document.createElement('p'); p.textContent = text; root.appendChild(p); };
      const value = (v) => v == null || v === '' ? '확인 불가' : String(v);
      if (explanation?.status === 'error') {
        add(`사건 설명 실패: ${value(explanation.error?.code)} · ${value(explanation.error?.message)}`);
        add('근거가 부족하거나 응답을 확인할 수 없는 경우 설명을 사용할 수 없습니다. 보안 기록은 그대로이며 과제 실패가 아닙니다.');
      } else if (!event) add('보안 기록에서 기록을 먼저 고르세요.');
      else if (explanation?.status === 'loading') add('사건 설명을 요청하는 중');
      else if (explanation?.status === 'ok') {
        const data = explanation.data;
        const evidence = Array.isArray(event.evidence) ? event.evidence : [];
        if (data?.executed !== false || data?.requiresHumanConfirmation !== true) {
          add('AI 설명을 사용할 수 없습니다. 실행 여부 또는 사람 확인 조건을 확인할 수 없습니다.');
        } else if (!event.id || !Array.isArray(data.evidenceIds) || data.evidenceIds.some((id) => !evidence.some((item) => item.id === id))) {
          add('AI 설명을 사용할 수 없습니다. 사건의 근거 ID가 일치하지 않습니다.');
          if (explanation.error?.code) add(`오류 코드: ${explanation.error.code}`);
        } else {
          root.setAttribute('data-student-explanation-event', event.id);
          add(`사건 ID: ${event.id}`);
          add('AI 설명(참고용)');
          add(value(data.summary));
          add('인용 근거');
          if (!data.evidenceIds.length) add('인용된 근거 없음');
          for (const id of data.evidenceIds) {
            const item = evidence.find((entry) => entry.id === id);
            add(`${id} — ${value(item.text)}`);
          }
          add('규칙');
          if (!Array.isArray(event.rules)) add('규칙 확인 불가');
          else if (!event.rules.length) add('규칙 없음');
          else for (const rule of event.rules) add(`${value(rule.id)} — ${value(rule.text)}`);
          add('확인 불가 상태');
          const unknown = [['access', '접속'], ['session', '세션'], ['device', '기기']].filter(([key]) => event.state?.[key] === 'unknown');
          if (!unknown.length) add('없음');
          else for (const [, label] of unknown) add(`${label}: 확인 불가(unknown)`);
          add('조치 제안');
          if (!Array.isArray(data.proposals)) add('제안 확인 불가');
          else if (!data.proposals.length) {
            if (Array.isArray(event.supportedActions) && !event.supportedActions.length) add('연동 시스템이 지원하는 조치가 없어 제안이 없습니다(정상).');
            else add('AI가 제안한 조치가 없습니다.');
          } else for (const proposal of data.proposals) add(`${value(proposal.action)}: ${value(proposal.reason)} · 사람 확인이 필요하며 실행되지 않았습니다.`);
        }
      } else add('사건 설명 요청 전');
      return root;
    },
    renderAction({ status, event, actionId, target, receipt, observation, message, confirmationExpiresAt, error }) {
      const root = document.createElement('section');
      const add = (text) => { const p = document.createElement('p'); p.textContent = text; root.appendChild(p); };
      const show = (label, value) => { if (value != null && value !== '') add(`${label}: ${String(value)}`); };
      const labels = {
        idle: '아직 미실행(idle)',
        loading: '조치 준비 또는 결과 조회 중(loading) · 실행 결과 미확인',
        prepared: '준비됨·미실행(prepared) · 사람 확인 필요',
        executing: '서버에 전달 중(executing) · 결과가 아직 확인되지 않았습니다.',
        pending: '서버 접수·처리 중(pending) · ACK는 접수 응답이며 실제 효과는 아직 확인되지 않았습니다.',
        denied: '거절(denied)',
        failed: '실패(failed)',
        unknown: '결과 불명(unknown) · 성공이나 효과 없음으로 판단하지 마세요. 제공 화면에서 결과만 재조회하세요.',
        expired: '확인 기한 지남(expired) · 제공 화면에서 다시 준비하세요.',
        error: '요청 처리 안 됨(error)',
      };
      if (status === 'succeeded' && observation?.effectApplied === true) {
        add('효과 확인(succeeded)');
        add(`관측 시각: ${observation.observedAt ?? '확인 불가'}`);
        add('effectApplied: true');
      } else if (status === 'succeeded') {
        add(labels.unknown);
        add('전달된 상태: succeeded · 연동 시스템의 효과 확인 근거가 없습니다.');
      } else {
        add(Object.hasOwn(labels, status) ? labels[status] : labels.unknown);
        if (!Object.hasOwn(labels, status)) show('전달된 상태', status);
      }
      show('사건 ID', event?.id);
      if (Array.isArray(event?.evidence)) for (const item of event.evidence) show('근거 ID', item?.id);
      show('조치 ID', actionId);
      show('실제 대상 ID', target?.id);
      show('실제 대상 generation', target?.generation);
      show('requestId', receipt?.requestId);
      show('receiptId', receipt?.receiptId);
      show('version', receipt?.version);
      show('확인 기한 confirmationExpiresAt', confirmationExpiresAt);
      show('안내', message);
      if (status === 'error') {
        show('오류 코드', error?.code);
        show('오류 안내', error?.message);
      }
      if (Array.isArray(event?.supportedActions) && event.supportedActions.length === 0) {
        add('연동 시스템이 지원하는 조치가 없어 조치 준비 버튼이 없는 것이 정상입니다.');
      }
      add('AI 제안은 실행 결과가 아닙니다. 지원 조치는 제공 화면의 「조치 준비」 → 「대상과 조치를 확인했으며 집행합니다」 → 서버 전달 순서로 진행합니다.');
      add('결과 확인은 「연동 시스템 결과만 재조회」를 사용하세요. 현재 제공 화면의 버튼 이름은 「원천 결과만 재조회」입니다.');
      add('「조치 화면 취소」는 이미 서버에 전달된 조치의 효과를 되돌리지 않습니다. 실제 집행을 시험 삼아 요청하지 마세요.');
      if (event?.id != null && event.id !== '') root.setAttribute('data-student-action-event', String(event.id));
      if (receipt?.requestId != null && receipt.requestId !== '') root.setAttribute('data-student-action-request', String(receipt.requestId));
      return root;
    },
  };
}
