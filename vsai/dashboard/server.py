from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from vsai.acip.purple_team import HITLReviewStore, build_purple_team_brief
from vsai.dashboard.results import read_result


ALLOWED_SCAN_HOSTS = {"localhost", "127.0.0.1"}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>VSAI / ACIP · 로컬 점검 결과</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:14px 24px; border-bottom:1px solid #334155; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }
  h1 { margin:0; font-size:18px; color:var(--accent); }
  .scan-bar { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  input, select { box-sizing:border-box; max-width:100%; background:#0b1220; color:#e2e8f0; border:1px solid #334155; padding:6px 10px; border-radius:6px; font-size:13px; }
  button { background:var(--accent); color:#0f172a; border:none; padding:6px 12px; border-radius:6px; font-weight:700; cursor:pointer; font-size:13px; }
  button.sec { background:#334155; color:#e2e8f0; }
  main { padding:20px 24px; max-width:1360px; margin:0 auto; }
  .result { margin-bottom:18px; border-left:4px solid var(--accent); }
  .result[data-level="warning"] { border-left-color:var(--warn); }
  .result h2 { font-size:17px; margin:0 0 6px; }
  .result p { font-size:14px; line-height:1.65; margin:0; }
  .result dl { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:12px 28px; padding-top:12px; margin:12px 0 0; border-top:1px solid #334155; }
  .result dl[hidden] { display:none; }
  .result dt { color:var(--muted); font-size:12px; font-weight:600; }
  .result dd { margin:3px 0 0; line-height:1.55; font-size:14px; }
  #reference-panel { margin-top:12px; padding-top:10px; border-top:1px solid #334155; }
  #reference-panel summary { color:var(--accent); cursor:pointer; font-size:13px; }
  #reference-lines { font-size:13px; line-height:1.65; padding-left:20px; }
  #reference-panel strong { color:var(--muted); font-size:12px; }
  #result-action { color:#bae6fd; }
  @media (max-width:720px){
    .result dl { grid-template-columns:1fr; }
    .result { word-break:keep-all; }
    main .grid { grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px; }
    #tab-findings thead { display:none; }
    #tab-findings table, #tb-findings, #tb-findings tr { display:block; }
    #tb-findings td { display:grid; grid-template-columns:78px minmax(0,1fr); gap:8px; word-break:keep-all; }
    #tb-findings td::before { content:attr(data-label); color:var(--muted); }
    #tb-findings td[colspan] { display:block; }
    #tb-findings tr + tr { border-top:2px solid var(--accent); }
  }
  #result-meta { display:block; margin-top:6px; color:var(--muted); font-size:12px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; margin-bottom:18px; }
  .card { min-width:0; overflow-wrap:anywhere; overflow-x:auto; background:var(--card); border:1px solid #334155; border-radius:10px; padding:14px; }
  .kpi-label { font-size:11px; color:var(--muted); text-transform:uppercase; }
  .kpi-val { font-size:24px; font-weight:700; margin-top:4px; color:#fff; }
  .tabs { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px; border-bottom:1px solid #334155; padding-bottom:8px; }
  .tab { background:transparent; color:var(--muted); border:1px solid transparent; padding:6px 14px; border-radius:6px; cursor:pointer; }
  .tab.active { background:#0ea5e922; color:var(--accent); border-color:#38bdf855; }
  .panel { display:none; }
  .panel.active { display:block; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th, td { text-align:left; padding:7px 9px; border-bottom:1px solid #334155; vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  tr.clickable:hover { background:#33415555; cursor:pointer; }
  .badge { padding:2px 7px; border-radius:999px; font-size:11px; font-weight:700; display:inline-block; }
  .b-high { background:#ef444433; color:#fca5a5; }
  .b-med { background:#f59e0b33; color:#fcd34d; }
  .b-low { background:#38bdf833; color:#7dd3fc; }
  .b-ok { background:#22c55e33; color:#86efac; }
  .split { display:grid; grid-template-columns:1.2fr 1fr; gap:16px; }
  @media (max-width:960px){ .split { grid-template-columns:1fr; } }
  pre { background:#0b1220; padding:12px; border-radius:8px; overflow:auto; max-height:460px; font-size:12px; white-space:pre-wrap; margin:0; }
  .filters { display:flex; gap:8px; margin-bottom:12px; flex-wrap:wrap; }
  #finding-count { font-size:14px; font-weight:600; color:#bae6fd; margin:0 0 5px; }
  #tab-findings summary { cursor:pointer; color:var(--accent); font-weight:600; }
  #tb-findings td { overflow-wrap:anywhere; line-height:1.55; }
  #tb-findings td:nth-child(4) { min-width:130px; }
  #tb-findings small { display:block; color:var(--muted); margin-bottom:6px; }
  #tb-findings details div { margin-top:8px; }
  #tab-findings .group-note { color:var(--muted); font-size:12px; margin:0 0 12px; }
  .report-link { max-width:100%; overflow-wrap:anywhere; color:var(--accent); cursor:pointer; text-decoration:underline; display:block; margin:5px 0; font-size:13px; }
</style>
</head>
<body>
<header>
  <h1>VSAI / ACIP · 로컬 점검 결과</h1>
  <div class="scan-bar" aria-label="로컬 점검 설정">
    <input aria-label="로컬 주소" id="scan-url" value="http://127.0.0.1:3000" size="26" placeholder="http://127.0.0.1:3000" />
    <input id="scan-limit" type="number" value="15" min="1" max="50" style="width:62px" title="최대 페이지 수" aria-label="최대 페이지 수" />
    <label style="font-size:12px;color:#94a3b8"><input id="scan-browser" type="checkbox" checked /> 브라우저 사용</label>
    <label style="font-size:12px;color:#94a3b8"><input id="scan-skipllm" type="checkbox" checked /> AI 분석 생략 (해제 시 외부 전송·과금 가능)</label>
    <button onclick="startScan()">스캔 시작</button>
    <button class="sec" onclick="loadAll()">새로고침</button>
    <span id="scan-status" style="font-size:12px;color:#38bdf8"></span>
  </div>
</header>
<main>
  <section class="card result" id="result" role="status" aria-live="polite">
    <h2 id="result-title">점검 기록을 확인하고 있습니다</h2>
    <p id="result-detail"></p>
    <span id="result-meta"></span>
    <dl id="result-summary" hidden>
      <div><dt>점검 범위</dt><dd id="result-scope"></dd></div>
      <div><dt>판단의 한계</dt><dd id="result-limits"></dd></div>
      <div><dt>AI 분석</dt><dd id="result-ai"></dd></div>
      <div><dt>다음 조치</dt><dd id="result-action"></dd></div>
    </dl>
    <div id="reference-panel" hidden>
      <strong>AI 참고 자료</strong>
      <p id="reference-summary"></p>
      <details id="reference-details">
        <summary>페이지별 선택 자료 확인</summary>
        <ul id="reference-lines"></ul>
      </details>
    </div>
  </section>
  <div class="grid">
    <div class="card"><div class="kpi-label">보고서에 기록된 경로</div><div class="kpi-val" id="k-urls">-</div></div>
    <div class="card"><div class="kpi-label">전체 판정 기록</div><div class="kpi-val" id="k-findings">-</div></div>
    <div class="card"><div class="kpi-label">권한별 비교 기록</div><div class="kpi-val" id="k-roles">-</div></div>
    <div class="card"><div class="kpi-label">누적 탐색 기록</div><div class="kpi-val" id="k-explore">-</div></div>
    <div class="card"><div class="kpi-label">누적 감사 기록</div><div class="kpi-val" id="k-audit">-</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" onclick="switchTab('sitemap', this)">1. 페이지 기록</button>
    <button class="tab" onclick="switchTab('findings', this)">2. 판정과 근거</button>
    <button class="tab" onclick="switchTab('roles', this)">3. 권한별 비교</button>
    <button class="tab" onclick="switchTab('reports', this)">4. 리포트 이력</button>
    <button class="tab" onclick="switchTab('purple', this)">5. 검토와 대응</button>
  </div>

  <div id="tab-sitemap" class="panel active">
    <div class="split">
      <div class="card">
        <h3 style="margin-top:0">기록된 페이지</h3>
        <table>
          <thead><tr><th>번호</th><th>URL</th><th>HTTP</th><th>누락헤더</th><th>폼</th><th>점수</th></tr></thead>
          <tbody id="tb-sitemap"></tbody>
        </table>
      </div>
      <div class="card">
        <h3 style="margin-top:0">응답 상세 정보</h3>
        <pre id="header-viewer">왼쪽 표에서 엔드포인트를 클릭하면 응답 헤더와 누락 보안 헤더가 표시됩니다.</pre>
      </div>
    </div>
  </div>

  <div id="tab-findings" class="panel">
    <div class="card">
      <div class="filters">
        <input id="f-cwe" placeholder="분류 또는 대상 검색" aria-label="분류 또는 대상 검색" oninput="renderFindings()" />
        <select aria-label="판정 상태" id="f-status" onchange="renderFindings()">
          <option value="">전체 상태</option>
          <option value="CONFIRMED">확정 표시</option>
          <option value="SUSPECTED">의심</option>
          <option value="OBSERVED">관찰</option>
          <option value="INCONCLUSIVE">판단 보류</option>
          <option value="UNKNOWN">미확인</option>
          <option value="FALSE_POSITIVE">오경고</option>
          <option value="RESOLVED">해결</option>
          <option value="REMEDIATED">조치 완료</option>
        </select>
        <select aria-label="심각도" id="f-sev" onchange="renderFindings()">
          <option value="">전체 심각도</option>
          <option value="CRITICAL">긴급</option>
          <option value="HIGH">높음</option>
          <option value="MEDIUM">보통</option>
          <option value="LOW">낮음</option>
          <option value="INFO">참고</option>
        </select>
      </div>
      <p id="finding-count" role="status"></p>
      <p class="group-note">미해결 항목부터 심각도 순으로 표시합니다. 묶음 수로 실제 문제 수를 알 수 없습니다. 원본을 펼쳐 대상과 근거 번호를 확인하세요.</p>
      <table>
        <thead><tr><th>묶음 · 분류</th><th>상태</th><th>심각도</th><th>원본 기록</th><th>근거 요약</th><th>권장 조치</th></tr></thead>
        <tbody id="tb-findings"></tbody>
      </table>
    </div>
  </div>

  <div id="tab-roles" class="panel">
    <div class="card">
      <h3 style="margin-top:0">다중 권한(Multi-Role) 응답 Diff 비교표</h3>
      <table>
        <thead><tr><th>대상 URL</th><th>IDOR 확정</th><th>권한별 HTTP / 크기(Bytes) / 해시</th><th>판정 메모</th></tr></thead>
        <tbody id="tb-roles"></tbody>
      </table>
    </div>
  </div>

  <div id="tab-reports" class="panel">
    <div class="split">
      <div class="card">
        <h3 style="margin-top:0">최근 탐색 이력</h3>
        <table>
          <thead><tr><th>URL</th><th>Depth</th><th>Reward</th><th>Reflection</th></tr></thead>
          <tbody id="tb-explore"></tbody>
        </table>
      </div>
      <div class="card">
        <h3 style="margin-top:0">저장된 보고서 이력</h3>
        <div id="report-list"></div>
        <pre id="report-view">리포트를 클릭하면 내용이 표시됩니다.</pre>
      </div>
    </div>
  </div>

  <div id="tab-purple" class="panel">
    <div class="card" style="margin-bottom:14px">
      <div id="purple-summary" style="font-size:13px;color:#cbd5e1">로딩 중...</div>
    </div>
    <div class="split">
      <div class="card">
        <h3 style="margin-top:0">Digital Twin Attack Path &amp; 방어 우선순위 로드맵</h3>
        <table>
          <thead><tr><th>순위/CWE</th><th>MITRE ATT&amp;CK</th><th>리스크 감소</th><th>블루팀 탐지 · 패치 스니펫</th></tr></thead>
          <tbody id="tb-roadmap"></tbody>
        </table>
      </div>
      <div class="card">
        <h3 style="margin-top:0">Red Team HITL 수동 검증 워크북</h3>
        <div class="filters">
          <input id="hitl-reviewer" value="red_team_analyst" placeholder="검토자명" style="width:140px" />
          <input id="hitl-note" placeholder="수동 검증 근거 메모 (예: 승인 랩 확인 완료)" style="flex:1" />
        </div>
        <table>
          <thead><tr><th>CWE / 대상</th><th>현재 상태</th><th>수동 검증 체크리스트 &amp; 판정 전환</th></tr></thead>
          <tbody id="tb-hitl"></tbody>
        </table>
      </div>
    </div>
  </div>
</main>
<script>
let LATEST = { snapshots: [], findings: [], role_comparisons: [] };

function switchTab(id, btn) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  btn.classList.add('active');
}

function sevBadge(s) {
  if (s === 'CRITICAL' || s === 'HIGH') return `<span class="badge b-high">${s}</span>`;
  if (s === 'MEDIUM') return `<span class="badge b-med">${s}</span>`;
  return `<span class="badge b-low">${s}</span>`;
}

let refreshTimer;
let revision = 0;

function showResult(scan) {
  const info = scan.result_info;
  const ready = ['current', 'saved'].includes(info.state);
  const messages = {
    empty: ['아직 저장된 결과가 없습니다', '점검이 끝나면 결과가 여기에 표시됩니다. 별도 파일을 준비할 필요가 없습니다.'],
    running: ['점검 중입니다', '이번 결과가 준비될 때까지 이전 판정은 표시하지 않습니다.'],
    timeout: ['제한 시간 안에 점검이 끝나지 않았습니다', '이번 결과는 확인할 수 없습니다. 이전 보고서는 이력에서 확인하세요.'],
    failed: ['점검을 완료하지 못했습니다', '이번 판정은 보류합니다. 이전 보고서는 이력에서 확인하세요.'],
    unverified: ['이번 실행과 일치하는 보고서를 확인하지 못했습니다', '파일이 없거나 변경됐을 수 있어 판정을 표시하지 않습니다.'],
    invalid: ['저장된 결과를 읽을 수 없습니다', '파일 형식이나 내용을 확인해야 합니다. 판정은 보류합니다.'],
    unavailable: ['결과를 불러오지 못했습니다', '대시보드 연결을 확인하고 새로고침하세요.'],
    no_data: ['판단할 페이지가 없습니다', '사용할 수 있는 페이지 기록이 없어 안전 여부를 판단할 수 없습니다.'],
  };
  let [title, detail] = messages[info.state] || ['', ''];
  if (ready) {
    title = info.state === 'current' ? '이번 점검 보고서가 저장됐습니다' : '이전에 저장된 보고서입니다';
  }
  const summary = info.summary;
  document.getElementById('result').dataset.level = ready ? 'info' : 'warning';
  document.getElementById('result-title').textContent = title;
  document.getElementById('result-detail').textContent = summary?.findings || detail;
  document.getElementById('result-summary').hidden = !summary;
  for (const field of ['scope', 'limits', 'ai', 'action']) {
    document.getElementById('result-' + field).textContent = summary?.[field] || '';
  }
  const refs = ready ? info.references : null;
  document.getElementById('reference-panel').hidden = !ready;
  document.getElementById('reference-summary').textContent = refs?.summary ||
    (ready ? '이 보고서에는 페이지별 참고 자료 사용 내역이 기록되지 않았습니다.' : '');
  const details = document.getElementById('reference-details');
  details.hidden = !refs?.details.length;
  details.open = false;
  document.getElementById('reference-lines').replaceChildren(...(refs?.details || []).map(line => {
    const item = document.createElement('li');
    item.textContent = line;
    return item;
  }));
  document.getElementById('result-meta').textContent = info.saved_at ?
    `결과 파일 수정 시각 ${new Date(info.saved_at).toLocaleString('ko-KR')}` : '';
  for (const [id, field] of [['urls','snapshots'], ['findings','findings'], ['roles','role_comparisons']]) {
    document.getElementById('k-' + id).textContent = ready ? scan[field].length : '—';
  }
  return ready;
}

async function loadAll() {
  const current = ++revision;
  clearTimeout(refreshTimer);
  let ov, result;
  try {
    [ov, result] = await Promise.all(['/api/overview', '/api/dashboard-result'].map(async url => {
      const response = await fetch(url, {cache: 'no-store'});
      if (!response.ok) throw new Error();
      return response.json();
    }));
  } catch {
    ov = {counts: {exploration_rows:'—', audit_events:'—'}, recent_exploration:[], reports:[]};
    result = {scan: {result_info: {state:'unavailable'}}};
  }
  if (current !== revision) return;
  const scan = result.scan;
  const ready = showResult(scan);
  LATEST = ready ? scan : {snapshots:[], findings:[], role_comparisons:[]};
  if (ready) renderPurple(result.brief);
  else {
    document.getElementById('purple-summary').textContent = '표시할 점검 결과가 없습니다.';
    document.getElementById('tb-roadmap').replaceChildren();
    document.getElementById('tb-hitl').replaceChildren();
  }
  document.getElementById('header-viewer').textContent = '목록에서 항목을 선택하면 응답 헤더가 표시됩니다.';
  document.getElementById('report-view').textContent = '저장된 보고서를 선택하세요.';
  document.getElementById('k-explore').textContent = ov.counts.exploration_rows;
  document.getElementById('k-audit').textContent = ov.counts.audit_events;
  document.getElementById('scan-status').textContent = '';
  if (scan.result_info.state === 'running') refreshTimer = setTimeout(loadAll, 1200);

  const sm = document.getElementById('tb-sitemap');
  sm.replaceChildren();
  LATEST.snapshots.forEach((s, i) => {
    const row = sm.insertRow();
    row.className = 'clickable';
    row.onclick = () => showHeaders(i);
    row.insertCell().textContent = `#${i + 1}`;
    const url = row.insertCell();
    url.textContent = s.url;
    if (s.is_soft_404) {
      const badge = document.createElement('span');
      badge.className = 'badge b-low';
      badge.textContent = 'Soft404';
      url.append(' ', badge);
    }
    for (const value of [s.status_code, (s.missing_security_headers || []).length, s.forms_count || 0, s.score ?? '—']) {
      row.insertCell().textContent = value;
    }
  });
  if (!LATEST.snapshots.length) {
    const empty = sm.insertRow().insertCell();
    empty.colSpan = 6;
    empty.textContent = '표시할 페이지 기록이 없습니다.';
  }

  renderFindings();

  const rc = document.getElementById('tb-roles');
  rc.innerHTML = LATEST.role_comparisons.map(c => {
    const details = Object.entries(c.results || {}).map(([k, v]) =>
      `<b>${k}</b>: HTTP ${v.status_code} (${v.content_length}B)`
    ).join('<br/>');
    const idor = c.idor_confirmed ? '<span class="badge b-high">IDOR CONFIRMED</span>' : '<span class="badge b-ok">-</span>';
    return `<tr><td>${c.url}</td><td>${idor}</td><td>${details}</td><td>${c.observation || ''}</td></tr>`;
  }).join('') || '<tr><td colspan="4">권한 비교 기록이 없습니다.</td></tr>';

  document.getElementById('tb-explore').innerHTML = ov.recent_exploration.map(r =>
    `<tr><td>${r.url}</td><td>${r.depth}</td><td><span class="badge b-low">${r.reward}</span></td><td>${r.reflection}</td></tr>`
  ).join('');

  document.getElementById('report-list').replaceChildren(...ov.reports.map(name => {
    const link = document.createElement('button');
    link.className = 'report-link sec';
    link.textContent = name;
    link.onclick = () => viewReport(name);
    return link;
  }));
}

function showHeaders(idx) {
  const s = (LATEST.snapshots || [])[idx];
  if (!s) return;
  document.getElementById('header-viewer').textContent = JSON.stringify({
    url: s.url,
    method: s.method,
    status_code: s.status_code,
    missing_security_headers: s.missing_security_headers,
    headers: s.headers,
  }, null, 2);
}

function renderFindings() {
  const q = document.getElementById('f-cwe').value.trim().toLowerCase();
  const st = document.getElementById('f-status').value;
  const sv = document.getElementById('f-sev').value;
  const groups = LATEST.result_info?.finding_groups || [];
  const rows = groups.map((indices, id) => ({
    number: id + 1,
    total: indices.length,
    matches: indices.filter(index => {
      const f = LATEST.findings[index];
      return (!q || [f.cwe_id, f.asset_id].some(v => (v || '').toLowerCase().includes(q))) &&
             (!st || f.status === st) && (!sv || f.severity === sv);
    })
  })).filter(group => group.matches.length);
  const count = rows.reduce((n, group) => n + group.matches.length, 0);
  document.getElementById('finding-count').textContent = LATEST.result_info ?
    `판정 기록 ${count}건 · 검토 묶음 ${rows.length}개` +
    (q || st || sv ? ` (전체 ${LATEST.findings.length}건 · ${groups.length}개)` : '') : '';
  const labels = {CONFIRMED:'확정 표시', SUSPECTED:'의심', OBSERVED:'관찰', INCONCLUSIVE:'판단 보류',
                  UNKNOWN:'미확인', FALSE_POSITIVE:'오경고', RESOLVED:'해결', REMEDIATED:'조치 완료'};
  const table = document.getElementById('tb-findings');
  const headers = table.closest('table').querySelectorAll('th');
  const severity = {CRITICAL:'긴급', HIGH:'높음', MEDIUM:'보통', LOW:'낮음', INFO:'참고'};
  table.replaceChildren();
  const display = value => typeof value === 'string' && value.trim() ? value : '미기록';
  for (const {number, total, matches} of rows) {
    const finding = LATEST.findings[matches[0]];
    const row = table.insertRow();
    const claims = [finding.claim, ...(finding.additional_claims || [])].map(display);
    for (const value of [`#${number} · ${display(finding.cwe_id)}`, labels[finding.status] || '미확인',
                         severity[finding.severity], '', claims.join(' / '), finding.remediation]) {
      const cell = row.insertCell();
      cell.dataset.label = headers[cell.cellIndex].textContent;
      if (cell.cellIndex !== 3) {
        cell.textContent = display(value);
        continue;
      }
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = matches.length === total ? `원본 ${total}건` : `원본 ${total}건 중 ${matches.length}건`;
      details.open = matches.length === 1;
      details.append(summary);
      for (const index of matches) {
        const item = LATEST.findings[index];
        const source = document.createElement('div');
        source.textContent = `#${index + 1} · ${display(item.asset_id)}`;
        const refs = document.createElement('small');
        refs.textContent = `판정 ${display(item.id)} · 근거 ${display((item.evidence_ids || []).join(', '))}`;
        source.append(refs);
        details.append(source);
      }
      cell.append(details);
    }
  }
  if (!rows.length) {
    const cell = table.insertRow().insertCell();
    cell.colSpan = 6;
    cell.textContent = '조건에 맞는 판정 결과가 없습니다.';
  }
}

async function viewReport(name) {
  const current = revision;
  const res = await fetch('/api/report?name=' + encodeURIComponent(name));
  const data = await res.json();
  if (current !== revision) return;
  document.getElementById('report-view').textContent = data.content || data.error || '';
}

function renderPurple(p) {
  if (!p) return;
  const br = p.baseline_blast_radius || {};
  const tactics = Object.entries(p.tactic_summary || {}).map(([k, v]) => `<span class="badge b-low">${k}: ${v}</span>`).join(' ');
  document.getElementById('purple-summary').innerHTML =
    `<b>대상:</b> ${p.target || '-'} | <b>활성 이슈:</b> ${p.active_findings || 0}건 (확정 ${p.confirmed_findings || 0}건) | ` +
    `<b>Digital Twin 합성 영향도:</b> ${br.synthetic_impact_score ?? 0} (도달 노드 ${br.reachable_count ?? 0}개)<br/>` +
    `<div style="margin-top:6px">${tactics}</div>` +
    `<div style="margin-top:4px;font-size:11px;color:#94a3b8">${br.disclaimer || ''}</div>`;

  document.getElementById('tb-roadmap').innerHTML = (p.defense_roadmap || []).map((d, i) =>
    `<tr>
      <td><b>#${i+1} ${d.cwe_id}</b><br/><span style="font-size:11px;color:#94a3b8">${d.affected_count}건 (확정 ${d.confirmed_count})</span></td>
      <td>${d.attack_tactic}<br/><span style="font-size:11px;color:#94a3b8">${d.attack_technique}</span></td>
      <td><span class="badge b-ok">-${d.risk_reduction} (-${d.risk_reduction_pct}%)</span></td>
      <td><div style="font-size:11.5px;margin-bottom:4px"><b>탐지:</b> ${d.blue_detection}</div><pre style="padding:6px;font-size:11px">${d.patch_snippet}</pre></td>
    </tr>`
  ).join('') || '<tr><td colspan="4">분석할 스캔 데이터가 없습니다.</td></tr>';

  document.getElementById('tb-hitl').innerHTML = (p.findings || []).slice(0, 25).map(f =>
    `<tr>
      <td><b>${f.cwe_id}</b><br/><span style="font-size:11px;color:#94a3b8">${f.asset_id}</span></td>
      <td>${sevBadge(f.severity)}<br/><span class="badge b-low" style="margin-top:4px">${f.status}</span></td>
      <td>
        <div style="font-size:11.5px;margin-bottom:5px">${f.hitl_checklist}</div>
        <button style="padding:3px 7px;font-size:11px" onclick="submitHITL('${f.id}','CONFIRMED')">확정</button>
        <button class="sec" style="padding:3px 7px;font-size:11px" onclick="submitHITL('${f.id}','FALSE_POSITIVE')">오탐</button>
        <button class="sec" style="padding:3px 7px;font-size:11px" onclick="submitHITL('${f.id}','NEEDS_RETEST')">재검증</button>
      </td>
    </tr>`
  ).join('') || '<tr><td colspan="3">검토 대기 항목이 없습니다.</td></tr>';
}

async function submitHITL(findingId, status) {
  const reviewer = document.getElementById('hitl-reviewer').value.trim() || 'red_team_analyst';
  const note = document.getElementById('hitl-note').value.trim() || '워크벤치 수동 검증 판정';
  const res = await fetch('/api/hitl-review', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ finding_id: findingId, status, reviewer, note }),
  });
  if (res.ok) loadAll();
}

async function startScan() {
  const payload = {
    url: document.getElementById('scan-url').value.trim(),
    crawl_limit: Number(document.getElementById('scan-limit').value) || 15,
    browser: document.getElementById('scan-browser').checked,
    skip_llm: document.getElementById('scan-skipllm').checked,
  };
  const res = await fetch('/api/scan', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  document.getElementById('scan-status').textContent = data.message || data.error || '';
  if (res.ok) await loadAll();
}

loadAll();
</script>
</body>
</html>
"""


def collect_dashboard_overview(base_dir: Path, scan_running: bool = False) -> dict[str, Any]:
    """SQLite(state_graph.db, asm_snapshots.db), audit.jsonl, reports/*.md 요약 수집."""
    logs_dir = base_dir / "logs"
    reports_dir = base_dir / "reports"

    recent_exploration: list[dict[str, Any]] = []
    exploration_count = 0
    state_db = logs_dir / "state_graph.db"
    if state_db.exists():
        with sqlite3.connect(state_db) as conn:
            exploration_count = conn.execute("SELECT COUNT(*) FROM exploration_history").fetchone()[0]
            rows = conn.execute(
                "SELECT url, depth, reward, reflection FROM exploration_history ORDER BY id DESC LIMIT 15"
            ).fetchall()
            recent_exploration = [
                {"url": r[0], "depth": r[1], "reward": r[2], "reflection": r[3]} for r in rows
            ]

    asm_runs = 0
    asm_db = logs_dir / "asm_snapshots.db"
    if asm_db.exists():
        with sqlite3.connect(asm_db) as conn:
            asm_runs = conn.execute("SELECT COUNT(*) FROM asm_runs").fetchone()[0]

    audit_events = 0
    audit_file = logs_dir / "audit.jsonl"
    if audit_file.exists():
        audit_events = sum(1 for _ in audit_file.open("r", encoding="utf-8"))

    reports: list[str] = []
    if reports_dir.exists():
        reports = [p.name for p in sorted(reports_dir.glob("*.md"), reverse=True)[:15]]

    return {
        "scan_running": scan_running,
        "counts": {
            "exploration_rows": exploration_count,
            "asm_runs": asm_runs,
            "audit_events": audit_events,
        },
        "recent_exploration": recent_exploration,
        "reports": reports,
    }


def create_dashboard_server(
    base_dir: Path, host: str = "127.0.0.1", port: int = 8787
) -> ThreadingHTTPServer:
    reports_dir = (base_dir / "reports").resolve()
    hitl_store = HITLReviewStore(base_dir / "logs" / "hitl_reviews.json")
    scan_state = {"phase": "idle", "run_id": None}
    scan_lock = threading.Lock()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def _send_json(self, code: int, data: dict[str, Any]) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                body = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/overview":
                self._send_json(200, collect_dashboard_overview(base_dir, scan_state["phase"] == "running"))
                return

            if parsed.path in {"/api/latest-scan", "/api/purple-team", "/api/dashboard-result"}:
                with scan_lock:
                    state = scan_state.copy()
                scan_data = read_result(reports_dir, **state)
                if parsed.path == "/api/latest-scan":
                    self._send_json(200, scan_data)
                    return
                brief = build_purple_team_brief(scan_data, hitl_reviews=hitl_store.load_all())
                self._send_json(200, brief if parsed.path == "/api/purple-team"
                                else {"scan": scan_data, "brief": brief})
                return

            if parsed.path == "/api/report":
                name = parse_qs(parsed.query).get("name", [""])[0]
                if not name or "/" in name or "\\" in name:
                    self._send_json(400, {"error": "잘못된 리포트 파일명입니다."})
                    return
                target = (reports_dir / name).resolve()
                if not target.is_relative_to(reports_dir) or not target.exists():
                    self._send_json(404, {"error": "리포트를 찾을 수 없습니다."})
                    return
                self._send_json(200, {"name": name, "content": target.read_text(encoding="utf-8")})
                return

            self._send_json(404, {"error": "Not Found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/api/hitl-review":
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(min(length, 4096)).decode("utf-8", errors="replace")
                try:
                    req = json.loads(raw_body)
                    entry = hitl_store.record_review(
                        finding_id=str(req.get("finding_id", "")).strip(),
                        new_status=str(req.get("status", "")).strip(),
                        reviewer=str(req.get("reviewer", "red_team_analyst")),
                        note=str(req.get("note", "")),
                    )
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                except Exception:
                    self._send_json(400, {"error": "잘못된 HITL 요청입니다."})
                    return
                self._send_json(200, {"ok": True, "review": entry})
                return

            if parsed.path != "/api/scan":
                self._send_json(404, {"error": "Not Found"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(min(length, 4096)).decode("utf-8", errors="replace")
            try:
                req = json.loads(raw_body)
            except Exception:
                self._send_json(400, {"error": "잘못된 JSON 요청입니다."})
                return

            target_url = str(req.get("url", "")).strip()
            p_url = urlparse(target_url)
            # Guardrail: 웹 UI 스캔 트리거는 반드시 로컬 허용 호스트(127.0.0.1/localhost)만 허용
            if p_url.scheme not in ("http", "https") or (p_url.hostname or "").lower() not in ALLOWED_SCAN_HOSTS:
                self._send_json(403, {"error": "Allowlist 차단: 대시보드 스캔은 localhost/127.0.0.1만 허용됩니다."})
                return

            crawl_limit = max(1, min(int(req.get("crawl_limit", 15)), 50))
            use_browser = bool(req.get("browser", True))
            skip_llm = bool(req.get("skip_llm", True))

            with scan_lock:
                if scan_state["phase"] == "running":
                    self._send_json(409, {"error": "이미 스캔이 진행 중입니다."})
                    return
                run_id = uuid.uuid4().hex
                scan_state.update(phase="running", run_id=run_id)

            cmd = [
                sys.executable,
                "-m",
                "vsai.main",
                "--url",
                target_url,
                "--crawl-limit",
                str(crawl_limit),
            ]
            roles_file = base_dir / "roles.json"
            if roles_file.exists():
                cmd.extend(["--roles", str(roles_file)])
            if use_browser:
                cmd.append("--browser")
            if skip_llm:
                cmd.append("--skip-llm")

            def _worker() -> None:
                phase = "failed"
                try:
                    result = subprocess.run(cmd, cwd=str(base_dir), check=False, shell=False, timeout=180,
                                            env={**os.environ, "VSAI_DASHBOARD_RUN_ID": run_id})
                    if result.returncode == 0:
                        phase = "finished"
                except subprocess.TimeoutExpired:
                    phase = "timeout"
                except OSError:
                    phase = "failed"
                finally:
                    with scan_lock:
                        scan_state["phase"] = phase

            threading.Thread(target=_worker, daemon=True).start()
            self._send_json(202, {"message": "점검을 시작했습니다. 결과가 준비되면 자동으로 표시합니다."})

    return ThreadingHTTPServer((host, port), _Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI Local Security Workbench Dashboard")
    parser.add_argument("--port", type=int, default=8787, help="로컬 바인딩 포트 (기본값: 8787)")
    args = parser.parse_args()
    server = create_dashboard_server(Path.cwd(), host="127.0.0.1", port=args.port)
    print(f"[VSAI Workbench] http://127.0.0.1:{args.port} 에서 실행 중 (Ctrl+C로 종료)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
