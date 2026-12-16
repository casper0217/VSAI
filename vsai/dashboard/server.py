from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from vsai.acip.purple_team import HITLReviewStore, build_purple_team_brief


ALLOWED_SCAN_HOSTS = {"localhost", "127.0.0.1"}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>VSAI / ACIP v3.4 — Security &amp; Purple Team Workbench</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:14px 24px; border-bottom:1px solid #334155; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }
  h1 { margin:0; font-size:18px; color:var(--accent); }
  .scan-bar { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  input, select { background:#0b1220; color:#e2e8f0; border:1px solid #334155; padding:6px 10px; border-radius:6px; font-size:13px; }
  button { background:var(--accent); color:#0f172a; border:none; padding:6px 12px; border-radius:6px; font-weight:700; cursor:pointer; font-size:13px; }
  button.sec { background:#334155; color:#e2e8f0; }
  main { padding:20px 24px; max-width:1360px; margin:0 auto; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; margin-bottom:18px; }
  .card { background:var(--card); border:1px solid #334155; border-radius:10px; padding:14px; }
  .kpi-label { font-size:11px; color:var(--muted); text-transform:uppercase; }
  .kpi-val { font-size:24px; font-weight:700; margin-top:4px; color:#fff; }
  .tabs { display:flex; gap:8px; margin-bottom:14px; border-bottom:1px solid #334155; padding-bottom:8px; }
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
  .report-link { color:var(--accent); cursor:pointer; text-decoration:underline; display:block; margin:5px 0; font-size:13px; }
</style>
</head>
<body>
<header>
  <h1>VSAI / ACIP v3.4 — Security &amp; Purple Team Workbench</h1>
  <div class="scan-bar">
    <input id="scan-url" value="http://127.0.0.1:3000" size="26" placeholder="http://127.0.0.1:3000" />
    <input id="scan-limit" type="number" value="15" min="1" max="50" style="width:62px" title="crawl-limit" />
    <label style="font-size:12px;color:#94a3b8"><input id="scan-browser" type="checkbox" checked /> SPA</label>
    <label style="font-size:12px;color:#94a3b8"><input id="scan-skipllm" type="checkbox" checked /> 무료(Skip LLM)</label>
    <button onclick="startScan()">스캔 시작</button>
    <button class="sec" onclick="loadAll()">새로고침</button>
    <span id="scan-status" style="font-size:12px;color:#38bdf8"></span>
  </div>
</header>
<main>
  <div class="grid">
    <div class="card"><div class="kpi-label">최근 수집 경로</div><div class="kpi-val" id="k-urls">-</div></div>
    <div class="card"><div class="kpi-label">ACIP 판정 (Findings)</div><div class="kpi-val" id="k-findings">-</div></div>
    <div class="card"><div class="kpi-label">권한 비교 (Multi-Role)</div><div class="kpi-val" id="k-roles">-</div></div>
    <div class="card"><div class="kpi-label">RL 탐색 누적 (SQLite)</div><div class="kpi-val" id="k-explore">-</div></div>
    <div class="card"><div class="kpi-label">감사 로그 (Audit)</div><div class="kpi-val" id="k-audit">-</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" onclick="switchTab('sitemap', this)">1. 사이트맵 &amp; HTTP 헤더 뷰어</button>
    <button class="tab" onclick="switchTab('findings', this)">2. CWE 판정 필터</button>
    <button class="tab" onclick="switchTab('roles', this)">3. 다중 권한 Diff 비교표</button>
    <button class="tab" onclick="switchTab('reports', this)">4. 리포트 &amp; RL 이력</button>
    <button class="tab" onclick="switchTab('purple', this)">5. Red Team HITL &amp; Purple Team (ATT&amp;CK)</button>
  </div>

  <div id="tab-sitemap" class="panel active">
    <div class="split">
      <div class="card">
        <h3 style="margin-top:0">수집된 엔드포인트 (클릭하여 헤더 확인)</h3>
        <table>
          <thead><tr><th>URL</th><th>HTTP</th><th>누락헤더</th><th>폼</th><th>점수</th></tr></thead>
          <tbody id="tb-sitemap"></tbody>
        </table>
      </div>
      <div class="card">
        <h3 style="margin-top:0">HTTP 응답 헤더 / 상세 뷰어</h3>
        <pre id="header-viewer">왼쪽 표에서 엔드포인트를 클릭하면 응답 헤더와 누락 보안 헤더가 표시됩니다.</pre>
      </div>
    </div>
  </div>

  <div id="tab-findings" class="panel">
    <div class="card">
      <div class="filters">
        <input id="f-cwe" placeholder="CWE 검색 (예: CWE-601, CWE-79)" oninput="renderFindings()" />
        <select id="f-status" onchange="renderFindings()">
          <option value="">전체 상태</option>
          <option value="CONFIRMED">CONFIRMED</option>
          <option value="SUSPECTED">SUSPECTED</option>
        </select>
        <select id="f-sev" onchange="renderFindings()">
          <option value="">전체 심각도</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
      </div>
      <table>
        <thead><tr><th>CWE</th><th>상태</th><th>심각도</th><th>대상 URL</th><th>근거 요약</th></tr></thead>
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
        <h3 style="margin-top:0">최근 RL 탐색 이력 (state_graph.db)</h3>
        <table>
          <thead><tr><th>URL</th><th>Depth</th><th>Reward</th><th>Reflection</th></tr></thead>
          <tbody id="tb-explore"></tbody>
        </table>
      </div>
      <div class="card">
        <h3 style="margin-top:0">Markdown 리포트 뷰어</h3>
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

async function loadAll() {
  const [ov, scan, purple] = await Promise.all([
    fetch('/api/overview').then(r => r.json()),
    fetch('/api/latest-scan').then(r => r.json()),
    fetch('/api/purple-team').then(r => r.json()),
  ]);
  LATEST = scan;
  renderPurple(purple);
  document.getElementById('k-explore').textContent = ov.counts.exploration_rows;
  document.getElementById('k-audit').textContent = ov.counts.audit_events;
  document.getElementById('k-urls').textContent = (scan.snapshots || []).length;
  document.getElementById('k-findings').textContent = (scan.findings || []).length;
  document.getElementById('k-roles').textContent = (scan.role_comparisons || []).length;
  document.getElementById('scan-status').textContent = ov.scan_running ? '스캔 진행 중...' : '';

  const sm = document.getElementById('tb-sitemap');
  sm.innerHTML = (scan.snapshots || []).map((s, i) =>
    `<tr class="clickable" onclick="showHeaders(${i})">
      <td>${s.url}${s.is_soft_404 ? ' <span class="badge b-low">Soft404</span>' : ''}</td>
      <td>${s.status_code}</td>
      <td>${(s.missing_security_headers || []).length}</td>
      <td>${s.forms_count || 0}</td>
      <td>${s.score}</td>
    </tr>`
  ).join('') || '<tr><td colspan="5">최근 스캔 데이터가 없습니다. 상단에서 스캔을 실행하세요.</td></tr>';

  renderFindings();

  const rc = document.getElementById('tb-roles');
  rc.innerHTML = (scan.role_comparisons || []).map(c => {
    const details = Object.entries(c.results || {}).map(([k, v]) =>
      `<b>${k}</b>: HTTP ${v.status_code} (${v.content_length}B)`
    ).join('<br/>');
    const idor = c.idor_confirmed ? '<span class="badge b-high">IDOR CONFIRMED</span>' : '<span class="badge b-ok">-</span>';
    return `<tr><td>${c.url}</td><td>${idor}</td><td>${details}</td><td>${c.observation || ''}</td></tr>`;
  }).join('') || '<tr><td colspan="4">권한 비교 기록이 없습니다.</td></tr>';

  document.getElementById('tb-explore').innerHTML = ov.recent_exploration.map(r =>
    `<tr><td>${r.url}</td><td>${r.depth}</td><td><span class="badge b-low">${r.reward}</span></td><td>${r.reflection}</td></tr>`
  ).join('');

  document.getElementById('report-list').innerHTML = ov.reports.map(name =>
    `<a class="report-link" onclick="viewReport('${name}')">${name}</a>`
  ).join('');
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
  const rows = (LATEST.findings || []).filter(f =>
    (!q || f.cwe_id.toLowerCase().includes(q) || f.asset_id.toLowerCase().includes(q)) &&
    (!st || f.status === st) &&
    (!sv || f.severity === sv)
  );
  document.getElementById('tb-findings').innerHTML = rows.map(f =>
    `<tr><td><b>${f.cwe_id}</b></td><td>${f.status}</td><td>${sevBadge(f.severity)}</td><td>${f.asset_id}</td><td>${f.claim}</td></tr>`
  ).join('') || '<tr><td colspan="5">조건에 맞는 판정 결과가 없습니다.</td></tr>';
}

async function viewReport(name) {
  const res = await fetch('/api/report?name=' + encodeURIComponent(name));
  const data = await res.json();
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
  if (res.ok) setTimeout(loadAll, 3000);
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
    scan_state = {"running": False}
    scan_lock = threading.Lock()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def _send_json(self, code: int, data: dict[str, Any]) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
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
                self._send_json(200, collect_dashboard_overview(base_dir, scan_state["running"]))
                return

            if parsed.path == "/api/latest-scan":
                latest_file = reports_dir / "latest_scan.json"
                if not latest_file.exists():
                    self._send_json(200, {"snapshots": [], "findings": [], "role_comparisons": []})
                    return
                self._send_json(200, json.loads(latest_file.read_text(encoding="utf-8")))
                return

            if parsed.path == "/api/purple-team":
                latest_file = reports_dir / "latest_scan.json"
                scan_data = (
                    json.loads(latest_file.read_text(encoding="utf-8"))
                    if latest_file.exists()
                    else {"snapshots": [], "findings": [], "role_comparisons": []}
                )
                brief = build_purple_team_brief(scan_data, hitl_reviews=hitl_store.load_all())
                self._send_json(200, brief)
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
                if scan_state["running"]:
                    self._send_json(409, {"error": "이미 스캔이 진행 중입니다."})
                    return
                scan_state["running"] = True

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
                try:
                    subprocess.run(cmd, cwd=str(base_dir), check=False, shell=False, timeout=180)
                finally:
                    with scan_lock:
                        scan_state["running"] = False

            threading.Thread(target=_worker, daemon=True).start()
            self._send_json(202, {"message": f"로컬 스캔 시작됨: {target_url} (잠시 후 새로고침하세요)"})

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
