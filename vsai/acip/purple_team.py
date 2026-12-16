from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from vsai.acip.digital_twin import DigitalTwinGraph, TwinAsset, TwinEdge


class RoEManifest(BaseModel):
    """승인된 레드팀/퍼플팀 작전 경계(Rules of Engagement) 선언형 매니페스트 (Fail-closed)."""

    engagement_id: str
    authorized_by: str
    allowed_netlocs: list[str] = Field(default_factory=lambda: ["127.0.0.1:3000", "127.0.0.1:8081"])
    excluded_paths: list[str] = Field(default_factory=lambda: ["/logout", "/signout", "/reset_db"])
    start_utc: datetime | None = None
    end_utc: datetime | None = None
    max_requests: int = 200
    kill_switch_file: str | None = None

    def check_request(
        self,
        url: str,
        now_utc: datetime | None = None,
        request_count: int = 0,
    ) -> tuple[bool, str]:
        """모든 요청 전 RoE 범위·시간창·예산·비상정지(Kill-Switch)를 기본 차단 방식으로 검증."""
        now = now_utc or datetime.now(timezone.utc)
        if self.kill_switch_file and Path(self.kill_switch_file).exists():
            return False, f"비상 정지(Kill-Switch) 파일 감지됨: {self.kill_switch_file}"
        if request_count >= self.max_requests:
            return False, f"RoE 최대 요청 예산 초과 ({request_count}/{self.max_requests})"
        if self.start_utc and now < self.start_utc:
            return False, f"RoE 허용 시작 시각 이전 ({now.isoformat()} < {self.start_utc.isoformat()})"
        if self.end_utc and now > self.end_utc:
            return False, f"RoE 허용 종료 시각 초과 ({now.isoformat()} > {self.end_utc.isoformat()})"

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False, f"허용되지 않은 프로토콜: {parsed.scheme}"
        netloc = parsed.netloc.lower()
        allowed = {n.lower() for n in self.allowed_netlocs}
        if netloc not in allowed:
            return False, f"RoE 승인 범위 외 호스트/포트: {netloc} (허용: {sorted(allowed)})"
        path_lower = parsed.path.lower()
        for ex in self.excluded_paths:
            if ex.lower() in path_lower:
                return False, f"RoE 제외 경로 차단: {ex}"
        return True, "ALLOWED"


# MITRE ATT&CK 전술/기법 + 블루팀 탐지 가이드 + 레드팀 HITL 검증 체크리스트 + 패치 스니펫
ATTACK_KNOWLEDGE: dict[str, dict[str, str]] = {
    "CWE-89": {
        "tactic": "TA0001 Initial Access",
        "technique": "T1190 Exploit Public-Facing Application",
        "blue_detection": "WAF/DB 감사 로그에서 SQL 구문 오류 급증, 비정상 UNION/주석 패턴, 단일 세션 다건 쿼리 오류 알림",
        "hitl_checklist": "승인된 랩에서 대상 파라미터의 DB 쿼리 바인딩 여부를 코드/로그로 확인하고 Prepared Statement 적용 검증",
        "patch_snippet": "cursor.execute('SELECT id, name FROM users WHERE id = %s', (user_id,))",
    },
    "CWE-78": {
        "tactic": "TA0002 Execution",
        "technique": "T1059 Command and Scripting Interpreter",
        "blue_detection": "EDR/Auditd에서 웹 서버 프로세스(www-data/node/python)의 비정상 하위 셸(sh/bash/cmd) 생성 경보",
        "hitl_checklist": "입력 필드가 OS 명령 인자로 전달되는지 코드/로그 확인 후 허용 패턴(IPv4 정규식 등) 및 shell=False 적용 여부 점검",
        "patch_snippet": "subprocess.run(['ping', '-c', '1', validated_ip], shell=False, check=True)",
    },
    "CWE-22": {
        "tactic": "TA0009 Collection",
        "technique": "T1005 Data from Local System",
        "blue_detection": "웹 액세스 로그 및 WAF에서 상위 경로 이동(../, %2e%2e) 및 민감 파일 접근 시도 403/200 탐지",
        "hitl_checklist": "파일/페이지 파라미터가 화이트리스트 ID 매핑 또는 기준 디렉터리(is_relative_to) 검증을 거치는지 확인",
        "patch_snippet": "target = (BASE_DIR / filename).resolve(); assert target.is_relative_to(BASE_DIR)",
    },
    "CWE-79": {
        "tactic": "TA0002 Execution",
        "technique": "T1059.007 JavaScript",
        "blue_detection": "CSP Violation Report(report-uri/report-to) 수집 및 비정상 인라인 스크립트 차단 로그 모니터링",
        "hitl_checklist": "document.write/innerHTML 등 DOM 싱크에 사용자 제어 값(location.search/hash)이 도달하는지 DevTools에서 추적",
        "patch_snippet": "element.textContent = userInput; // 또는 DOMPurify.sanitize(html)",
    },
    "CWE-352": {
        "tactic": "TA0001 Initial Access",
        "technique": "T1189 Drive-by Compromise",
        "blue_detection": "상태 변경 엔드포인트의 Origin/Referer 불일치 및 CSRF 토큰 검증 실패 이벤트 집계",
        "hitl_checklist": "상태 변경 폼이 POST + 서버 검증 Anti-CSRF 토큰 + SameSite=Lax/Strict 쿠키를 강제하는지 확인",
        "patch_snippet": "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax  # + 서버 측 CSRF 토큰 검증",
    },
    "CWE-434": {
        "tactic": "TA0003 Persistence",
        "technique": "T1505.003 Server Software Component: Web Shell",
        "blue_detection": "업로드 디렉터리 내 실행 가능 확장자(.php/.jsp/.aspx) 생성 감지 및 웹 루트 파일 무결성(FIM) 경보",
        "hitl_checklist": "업로드 저장소가 웹 루트 외부 비실행 경로인지, 서버 측 Magic Bytes + 확장자 Allowlist 검증이 있는지 확인",
        "patch_snippet": "if ext not in {'.png', '.jpg'} or not is_valid_image_magic(data): abort(400)",
    },
    "CWE-598": {
        "tactic": "TA0006 Credential Access",
        "technique": "T1552.001 Credentials In Files (Web/Proxy Logs)",
        "blue_detection": "프록시/웹 서버 액세스 로그 쿼리스트링 내 password/token/pwd 파라미터 유출 패턴 탐지",
        "hitl_checklist": "로그인·비밀번호 변경 폼을 POST + HTTPS로 전환하고 기존 액세스 로그의 평문 쿼리를 마스킹/폐기했는지 확인",
        "patch_snippet": "<form method='POST' action='/account/password' autocomplete='off'>",
    },
    "CWE-200": {
        "tactic": "TA0007 Discovery",
        "technique": "T1082 System Information Discovery",
        "blue_detection": "진단 엔드포인트(/phpinfo.php, /actuator, /debug) 접근 시도 즉시 경보 및 404/403 차단 확인",
        "hitl_checklist": "운영·스테이징 웹 루트에서 진단 페이지 제거 및 응답 DTO에서 내부 IP/비밀번호 해시 필드 제외 확인",
        "patch_snippet": "# Apache/Nginx: location ~* (phpinfo|debug|actuator) { deny all; return 404; }",
    },
    "CWE-639": {
        "tactic": "TA0004 Privilege Escalation",
        "technique": "T1078 Valid Accounts",
        "blue_detection": "단일 계정이 순차적 객체 ID(/basket/1..N)를 반복 조회할 때 API 이상 행위(BOLA) 탐지",
        "hitl_checklist": "user_a와 user_b 두 일반 계정으로 상대방 리소스 조회 시 403/404로 차단되는지 수동 재검증",
        "patch_snippet": "item = db.query(Order).filter_by(id=order_id, owner_id=current_user.id).first_or_404()",
    },
    "CWE-693": {
        "tactic": "TA0005 Defense Evasion",
        "technique": "T1562 Impair Defenses",
        "blue_detection": "CI/CD 배포 파이프라인에서 보안 응답 헤더(CSP/HSTS/XFO) 누락 또는 unsafe-inline 회귀 시 배포 차단",
        "hitl_checklist": "리버스 프록시/앱 미들웨어에 엄격한 CSP(nonce 기반), HSTS, X-Frame-Options, Referrer-Policy 적용 확인",
        "patch_snippet": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\";",
    },
    "CWE-862": {
        "tactic": "TA0001 Initial Access",
        "technique": "T1078 Valid Accounts",
        "blue_detection": "비인증(anonymous) 요청이 /admin 및 관리 API에서 HTTP 200을 수신할 때 즉시 경보",
        "hitl_checklist": "관리자 엔드포인트에 서버 측 인증 미들웨어 + RBAC 역할 검증이 누락되지 않았는지 확인",
        "patch_snippet": "@require_role('admin')  # 미들웨어 기본 차단(Fail-closed) 강제",
    },
    "CWE-942": {
        "tactic": "TA0009 Collection",
        "technique": "T1185 Browser Session Hijacking",
        "blue_detection": "임의 Origin 요청에 Access-Control-Allow-Credentials: true 응답 시 API 게이트웨이 경보",
        "hitl_checklist": "허용 Origin을 정확한 도메인 Allowlist와 대조하고 와일드카드 및 Origin 반사를 제거했는지 확인",
        "patch_snippet": "if origin in ALLOWED_ORIGINS: resp.headers['Access-Control-Allow-Origin'] = origin",
    },
    "CWE-601": {
        "tactic": "TA0001 Initial Access",
        "technique": "T1566.002 Spearphishing Link",
        "blue_detection": "리다이렉트 파라미터(to/next/url)에 외부 도메인이 포함된 3xx 응답 모니터링",
        "hitl_checklist": "리다이렉트 목적지를 내부 상대 경로 또는 허용 도메인 Allowlist로 제한했는지 확인",
        "patch_snippet": "if urlparse(next_url).netloc: abort(400)  # 상대 경로만 허용",
    },
    "CWE-614": {
        "tactic": "TA0006 Credential Access",
        "technique": "T1539 Steal Web Session Cookie",
        "blue_detection": "Set-Cookie 응답 헤더 감사에서 HttpOnly/Secure/SameSite 누락 시 보안 게이트 경고",
        "hitl_checklist": "세션 쿠키 발급 시 HttpOnly, Secure, SameSite=Lax 이상 속성이 모두 부여되는지 확인",
        "patch_snippet": "resp.set_cookie('session', val, httponly=True, secure=True, samesite='Lax')",
    },
}

DEFAULT_ATTACK_META = {
    "tactic": "TA0043 Reconnaissance",
    "technique": "T1595 Active Scanning",
    "blue_detection": "웹/API 비정상 상태 코드 및 설정 회귀 모니터링",
    "hitl_checklist": "승인된 범위에서 해당 Finding의 원본 Evidence와 서버 설정을 수동 대조 검증",
    "patch_snippet": "# 최소 권한 원칙 및 보안 설정 기준선(OWASP ASVS) 적용",
}

SEVERITY_RISK = {"CRITICAL": 0.95, "HIGH": 0.80, "MEDIUM": 0.50, "LOW": 0.25}


class HITLReviewStore:
    """레드팀/보안 분석가의 수동 검증(Human-in-the-Loop) 판정 및 감사 이력 저장소."""

    def __init__(self, path: str | Path = "logs/hitl_reviews.json") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def load_all(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def record_review(
        self,
        finding_id: str,
        new_status: str,
        reviewer: str,
        note: str,
    ) -> dict[str, Any]:
        allowed = {"CONFIRMED", "FALSE_POSITIVE", "NEEDS_RETEST", "SUSPECTED"}
        status_upper = new_status.strip().upper()
        if status_upper not in allowed:
            raise ValueError(f"허용되지 않은 HITL 상태입니다: {new_status} (허용: {sorted(allowed)})")

        store = self.load_all()
        entry = store.get(finding_id) or {"finding_id": finding_id, "history": []}
        now_iso = datetime.now(timezone.utc).isoformat()
        event = {
            "timestamp": now_iso,
            "status": status_upper,
            "reviewer": reviewer.strip() or "red_team_analyst",
            "note": note.strip()[:500],
        }
        entry["current_status"] = status_upper
        entry["updated_at"] = now_iso
        entry["history"].append(event)
        store[finding_id] = entry
        self.path.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
        return entry


def build_purple_team_brief(
    scan_data: dict[str, Any],
    hitl_reviews: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """실제 스캔 결과(latest_scan.json)를 MITRE ATT&CK · Digital Twin Attack Path · 방어 우선순위로 변환."""
    reviews = hitl_reviews or {}
    raw_findings: list[dict[str, Any]] = list(scan_data.get("findings") or [])
    target = str(scan_data.get("target", "http://127.0.0.1"))

    enriched_findings: list[dict[str, Any]] = []
    cwe_groups: dict[str, list[dict[str, Any]]] = {}

    for idx, f in enumerate(raw_findings):
        fid = str(f.get("id") or f"find-{idx}")
        cwe = str(f.get("cwe_id", "CWE-000"))
        sev = str(f.get("severity", "MEDIUM")).upper()
        review = reviews.get(fid)
        effective_status = str(review["current_status"]) if review else str(f.get("status", "SUSPECTED"))
        meta = ATTACK_KNOWLEDGE.get(cwe, DEFAULT_ATTACK_META)

        item = {
            "id": fid,
            "cwe_id": cwe,
            "severity": sev,
            "status": effective_status,
            "original_status": str(f.get("status", "SUSPECTED")),
            "asset_id": str(f.get("asset_id", target)),
            "claim": str(f.get("claim", "")),
            "remediation": str(f.get("remediation", "")),
            "attack_tactic": meta["tactic"],
            "attack_technique": meta["technique"],
            "blue_detection": meta["blue_detection"],
            "hitl_checklist": meta["hitl_checklist"],
            "patch_snippet": meta["patch_snippet"],
            "hitl_history": review.get("history", []) if review else [],
        }
        enriched_findings.append(item)
        if effective_status != "FALSE_POSITIVE":
            cwe_groups.setdefault(cwe, []).append(item)

    # 1. 실제 스캔 결과 기반 Digital Twin 공격 경로 그래프 생성
    twin = DigitalTwinGraph()
    twin.add_asset(TwinAsset("internet_entry", "edge", criticality=1.5, logging_enabled=True))
    twin.add_asset(
        TwinAsset(
            "app_runtime",
            "app",
            criticality=5.0,
            logging_enabled=False,
            controls=["target_app"],
        )
    )
    twin.add_asset(TwinAsset("data_store", "data", criticality=9.0, logging_enabled=False))

    # CWE별 대표 노출 자산 노드를 그래프에 연결
    high_impact_cwes = {
        "CWE-89",
        "CWE-78",
        "CWE-22",
        "CWE-434",
        "CWE-598",
        "CWE-639",
        "CWE-862",
        "CWE-200",
        "CWE-942",
    }
    for cwe, items in sorted(cwe_groups.items()):
        max_risk = max(SEVERITY_RISK.get(i["severity"], 0.4) for i in items)
        has_confirmed = any(i["status"] == "CONFIRMED" for i in items)
        crit = round((4.0 if cwe in high_impact_cwes else 2.2) * (1.0 + max_risk), 2)
        node_id = f"surface_{cwe.lower().replace('-', '_')}"
        twin.add_asset(TwinAsset(node_id, "dmz", criticality=crit, logging_enabled=False))
        twin.add_edge(
            TwinEdge(
                "internet_entry",
                node_id,
                relation=f"{cwe}_exposure",
                verified=has_confirmed,
                assumption="" if has_confirmed else f"{cwe} 수동 검증(HITL) 대기",
            )
        )
        twin.add_edge(
            TwinEdge(
                node_id,
                "app_runtime",
                relation=f"{cwe}_to_app",
                verified=False,
                assumption=f"{cwe} 악용 시 애플리케이션 계층 영향 가정",
            )
        )
        if cwe in high_impact_cwes:
            twin.add_edge(
                TwinEdge(
                    "app_runtime",
                    "data_store",
                    relation=f"{cwe}_data_impact",
                    verified=False,
                    assumption=f"{cwe}가 세션/자격증명/DB 접근으로 이어질 수 있다는 보수적 가정",
                )
            )

    if not cwe_groups:
        twin.add_edge(TwinEdge("internet_entry", "app_runtime", relation="baseline_http", verified=True))

    baseline_risk = twin.estimate_blast_radius("internet_entry")

    # 2. 방어 조치별 리스크 감소량 시뮬레이션 (결정론적·설명 가능한 패치 우선순위 산출)
    defense_roadmap: list[dict[str, Any]] = []
    for cwe, items in cwe_groups.items():
        node_id = f"surface_{cwe.lower().replace('-', '_')}"
        seg = twin.compare_segmentation_effect(
            "internet_entry",
            edges_to_block=[("internet_entry", node_id), (node_id, "app_runtime")],
        )
        delta = round(max(0.0, float(seg["impact_reduction"])), 2)
        before_imp = float(seg["before_impact"])
        pct = round((delta / before_imp) * 100.0, 1) if before_imp > 0 else 0.0
        meta = ATTACK_KNOWLEDGE.get(cwe, DEFAULT_ATTACK_META)
        defense_roadmap.append(
            {
                "cwe_id": cwe,
                "affected_count": len(items),
                "confirmed_count": sum(1 for i in items if i["status"] == "CONFIRMED"),
                "attack_tactic": meta["tactic"],
                "attack_technique": meta["technique"],
                "risk_reduction": delta,
                "risk_reduction_pct": pct,
                "blue_detection": meta["blue_detection"],
                "patch_snippet": meta["patch_snippet"],
            }
        )

    defense_roadmap.sort(
        key=lambda d: (d["confirmed_count"] > 0, d["risk_reduction"], d["affected_count"]),
        reverse=True,
    )

    # 3. ATT&CK 전술별 집계
    tactic_summary: dict[str, int] = {}
    for item in enriched_findings:
        if item["status"] != "FALSE_POSITIVE":
            t = item["attack_tactic"]
            tactic_summary[t] = tactic_summary.get(t, 0) + 1

    # 4. 대표 Attack Path 목록
    attack_paths: list[dict[str, Any]] = []
    for d in defense_roadmap[:8]:
        cwe = d["cwe_id"]
        path_nodes = ["internet_entry", f"surface_{cwe.lower().replace('-', '_')}", "app_runtime"]
        if cwe in high_impact_cwes:
            path_nodes.append("data_store")
        attack_paths.append(
            {
                "cwe_id": cwe,
                "tactic": d["attack_tactic"],
                "technique": d["attack_technique"],
                "path": " -> ".join(path_nodes),
                "confirmed": d["confirmed_count"] > 0,
            }
        )

    return {
        "target": target,
        "total_findings": len(enriched_findings),
        "active_findings": sum(1 for i in enriched_findings if i["status"] != "FALSE_POSITIVE"),
        "confirmed_findings": sum(1 for i in enriched_findings if i["status"] == "CONFIRMED"),
        "baseline_blast_radius": baseline_risk,
        "tactic_summary": tactic_summary,
        "attack_paths": attack_paths,
        "defense_roadmap": defense_roadmap,
        "findings": enriched_findings,
    }
