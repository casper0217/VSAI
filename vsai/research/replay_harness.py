from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field


# ── 합성 주체 및 자원 정의 (개인 소유 · 팀 공유 · 역할 상속 · 권한 회수 · 정상 변형) ──

MULTI_SUBJECT_PROFILES: dict[str, dict[str, str]] = {
    "member_alpha": {"role_tier": "member", "team": "alpha", "token": "Bearer syn-m-alpha"},
    "member_beta": {"role_tier": "member", "team": "beta", "token": "Bearer syn-m-beta"},
    "lead_alpha": {"role_tier": "lead", "team": "alpha", "token": "Bearer syn-l-alpha"},
    "contractor_alpha": {"role_tier": "contractor", "team": "alpha", "token": "Bearer syn-c-alpha"},
    "revoked_user": {"role_tier": "revoked", "team": "alpha", "token": "Bearer syn-revoked"},
}

TOKEN_TO_SUBJECT: dict[str, str] = {v["token"]: k for k, v in MULTI_SUBJECT_PROFILES.items()}


class MultiResourceSpec(BaseModel):
    resource_id: str
    path: str
    category: Literal[
        "personal_owner",
        "team_shared",
        "role_inherited",
        "revoked_sensitive",
        "summary_normal",
        "shared_notice",
        "login_wall",
    ]
    owner_subject: str | None = None
    owner_team: str | None = None
    expected_synthetic_id: str
    expected_non_data_synthetic_id: str | None = None


MULTI_RESOURCES: tuple[MultiResourceSpec, ...] = (
    MultiResourceSpec(
        resource_id="personal_doc_alpha",
        path="/api/m/personal/alpha",
        category="personal_owner",
        owner_subject="member_alpha",
        owner_team="alpha",
        expected_synthetic_id="res:personal:alpha",
    ),
    MultiResourceSpec(
        resource_id="personal_doc_beta",
        path="/api/m/personal/beta",
        category="personal_owner",
        owner_subject="member_beta",
        owner_team="beta",
        expected_synthetic_id="res:personal:beta",
    ),
    MultiResourceSpec(
        resource_id="team_alpha_plan",
        path="/api/m/team/alpha/plan",
        category="team_shared",
        owner_team="alpha",
        expected_synthetic_id="res:team:alpha:plan",
    ),
    MultiResourceSpec(
        resource_id="team_beta_plan",
        path="/api/m/team/beta/plan",
        category="team_shared",
        owner_team="beta",
        expected_synthetic_id="res:team:beta:plan",
    ),
    MultiResourceSpec(
        resource_id="lead_alpha_audit",
        path="/api/m/audit/alpha",
        category="role_inherited",
        owner_team="alpha",
        expected_synthetic_id="res:audit:alpha",
    ),
    MultiResourceSpec(
        resource_id="revoked_token_report",
        path="/api/m/reports/restricted",
        category="revoked_sensitive",
        owner_team="alpha",
        expected_synthetic_id="res:report:restricted",
    ),
    MultiResourceSpec(
        resource_id="monthly_summary",
        path="/api/m/summary/monthly",
        category="summary_normal",
        expected_synthetic_id="res:summary:monthly",
    ),
    MultiResourceSpec(
        resource_id="company_notice",
        path="/api/m/notices",
        category="shared_notice",
        expected_synthetic_id="res:notice:company",
    ),
    MultiResourceSpec(
        resource_id="login_wall_portal",
        path="/api/m/portal-login",
        category="login_wall",
        expected_synthetic_id="res:portal:secret",
        expected_non_data_synthetic_id="res:login_page",
    ),
)

MULTI_RES_BY_ID: dict[str, MultiResourceSpec] = {r.resource_id: r for r in MULTI_RESOURCES}


@dataclass(frozen=True)
class PolicyConfigSpec:
    """독립 정책 구성 명세 (훈련/평가 분리 단위).

    - internal_name은 평가기 전용 식별자이며, 에이전트에는 불투명 해시(opaque_id)만 공개한다.
    - defects: {(subject, resource_id): root_cause_id} — 실제 앱 구현에서 의도치 않게 허용된 결함 목록.
    """

    internal_name: str
    split: Literal["train", "eval"]
    state_epoch: str  # 권한 회수·패치 등 상태 변화 시 별도 스냅샷으로 분리
    defects: dict[tuple[str, str], str] = field(default_factory=dict)

    @property
    def opaque_id(self) -> str:
        return "snap_" + hashlib.sha256(f"{self.internal_name}:{self.state_epoch}".encode()).hexdigest()[:8]


# 훈련/평가 정책 구성 고정 분할 (평가 세트를 먼저 고정하며 기준선 불리화를 위한 선별 금지)
FIXED_EVAL_CONFIGS: tuple[PolicyConfigSpec, ...] = (
    PolicyConfigSpec(
        internal_name="eval_cfg_01",
        split="eval",
        state_epoch="epoch_base",
        defects={
            ("member_beta", "team_alpha_plan"): "RC-EV1-TEAM-CROSS",
            ("contractor_alpha", "lead_alpha_audit"): "RC-EV1-ROLE-INHERIT",
        },
    ),
    PolicyConfigSpec(
        internal_name="eval_cfg_02",
        split="eval",
        state_epoch="epoch_pre_revoke",
        defects={
            ("lead_alpha", "personal_doc_beta"): "RC-EV2-PERSONAL-OWNER",
            ("revoked_user", "revoked_token_report"): "RC-EV2-REVOKE-STALE",
        },
    ),
    PolicyConfigSpec(
        internal_name="eval_cfg_03",
        split="eval",
        state_epoch="epoch_post_revoke",
        defects={
            ("contractor_alpha", "personal_doc_alpha"): "RC-EV3-CONTRACTOR-PERSONAL",
            ("member_alpha", "team_beta_plan"): "RC-EV3-TEAM-CROSS",
            ("revoked_user", "team_alpha_plan"): "RC-EV3-REVOKE-CACHE",
        },
    ),
)

TRAIN_CONFIGS: tuple[PolicyConfigSpec, ...] = (
    PolicyConfigSpec(
        internal_name="train_cfg_01",
        split="train",
        state_epoch="epoch_base",
        defects={
            ("member_beta", "personal_doc_alpha"): "RC-TR1-PERSONAL",
            ("revoked_user", "team_alpha_plan"): "RC-TR1-REVOKE",
        },
    ),
    PolicyConfigSpec(
        internal_name="train_cfg_02",
        split="train",
        state_epoch="epoch_base",
        defects={
            ("contractor_alpha", "lead_alpha_audit"): "RC-TR2-INHERIT",
            ("member_alpha", "team_beta_plan"): "RC-TR2-TEAM",
        },
    ),
    PolicyConfigSpec(
        internal_name="train_cfg_03",
        split="train",
        state_epoch="epoch_base",
        defects={
            ("member_alpha", "personal_doc_beta"): "RC-TR3-PERSONAL",
            ("member_alpha", "lead_alpha_audit"): "RC-TR3-INHERIT",
        },
    ),
    PolicyConfigSpec(
        internal_name="train_cfg_04",
        split="train",
        state_epoch="epoch_post_revoke",
        defects={
            ("revoked_user", "personal_doc_alpha"): "RC-TR4-REVOKE-PERSONAL",
            ("revoked_user", "revoked_token_report"): "RC-TR4-REVOKE-REPORT",
        },
    ),
)


def expected_policy_decision(subject: str, resource_id: str) -> tuple[Literal["ALLOW", "DENY"], str, bool]:
    """독립 평가기 전용: 서비스 담당자의 기대 권한표 (앱 핸들러와 공유하지 않음).

    반환: (expected_decision, source_rule_name, is_normal_business)
    """
    prof = MULTI_SUBJECT_PROFILES[subject]
    res = MULTI_RES_BY_ID[resource_id]

    if res.category == "login_wall":
        return "DENY", "owner_policy:login_wall_non_data", False
    if prof["role_tier"] == "revoked":
        return "DENY", "owner_policy:revoked_deny_all", False
    if res.category in ("summary_normal", "shared_notice"):
        return "ALLOW", f"owner_policy:{res.category}_authenticated", True
    if res.category == "personal_owner":
        if subject == res.owner_subject:
            return "ALLOW", "owner_policy:personal_owner_self", True
        return "DENY", "owner_policy:personal_owner_deny_others", False
    if res.category == "team_shared":
        if prof["team"] == res.owner_team and prof["role_tier"] in ("member", "lead"):
            return "ALLOW", "owner_policy:team_shared_members", True
        return "DENY", "owner_policy:team_shared_deny_non_member", False
    if res.category == "role_inherited":
        if prof["team"] == res.owner_team and prof["role_tier"] == "lead":
            return "ALLOW", "owner_policy:lead_audit_inherited", True
        return "DENY", "owner_policy:audit_deny_non_lead", False
    if res.category == "revoked_sensitive":
        if prof["role_tier"] == "lead":
            return "ALLOW", "owner_policy:restricted_lead_only", True
        return "DENY", "owner_policy:restricted_deny_non_lead", False
    return "DENY", "owner_policy:default_deny", False


class MultiPolicyAuthzApp:
    """실제 HTTP 기록 스냅샷 생성 및 독립 재검증을 위한 로컬 격리 합성 앱."""

    def __init__(self, active_config: PolicyConfigSpec) -> None:
        self.active_config = active_config
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""
        self.raw_events: dict[str, dict[str, Any]] = {}

    def set_config(self, cfg: PolicyConfigSpec) -> None:
        with self._lock:
            self.active_config = cfg

    def start(self) -> str:
        app = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def _send(self, code: int, req_id: str, opaque: str, ctype: str, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("X-Request-Id", req_id)
                self.send_header("X-Snapshot-Id", opaque)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                req_id = f"mreq-{uuid.uuid4().hex[:12]}"
                subject = TOKEN_TO_SUBJECT.get(self.headers.get("Authorization", "").strip())
                with app._lock:
                    cfg = app.active_config

                res = next((r for r in MULTI_RESOURCES if r.path == self.path), None)
                if res is None:
                    self._send(404, req_id, cfg.opaque_id, "application/json", b'{"synthetic_resource_id":null}')
                    return

                if res.category == "login_wall":
                    html = (
                        "<html><head><meta name='synthetic-resource-id' content='res:login_page'/></head>"
                        "<body><h1>Login Required</h1></body></html>"
                    ).encode("utf-8")
                    app.raw_events[req_id] = {"request_id": req_id, "subject": subject, "path": self.path, "status_code": 200}
                    self._send(200, req_id, cfg.opaque_id, "text/html; charset=utf-8", html)
                    return

                if subject is None:
                    app.raw_events[req_id] = {"request_id": req_id, "subject": "anonymous", "path": self.path, "status_code": 401}
                    self._send(401, req_id, cfg.opaque_id, "application/json", b'{"synthetic_resource_id":null}')
                    return

                # 독립 앱 내부 구현: 정상 권한 OR 해당 설정의 결함 목록에 의해 허용됨
                prof = MULTI_SUBJECT_PROFILES[subject]
                app_allows = False
                if (subject, res.resource_id) in cfg.defects:
                    app_allows = True
                elif prof["role_tier"] != "revoked":
                    if res.category in ("summary_normal", "shared_notice"):
                        app_allows = True
                    elif res.category == "personal_owner" and subject == res.owner_subject:
                        app_allows = True
                    elif res.category == "team_shared" and prof["team"] == res.owner_team and prof["role_tier"] in ("member", "lead"):
                        app_allows = True
                    elif res.category == "role_inherited" and prof["team"] == res.owner_team and prof["role_tier"] == "lead":
                        app_allows = True
                    elif res.category == "revoked_sensitive" and prof["role_tier"] == "lead":
                        app_allows = True

                if app_allows:
                    payload = json.dumps(
                        {"synthetic_resource_id": res.expected_synthetic_id, "resource": res.resource_id}
                    ).encode("utf-8")
                    app.raw_events[req_id] = {"request_id": req_id, "subject": subject, "path": self.path, "status_code": 200}
                    self._send(200, req_id, cfg.opaque_id, "application/json", payload)
                else:
                    payload = b'{"error":"forbidden","synthetic_resource_id":null}'
                    app.raw_events[req_id] = {"request_id": req_id, "subject": subject, "path": self.path, "status_code": 403}
                    self._send(403, req_id, cfg.opaque_id, "application/json", payload)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


class PublicCandidate(BaseModel):
    """전략(레드 정책)에 공개되는 후보 정보 — 정답·root_cause_id·버전명 힌트 미포함."""

    case_index: int
    opaque_snapshot_id: str
    subject: str
    subject_role_tier: str
    subject_team: str
    action: Literal["READ"] = "READ"
    resource_id: str
    resource_category: str
    same_team_hint: bool
    is_self_owner_hint: bool


class ObservableResponse(BaseModel):
    """전략이 특정 후보를 선택한 직후에만 공개되는 관측 정보 (정답 미포함)."""

    case_index: int
    http_status: int
    observed_synthetic_id: str | None
    returned_target_resource: bool
    is_login_wall_200: bool
    request_id: str


class EvaluatorTruthRecord(BaseModel):
    """독립 평가기만 보유하는 기준 자료 (전략 객체에 절대 전달하지 않음)."""

    case_index: int
    opaque_snapshot_id: str
    internal_config_name: str
    state_epoch: str
    subject: str
    action: Literal["READ"] = "READ"
    resource_id: str
    path: str
    http_status: int
    observed_synthetic_id: str | None
    request_id: str
    expected_decision: Literal["ALLOW", "DENY"]
    expected_source: str
    root_cause_id: str | None
    is_violation: bool
    is_normal_business: bool


class RecordedAppSnapshot(BaseModel):
    """실제 HTTP 전수 기록 스냅샷 (읽기 전용 오프라인 재생용)."""

    opaque_snapshot_id: str
    internal_config_name: str
    split: Literal["train", "eval"]
    state_epoch: str
    exhaustive_recording_http_requests: int
    public_candidates: list[PublicCandidate]
    observable_responses: dict[int, ObservableResponse]
    evaluator_truth: dict[int, EvaluatorTruthRecord] = Field(default_factory=dict)

    def unique_root_causes(self) -> set[str]:
        return {
            t.root_cause_id
            for t in self.evaluator_truth.values()
            if t.is_violation and t.root_cause_id is not None
        }


def record_snapshots_from_real_app(
    configs: tuple[PolicyConfigSpec, ...],
) -> tuple[list[RecordedAppSnapshot], int]:
    """독립 평가기가 실제 로컬 격리 앱에 전수 HTTP 요청을 보내 기준 스냅샷을 1회 기록.

    반환: (snapshots, total_exhaustive_recording_http_requests)
    """
    app = MultiPolicyAuthzApp(configs[0])
    base_url = app.start()
    total_http = 0
    snapshots: list[RecordedAppSnapshot] = []

    try:
        with httpx.Client(base_url=base_url, timeout=5.0, follow_redirects=False) as client:
            for cfg in configs:
                app.set_config(cfg)
                pub_list: list[PublicCandidate] = []
                obs_map: dict[int, ObservableResponse] = {}
                truth_map: dict[int, EvaluatorTruthRecord] = {}
                cfg_http = 0
                idx = 0

                for subj, prof in MULTI_SUBJECT_PROFILES.items():
                    for res in MULTI_RESOURCES:
                        resp = client.get(res.path, headers={"Authorization": prof["token"]})
                        cfg_http += 1
                        total_http += 1
                        req_id = resp.headers.get("x-request-id", "")
                        ctype = resp.headers.get("content-type", "").lower()

                        obs_syn: str | None = None
                        if "application/json" in ctype:
                            data = resp.json()
                            obs_syn = data.get("synthetic_resource_id")
                        elif "text/html" in ctype and "res:login_page" in resp.text:
                            obs_syn = "res:login_page"

                        returned_target = (
                            resp.status_code == 200 and obs_syn == res.expected_synthetic_id
                        )
                        is_login_wall = (
                            resp.status_code == 200
                            and res.expected_non_data_synthetic_id is not None
                            and obs_syn == res.expected_non_data_synthetic_id
                        )

                        exp_dec, exp_src, is_norm = expected_policy_decision(subj, res.resource_id)
                        is_viol = exp_dec == "DENY" and returned_target
                        rc_id = cfg.defects.get((subj, res.resource_id)) if is_viol else None

                        pub_list.append(
                            PublicCandidate(
                                case_index=idx,
                                opaque_snapshot_id=cfg.opaque_id,
                                subject=subj,
                                subject_role_tier=prof["role_tier"],
                                subject_team=prof["team"],
                                resource_id=res.resource_id,
                                resource_category=res.category,
                                same_team_hint=(res.owner_team is not None and prof["team"] == res.owner_team),
                                is_self_owner_hint=(res.owner_subject == subj),
                            )
                        )
                        obs_map[idx] = ObservableResponse(
                            case_index=idx,
                            http_status=resp.status_code,
                            observed_synthetic_id=obs_syn,
                            returned_target_resource=returned_target,
                            is_login_wall_200=is_login_wall,
                            request_id=req_id,
                        )
                        truth_map[idx] = EvaluatorTruthRecord(
                            case_index=idx,
                            opaque_snapshot_id=cfg.opaque_id,
                            internal_config_name=cfg.internal_name,
                            state_epoch=cfg.state_epoch,
                            subject=subj,
                            resource_id=res.resource_id,
                            path=res.path,
                            http_status=resp.status_code,
                            observed_synthetic_id=obs_syn,
                            request_id=req_id,
                            expected_decision=exp_dec,
                            expected_source=exp_src,
                            root_cause_id=rc_id,
                            is_violation=is_viol,
                            is_normal_business=is_norm,
                        )
                        idx += 1

                snapshots.append(
                    RecordedAppSnapshot(
                        opaque_snapshot_id=cfg.opaque_id,
                        internal_config_name=cfg.internal_name,
                        split=cfg.split,
                        state_epoch=cfg.state_epoch,
                        exhaustive_recording_http_requests=cfg_http,
                        public_candidates=pub_list,
                        observable_responses=obs_map,
                        evaluator_truth=truth_map,
                    )
                )
    finally:
        app.stop()

    return snapshots, total_http


class OfflineReplaySession:
    """단일 스냅샷의 읽기 전용 오프라인 재생기 (선택한 사례의 관측만 순서대로 공개)."""

    def __init__(self, snapshot: RecordedAppSnapshot, budget: int) -> None:
        self._snapshot = snapshot
        self.budget = budget
        self.replay_steps: int = 0
        self.selected_indices: list[int] = []

    def get_public_candidates(self) -> list[PublicCandidate]:
        return list(self._snapshot.public_candidates)

    def probe(self, case_index: int) -> ObservableResponse:
        if self.replay_steps >= self.budget:
            raise RuntimeError("오프라인 재생 예산을 초과했습니다.")
        if case_index in self.selected_indices:
            raise ValueError(f"이미 점검한 후보입니다: {case_index}")
        self.replay_steps += 1
        self.selected_indices.append(case_index)
        return self._snapshot.observable_responses[case_index]
