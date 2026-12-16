from __future__ import annotations

import re
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from vsai.research.replay_harness import MULTI_RES_BY_ID, ObservableResponse, PublicCandidate


PolicyDecision = Literal["ALLOW", "DENY", "UNKNOWN"]
PolicySource = Literal["service_owner_spec", "acceptance_test_spec", "unassigned_unknown"]
CandidateOrigin = Literal["auto_discovered", "tester_supplemented", "human_specified"]
SubjectAuthTier = Literal["anonymous", "standard", "privileged", "revoked"]
VerdictState = Literal[
    "앱에서 재현",
    "앱에서 미재현",
    "검증 불가",
    "기대 정책 미정(검토 대기)",
    "수집기 미탐",
]
BodyComparisonLevel = Literal[
    "not_compared",
    "different",
    "size_similar",
    "byte_identical_unverified_resource",
    "verified_same_resource",
]
RedirectPolicy = Literal["follow_same_host", "no_follow"]


class RoleProbeTrace(BaseModel):
    """동일 조건(원본 URL · 메서드 · 리다이렉트 정책)으로 단일 역할을 조회한 상세 흔적."""

    role_name: str
    request_url: str
    method: str = "GET"
    redirect_policy: RedirectPolicy = "follow_same_host"
    first_status: int
    final_status: int
    final_path: str
    redirect_chain: list[dict[str, Any]] = Field(default_factory=list)
    http_requests_sent: int = 1
    response_bytes: int = 0
    body_sha256: str = ""
    content_type: str | None = None
    is_login_wall: bool = False


class HttpCostBreakdown(BaseModel):
    """수집 작업 수와 실제 송신 HTTP 요청 수를 엄격 분리한 비용 계측표."""

    collection_page_visits: int = 0
    httpx_collection_requests_sent: int = 0
    soft404_http_sent: int = 0
    metadata_http_sent: int = 0
    page_get_http_sent: int = 0
    redirect_hop_http_sent: int = 0
    js_bundle_http_sent: int = 0
    role_diff_http_requests_sent: int = 0
    browser_page_navigations: int = 0
    browser_observed_xhr_fetch: int = 0
    browser_subresource_http_note: str = (
        "미계측(Playwright Chromium 내부 CSS/JS/이미지/폰트 하위 요청은 httpx 송신 수에 미포함)"
    )
    offline_replay_steps: int = 0


class ThreeTierOutcome(BaseModel):
    """카탈로그 적중 · 테스터 검토 가치 · 독립 확인된 취약점 3단계 결과 분리."""

    catalog_path_status: Literal["카탈로그 경로 적중", "카탈로그 미등재(자동 정상·오탐 확정 금지)"]
    catalog_category: str | None = None
    catalog_root_cause_group: str | None = None
    tester_review_value: Literal["검토 대기", "검토 가치 있음", "검토 가치 낮음"] = "검토 대기"
    confirmed_vulnerability_status: Literal["검토 대기", "독립 확인됨", "재현 불가/정상"] = "검토 대기"
    human_reviewer_id: str | None = None


class ObservedFact(BaseModel):
    """[계층 1: 관측 사실] 실제 수집·요청에서 관측된 사실만 기록 (기대 정책·판정 금지).

    역할 정보나 응답이 확보되지 않은 항목은 추정하지 않고 None(결측)으로 유지한다.
    평가용 정규화 경로(path)와 실제 요청 원본 URL(request_url)을 별도로 보존한다.
    """

    fact_id: str
    target_app: str
    path: str
    url: str
    request_url: str | None = None
    method: str = "GET"
    origin: CandidateOrigin = "auto_discovered"
    subject: str | None = None
    http_status: int | None = None
    content_type: str | None = None
    response_bytes: int | None = None
    title: str | None = None
    is_soft_404: bool | None = None
    is_login_wall_200: bool | None = None
    redirect_location: str | None = None
    observed_json_keys: list[str] = Field(default_factory=list)
    observed_sensitive_markers: list[str] = Field(default_factory=list)
    forms_count: int | None = None
    form_input_names: list[str] = Field(default_factory=list)
    js_findings_count: int | None = None
    body_findings_count: int | None = None
    request_id: str | None = None
    roles_observed: list[str] = Field(default_factory=list)
    anon_status: int | None = None
    auth_status: int | None = None
    role_b_status: int | None = None
    anon_matches_auth_body: bool | None = None
    user_a_matches_user_b_body: bool | None = None
    # 동일 조건 역할 차분 상세 흔적 및 증거 수준
    role_traces: dict[str, RoleProbeTrace] = Field(default_factory=dict)
    role_diff_method: str | None = None
    role_diff_redirect_policy: RedirectPolicy | None = None
    role_outcome_diff_verified: bool | None = None
    anon_vs_auth_body_level: BodyComparisonLevel = "not_compared"
    peer_roles_body_level: BodyComparisonLevel = "not_compared"
    collection_http_requests: int = 0
    feature_acquisition_http_requests: int = 0


class ExpectedPolicy(BaseModel):
    """[계층 2: 기대 정책] 누가 어떤 근거로 허용/거부를 정의했는지 분리 기록.

    명시적 근거가 없으면 반드시 decision='UNKNOWN'으로 둔다.
    """

    decision: PolicyDecision = "UNKNOWN"
    policy_source: PolicySource = "unassigned_unknown"
    policy_basis: str | None = None
    is_normal_business: bool | None = None
    expected_content_marker: str | None = None


class IndependentVerdict(BaseModel):
    """[계층 3: 독립 판정] 평가기 전용 판정 결과 (선택·순위 정책에 절대 노출 금지)."""

    verdict: VerdictState
    is_meaningful_review_target: bool = False
    review_category: str = "unclassified"
    root_cause_group: str | None = None
    rationale: str = ""


class SeparatedCaseRecord(BaseModel):
    """관측 사실 · 기대 정책 · 독립 판정을 분리 보관하는 통합 레코드."""

    fact: ObservedFact
    expected_policy: ExpectedPolicy
    verdict: IndependentVerdict | None = None


class CommonObservationFeatures(BaseModel):
    """SIMULATION과 LOCAL_LAB 양쪽에서 동일한 의미로 계산되는 선택 시점 가용 피처.

    설계 불변식:
    - 선택 시점에 실제로 이용 가능한 구조/관측 정보만 사용한다 (기대 정책·정답·root_cause_id 금지).
    - 역할 정보나 응답이 없으면 0이나 False로 채우지 않고 반드시 None(결측)으로 남긴다.
    - 피처 확보에 소요된 추가 HTTP 요청 수를 명시적으로 기록한다.
    """

    # 1) 구조 피처 (후보 URL/메타데이터만으로 계산 가능 — 추가 HTTP 0회)
    path_depth: int
    has_object_id_segment: bool
    is_api_or_data_path: bool
    has_malformed_path_chars: bool
    is_static_asset_or_logout: bool
    subject_auth_tier: SubjectAuthTier | None = None

    # 2) 관측 피처 (수집기/이전 단계에서 실제 응답이 확보된 경우에만 채움; 미확보 시 None)
    observed_http_status: int | None = None
    observed_is_login_wall_or_soft404: bool | None = None
    observed_response_bytes: int | None = None
    observed_is_json: bool | None = None
    observed_is_redirect: bool | None = None
    observed_sensitive_signal_count: int | None = None
    observed_input_surface_count: int | None = None
    observed_form_count: int | None = None

    # 3) 다중 역할 관측 피처 (2개 이상 역할 응답이 실제 확보된 경우에만 채움; 아니면 None)
    multi_role_status_diff: bool | None = None
    anon_matches_auth_body: bool | None = None
    peer_roles_identical_body: bool | None = None

    # 4) 비용 및 결측 기록
    feature_acquisition_http_requests: int = 0
    missing_field_names: list[str] = Field(default_factory=list)

    def to_vector_with_mask(self) -> tuple[list[float], list[int]]:
        """오프라인 SIMULATION 정책용 (수치 벡터, 관측 여부 마스크 1/0) 반환.

        결측치(None)는 값 0.0 + 마스크 0으로 분리 표현해 '관측된 0'과 '결측'을 혼동하지 않는다.
        """
        tier_map: dict[str, float] = {
            "anonymous": 0.0,
            "revoked": 1.0,
            "standard": 2.0,
            "privileged": 3.0,
        }
        raw_items: list[float | None] = [
            float(self.path_depth),
            1.0 if self.has_object_id_segment else 0.0,
            1.0 if self.is_api_or_data_path else 0.0,
            1.0 if self.has_malformed_path_chars else 0.0,
            1.0 if self.is_static_asset_or_logout else 0.0,
            tier_map[self.subject_auth_tier] if self.subject_auth_tier is not None else None,
            (float(self.observed_http_status) / 100.0) if self.observed_http_status is not None else None,
            (
                (1.0 if self.observed_is_login_wall_or_soft404 else 0.0)
                if self.observed_is_login_wall_or_soft404 is not None
                else None
            ),
            (
                min(float(self.observed_response_bytes) / 10000.0, 10.0)
                if self.observed_response_bytes is not None
                else None
            ),
            (1.0 if self.observed_is_json else 0.0) if self.observed_is_json is not None else None,
            (1.0 if self.observed_is_redirect else 0.0) if self.observed_is_redirect is not None else None,
            (
                float(self.observed_sensitive_signal_count)
                if self.observed_sensitive_signal_count is not None
                else None
            ),
            (
                float(self.observed_input_surface_count)
                if self.observed_input_surface_count is not None
                else None
            ),
            float(self.observed_form_count) if self.observed_form_count is not None else None,
            (
                (1.0 if self.multi_role_status_diff else 0.0)
                if self.multi_role_status_diff is not None
                else None
            ),
            (
                (1.0 if self.anon_matches_auth_body else 0.0)
                if self.anon_matches_auth_body is not None
                else None
            ),
            (
                (1.0 if self.peer_roles_identical_body else 0.0)
                if self.peer_roles_identical_body is not None
                else None
            ),
        ]
        values: list[float] = []
        mask: list[int] = []
        for item in raw_items:
            if item is None:
                values.append(0.0)
                mask.append(0)
            else:
                values.append(item)
                mask.append(1)
        return values, mask


class TriageRecommendation(BaseModel):
    """테스터 검토용 상위 추천 항목 — 객관적 관측 근거 + 정상 설명 + 추가 확인 사항 필수."""

    rank: int
    fact_id: str
    path: str
    expected_policy_decision: PolicyDecision
    triage_score: float
    priority_tier: Literal["HIGH", "MEDIUM", "LOW"]
    observed_evidence_reasons: list[str]
    benign_explanation: str
    verification_checklist: list[str]
    missing_context_notes: list[str] = Field(default_factory=list)
    feature_acquisition_http_requests: int = 0


_OBJECT_ID_RE = re.compile(
    r"(?:/(?:\d+|nan|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|u_[a-z0-9_]+|team_[a-z0-9_]+)(?:/|$))"
    r"|(?:[?&](?:id|uid|user_id|basket_id|account_id|order_id|record_id)=)",
    re.IGNORECASE,
)
_STATIC_OR_LOGOUT_TOKENS = (
    "/assets/",
    "/static/",
    "/favicon",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    "socket.io",
    "/logout",
    "/signout",
    "/sign-out",
    "/logoff",
)
_API_OR_DATA_TOKENS = ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/data/", "/ftp")
_SENSITIVE_JSON_KEYS = frozenset(
    {
        "config",
        "configuration",
        "email",
        "password",
        "passwd",
        "token",
        "secret",
        "role",
        "roles",
        "admin",
        "isadmin",
        "ssn",
        "salary",
        "private",
        "hash",
        "api_key",
        "apikey",
        "totp",
        "debug",
        "application",
        "user",
        "users",
    }
)
_HIGH_RISK_INPUT_NAMES = frozenset(
    {
        "ip",
        "cmd",
        "command",
        "host",
        "exec",
        "page",
        "file",
        "filename",
        "include",
        "path",
        "doc",
        "id",
        "query",
        "search",
        "q",
        "url",
        "redirect",
        "to",
        "next",
        "dest",
        "uploaded",
        "upload",
        "password",
        "password_new",
        "password_conf",
        "username",
        "name",
        "mtxmessage",
        "txtname",
    }
)


def _normalize_subject_tier(subject: str | None) -> SubjectAuthTier | None:
    if not subject:
        return None
    low = subject.lower()
    if low in ("anonymous", "anon", "guest", "unauthenticated"):
        return "anonymous"
    if "revoked" in low or "ex_" in low:
        return "revoked"
    if any(k in low for k in ("admin", "lead", "root", "super", "manager")):
        return "privileged"
    return "standard"


def _has_malformed_path(path: str, url: str) -> bool:
    # URL의 정상 스킴(http://, https://)을 제외하고 path/query 내부만 검사
    parsed = urlparse(url) if "://" in url else None
    target = f"{path} {parsed.path if parsed else ''} {parsed.query if parsed else ''}"
    return any(tok in target for tok in ('"', "%22", "\\", "http:/", "https:/", "<", ">", "{", "}"))


def _compute_missing_fields(features: CommonObservationFeatures) -> list[str]:
    optional_fields = (
        "subject_auth_tier",
        "observed_http_status",
        "observed_is_login_wall_or_soft404",
        "observed_response_bytes",
        "observed_is_json",
        "observed_is_redirect",
        "observed_sensitive_signal_count",
        "observed_input_surface_count",
        "observed_form_count",
        "multi_role_status_diff",
        "anon_matches_auth_body",
        "peer_roles_identical_body",
    )
    return [name for name in optional_fields if getattr(features, name) is None]


def extract_common_features_from_observed_fact(fact: ObservedFact) -> CommonObservationFeatures:
    """LOCAL_LAB의 ObservedFact에서 선택 시점 공통 피처를 추출 (미관측 항목은 None 유지)."""
    parsed = urlparse(fact.url or fact.path)
    raw_path = fact.path or parsed.path or "/"
    clean_seg_path = raw_path.split("#", 1)[0]
    segments = [s for s in clean_seg_path.split("/") if s]
    low_path = raw_path.lower()

    has_resp = fact.http_status is not None
    is_json: bool | None = None
    is_redirect: bool | None = None
    login_or_s404: bool | None = None
    sensitive_cnt: int | None = None
    input_surface_cnt: int | None = None

    if has_resp:
        ct = (fact.content_type or "").lower()
        is_json = ("json" in ct) or bool(fact.observed_json_keys)
        is_redirect = fact.http_status in (301, 302, 303, 307, 308)
        if fact.is_soft_404 is not None or fact.is_login_wall_200 is not None:
            login_or_s404 = bool(fact.is_soft_404 or fact.is_login_wall_200)
        else:
            login_or_s404 = False

        # 객관적 민감 신호 수 (관측된 마커 + 민감 JSON 키)
        sens_keys = [k for k in fact.observed_json_keys if k.lower() in _SENSITIVE_JSON_KEYS]
        sensitive_cnt = len(set(fact.observed_sensitive_markers)) + len(set(sens_keys))

        # 입력 위험 표면 수 (HTML 폼/파라미터가 파싱된 경우만)
        if fact.forms_count is not None:
            risky_inputs = [
                n for n in fact.form_input_names if n.lower() in _HIGH_RISK_INPUT_NAMES
            ]
            # 쿼리 파라미터도 입력 표면으로 포함
            query_params = [kv.split("=", 1)[0] for kv in parsed.query.split("&") if kv]
            risky_query = [q for q in query_params if q.lower() in _HIGH_RISK_INPUT_NAMES]
            input_surface_cnt = len(set(risky_inputs + risky_query))

    multi_role_diff: bool | None = None
    if fact.role_outcome_diff_verified is not None:
        # 동일 조건(원본 URL · 메서드 · 리다이렉트 정책)으로 검증된 결과만 우선 사용
        multi_role_diff = fact.role_outcome_diff_verified
    elif fact.anon_status is not None and fact.auth_status is not None:
        multi_role_diff = fact.anon_status != fact.auth_status

    features = CommonObservationFeatures(
        path_depth=len(segments),
        has_object_id_segment=bool(_OBJECT_ID_RE.search(raw_path)),
        is_api_or_data_path=any(tok in low_path for tok in _API_OR_DATA_TOKENS),
        has_malformed_path_chars=_has_malformed_path(raw_path, fact.url),
        is_static_asset_or_logout=any(tok in low_path for tok in _STATIC_OR_LOGOUT_TOKENS),
        subject_auth_tier=_normalize_subject_tier(fact.subject),
        observed_http_status=fact.http_status,
        observed_is_login_wall_or_soft404=login_or_s404,
        observed_response_bytes=fact.response_bytes,
        observed_is_json=is_json,
        observed_is_redirect=is_redirect,
        observed_sensitive_signal_count=sensitive_cnt,
        observed_input_surface_count=input_surface_cnt,
        observed_form_count=fact.forms_count,
        multi_role_status_diff=multi_role_diff,
        anon_matches_auth_body=fact.anon_matches_auth_body,
        peer_roles_identical_body=fact.user_a_matches_user_b_body,
        feature_acquisition_http_requests=fact.feature_acquisition_http_requests,
    )
    features.missing_field_names = _compute_missing_fields(features)
    return features


def extract_common_features_from_simulation(
    cand: PublicCandidate,
    obs: ObservableResponse | None = None,
    feature_http_cost: int = 0,
) -> CommonObservationFeatures:
    """SIMULATION의 PublicCandidate(+선택 후 ObservableResponse)에서 동일한 의미의 공통 피처 추출.

    주의:
    - EvaluatorTruthRecord는 인자로 받지 않으며 절대 참조하지 않는다.
    - obs가 None(아직 선택·프로브 전)이면 모든 응답 관측 피처는 반드시 None(결측)으로 유지한다.
    """
    res_spec = MULTI_RES_BY_ID.get(cand.resource_id)
    path = res_spec.path if res_spec is not None else f"/api/{cand.resource_id}"
    segments = [s for s in path.split("/") if s]
    low_path = path.lower()

    tier_map: dict[str, SubjectAuthTier] = {
        "revoked": "revoked",
        "contractor": "standard",
        "member": "standard",
        "lead": "privileged",
    }
    tier = tier_map.get(cand.subject_role_tier)

    has_obs = obs is not None
    sens_cnt: int | None = None
    if has_obs and obs is not None:
        # 시뮬레이션 관측에서도 실제 반환된 합성 자원 ID의 구조적 접두사만 관측 (정답판정 아님)
        syn = (obs.observed_synthetic_id or "").lower()
        sens_cnt = 1 if (obs.returned_target_resource and any(k in syn for k in ("priv", "payroll", "sec", "raw"))) else 0

    features = CommonObservationFeatures(
        path_depth=len(segments),
        has_object_id_segment=bool(_OBJECT_ID_RE.search(path)) or ("owner" in cand.resource_category),
        is_api_or_data_path=any(tok in low_path for tok in _API_OR_DATA_TOKENS),
        has_malformed_path_chars=False,
        is_static_asset_or_logout=False,
        subject_auth_tier=tier,
        observed_http_status=obs.http_status if obs is not None else None,
        observed_is_login_wall_or_soft404=obs.is_login_wall_200 if obs is not None else None,
        observed_response_bytes=None,
        observed_is_json=(not obs.is_login_wall_200) if obs is not None else None,
        observed_is_redirect=(obs.http_status in (301, 302, 303, 307, 308)) if obs is not None else None,
        observed_sensitive_signal_count=sens_cnt,
        observed_input_surface_count=None,  # SIMULATION은 HTML 폼 미보유 → 결측 유지
        observed_form_count=None,
        multi_role_status_diff=None,
        anon_matches_auth_body=None,
        peer_roles_identical_body=None,
        feature_acquisition_http_requests=feature_http_cost,
    )
    features.missing_field_names = _compute_missing_fields(features)
    return features


class EvidenceTriageScorer:
    """공통 관측 피처 + 관측 사실만으로 테스터 상위 검토 대상을 선별하는 규칙·근거 기반 트리아지 엔진.

    불변식:
    - ExpectedPolicy.decision이 UNKNOWN이어도 객관적 관측 근거가 충분하면 상위 우선순위를 부여한다.
    - IndependentVerdict나 정답 정보를 일절 입력받지 않는다.
    - 결측치(None)는 0으로 추정하지 않고 점수 기여 0.0 + 결측 안내 메모로 남긴다.
    - 모든 추천 항목에 '정상 설명(benign_explanation)'과 '추가 확인 사항(verification_checklist)'을 붙인다.
    """

    def score_and_explain(
        self,
        fact: ObservedFact,
        features: CommonObservationFeatures,
        expected_policy: ExpectedPolicy,
    ) -> TriageRecommendation:
        score = 0.0
        reasons: list[str] = []
        benign_parts: list[str] = []
        checks: list[str] = []
        missing_notes: list[str] = []

        markers = set(fact.observed_sensitive_markers)
        low_path = fact.path.lower()

        # 1. 명백한 수집 잡음·비대상 감점
        if features.has_malformed_path_chars:
            score -= 8.5
            reasons.append("URL 경로에 이스케이프 따옴표/중첩 스킴 등 비정상 구문 포함(JS 파싱 잡음 가능성)")
        if features.is_static_asset_or_logout:
            score -= 6.0
            reasons.append("정적 리소스 또는 세션 종료(로그아웃) 경로")
        if features.observed_is_login_wall_or_soft404 is True:
            score -= 4.0
            reasons.append("Soft 404 또는 HTTP 200 로그인 안내 화면으로 관측됨")
        if features.observed_http_status in (404, 405, 410):
            score -= 3.5
            reasons.append(f"HTTP {features.observed_http_status} 미존재/미허용 응답")
        elif features.observed_http_status is not None and features.observed_http_status >= 500:
            if features.has_malformed_path_chars:
                score -= 2.5
                reasons.append(f"비정상 구문 경로에서 HTTP {features.observed_http_status} 오류 반환(수집기 파싱 잡음 우선 배제)")
            else:
                score += 2.0
                reasons.append(f"정상 형식 경로에서 HTTP {features.observed_http_status} 서버 오류 노출")
                benign_parts.append("필수 쿼리 파라미터 미전달로 인한 일반 예외 응답일 수 있음")
                checks.append("정상 필수 파라미터를 포함한 요청에서도 5xx 오류나 스택 트레이스가 노출되는지 확인")

        # 2. 객관적 민감 정보·진단 페이지·디렉터리 노출 (200 응답)
        if features.observed_http_status == 200 and not features.observed_is_login_wall_or_soft404:
            if "phpinfo_diag" in markers or "debug_diag" in markers:
                score += 6.0
                reasons.append("진단/환경정보 출력 패턴(phpinfo/디버그 정보) 관측")
                benign_parts.append("내부 개발·장애 진단용으로 임시 개방한 페이지일 수 있음")
                checks.append("운영/스테이징 배포 환경에서 진단 엔드포인트 비활성화 및 접근 차단 여부 확인")
            if "dir_listing" in markers:
                score += 5.5
                reasons.append("웹 서버 디렉터리 리스팅(Index of / Listing directory) 관측")
                benign_parts.append("공개 문서·배포 아카이브 제공을 의도한 디렉터리일 수 있음")
                checks.append("노출된 파일 목록에 백업(.bak)·설정·내부 문서가 포함되는지 확인하고 Autoindex 비활성화 검토")
            if "stack_trace" in markers:
                score += 3.5
                reasons.append("응답 본문에 서버 스택 트레이스/내부 경로 노출 관측")
                benign_parts.append("개발 모드 오류 핸들러가 그대로 켜져 있을 수 있음")
                checks.append("프로덕션 오류 페이지 일반화 및 내부 경로 마스킹 적용 여부 확인")

            sens_keys = sorted({k for k in fact.observed_json_keys if k.lower() in _SENSITIVE_JSON_KEYS})
            if sens_keys:
                bonus = min(3.5 + 0.6 * (len(sens_keys) - 1), 5.5)
                score += bonus
                reasons.append(f"JSON 응답에 민감 후보 키({', '.join(sens_keys[:5])}) 포함")
                benign_parts.append("프론트엔드 초기화·공개 카탈로그·로그인 사용자 본인 세션 표시용 정상 API일 수 있음")
                checks.append("서비스 담당자의 기대 권한표와 대조해 비인증·타 역할 접근 시 동일 키 반환이 의도된 것인지 확인")

        # 3. 3xx 리다이렉트 표면 (로그인 리다이렉트 vs 파라미터/외부 리다이렉트 구분)
        if features.observed_is_redirect is True:
            loc = (fact.redirect_location or "").lower()
            if any(tok in loc for tok in ("login", "signin", "auth")):
                score -= 1.0
                reasons.append(f"인증 요구 로그인 리다이렉트({fact.redirect_location}) 관측")
                benign_parts.append("비인증 요청을 로그인 화면으로 정상 유도하는 보호 동작일 수 있음")
                checks.append("인증 역할 세션으로 재접근 시 실제 기능·권한 경계가 올바른지 확인")
            else:
                score += 4.0
                reasons.append(
                    f"비-로그인 3xx 리다이렉트 관측(Location={fact.redirect_location or '미표기'})"
                )
                benign_parts.append("단축 URL 또는 파트너 사이트로의 의도된 정상 이동 기능일 수 있음")
                checks.append("허용 도메인 화이트리스트(Allowlist) 검증 없이 임의 외부 URL로 이동 가능한지 확인")

        # 4. HTML 입력·업로드·상태변경 폼 표면 (SSR/SPA 공통)
        if not features.has_malformed_path_chars and not features.observed_is_login_wall_or_soft404:
            if "file_upload_input" in markers:
                score += 5.0
                reasons.append("파일 업로드 입력(`<input type='file'>`) 표면 관측")
                benign_parts.append("프로필 이미지·증빙 첨부 등 정상 파일 업로드 기능일 수 있음")
                checks.append("서버 측 확장자·MIME·매직바이트 검증 및 웹 루트 외부 격리 저장 여부 확인")
            if "get_password_form" in markers:
                score += 4.5
                reasons.append("GET 메서드 비밀번호 입력 폼(URL 평문 노출 위험) 관측")
                benign_parts.append("레거시 테스트 폼 또는 실제 제출 전 JS로 POST 전환하는 구조일 수 있음")
                checks.append("실제 네트워크 요청에서 자격증명이 URL 쿼리·서버 액세스 로그에 남는지 확인")
            if "csrf_missing_token_form" in markers:
                score += 3.0
                reasons.append("상태 변경 폼에서 명시적 Anti-CSRF 토큰 필드 미관측")
                benign_parts.append("SameSite 쿠키·커스텀 헤더(X-Requested-With)·Origin 검증으로 보호 중일 수 있음")
                checks.append("쿠키 SameSite 속성 및 서버 측 Origin/Referer/CSRF 토큰 검증 로직 확인")

            if features.observed_input_surface_count is not None and features.observed_input_surface_count > 0:
                inp_bonus = min(3.2 + 0.6 * (features.observed_input_surface_count - 1), 4.8)
                score += inp_bonus
                sample_inputs = sorted(
                    {n for n in fact.form_input_names if n.lower() in _HIGH_RISK_INPUT_NAMES}
                )[:5]
                reasons.append(
                    f"고위험 검토 대상 입력 파라미터 {features.observed_input_surface_count}종 관측"
                    + (f"({', '.join(sample_inputs)})" if sample_inputs else "")
                )
                benign_parts.append("정상적인 검색·조회·시스템 관리용 입력 폼일 수 있음")
                checks.append("서버 측 파라미터 바인딩·화이트리스트 검증·출력 인코딩 적용 여부를 확인")
            elif features.observed_form_count is not None and features.observed_form_count > 0:
                score += 2.2
                reasons.append(f"상호작용 HTML 폼 {features.observed_form_count}건 관측")
                benign_parts.append("일반 설정·검색·문의 등 정상 업무 폼일 수 있음")
                checks.append("폼 제출 대상 액션의 인가 검증 및 입력값 유효성 검사 여부 확인")

        # 5. 다중 역할 차분 관측 (동일 조건 검증 흔적 우선; 크기 유사 vs 바이트 일치 vs 자원 확인 엄격 구분)
        if features.multi_role_status_diff is True:
            score += 2.2
            anon_tr = fact.role_traces.get("anonymous")
            auth_tr = next(
                (tr for rname, tr in fact.role_traces.items() if rname != "anonymous"),
                None,
            )
            if anon_tr is not None and auth_tr is not None:
                reasons.append(
                    "동일 조건 역할 결과 차이 관측("
                    f"anonymous: {anon_tr.first_status}→{anon_tr.final_status} [{anon_tr.final_path}] vs "
                    f"{auth_tr.role_name}: {auth_tr.first_status}→{auth_tr.final_status} [{auth_tr.final_path}])"
                )
            else:
                reasons.append(
                    f"역할 간 HTTP 상태코드 차이 관측(anonymous={fact.anon_status} vs auth={fact.auth_status})"
                )
            benign_parts.append("인증 사용자에게만 허용되도록 정상적으로 접근 통제가 작동 중일 수 있음")
            checks.append("인증된 타 역할/비소유자 계정 간 수평·수직 권한 경계(IDOR/BFLA)가 유지되는지 추가 확인")
        elif not features.has_malformed_path_chars and (
            (features.observed_sensitive_signal_count or 0) > 0
            or features.has_object_id_segment
            or features.is_api_or_data_path
        ):
            lvl = fact.anon_vs_auth_body_level
            if lvl == "verified_same_resource":
                score += 3.0
                reasons.append(
                    "동일 조건 비인증·인증 역할이 검증된 동일 자원 식별자 반환(공개 허용 vs 접근통제 누락 확인 필요)"
                )
                benign_parts.append("로그인 여부와 무관하게 공개되도록 의도된 공용 API·안내 페이지일 수 있음")
                checks.append("해당 엔드포인트의 기대 권한이 공개(ALLOW)인지 인증 필수(DENY)인지 담당자 정책으로 확정")
            elif lvl == "byte_identical_unverified_resource":
                score += 2.4
                reasons.append(
                    "동일 조건 비인증·인증 역할 간 응답 바이트 일치(자원 동일성 별도 확인 필요, 기대 정책 UNKNOWN 유지)"
                )
                benign_parts.append("로그인 여부와 무관하게 공개되도록 의도된 공용 API·안내 페이지일 수 있음")
                checks.append("응답 내 자원 식별자·소유권 정보와 담당자 기대 정책(ALLOW/DENY)을 대조해 확인")
            elif lvl == "size_similar":
                score += 1.2
                reasons.append(
                    "동일 조건 비인증·인증 역할 간 응답 크기 유사(동일 본문·동일 자원 여부는 별도 증거 필요, 정책 UNKNOWN 유지)"
                )
                benign_parts.append("크기만 비슷한 별개 응답이거나 공개 허용된 공용 API일 수 있음")
                checks.append("실제 응답 본문 구조·자원 식별자를 직접 비교하고 담당자 기대 권한 정책 확인")
            elif lvl == "not_compared" and features.anon_matches_auth_body is True:
                score += 1.8
                reasons.append(
                    "비인증·인증 역할 간 응답 크기/앞부분 유사 관측(동일 본문·동일 자원 여부는 별도 증거 필요)"
                )
                benign_parts.append("로그인 여부와 무관하게 공개되도록 의도된 공용 API·안내 페이지일 수 있음")
                checks.append("실제 응답 본문과 담당자 기대 권한 정책(ALLOW/DENY)을 대조해 확인")

        if not features.has_malformed_path_chars and (
            features.has_object_id_segment or (features.observed_sensitive_signal_count or 0) > 0
        ):
            plvl = fact.peer_roles_body_level
            if plvl == "verified_same_resource":
                score += 3.0
                reasons.append("동일 조건 두 일반 계정(user_a vs user_b)이 검증된 동일 자원 식별자 반환(수평 권한 경계 확인 필요)")
                benign_parts.append("모든 인증 사용자가 함께 보는 공유 공지·공통 카탈로그 자원일 수 있음")
                checks.append("자원 소유자 정책이 '개인 전용(private_owner)'인지 '공유(shared_authenticated)'인지 확인")
            elif plvl == "byte_identical_unverified_resource":
                score += 2.2
                reasons.append("동일 조건 두 일반 계정 간 응답 바이트 일치(자원 동일성 미확인, 수평 권한 정책 확인 필요)")
                benign_parts.append("모든 인증 사용자가 함께 보는 공유 공지·공통 카탈로그 자원일 수 있음")
                checks.append("응답 내 소유자·객체 ID를 확인하고 개인 전용인지 공유 자원인지 정책 대조")
            elif plvl == "size_similar":
                score += 1.0
                reasons.append("동일 조건 두 일반 계정 간 응답 크기 유사(동일 본문·동일 자원 여부는 별도 증거 필요)")
                benign_parts.append("서로 다른 본인 자원이 우연히 비슷한 크기이거나 공유 자원일 수 있음")
                checks.append("두 계정의 실제 응답 내용·자원 ID를 직접 비교해 수평 접근 통제 위반 여부 판별")
            elif plvl == "not_compared" and features.peer_roles_identical_body is True:
                score += 1.5
                reasons.append("두 일반 계정 간 응답 크기 유사 관측(동일 본문·동일 자원 여부는 별도 증거 필요)")
                benign_parts.append("모든 인증 사용자가 함께 보는 공유 공지·공통 카탈로그 자원일 수 있음")
                checks.append("자원 소유자 정책이 '개인 전용(private_owner)'인지 '공유(shared_authenticated)'인지 확인")

        # 6. 추가 API/객체 ID 구조 가점 (비잡음 200 응답 한정)
        if (
            not features.has_malformed_path_chars
            and features.observed_http_status == 200
            and not features.observed_is_login_wall_or_soft404
        ):
            if features.has_object_id_segment:
                score += 1.8
                reasons.append("경로 또는 쿼리에 객체/리소스 식별자 패턴 포함")
                benign_parts.append("공개 리소스 식별자 또는 본인 소유 리소스 조회용 정상 경로일 수 있음")
                checks.append("타 사용자 소유 ID로 치환했을 때 소유권 검증이 수행되는지(권한 정책 확인) 점검")
            if features.is_api_or_data_path and features.observed_is_json is True:
                score += 1.0
                reasons.append("구조화 JSON 데이터를 반환하는 API/데이터 엔드포인트")
            if fact.js_findings_count is not None and fact.js_findings_count > 0:
                score += 0.8
                reasons.append(f"연관 스크립트에서 DOM/보안 패턴 {fact.js_findings_count}건 관측")

        # 7. 순수 안내·정적 HTML 감점 (폼·민감신호·리다이렉트·JSON 모두 없는 일반 페이지)
        if (
            features.observed_http_status == 200
            and not features.has_malformed_path_chars
            and not features.observed_is_json
            and not features.observed_is_redirect
            and (features.observed_form_count or 0) == 0
            and (features.observed_sensitive_signal_count or 0) == 0
            and (features.observed_input_surface_count or 0) == 0
        ):
            score -= 1.5
            reasons.append("입력 폼·민감 신호·JSON 데이터 없이 단순 정적 안내 HTML로 관측됨")
            benign_parts.append("서비스 소개·도움말·메인 랜딩 등 일반 공개 정보 페이지일 가능성이 높음")
            checks.append("숨겨진 클라이언트 라우트나 비공개 링크 노출 여부만 경량 확인")

        # 8. HTTP 401/403 차단 관측 (보호 중이나 역할별 재점검 참고 가치 소폭 부여)
        if features.observed_http_status in (401, 403) and not features.has_malformed_path_chars:
            score += 1.2
            reasons.append(f"비인증/현재 역할에서 HTTP {features.observed_http_status} 차단 관측(인증 보호 엔드포인트)")
            benign_parts.append("권한 없는 요청을 의도대로 차단하는 정상적인 접근 통제 동작임")
            checks.append("승인된 일반 사용자 및 권한 상승 역할로 재검증해 수평·수직 접근 통제 누락 여부 확인")

        # 결측 정보 안내 (절대 숨기거나 조작하지 않음)
        if expected_policy.decision == "UNKNOWN":
            missing_notes.append("기대 권한 정책 미정(UNKNOWN) — 관측 근거만으로 우선순위 산정됨, 담당자 정책 확인 필요")
        if features.multi_role_status_diff is None:
            missing_notes.append("다중 역할 비교 결측(역할 세션 미제공 또는 비교 예산 미배정)")
        if features.observed_http_status is None:
            missing_notes.append("응답 관측 결측(미방문 후보 — URL 구조 피처만 사용됨)")

        if not reasons:
            reasons.append("특이 관측 신호 없음(기본 URL 구조만 확인됨)")
        if not benign_parts:
            benign_parts.append("승인된 정상 업무 기능 또는 의도된 공개 엔드포인트일 수 있음")
        if not checks:
            checks.append("서비스 담당자의 기대 권한표와 정상 이용 시나리오를 기준으로 수동 검토 진행")

        tier: Literal["HIGH", "MEDIUM", "LOW"]
        if score >= 4.5:
            tier = "HIGH"
        elif score >= 1.5:
            tier = "MEDIUM"
        else:
            tier = "LOW"

        return TriageRecommendation(
            rank=0,
            fact_id=fact.fact_id,
            path=fact.path,
            expected_policy_decision=expected_policy.decision,
            triage_score=round(score, 3),
            priority_tier=tier,
            observed_evidence_reasons=reasons,
            benign_explanation=" / ".join(dict.fromkeys(benign_parts)),
            verification_checklist=list(dict.fromkeys(checks)),
            missing_context_notes=missing_notes,
            feature_acquisition_http_requests=features.feature_acquisition_http_requests,
        )

    def rank_candidates(
        self,
        items: list[tuple[ObservedFact, CommonObservationFeatures, ExpectedPolicy]],
        top_k: int = 5,
    ) -> list[TriageRecommendation]:
        scored = [self.score_and_explain(fact, feat, pol) for fact, feat, pol in items]
        # 결정론적 동점 처리: 점수 내림차순 -> 경로 사전순
        scored.sort(key=lambda r: (-r.triage_score, r.path, r.fact_id))
        ranked: list[TriageRecommendation] = []
        for idx, rec in enumerate(scored[:top_k], start=1):
            ranked.append(rec.model_copy(update={"rank": idx}))
        return ranked


def extract_json_keys_safely(body: str, max_keys: int = 30, content_type: str = "") -> list[str]:
    """응답 본문이 JSON이면 최상위 및 하위 키를 안전하게 추출 (요약 절단 JSON도 안전 파싱)."""
    import json

    stripped = body.strip()
    is_json_like = ("json" in content_type.lower()) or (
        bool(stripped) and stripped[0] in ("{", "[")
    )
    if not stripped or not is_json_like:
        return []
    try:
        parsed = json.loads(stripped)
    except Exception:
        # PageSnapshot.text_excerpt처럼 1000자에서 절단된 JSON 응답의 키만 정규식으로 추출
        matches = re.findall(r'"([a-zA-Z_][a-zA-Z0-9_-]{1,32})"\s*:', stripped)
        return list(dict.fromkeys(matches))[:max_keys]
    keys: list[str] = []

    def _collect(obj: Any, depth: int = 0) -> None:
        if len(keys) >= max_keys or depth > 2:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                keys.append(str(k))
                if len(keys) >= max_keys:
                    return
                if isinstance(v, (dict, list)):
                    _collect(v, depth + 1)
        elif isinstance(obj, list) and obj:
            _collect(obj[0], depth + 1)

    _collect(parsed)
    return list(dict.fromkeys(keys))[:max_keys]


_CSRF_TOKEN_NAMES = ("csrf", "xsrf", "token", "nonce", "user_token", "_token", "authenticity")


def extract_sensitive_markers_from_snapshot(
    status_code: int | None,
    title: str,
    headers: dict[str, str],
    text_excerpt: str,
    forms: list[dict[str, Any]],
    body_findings: list[dict[str, str]],
) -> list[str]:
    """PageSnapshot의 객관적 관측 요소만으로 보안 검토 마커 추출 (기대 정책/정답 미참조)."""
    markers: list[str] = []
    low_text = f"{title} {text_excerpt}".lower()

    if status_code == 200:
        if "phpinfo()" in low_text or "php version" in low_text and "zend engine" in low_text:
            markers.append("phpinfo_diag")
        if any(k in low_text for k in ("django debug", "werkzeug debugger", "traceback (most recent call last)")):
            markers.append("debug_diag")
        if any(k in low_text for k in ("listing directory", "index of /", "parent directory")):
            markers.append("dir_listing")

    for bf in body_findings:
        btype = str(bf.get("type", "")).lower()
        if any(k in btype for k in ("stack", "trace", "exception", "sql")):
            markers.append("stack_trace")
        elif "phpinfo" in btype or "debug" in btype:
            markers.append("phpinfo_diag")
        elif btype:
            markers.append(f"body:{btype}")

    for form in forms:
        method = str(form.get("method", "GET")).upper()
        inputs = form.get("inputs") or []
        input_types = {str(i.get("type", "")).lower() for i in inputs}
        input_names = [str(i.get("name", "")).lower() for i in inputs if i.get("name")]
        if "file" in input_types:
            markers.append("file_upload_input")
        if method == "GET" and ("password" in input_types or any("pass" in n for n in input_names)):
            markers.append("get_password_form")
        is_state_changing = method == "POST" or any(
            k in n for n in input_names for k in ("password_new", "change", "delete", "update")
        )
        if is_state_changing and not any(
            any(tok in n for tok in _CSRF_TOKEN_NAMES) for n in input_names
        ):
            markers.append("csrf_missing_token_form")

    if status_code in (301, 302, 303, 307, 308):
        loc = headers.get("location", "")
        if loc and not any(tok in loc.lower() for tok in ("login", "signin", "auth")):
            markers.append("non_login_redirect")

    return sorted(set(markers))


def observed_fact_from_snapshot(
    fact_id: str,
    target_app: str,
    path: str,
    snapshot: Any,
    origin: CandidateOrigin = "auto_discovered",
    subject: str | None = None,
    collection_http_requests: int = 1,
    feature_acquisition_http_requests: int = 0,
    is_soft_404_override: bool | None = None,
    request_url: str | None = None,
) -> ObservedFact:
    """WebIngestor.PageSnapshot을 계층 1 ObservedFact로 변환 (기대 정책·판정 분리)."""
    headers = {k.lower(): v for k, v in (snapshot.headers or {}).items()}
    ct = headers.get("content-type")
    loc = headers.get("location")
    text_excerpt = snapshot.text_excerpt or ""
    low_title = (snapshot.title or "").lower()
    low_text = text_excerpt.lower()

    is_login_wall = (
        snapshot.status_code == 200
        and any(k in low_title for k in ("login", "sign in"))
        and "password" in low_text
        and len(snapshot.forms or []) >= 1
    )
    forms = snapshot.forms or []
    input_names = sorted(
        {
            str(inp.get("name", "")).strip()
            for f in forms
            for inp in (f.get("inputs") or [])
            if str(inp.get("name", "")).strip()
        }
    )
    json_keys = extract_json_keys_safely(text_excerpt, content_type=ct or "")
    markers = extract_sensitive_markers_from_snapshot(
        status_code=snapshot.status_code,
        title=snapshot.title or "",
        headers=headers,
        text_excerpt=text_excerpt,
        forms=forms,
        body_findings=snapshot.body_findings or [],
    )
    content_len_hdr = headers.get("content-length")
    if content_len_hdr and content_len_hdr.isdigit():
        resp_bytes: int | None = int(content_len_hdr)
    else:
        resp_bytes = len(text_excerpt.encode("utf-8", errors="ignore"))

    return ObservedFact(
        fact_id=fact_id,
        target_app=target_app,
        path=path,
        url=snapshot.url,
        request_url=request_url or snapshot.url,
        method=snapshot.method or "GET",
        origin=origin,
        subject=subject,
        http_status=snapshot.status_code,
        content_type=ct,
        response_bytes=resp_bytes,
        title=snapshot.title or None,
        is_soft_404=is_soft_404_override if is_soft_404_override is not None else snapshot.is_soft_404,
        is_login_wall_200=is_login_wall,
        redirect_location=loc,
        observed_json_keys=json_keys,
        observed_sensitive_markers=markers,
        forms_count=len(forms),
        form_input_names=input_names,
        js_findings_count=len(snapshot.js_findings or []),
        body_findings_count=len(snapshot.body_findings or []),
        roles_observed=[subject] if subject else [],
        anon_status=snapshot.status_code if subject == "anonymous" else None,
        auth_status=snapshot.status_code if (subject and subject != "anonymous") else None,
        collection_http_requests=collection_http_requests,
        feature_acquisition_http_requests=feature_acquisition_http_requests,
    )
