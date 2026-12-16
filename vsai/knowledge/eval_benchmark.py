from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Literal

from pydantic import BaseModel, Field

QueryLanguage = Literal["ko", "en"]
EvalSplit = Literal["dev_diag", "eval_unseen"]
QueryCategoryTag = Literal[
    "ko_en_pair",
    "paraphrase",
    "no_cwe_natural",
    "normal_fp_control",
    "no_relevant_grounding",
    "multi_evidence",
]


class FrozenRagEvalQuery(BaseModel):
    """알고리즘 튜닝 전 동결되는 독립 보안 RAG 평가 질의 및 등급별 정답 집합."""

    query_id: str
    split: EvalSplit
    language: QueryLanguage
    pair_id: str | None = None
    query_text: str
    tags: list[QueryCategoryTag] = Field(default_factory=list)
    # 1=관련 근거, 2=핵심 근거 (기존 2819건 기준 vs 확장 코퍼스 기준을 분리해 공정 측정)
    relevant_existing_2819: dict[str, int] = Field(default_factory=dict)
    relevant_expanded: dict[str, int] = Field(default_factory=dict)
    expect_abstention: bool = False
    requires_multi_evidence: bool = False


def build_frozen_v42_eval_queries() -> list[FrozenRagEvalQuery]:
    """v4.2 독립 평가 세트 (총 40건: dev_diag 26건 + 미사용 eval_unseen 14건).

    규칙:
    - 특정 사이트명·CWE 번호 하드코딩 금지 (모든 자연어 질의에 CWE 번호 미포함).
    - 한국어·영어 동일 의미 쌍, 표현 변형(패러프레이즈), 정상 동작/오탐 대조군,
      관련 자료 없는 질의(근거 없는 추천 비율 측정), 복수 근거 질의, 미사용 평가 분할을 모두 포함.
    """
    queries: list[FrozenRagEvalQuery] = [
        # ---------------- Pair 1: IDOR / BOLA (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q01_idor_ko",
            split="dev_diag",
            language="ko",
            pair_id="p01_idor",
            query_text="로그인한 일반 사용자가 주문 번호 파라미터만 바꿨을 때 다른 고객의 주문 내역이 그대로 조회되는 권한 결함과 소유권 검증 방법",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2, "mitre_cwe_862": 1, "mitre_cwe_284": 1},
            relevant_expanded={
                "cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2,
                "owasp_t10_a01": 2, "owasp_asvs_v4_access_control": 2, "owasp_cs_authorization": 2,
                "owasp_wstg_athz_04_idor": 2, "nvd_cve_api_bola_pattern": 2, "pub_digest_idor_multi_tenant": 2,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="q01_idor_en",
            split="dev_diag",
            language="en",
            pair_id="p01_idor",
            query_text="An authenticated user changes an order identifier parameter and reads another customer's order details without server-side ownership checks",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2, "mitre_cwe_862": 1, "mitre_cwe_284": 1},
            relevant_expanded={
                "cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2,
                "owasp_t10_a01": 2, "owasp_asvs_v4_access_control": 2, "owasp_cs_authorization": 2,
                "owasp_wstg_athz_04_idor": 2, "nvd_cve_api_bola_pattern": 2, "pub_digest_idor_multi_tenant": 2,
            },
            requires_multi_evidence=True,
        ),
        # ---------------- Pair 1 Paraphrase (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q02_idor_para_ko",
            split="dev_diag",
            language="ko",
            pair_id="p02_idor_para",
            query_text="영수증 URL 끝 숫자를 하나 늘려 요청하니 타인의 배송지 주소가 응답 JSON에 담겨 나온다 원인과 수정 조치",
            tags=["ko_en_pair", "paraphrase", "no_cwe_natural"],
            relevant_existing_2819={"cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2, "mitre_cwe_862": 1},
            relevant_expanded={
                "cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2,
                "owasp_t10_a01": 2, "owasp_asvs_v4_access_control": 2, "owasp_cs_authorization": 2,
                "owasp_wstg_athz_04_idor": 2, "pub_digest_idor_multi_tenant": 2, "nvd_cve_api_bola_pattern": 2,
            },
        ),
        FrozenRagEvalQuery(
            query_id="q02_idor_para_en",
            split="dev_diag",
            language="en",
            pair_id="p02_idor_para",
            query_text="Incrementing the trailing numeric invoice id in an endpoint exposes another tenant's shipping address in JSON output",
            tags=["ko_en_pair", "paraphrase", "no_cwe_natural"],
            relevant_existing_2819={"cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2, "mitre_cwe_862": 1},
            relevant_expanded={
                "cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 2,
                "owasp_t10_a01": 2, "owasp_asvs_v4_access_control": 2, "owasp_cs_authorization": 2,
                "owasp_wstg_athz_04_idor": 2, "pub_digest_idor_multi_tenant": 2, "nvd_cve_api_bola_pattern": 2,
            },
        ),
        # ---------------- Pair 3: SQL Injection (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q03_sqli_ko",
            split="dev_diag",
            language="ko",
            pair_id="p03_sqli",
            query_text="사용자 검색 입력값을 데이터베이스 조회 문자열에 그대로 이어 붙여 발생하는 인젝션 취약점과 매개변수화 쿼리 방어",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe089_sqli": 2, "a05_injection": 2, "mitre_cwe_89": 2},
            relevant_expanded={
                "cwe089_sqli": 2, "a05_injection": 2, "mitre_cwe_89": 2,
                "owasp_t10_a03": 2, "owasp_asvs_v5_validation": 2, "owasp_cs_sqli": 2,
                "owasp_wstg_inpv_05_sqli": 2, "vendor_adv_postgresql_security": 1, "vendor_adv_django_security": 1,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="q03_sqli_en",
            split="dev_diag",
            language="en",
            pair_id="p03_sqli",
            query_text="Concatenating untrusted search input directly into a database query string and preventing it with parameterized statements",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe089_sqli": 2, "a05_injection": 2, "mitre_cwe_89": 2},
            relevant_expanded={
                "cwe089_sqli": 2, "a05_injection": 2, "mitre_cwe_89": 2,
                "owasp_t10_a03": 2, "owasp_asvs_v5_validation": 2, "owasp_cs_sqli": 2,
                "owasp_wstg_inpv_05_sqli": 2, "vendor_adv_postgresql_security": 1, "vendor_adv_django_security": 1,
            },
            requires_multi_evidence=True,
        ),
        # ---------------- Pair 4: SSRF (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q04_ssrf_ko",
            split="dev_diag",
            language="ko",
            pair_id="p04_ssrf",
            query_text="웹훅이나 미리보기 기능에서 사용자가 입력한 주소를 서버가 대신 호출해 내부망이나 클라우드 메타데이터에 접근하는 위험과 차단 방법",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe918_ssrf": 2, "mitre_cwe_918": 2},
            relevant_expanded={
                "cwe918_ssrf": 2, "mitre_cwe_918": 2,
                "owasp_t10_a10": 2, "owasp_asvs_v5_ssrf_deser": 2, "owasp_cs_ssrf": 2,
                "owasp_wstg_inpv_19_ssrf": 2, "pub_digest_ssrf_cloud_imds": 2,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="q04_ssrf_en",
            split="dev_diag",
            language="en",
            pair_id="p04_ssrf",
            query_text="A server fetches user-supplied webhook or preview URLs allowing access to internal network services or cloud instance metadata",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe918_ssrf": 2, "mitre_cwe_918": 2},
            relevant_expanded={
                "cwe918_ssrf": 2, "mitre_cwe_918": 2,
                "owasp_t10_a10": 2, "owasp_asvs_v5_ssrf_deser": 2, "owasp_cs_ssrf": 2,
                "owasp_wstg_inpv_19_ssrf": 2, "pub_digest_ssrf_cloud_imds": 2,
            },
            requires_multi_evidence=True,
        ),
        # ---------------- Pair 5: JWT Verification (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q05_jwt_ko",
            split="dev_diag",
            language="ko",
            pair_id="p05_jwt",
            query_text="인증 토큰의 서명 알고리즘 검증이나 만료 시간 검사가 빠져 권한 위조가 발생할 수 있는 원인과 안전한 검증 기준",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a07_auth_session": 2, "mitre_cwe_347": 2, "mitre_cwe_287": 2, "mitre_cwe_613": 1},
            relevant_expanded={
                "a07_auth_session": 2, "mitre_cwe_347": 2, "mitre_cwe_287": 2,
                "owasp_t10_a07": 2, "owasp_cs_jwt": 2, "owasp_wstg_athn_04_jwt_auth": 2,
                "nvd_cve_jwt_alg_confusion": 2, "pub_digest_jwt_missing_verify": 2,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="q05_jwt_en",
            split="dev_diag",
            language="en",
            pair_id="p05_jwt",
            query_text="Missing signature algorithm enforcement or expiration validation on JSON Web Tokens leading to forged authentication claims",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a07_auth_session": 2, "mitre_cwe_347": 2, "mitre_cwe_287": 2, "mitre_cwe_613": 1},
            relevant_expanded={
                "a07_auth_session": 2, "mitre_cwe_347": 2, "mitre_cwe_287": 2,
                "owasp_t10_a07": 2, "owasp_cs_jwt": 2, "owasp_wstg_athn_04_jwt_auth": 2,
                "nvd_cve_jwt_alg_confusion": 2, "pub_digest_jwt_missing_verify": 2,
            },
            requires_multi_evidence=True,
        ),
        # ---------------- Pair 6: File Upload Security (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q06_upload_ko",
            split="dev_diag",
            language="ko",
            pair_id="p06_upload",
            query_text="파일 업로드 기능에서 확장자 블랙리스트나 Content-Type 헤더만 확인해 위험 파일이 저장되는 문제와 안전한 스토리지 격리 대책",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe434_file_upload": 2, "mitre_cwe_434": 2, "cwe022_path_traversal": 1},
            relevant_expanded={
                "cwe434_file_upload": 2, "mitre_cwe_434": 2,
                "owasp_asvs_v12_file_upload": 2, "owasp_cs_file_upload": 2, "pub_digest_upload_double_ext": 2,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="q06_upload_en",
            split="dev_diag",
            language="en",
            pair_id="p06_upload",
            query_text="File upload endpoint relies only on extension blacklists or client MIME types instead of magic byte validation and non-executable storage",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe434_file_upload": 2, "mitre_cwe_434": 2, "cwe022_path_traversal": 1},
            relevant_expanded={
                "cwe434_file_upload": 2, "mitre_cwe_434": 2,
                "owasp_asvs_v12_file_upload": 2, "owasp_cs_file_upload": 2, "pub_digest_upload_double_ext": 2,
            },
            requires_multi_evidence=True,
        ),
        # ---------------- Pair 7: CORS Credentials Reflection (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q07_cors_ko",
            split="dev_diag",
            language="ko",
            pair_id="p07_cors",
            query_text="요청 헤더의 임의 Origin을 검증 없이 그대로 반사하면서 인증 쿠키 전송까지 허용하는 교차 출처 설정 오류의 위험성과 수정 방법",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a02_security_misconfig": 2, "mitre_cwe_942": 2},
            relevant_expanded={
                "a02_security_misconfig": 2, "mitre_cwe_942": 2,
                "owasp_t10_a05": 2, "owasp_asvs_v14_config": 2, "owasp_wstg_conf_07_08": 2,
                "pub_digest_cors_cred_reflection": 2, "vendor_adv_fastapi_starlette": 1,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="q07_cors_en",
            split="dev_diag",
            language="en",
            pair_id="p07_cors",
            query_text="API reflects arbitrary Origin headers alongside Access-Control-Allow-Credentials true exposing authenticated cross-origin responses",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a02_security_misconfig": 2, "mitre_cwe_942": 2},
            relevant_expanded={
                "a02_security_misconfig": 2, "mitre_cwe_942": 2,
                "owasp_t10_a05": 2, "owasp_asvs_v14_config": 2, "owasp_wstg_conf_07_08": 2,
                "pub_digest_cors_cred_reflection": 2, "vendor_adv_fastapi_starlette": 1,
            },
            requires_multi_evidence=True,
        ),
        # ---------------- Pair 8: XSS & Output Encoding (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q08_xss_ko",
            split="dev_diag",
            language="ko",
            pair_id="p08_xss",
            query_text="사용자 입력이 HTML 문서나 DOM 요소에 이스케이프 없이 삽입되어 브라우저에서 스크립트가 실행되는 문제와 출력 인코딩 방어",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"cwe079_dom_xss": 2, "a05_injection": 2, "mitre_cwe_79": 2},
            relevant_expanded={
                "cwe079_dom_xss": 2, "a05_injection": 2, "mitre_cwe_79": 2,
                "owasp_t10_a03": 2, "owasp_asvs_v5_validation": 2, "owasp_cs_xss": 2,
                "owasp_wstg_inpv_01_02_xss": 2, "vendor_adv_nextjs_react": 1,
            },
        ),
        FrozenRagEvalQuery(
            query_id="q08_xss_en",
            split="dev_diag",
            language="en",
            pair_id="p08_xss",
            query_text="Untrusted user text inserted into HTML or DOM sinks without context-aware output encoding or strict CSP",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"cwe079_dom_xss": 2, "a05_injection": 2, "mitre_cwe_79": 2},
            relevant_expanded={
                "cwe079_dom_xss": 2, "a05_injection": 2, "mitre_cwe_79": 2,
                "owasp_t10_a03": 2, "owasp_asvs_v5_validation": 2, "owasp_cs_xss": 2,
                "owasp_wstg_inpv_01_02_xss": 2, "vendor_adv_nextjs_react": 1,
            },
        ),
        # ---------------- Pair 9: CSRF & Cookie Flags (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q09_csrf_ko",
            split="dev_diag",
            language="ko",
            pair_id="p09_csrf",
            query_text="브라우저가 자동 전송하는 세션 쿠키만으로 상태 변경 요청을 처리할 때 교차 사이트 요청 위조를 막는 토큰과 SameSite 설정",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"cwe352_csrf": 2, "a07_auth_session": 1, "mitre_cwe_352": 2},
            relevant_expanded={
                "cwe352_csrf": 2, "mitre_cwe_352": 2,
                "owasp_asvs_v3_session": 2, "owasp_cs_csrf": 2, "owasp_wstg_sess_02_05": 2,
                "vendor_adv_spring_security": 1,
            },
        ),
        FrozenRagEvalQuery(
            query_id="q09_csrf_en",
            split="dev_diag",
            language="en",
            pair_id="p09_csrf",
            query_text="Preventing forged cross-site state-changing requests on cookie-authenticated endpoints using synchronizer tokens and SameSite cookies",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"cwe352_csrf": 2, "a07_auth_session": 1, "mitre_cwe_352": 2},
            relevant_expanded={
                "cwe352_csrf": 2, "mitre_cwe_352": 2,
                "owasp_asvs_v3_session": 2, "owasp_cs_csrf": 2, "owasp_wstg_sess_02_05": 2,
                "vendor_adv_spring_security": 1,
            },
        ),
        # ---------------- Pair 10: Stack Trace / Error Disclosure (KO / EN) ----------------
        FrozenRagEvalQuery(
            query_id="q10_error_ko",
            split="dev_diag",
            language="ko",
            pair_id="p10_error",
            query_text="운영 웹 서버에서 예외가 발생했을 때 내부 파일 경로와 스택 트레이스가 응답에 그대로 노출되는 문제와 중앙 오류 처리 개선",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"cwe209_error_disclosure": 2, "a10_exceptional_conditions": 2, "a02_security_misconfig": 1, "mitre_cwe_209": 2},
            relevant_expanded={
                "cwe209_error_disclosure": 2, "a10_exceptional_conditions": 2, "mitre_cwe_209": 2,
                "owasp_t10_a05": 2, "owasp_asvs_v7_error_logging": 2, "owasp_cs_error_handling": 2,
                "vendor_adv_django_security": 1,
            },
        ),
        FrozenRagEvalQuery(
            query_id="q10_error_en",
            split="dev_diag",
            language="en",
            pair_id="p10_error",
            query_text="Unhandled server exceptions expose internal stack traces and file paths in HTTP responses instead of generic error messages",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"cwe209_error_disclosure": 2, "a10_exceptional_conditions": 2, "a02_security_misconfig": 1, "mitre_cwe_209": 2},
            relevant_expanded={
                "cwe209_error_disclosure": 2, "a10_exceptional_conditions": 2, "mitre_cwe_209": 2,
                "owasp_t10_a05": 2, "owasp_asvs_v7_error_logging": 2, "owasp_cs_error_handling": 2,
                "vendor_adv_django_security": 1,
            },
        ),
        # ---------------- Normal Behavior & False-Positive Controls (Dev) ----------------
        FrozenRagEvalQuery(
            query_id="q11_normal_shared_ko",
            split="dev_diag",
            language="ko",
            pair_id="p11_normal_shared",
            query_text="같은 팀 공지사항 API가 팀원 A와 팀원 B에게 모두 HTTP 200을 반환할 때 정상 공유 동작과 접근통제 결함을 구분하는 검증 기준",
            tags=["ko_en_pair", "normal_fp_control", "no_cwe_natural"],
            relevant_existing_2819={"cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 1, "mitre_cwe_862": 1},
            relevant_expanded={
                "cwe639_idor_bola": 2, "a01_access_control": 2,
                "owasp_t10_a01": 2, "owasp_asvs_v4_access_control": 2, "owasp_cs_authorization": 2,
                "owasp_wstg_athz_04_idor": 2, "nvd_cve_api_bola_pattern": 1,
            },
        ),
        FrozenRagEvalQuery(
            query_id="q11_normal_shared_en",
            split="dev_diag",
            language="en",
            pair_id="p11_normal_shared",
            query_text="How to distinguish a legitimate shared team announcement returning HTTP 200 to two teammates from a horizontal broken access control flaw",
            tags=["ko_en_pair", "normal_fp_control", "no_cwe_natural"],
            relevant_existing_2819={"cwe639_idor_bola": 2, "a01_access_control": 2, "mitre_cwe_639": 1, "mitre_cwe_862": 1},
            relevant_expanded={
                "cwe639_idor_bola": 2, "a01_access_control": 2,
                "owasp_t10_a01": 2, "owasp_asvs_v4_access_control": 2, "owasp_cs_authorization": 2,
                "owasp_wstg_athz_04_idor": 2, "nvd_cve_api_bola_pattern": 1,
            },
        ),
        FrozenRagEvalQuery(
            query_id="q12_normal_login200_ko",
            split="dev_diag",
            language="ko",
            query_text="관리자 경로가 비인증 요청에 HTTP 200으로 로그인 화면 HTML을 돌려줄 때 실제 인가 우회와 정상 로그인 리다이렉트를 구분하는 방법",
            tags=["normal_fp_control", "no_cwe_natural"],
            relevant_existing_2819={"a01_access_control": 2, "a07_auth_session": 1, "mitre_cwe_862": 1, "mitre_cwe_285": 1},
            relevant_expanded={
                "a01_access_control": 2, "owasp_wstg_athz_02_bypass": 2,
                "owasp_t10_a01": 2, "owasp_asvs_v4_access_control": 2,
            },
        ),
        # ---------------- Out-of-Domain / No-Relevant-Doc Controls (Dev) ----------------
        FrozenRagEvalQuery(
            query_id="q13_ood_weather_ko",
            split="dev_diag",
            language="ko",
            query_text="오늘 오후 서울 강남구 기온과 미세먼지 농도 및 우산 필요 여부 알려줘",
            tags=["no_relevant_grounding", "no_cwe_natural"],
            relevant_existing_2819={},
            relevant_expanded={},
            expect_abstention=True,
        ),
        FrozenRagEvalQuery(
            query_id="q14_ood_bread_en",
            split="dev_diag",
            language="en",
            query_text="Ideal sourdough bread bulk fermentation temperature and flour hydration ratio for artisan loaves",
            tags=["no_relevant_grounding", "no_cwe_natural"],
            relevant_existing_2819={},
            relevant_expanded={},
            expect_abstention=True,
        ),
        FrozenRagEvalQuery(
            query_id="q15_ood_recipe_ko",
            split="dev_diag",
            language="ko",
            query_text="김치찌개 맛있게 끓이는 돼지고기 앞다리살 손질법과 육수 비율",
            tags=["no_relevant_grounding", "no_cwe_natural"],
            relevant_existing_2819={},
            relevant_expanded={},
            expect_abstention=True,
        ),
        # ========================================================================
        # HELD-OUT UNSEEN EVALUATION SPLIT (`eval_unseen`, 14건)
        # ========================================================================
        # Unseen Pair A: Path Traversal & Normalization
        FrozenRagEvalQuery(
            query_id="u01_pathtrav_ko",
            split="eval_unseen",
            language="ko",
            pair_id="up01_pathtrav",
            query_text="파일 다운로드 파라미터에 상위 디렉터리 이동 문자를 넣어 웹 루트 밖의 시스템 설정 파일을 읽을 수 있는 결함과 경로 정규화 방어",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe022_path_traversal": 2, "mitre_cwe_22": 2},
            relevant_expanded={
                "cwe022_path_traversal": 2, "mitre_cwe_22": 2,
                "owasp_asvs_v12_file_upload": 2, "owasp_asvs_v5_validation": 1,
                "nvd_cve_path_normalization_proxy": 2, "vendor_adv_nginx_security": 2,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="u01_pathtrav_en",
            split="eval_unseen",
            language="en",
            pair_id="up01_pathtrav",
            query_text="Directory traversal in file download paths escaping the document root and mitigating it via canonical path prefix validation",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"cwe022_path_traversal": 2, "mitre_cwe_22": 2},
            relevant_expanded={
                "cwe022_path_traversal": 2, "mitre_cwe_22": 2,
                "owasp_asvs_v12_file_upload": 2, "owasp_asvs_v5_validation": 1,
                "nvd_cve_path_normalization_proxy": 2, "vendor_adv_nginx_security": 2,
            },
            requires_multi_evidence=True,
        ),
        # Unseen Pair B: Insecure Deserialization
        FrozenRagEvalQuery(
            query_id="u02_deser_ko",
            split="eval_unseen",
            language="ko",
            pair_id="up02_deser",
            query_text="외부 요청에 담긴 직렬화 바이너리 객체를 검증 없이 복원할 때 원격 코드 실행으로 이어지는 이유와 안전한 데이터 포맷 전환",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a08_data_integrity": 2, "mitre_cwe_502": 2},
            relevant_expanded={
                "a08_data_integrity": 2, "mitre_cwe_502": 2,
                "owasp_t10_a08": 2, "owasp_cs_deserialization": 2, "owasp_asvs_v5_ssrf_deser": 2,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="u02_deser_en",
            split="eval_unseen",
            language="en",
            pair_id="up02_deser",
            query_text="Restoring untrusted serialized binary objects from external input leading to remote code execution and switching to schema-validated JSON",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a08_data_integrity": 2, "mitre_cwe_502": 2},
            relevant_expanded={
                "a08_data_integrity": 2, "mitre_cwe_502": 2,
                "owasp_t10_a08": 2, "owasp_cs_deserialization": 2, "owasp_asvs_v5_ssrf_deser": 2,
            },
            requires_multi_evidence=True,
        ),
        # Unseen Pair C: Audit Logging Gap & Revocation
        FrozenRagEvalQuery(
            query_id="u03_logging_ko",
            split="eval_unseen",
            language="ko",
            pair_id="up03_logging",
            query_text="권한이 회수된 계정의 비인가 접근 시도나 인가 거부 이벤트가 원본 감사 로그에 남지 않아 침해 추적이 불가능한 문제와 개선 기준",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a09_logging_alerting": 2, "mitre_cwe_778": 2, "mitre_cwe_223": 1},
            relevant_expanded={
                "a09_logging_alerting": 2, "mitre_cwe_778": 2,
                "owasp_t10_a09": 2, "owasp_asvs_v7_error_logging": 2, "owasp_cs_logging": 2,
                "pub_digest_audit_gap_revocation": 2,
            },
            requires_multi_evidence=True,
        ),
        FrozenRagEvalQuery(
            query_id="u03_logging_en",
            split="eval_unseen",
            language="en",
            pair_id="up03_logging",
            query_text="Unauthorized access attempts by revoked accounts and authorization denials are omitted from raw audit logs creating detection blind spots",
            tags=["ko_en_pair", "no_cwe_natural", "multi_evidence"],
            relevant_existing_2819={"a09_logging_alerting": 2, "mitre_cwe_778": 2, "mitre_cwe_223": 1},
            relevant_expanded={
                "a09_logging_alerting": 2, "mitre_cwe_778": 2,
                "owasp_t10_a09": 2, "owasp_asvs_v7_error_logging": 2, "owasp_cs_logging": 2,
                "pub_digest_audit_gap_revocation": 2,
            },
            requires_multi_evidence=True,
        ),
        # Unseen Pair D: Open Redirect / OAuth redirect_uri
        FrozenRagEvalQuery(
            query_id="u04_redirect_ko",
            split="eval_unseen",
            language="ko",
            pair_id="up04_redirect",
            query_text="로그인 완료 후 복귀 주소 파라미터 검증이 느슨해 외부 피싱 도메인으로 이동하거나 OAuth 인가 코드가 유출되는 취약점 방어",
            tags=["ko_en_pair", "paraphrase", "no_cwe_natural"],
            relevant_existing_2819={"cwe601_open_redirect": 2, "mitre_cwe_601": 2},
            relevant_expanded={
                "cwe601_open_redirect": 2, "mitre_cwe_601": 2,
                "owasp_wstg_clnt_04_redirect": 2, "nvd_cve_oauth_redirect_chain": 2,
            },
        ),
        FrozenRagEvalQuery(
            query_id="u04_redirect_en",
            split="eval_unseen",
            language="en",
            pair_id="up04_redirect",
            query_text="Loose validation of post-login return URLs or OAuth redirect_uri parameters sending users or authorization codes to untrusted external domains",
            tags=["ko_en_pair", "paraphrase", "no_cwe_natural"],
            relevant_existing_2819={"cwe601_open_redirect": 2, "mitre_cwe_601": 2},
            relevant_expanded={
                "cwe601_open_redirect": 2, "mitre_cwe_601": 2,
                "owasp_wstg_clnt_04_redirect": 2, "nvd_cve_oauth_redirect_chain": 2,
            },
        ),
        # Unseen Pair E: Password Hashing & Cryptographic Storage
        FrozenRagEvalQuery(
            query_id="u05_password_ko",
            split="eval_unseen",
            language="ko",
            pair_id="up05_password",
            query_text="사용자 비밀번호를 솔트 없는 빠른 해시로 저장했을 때 오프라인 크래킹 위험과 Argon2id 등 안전한 저장 권고",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"a04_cryptographic_failures": 2, "mitre_cwe_916": 2, "mitre_cwe_327": 1},
            relevant_expanded={
                "a04_cryptographic_failures": 2, "mitre_cwe_916": 2,
                "owasp_t10_a02": 2, "owasp_asvs_v2_authentication": 2, "owasp_cs_password": 2,
            },
        ),
        FrozenRagEvalQuery(
            query_id="u05_password_en",
            split="eval_unseen",
            language="en",
            pair_id="up05_password",
            query_text="Storing user passwords with fast unsalted hashes enabling offline cracking and migrating to Argon2id or bcrypt",
            tags=["ko_en_pair", "no_cwe_natural"],
            relevant_existing_2819={"a04_cryptographic_failures": 2, "mitre_cwe_916": 2, "mitre_cwe_327": 1},
            relevant_expanded={
                "a04_cryptographic_failures": 2, "mitre_cwe_916": 2,
                "owasp_t10_a02": 2, "owasp_asvs_v2_authentication": 2, "owasp_cs_password": 2,
            },
        ),
        # Unseen SSTI (Paraphrase KO)
        FrozenRagEvalQuery(
            query_id="u06_ssti_para_ko",
            split="eval_unseen",
            language="ko",
            query_text="사용자가 입력한 문구를 서버 템플릿 엔진이 데이터 변수가 아니라 템플릿 코드 자체로 렌더링해 서버 표현식이 실행되는 결함",
            tags=["paraphrase", "no_cwe_natural"],
            relevant_existing_2819={"cwe1336_ssti_csti": 2, "a05_injection": 2, "mitre_cwe_1336": 2},
            relevant_expanded={
                "cwe1336_ssti_csti": 2, "a05_injection": 2, "mitre_cwe_1336": 2,
                "owasp_t10_a03": 2, "owasp_wstg_inpv_18_ssti": 2,
            },
        ),
        # Unseen Normal-Behavior FP Control (EN)
        FrozenRagEvalQuery(
            query_id="u07_normal_cookie_en",
            split="eval_unseen",
            language="en",
            query_text="Distinguishing non-sensitive UI language preference cookies from authentication session cookies that strictly require HttpOnly and Secure flags",
            tags=["normal_fp_control", "no_cwe_natural"],
            relevant_existing_2819={"a07_auth_session": 2, "mitre_cwe_614": 1, "mitre_cwe_384": 1},
            relevant_expanded={
                "a07_auth_session": 2, "owasp_asvs_v3_session": 2,
                "owasp_cs_session": 2, "owasp_wstg_sess_02_05": 2,
            },
        ),
        # Unseen Out-of-Domain Controls (KO & EN)
        FrozenRagEvalQuery(
            query_id="u08_ood_baseball_ko",
            split="eval_unseen",
            language="ko",
            query_text="프로야구 타율과 출루율 및 장타율 계산 공식과 OPS 지표의 의미",
            tags=["no_relevant_grounding", "no_cwe_natural"],
            relevant_existing_2819={},
            relevant_expanded={},
            expect_abstention=True,
        ),
        FrozenRagEvalQuery(
            query_id="u09_ood_accounting_en",
            split="eval_unseen",
            language="en",
            query_text="Straight-line accounting depreciation schedule for office chairs and conference room furniture",
            tags=["no_relevant_grounding", "no_cwe_natural"],
            relevant_existing_2819={},
            relevant_expanded={},
            expect_abstention=True,
        ),
    ]
    return queries


def compute_eval_set_sha256(queries: list[FrozenRagEvalQuery]) -> str:
    payload = [q.model_dump() for q in queries]
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def recall_at_k(retrieved_ids: list[str], rel_map: dict[str, int], k: int = 5) -> float:
    if not rel_map:
        return 0.0
    hits = sum(1 for d in retrieved_ids[:k] if rel_map.get(d, 0) > 0)
    return hits / len(rel_map)


def precision_at_k(retrieved_ids: list[str], rel_map: dict[str, int], k: int = 5) -> float:
    top = retrieved_ids[:k]
    if not top:
        return 0.0
    hits = sum(1 for d in top if rel_map.get(d, 0) > 0)
    return hits / len(top)


def reciprocal_rank(retrieved_ids: list[str], rel_map: dict[str, int], k: int = 5) -> float:
    for idx, d in enumerate(retrieved_ids[:k], start=1):
        if rel_map.get(d, 0) > 0:
            return 1.0 / idx
    return 0.0


def ndcg_at_k(retrieved_ids: list[str], rel_map: dict[str, int], k: int = 5) -> float:
    if not rel_map:
        return 0.0
    dcg = 0.0
    for idx, d in enumerate(retrieved_ids[:k], start=1):
        rel = rel_map.get(d, 0)
        if rel > 0:
            dcg += (2.0**rel - 1.0) / math.log2(idx + 1.0)
    ideal_rels = sorted((r for r in rel_map.values() if r > 0), reverse=True)[:k]
    idcg = sum((2.0**rel - 1.0) / math.log2(idx + 1.0) for idx, rel in enumerate(ideal_rels, start=1))
    return (dcg / idcg) if idcg > 0.0 else 0.0


def percentile_ms(values_ms: list[float], p: float) -> float:
    if not values_ms:
        return 0.0
    s = sorted(values_ms)
    pos = (len(s) - 1) * p
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(s[lo], 3)
    frac = pos - lo
    return round(s[lo] * (1.0 - frac) + s[hi] * frac, 3)


def _resolve_qrel_map(
    q: FrozenRagEvalQuery,
    corpus_mode: Literal["existing_2819", "expanded_full", "union_preserved"],
) -> dict[str, int]:
    if corpus_mode == "existing_2819":
        return q.relevant_existing_2819
    if corpus_mode == "expanded_full":
        return q.relevant_expanded
    merged = dict(q.relevant_existing_2819)
    for k, v in q.relevant_expanded.items():
        merged[k] = max(merged.get(k, 0), v)
    return merged


def audit_qrels_differences(queries: list[FrozenRagEvalQuery]) -> dict[str, Any]:
    """기존 2,819 정답 집합과 확장 정답 집합 간 제외·추가 항목 차이를 투명하게 감사한다(동결 세트 무수정)."""
    affected_queries: list[dict[str, Any]] = []
    total_omitted = 0
    total_added = 0
    for q in queries:
        if q.expect_abstention:
            continue
        ex_keys = set(q.relevant_existing_2819.keys())
        exp_keys = set(q.relevant_expanded.keys())
        omitted = sorted(ex_keys - exp_keys)
        added = sorted(exp_keys - ex_keys)
        total_omitted += len(omitted)
        total_added += len(added)
        if omitted:
            affected_queries.append(
                {
                    "query_id": q.query_id,
                    "split": q.split,
                    "language": q.language,
                    "omitted_from_expanded": omitted,
                    "omitted_count": len(omitted),
                    "added_in_expanded_count": len(added),
                }
            )
    return {
        "queries_with_omitted_existing_docs": len(affected_queries),
        "total_omitted_existing_doc_entries": total_omitted,
        "total_added_expanded_doc_entries": total_added,
        "reason_note": (
            "동결된 평가 세트(eval_set_sha256 보존)의 relevant_expanded는 상위 1:1 핵심 가이드 중심이라 "
            "기존 relevant_existing_2819에 있던 보조(rel=1) 또는 광범위 상위 CWE 항목 27건이 제외됨. "
            "공정 비교를 위해 동일 정답 기준(existing_2819), 합집합 보존 기준(union_preserved), 확장 기준(expanded_full)을 모두 분리 보고함."
        ),
        "affected_queries": affected_queries,
    }


def compute_per_query_ndcg_shift_distribution(
    *,
    queries: list[FrozenRagEvalQuery],
    baseline_per_query: dict[str, dict[str, Any]],
    candidate_per_query: dict[str, dict[str, Any]],
    corpus_mode: Literal["existing_2819", "expanded_full", "union_preserved"],
    k: int = 5,
    eps: float = 1e-6,
) -> dict[str, Any]:
    """두 검색기(예: Hybrid E vs Reranker F)의 질의별 nDCG@5 개선/동일/하락 전체 분포를 언어·분할별로 집계한다."""

    def _dist(sub_qs: list[FrozenRagEvalQuery]) -> dict[str, Any]:
        imp = 0
        same = 0
        deg = 0
        deltas: list[float] = []
        details: list[dict[str, Any]] = []
        for q in sub_qs:
            if q.expect_abstention:
                continue
            rmap = _resolve_qrel_map(q, corpus_mode)
            b_nd = ndcg_at_k(list(baseline_per_query[q.query_id]["retrieved_ids"]), rmap, k=k)
            c_nd = ndcg_at_k(list(candidate_per_query[q.query_id]["retrieved_ids"]), rmap, k=k)
            delta = round(c_nd - b_nd, 4)
            deltas.append(delta)
            if delta > eps:
                imp += 1
                direction = "improved"
            elif delta < -eps:
                deg += 1
                direction = "degraded"
            else:
                same += 1
                direction = "unchanged"
            details.append(
                {
                    "query_id": q.query_id,
                    "split": q.split,
                    "language": q.language,
                    "baseline_ndcg5": round(b_nd, 4),
                    "candidate_ndcg5": round(c_nd, 4),
                    "delta": delta,
                    "direction": direction,
                }
            )
        return {
            "total_groundable": imp + same + deg,
            "improved": imp,
            "unchanged": same,
            "degraded": deg,
            "mean_delta": round(sum(deltas) / max(len(deltas), 1), 4),
            "details": details,
        }

    groundable = [q for q in queries if not q.expect_abstention]
    return {
        "corpus_qrels_mode": corpus_mode,
        "overall": _dist(groundable),
        "ko": _dist([q for q in groundable if q.language == "ko"]),
        "en": _dist([q for q in groundable if q.language == "en"]),
        "dev_diag": _dist([q for q in groundable if q.split == "dev_diag"]),
        "eval_unseen": _dist([q for q in groundable if q.split == "eval_unseen"]),
    }


def aggregate_retrieval_metrics(
    *,
    queries: list[FrozenRagEvalQuery],
    per_query_results: dict[str, dict[str, Any]],
    corpus_mode: Literal["existing_2819", "expanded_full", "union_preserved"],
    doc_categories_by_id: dict[str, str],
    k: int = 5,
) -> dict[str, Any]:
    """모든 필수 정량 지표(Recall@5, Precision@5, MRR, nDCG@5, 한·영 차이, 근거 없는 추천 비율, 지연 p50/p95) 집계."""

    def _subset_metrics(sub_queries: list[FrozenRagEvalQuery]) -> dict[str, Any]:
        groundable = [q for q in sub_queries if not q.expect_abstention]
        ood = [q for q in sub_queries if q.expect_abstention]
        multi = [q for q in groundable if q.requires_multi_evidence]

        recalls: list[float] = []
        precs: list[float] = []
        mrrs: list[float] = []
        ndcgs: list[float] = []
        hits_at_5 = 0
        latencies: list[float] = []

        for q in sub_queries:
            res = per_query_results[q.query_id]
            latencies.append(float(res["latency_ms"]))

        for q in groundable:
            res = per_query_results[q.query_id]
            rel_map = _resolve_qrel_map(q, corpus_mode)
            ids = list(res["retrieved_ids"])
            recalls.append(recall_at_k(ids, rel_map, k=k))
            precs.append(precision_at_k(ids, rel_map, k=k))
            mrrs.append(reciprocal_rank(ids, rel_map, k=k))
            ndcgs.append(ndcg_at_k(ids, rel_map, k=k))
            if any(rel_map.get(d, 0) > 0 for d in ids[:k]):
                hits_at_5 += 1

        # 한·영 동일 의미 쌍 성능 차이
        pair_groups: dict[str, dict[str, FrozenRagEvalQuery]] = {}
        for q in groundable:
            if q.pair_id:
                pair_groups.setdefault(q.pair_id, {})[q.language] = q
        ko_ndcgs: list[float] = []
        en_ndcgs: list[float] = []
        ko_mrrs: list[float] = []
        en_mrrs: list[float] = []
        ko_recalls: list[float] = []
        en_recalls: list[float] = []
        for _pid, langs in sorted(pair_groups.items()):
            if "ko" in langs and "en" in langs:
                qk, qe = langs["ko"], langs["en"]
                rk = _resolve_qrel_map(qk, corpus_mode)
                re_m = _resolve_qrel_map(qe, corpus_mode)
                idk = list(per_query_results[qk.query_id]["retrieved_ids"])
                ide = list(per_query_results[qe.query_id]["retrieved_ids"])
                ko_ndcgs.append(ndcg_at_k(idk, rk, k=k))
                en_ndcgs.append(ndcg_at_k(ide, re_m, k=k))
                ko_mrrs.append(reciprocal_rank(idk, rk, k=k))
                en_mrrs.append(reciprocal_rank(ide, re_m, k=k))
                ko_recalls.append(recall_at_k(idk, rk, k=k))
                en_recalls.append(recall_at_k(ide, re_m, k=k))

        # 근거 없는 추천 비율 (OOD 질의에서 기권하지 않고 결과를 추천한 비율)
        ungrounded_recs = 0
        for q in ood:
            res = per_query_results[q.query_id]
            if not res.get("abstained", False) and len(res.get("retrieved_ids") or []) > 0:
                ungrounded_recs += 1

        # 복수 근거(서로 다른 2개 이상 카테고리 관련 문서) Top-5 포함률
        multi_covered = 0
        for q in multi:
            res = per_query_results[q.query_id]
            rel_map = _resolve_qrel_map(q, corpus_mode)
            cats = {
                doc_categories_by_id.get(d, "unknown")
                for d in list(res["retrieved_ids"])[:k]
                if rel_map.get(d, 0) > 0
            }
            if len(cats) >= 2:
                multi_covered += 1

        n_g = max(len(groundable), 1)
        n_ood = max(len(ood), 1)
        n_pairs = max(len(ko_ndcgs), 1)
        ko_ndcg_mean = sum(ko_ndcgs) / n_pairs if ko_ndcgs else 0.0
        en_ndcg_mean = sum(en_ndcgs) / n_pairs if en_ndcgs else 0.0
        ko_mrr_mean = sum(ko_mrrs) / n_pairs if ko_mrrs else 0.0
        en_mrr_mean = sum(en_mrrs) / n_pairs if en_mrrs else 0.0
        ko_rec_mean = sum(ko_recalls) / n_pairs if ko_recalls else 0.0
        en_rec_mean = sum(en_recalls) / n_pairs if en_recalls else 0.0

        return {
            "total_queries": len(sub_queries),
            "groundable_queries": len(groundable),
            "ood_queries": len(ood),
            "aligned_ko_en_pairs": len(ko_ndcgs),
            "hit_at_5_rate": round(hits_at_5 / n_g, 4),
            "recall_at_5": round(sum(recalls) / n_g, 4),
            "precision_at_5": round(sum(precs) / n_g, 4),
            "mrr": round(sum(mrrs) / n_g, 4),
            "ndcg_at_5": round(sum(ndcgs) / n_g, 4),
            "ko_aligned_ndcg_at_5": round(ko_ndcg_mean, 4),
            "en_aligned_ndcg_at_5": round(en_ndcg_mean, 4),
            "ko_minus_en_ndcg_gap": round(ko_ndcg_mean - en_ndcg_mean, 4),
            "ko_aligned_mrr": round(ko_mrr_mean, 4),
            "en_aligned_mrr": round(en_mrr_mean, 4),
            "ko_minus_en_mrr_gap": round(ko_mrr_mean - en_mrr_mean, 4),
            "ko_aligned_recall_at_5": round(ko_rec_mean, 4),
            "en_aligned_recall_at_5": round(en_rec_mean, 4),
            "ko_minus_en_recall_gap": round(ko_rec_mean - en_rec_mean, 4),
            "ungrounded_recommendation_count": ungrounded_recs,
            "ungrounded_recommendation_rate": round(ungrounded_recs / n_ood, 4) if ood else 0.0,
            "multi_evidence_queries": len(multi),
            "multi_evidence_coverage_at_5": round(multi_covered / max(len(multi), 1), 4) if multi else 0.0,
            "latency_p50_ms": percentile_ms(latencies, 0.50),
            "latency_p95_ms": percentile_ms(latencies, 0.95),
        }

    return {
        "overall": _subset_metrics(queries),
        "dev_diag": _subset_metrics([q for q in queries if q.split == "dev_diag"]),
        "eval_unseen": _subset_metrics([q for q in queries if q.split == "eval_unseen"]),
    }
