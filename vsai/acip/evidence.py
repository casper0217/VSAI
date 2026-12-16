from __future__ import annotations

from vsai.acip.schemas import Evidence, Finding, FindingStatus, Observation, StatusTransition


class EvidenceIntegrityError(ValueError):
    """증거 없이 CONFIRMED 판정을 시도하거나 LLM 단독 확인을 시도할 때 발생."""


class EvidenceEngine:
    """객관적 증거 추출, 핵심 웹 CWE 규칙 기준선 분석, 이력 보존 상태 전이 엔진."""

    def __init__(self) -> None:
        self.evidences: dict[str, Evidence] = {}
        self.findings: dict[str, Finding] = {}

    def register_evidence(self, evidence: Evidence) -> Evidence:
        if not evidence.source_ref.strip() or not evidence.provenance.strip():
            raise EvidenceIntegrityError("출처(source_ref/provenance)가 누락된 증거는 등록할 수 없습니다.")
        self.evidences[evidence.id] = evidence
        return evidence

    def transition_status(
        self,
        finding: Finding,
        to_status: FindingStatus,
        reason: str,
        reviewer: str,
    ) -> Finding:
        """Finding 상태를 이력 보존(append-only) 방식으로 전이.

        불변 조건:
        - OBSERVED / CONFIRMED는 반드시 1개 이상의 등록된 Evidence가 연결되어야 함.
        - CONFIRMED는 LLM 단독 판단 금지 + 증거 생성 규칙의 자기 검토(self-review) 금지:
          반드시 독립 검토자(HITL) 또는 서로 다른 2개 이상 출처의 교차 검증이 필요함.
        - RESOLVED는 동일 Finding ID에 수정 후 재검증 증거(remediation_reverify)와 독립 검토자가 필요함.
        """
        if to_status in (FindingStatus.OBSERVED, FindingStatus.CONFIRMED, FindingStatus.RESOLVED):
            if not finding.evidence_ids:
                raise EvidenceIntegrityError(
                    f"증거(evidence_ids) 없이 {to_status.value} 판정을 내릴 수 없습니다."
                )
            missing = [eid for eid in finding.evidence_ids if eid not in self.evidences]
            if missing:
                raise EvidenceIntegrityError(f"등록되지 않은 증거 ID 참조: {missing}")

        reviewer_norm = reviewer.strip().lower()
        llm_tokens = ("llm", "llm_only", "mock_llm", "openai", "gpt", "model")
        if to_status in (FindingStatus.CONFIRMED, FindingStatus.RESOLVED):
            if not reviewer_norm or any(tok == reviewer_norm or reviewer_norm.startswith(f"{tok}_") for tok in llm_tokens):
                raise EvidenceIntegrityError("LLM 단독 판단만으로 CONFIRMED/RESOLVED를 생성할 수 없습니다.")

            attached_evs = [self.evidences[eid] for eid in finding.evidence_ids]
            generator_ids = {
                s.strip().lower()
                for ev in attached_evs
                for s in (ev.method, f"rule_{ev.method}", ev.provenance)
            }
            if reviewer_norm in generator_ids or reviewer_norm.startswith("rule_"):
                raise EvidenceIntegrityError(
                    f"증거 생성 규칙({reviewer})의 자기 검토로는 {to_status.value} 전이가 불가합니다. "
                    "자동 규칙은 OBSERVED/SUSPECTED까지만 허용되며, CONFIRMED/RESOLVED는 독립 검토자가 필요합니다."
                )

        if to_status == FindingStatus.RESOLVED:
            attached_evs = [self.evidences[eid] for eid in finding.evidence_ids]
            has_reverify = any(ev.method == "remediation_reverify" for ev in attached_evs)
            if not has_reverify:
                raise EvidenceIntegrityError(
                    "수정 후 재검증 증거(method='remediation_reverify') 없이 RESOLVED로 종결할 수 없습니다."
                )

        transition = StatusTransition(
            from_status=finding.status,
            to_status=to_status,
            reason=reason,
            reviewer=reviewer,
        )
        finding.status_history.append(transition)
        finding.status = to_status
        finding.reviewer = reviewer
        self.findings[finding.id] = finding
        return finding

    def _build_static_result(
        self,
        obs: Observation,
        cwe_id: str,
        method: str,
        claim: str,
        summary: str,
        is_vulnerable: bool,
        severity_if_vuln: str,
        remediation: str,
        vuln_reason: str,
        safe_reason: str,
    ) -> tuple[list[Evidence], Finding]:
        ev = self.register_evidence(
            Evidence(
                id=f"ev-{obs.id}",
                observation_id=obs.id,
                source_ref=f"{obs.source_id}:{obs.payload.get('line', 1)}",
                claim=claim,
                method=method,
                provenance="offline_static_rule_v3.1",
                redacted_summary=summary[:140],
            )
        )
        finding = Finding(
            id=f"find-{obs.id}",
            asset_id=obs.asset_id,
            cwe_id=cwe_id,
            evidence_ids=[ev.id],
            severity=severity_if_vuln if is_vulnerable else "INFO",  # type: ignore[arg-type]
            confidence=0.9 if is_vulnerable else 0.95,
            remediation=remediation,
        )
        self.transition_status(
            finding,
            FindingStatus.OBSERVED if is_vulnerable else FindingStatus.FALSE_POSITIVE,
            reason=vuln_reason if is_vulnerable else safe_reason,
            reviewer=f"rule_engine_{cwe_id.lower().replace('-', '')}",
        )
        return [ev], finding

    def analyze_observation(self, obs: Observation) -> tuple[list[Evidence], Finding]:
        """ACIP v3.1 핵심 웹 CWE 7종 + 접근제어(CWE-862) 오프라인 규칙 기준선 분석."""
        payload = obs.payload
        ev_list: list[Evidence] = []

        # 1. CWE-89 (SQLi): 로컬 코드의 파라미터화 여부 확인
        if obs.artifact_type == "static_code" and "sql_query_pattern" in payload:
            parameterized = bool(payload.get("parameterized", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-89",
                method="rule_cwe89_static_check",
                claim=f"SQL 구성 패턴 확인 (parameterized={parameterized})",
                summary=str(payload.get("sql_query_pattern", "")),
                is_vulnerable=not parameterized,
                severity_if_vuln="HIGH",
                remediation="SQL 실행 시 문자열 결합 대신 Parameterized Query(Prepared Statement)를 사용하세요.",
                vuln_reason="파라미터화되지 않은 SQL 문자열 결합이 로컬 코드 증거로 확인됨",
                safe_reason="파라미터화 쿼리가 적용되어 안전한 코드로 확인됨",
            )

        # 2. CWE-79 (XSS): 템플릿 자동 이스케이프 여부 확인
        if obs.artifact_type == "static_code" and "template_render" in payload:
            auto_escape = bool(payload.get("auto_escape", True))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-79",
                method="rule_cwe79_static_check",
                claim=f"템플릿 렌더링 이스케이프 설정 확인 (auto_escape={auto_escape})",
                summary=str(payload.get("template_render", "")),
                is_vulnerable=not auto_escape,
                severity_if_vuln="MEDIUM",
                remediation="템플릿 엔진의 자동 이스케이프(auto_escape=True) 및 엄격한 CSP를 적용하세요.",
                vuln_reason="비이스케이프 출력이 로컬 템플릿 코드 증거로 확인됨",
                safe_reason="자동 이스케이프가 활성화되어 안전함",
            )

        # 3. CWE-352 (CSRF): 상태 변경 POST 엔드포인트의 CSRF 방어 미들웨어/토큰 검증 여부
        if obs.artifact_type == "static_code" and "state_change_endpoint" in payload:
            csrf_protected = bool(payload.get("csrf_protection", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-352",
                method="rule_cwe352_csrf_check",
                claim=f"상태 변경 엔드포인트 CSRF 방어 확인 (csrf_protection={csrf_protected})",
                summary=str(payload.get("state_change_endpoint", "")),
                is_vulnerable=not csrf_protected,
                severity_if_vuln="MEDIUM",
                remediation="상태 변경 요청에 Anti-CSRF 토큰 검증 및 SameSite=Lax/Strict 쿠키 정책을 적용하세요.",
                vuln_reason="상태 변경 엔드포인트에 CSRF 방어 검증이 누락됨을 코드에서 확인함",
                safe_reason="CSRF 토큰/미들웨어 방어가 적용되어 안전함",
            )

        # 4. CWE-918 (SSRF): 서버 측 아웃바운드 HTTP 요청의 Allowlist 검증 여부
        if obs.artifact_type == "static_code" and "outbound_fetch_pattern" in payload:
            allowlist_enforced = bool(payload.get("host_allowlist_enforced", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-918",
                method="rule_cwe918_ssrf_check",
                claim=f"서버 아웃바운드 요청 호스트 검증 확인 (host_allowlist_enforced={allowlist_enforced})",
                summary=str(payload.get("outbound_fetch_pattern", "")),
                is_vulnerable=not allowlist_enforced,
                severity_if_vuln="HIGH",
                remediation="사용자 입력 URL을 직접 요청하지 말고 허용 도메인 Allowlist와 내부 IP(169.254.169.254 등) 차단을 강제하세요.",
                vuln_reason="호스트 Allowlist 검증 없이 외부 입력 URL로 서버 요청을 수행함이 확인됨",
                safe_reason="허용 도메인 Allowlist 및 내부망 차단 검증이 적용되어 안전함",
            )

        # 5. CWE-1336 (SSTI): 사용자 입력을 템플릿 문자열로 직접 컴파일하는지 여부
        if obs.artifact_type == "static_code" and "server_template_compile" in payload:
            static_only = bool(payload.get("static_template_only", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-1336",
                method="rule_cwe1336_ssti_check",
                claim=f"서버 템플릿 컴파일 안전성 확인 (static_template_only={static_only})",
                summary=str(payload.get("server_template_compile", "")),
                is_vulnerable=not static_only,
                severity_if_vuln="CRITICAL",
                remediation="사용자 입력을 템플릿 소스(render_template_string 등)에 직접 넣지 말고 정적 템플릿의 데이터 변수로만 전달하세요.",
                vuln_reason="사용자 입력이 서버 템플릿 표현식으로 직접 컴파일되는 패턴이 확인됨",
                safe_reason="정적 템플릿에 데이터 변수로만 바인딩되어 안전함",
            )

        # 6. CWE-22 (Path Traversal): 파일 경로 결합 시 기준 디렉터리 이탈 검증 여부
        if obs.artifact_type == "static_code" and "file_path_pattern" in payload:
            base_dir_checked = bool(payload.get("canonical_base_dir_check", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-22",
                method="rule_cwe22_path_traversal_check",
                claim=f"파일 경로 정규화 및 기준 디렉터리 검증 확인 (canonical_base_dir_check={base_dir_checked})",
                summary=str(payload.get("file_path_pattern", "")),
                is_vulnerable=not base_dir_checked,
                severity_if_vuln="HIGH",
                remediation="Path.resolve() 후 허용된 기준 디렉터리 하위인지(is_relative_to) 검증하거나 파일 ID 매핑 테이블을 사용하세요.",
                vuln_reason="기준 디렉터리 이탈 검증 없이 사용자 입력 파일명을 경로에 결합함이 확인됨",
                safe_reason="정규화 및 기준 디렉터리 범위 검증이 적용되어 안전함",
            )

        # 7. CWE-639 (IDOR): 사용자 지정 객체 ID 조회 시 소유권 검증 여부
        if obs.artifact_type == "static_code" and "object_lookup_pattern" in payload:
            ownership_checked = bool(payload.get("ownership_check", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-639",
                method="rule_cwe639_idor_check",
                claim=f"객체 ID 조회 소유권 검증 확인 (ownership_check={ownership_checked})",
                summary=str(payload.get("object_lookup_pattern", "")),
                is_vulnerable=not ownership_checked,
                severity_if_vuln="HIGH",
                remediation="요청된 객체 ID가 현재 인증된 사용자의 소유이거나 허용된 역할인지 서버 측 쿼리 조건에 강제 포함하세요.",
                vuln_reason="객체 소유권(owner_id == current_user.id) 검증 없이 ID만으로 조회함이 확인됨",
                safe_reason="소유권 검증이 쿼리/인가 계층에 적용되어 안전함",
            )

        # 7-b. CWE-78 (OS Command Injection): shell=True 또는 os.system/popen 동적 명령 실행 여부
        if obs.artifact_type == "static_code" and "command_exec_pattern" in payload:
            safe_argv = bool(payload.get("safe_argv_no_shell", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-78",
                method="rule_cwe78_cmd_injection_check",
                claim=f"OS 명령 실행 안전성 확인 (safe_argv_no_shell={safe_argv})",
                summary=str(payload.get("command_exec_pattern", "")),
                is_vulnerable=not safe_argv,
                severity_if_vuln="CRITICAL",
                remediation="os.system/shell=True 사용을 제거하고 subprocess.run([cmd, arg], shell=False) 인자 배열과 입력 Allowlist 검증을 적용하세요.",
                vuln_reason="셸 해석기(shell=True 또는 os.system)에 동적 입력을 전달하는 패턴이 코드에서 확인됨",
                safe_reason="shell=False 인자 배열 또는 상수 명령만 사용하여 안전함",
            )

        # 7-c. CWE-502 (Insecure Deserialization): pickle / 비안전 yaml.load 사용 여부
        if obs.artifact_type == "static_code" and "deserialization_pattern" in payload:
            safe_deser = bool(payload.get("safe_deserializer", False))
            return self._build_static_result(
                obs=obs,
                cwe_id="CWE-502",
                method="rule_cwe502_deserialization_check",
                claim=f"역직렬화 안전성 확인 (safe_deserializer={safe_deser})",
                summary=str(payload.get("deserialization_pattern", "")),
                is_vulnerable=not safe_deser,
                severity_if_vuln="HIGH",
                remediation="신뢰되지 않은 데이터에 pickle 사용을 금지하고 JSON 또는 yaml.safe_load(SafeLoader)로 대체하세요.",
                vuln_reason="비안전 역직렬화(pickle 또는 SafeLoader 누락 yaml.load) 호출이 코드에서 확인됨",
                safe_reason="SafeLoader 기반 안전 역직렬화가 적용되어 안전함",
            )

        # 8. CWE-862 (접근 제어): 선언된 정책 vs 합성 테스트 결과 비교
        if obs.artifact_type == "http_record" and "declared_policy" in payload:
            policy = str(payload.get("declared_policy", ""))
            anon_status = payload.get("anonymous_status")
            if anon_status is None:
                finding = Finding(
                    id=f"find-{obs.id}",
                    asset_id=obs.asset_id,
                    cwe_id="CWE-862",
                    severity="INFO",
                    confidence=0.2,
                    remediation="비인증 및 권한별 테스트 결과를 보강한 뒤 재평가하세요.",
                )
                self.transition_status(
                    finding,
                    FindingStatus.INCONCLUSIVE,
                    reason="비인증 응답 상태 정보가 누락되어 결론을 내릴 수 없음",
                    reviewer="rule_engine_cwe862",
                )
                return ev_list, finding

            ev = self.register_evidence(
                Evidence(
                    id=f"ev-{obs.id}",
                    observation_id=obs.id,
                    source_ref=f"{obs.source_id}#{payload.get('path', '/')}",
                    claim=f"정책({policy}) 대비 비인증 HTTP 상태={anon_status}",
                    method="rule_cwe862_policy_diff",
                    provenance="offline_http_rule_v3.1",
                    redacted_summary=f"policy={policy}, anon_status={anon_status}",
                )
            )
            ev_list.append(ev)
            finding = Finding(
                id=f"find-{obs.id}",
                asset_id=obs.asset_id,
                cwe_id="CWE-862",
                evidence_ids=[ev.id],
                severity="HIGH" if (policy == "auth_required" and anon_status == 200) else "INFO",
                confidence=0.9,
                remediation="서버 측 미들웨어에서 인증 및 역할 기반 접근 제어(RBAC)를 강제하세요.",
            )
            if policy == "auth_required" and anon_status == 200:
                self.transition_status(
                    finding,
                    FindingStatus.OBSERVED,
                    reason="인증 필수 정책 리소스가 비인증 요청에 HTTP 200을 반환함 (기계적 관측 — 독립 검토 대기)",
                    reviewer="rule_engine_cwe862",
                )
            else:
                self.transition_status(
                    finding,
                    FindingStatus.FALSE_POSITIVE,
                    reason="선언된 접근 제어 정책과 응답 상태가 일치함",
                    reviewer="rule_engine_cwe862",
                )
            return ev_list, finding

        # 9. 오류 문구만 있는 경우: 원칙상 SUSPECTED까지만 허용 (CONFIRMED 금지)
        if obs.artifact_type == "http_record" and payload.get("error_snippet"):
            ev = self.register_evidence(
                Evidence(
                    id=f"ev-{obs.id}",
                    observation_id=obs.id,
                    source_ref=f"{obs.source_id}#{payload.get('path', '/')}",
                    claim="HTTP 응답에 오류 문구 정황 관측 (단독 확정 불가)",
                    method="rule_error_heuristic",
                    provenance="offline_http_rule_v3.1",
                    redacted_summary=str(payload.get("error_snippet", ""))[:100],
                )
            )
            ev_list.append(ev)
            finding = Finding(
                id=f"find-{obs.id}",
                asset_id=obs.asset_id,
                cwe_id=str(payload.get("hint_cwe", "CWE-209")),
                evidence_ids=[ev.id],
                severity="LOW",
                confidence=0.45,
                remediation="오류 문구만으로 확정하지 말고 소스코드/로그에서 원인 검증 및 일반화된 오류 응답을 적용하세요.",
            )
            self.transition_status(
                finding,
                FindingStatus.SUSPECTED,
                reason="오류 문구 정황만 존재하여 SUSPECTED로 보류 (추가 증거 필요)",
                reviewer="rule_engine_heuristic",
            )
            return ev_list, finding

        # 10. 그 외 정보 부족 사례: INCONCLUSIVE
        finding = Finding(
            id=f"find-{obs.id}",
            asset_id=obs.asset_id,
            cwe_id=str(payload.get("hint_cwe", "CWE-000")),
            severity="INFO",
            confidence=0.1,
            remediation="추가 관측 자료를 수집한 뒤 재검토하세요.",
        )
        self.transition_status(
            finding,
            FindingStatus.INCONCLUSIVE,
            reason="규칙 판정에 필요한 구조화된 증거 필드가 부족함",
            reviewer="rule_engine_default",
        )
        return ev_list, finding
