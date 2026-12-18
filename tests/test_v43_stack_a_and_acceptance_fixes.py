from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from vsai.arena.arena_auditors import audit_dataset_level_completeness, mint_opaque_case_token
from vsai.arena.combinatorial_world_generator import (
    CombinatorialDynamicPolicyGenerator,
    compile_combinatorial_spec_to_proposal,
    verify_single_factor_counterfactual_family,
)
from vsai.arena.environments.stack_a import (
    SYNTHETIC_USERS,
    StackALifecycleManager,
    build_default_stack_a_blueprint,
)
from vsai.arena.environments.stack_a.v43_normal_pilot import run_stack_a_v43_normal_pilot
from vsai.arena.environments.stack_contracts import (
    DEFAULT_V43_STACK_CATALOG,
    StackProfileSpec,
    assert_stack_allowed_for_purpose,
)
from vsai.arena.experiments.sim_policy_learning_exp import record_case_snapshot_in_local_lab
from vsai.arena.experiments.v318_pilot_runner import RECORD_ACTIONS_WITH_REGISTRY
from vsai.arena.experiments.v41_reliability_pilot import run_gated_bandit_training_in_simulation
from vsai.arena.setter_and_validator import DEV_REGRESSION_ACTIONS_WITH_REGISTRY, IndependentProblemValidator
from vsai.arena.solver_and_grader import BanditExperimentSelectorRL
from vsai.knowledge.benchmark_runner import _collect_reproducibility_metadata
from vsai.knowledge.corpus import load_full_official_knowledge_corpus
from vsai.knowledge.retrievers import (
    BM25OkapiRetriever,
    HybridBm25FaissRetriever,
    HybridWithCpuRerankerRetriever,
    LegacyHashedBoWRetriever,
    MultilingualDenseInMemoryRetriever,
    MultilingualFaissCpuRetriever,
)
from vsai.knowledge.schemas import verify_document_content_integrity
from vsai.web.collectors import HttpxObservationCollector, PlaywrightObservationCollector
from vsai.web.observation_model import (
    NormalizedApplicationState,
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    audit_observation_bundle_protection,
)


# ---------------------------------------------------------------------------
# [P0-1] 반사실 실험 정합성 — 4대 독립 대조군 (정상 / 변경없음 / 선언된 복수변경 / 선언 외 추가변경)
# ---------------------------------------------------------------------------


def test_p0_1_counterfactual_four_independent_controls_including_undeclared_extra_change() -> None:
    """seed 511, 574, 711, 617, 809에서 정상·no-op·선언된 복수변경·선언 외 추가변경 4대 대조군을 구분한다."""
    gen = CombinatorialDynamicPolicyGenerator()
    for sd in (511, 574, 711, 617, 809):
        fam = gen.generate_single_factor_counterfactual_family(seed=sd, world_index=0)

        # 1) 정상 대조군
        v_clean = verify_single_factor_counterfactual_family(fam)
        assert v_clean["passed"] is True, f"Clean control failed on seed {sd}: {v_clean}"
        assert v_clean["excluded_variant_tags"] == []

        # 2) 변경 없음(no-op) 대조군
        noop_fam = [dict(x) for x in fam]
        noop_fam[1] = dict(noop_fam[1], spec=fam[0]["spec"])
        v_noop = verify_single_factor_counterfactual_family(noop_fam)
        assert v_noop["passed"] is False
        assert "sf_flip_effect_deny" in v_noop["excluded_variant_tags"]

        # 3) 선언된 복수 변경 대조군
        multi_fam = [dict(x) for x in fam]
        mf = dict(multi_fam[1]["factors"])
        mf["audit_drop"] = not mf["audit_drop"]
        multi_fam[1] = dict(multi_fam[1], factors=mf, audit_drop=mf["audit_drop"])
        v_multi = verify_single_factor_counterfactual_family(multi_fam)
        assert v_multi["passed"] is False
        assert "sf_flip_effect_deny" in v_multi["excluded_variant_tags"]

        # 4a) 선언 외 추가 변경 대조군 A: factors는 effect_direction 1개만 바꿨는데 실제 audit_drop을 몰래 변경
        extra_a = [dict(x) for x in fam]
        extra_a[1] = dict(extra_a[1], audit_drop=not extra_a[1]["audit_drop"])
        v_extra_a = verify_single_factor_counterfactual_family(extra_a)
        assert v_extra_a["passed"] is False, f"Undeclared audit_drop change slipped through on seed {sd}"
        assert "sf_flip_effect_deny" in v_extra_a["excluded_variant_tags"]
        assert any("undeclared extra change: audit_drop" in r for r in v_extra_a["per_variant"][0]["spec_and_exterior_mismatches"])

        # 4b) 선언 외 추가 변경 대조군 B: factors는 effect_direction 1개만 바꿨는데 실제 spec.policy_channel을 몰래 변경
        extra_b = [dict(x) for x in fam]
        mutated_spec = extra_b[1]["spec"].model_copy(deep=True)
        mutated_spec.policy_channel = "policy_registry" if mutated_spec.policy_channel != "policy_registry" else "charter"
        extra_b[1] = dict(extra_b[1], spec=mutated_spec)
        v_extra_b = verify_single_factor_counterfactual_family(extra_b)
        assert v_extra_b["passed"] is False, f"Undeclared policy_channel change slipped through on seed {sd}"
        assert "sf_flip_effect_deny" in v_extra_b["excluded_variant_tags"]
        assert any("undeclared extra change: policy_channel" in r for r in v_extra_b["per_variant"][0]["spec_and_exterior_mismatches"])

        # 4c) 선언 외 추가 변경 대조군 C: factors는 policy_channel만 바꿨는데 실제 규칙(effect)까지 몰래 변경
        extra_c = [dict(x) for x in fam]
        idx_chan = next(i for i, x in enumerate(extra_c) if x["variant_tag"] == "sf_flip_channel_registry")
        mutated_chan_spec = fam[1]["spec"].model_copy(deep=True)
        mutated_chan_spec.policy_channel = "policy_registry"
        extra_c[idx_chan] = dict(extra_c[idx_chan], spec=mutated_chan_spec)
        v_extra_c = verify_single_factor_counterfactual_family(extra_c)
        assert v_extra_c["passed"] is False, f"Undeclared spec rule change slipped through on seed {sd}"
        assert "sf_flip_channel_registry" in v_extra_c["excluded_variant_tags"]


# ---------------------------------------------------------------------------
# [P0-2] 정답 연결 유효성 및 데이터 집합 완전성 — None / 타 사례 정답 / split 불일치 차단
# ---------------------------------------------------------------------------


def test_p0_2_invalid_truth_binding_none_mismatched_token_and_split_blocks_training(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """정답 None, 타 사례 정답 객체 연결, split 불일치 모두 감사를 실패시키고 Bandit 호출 0회를 강제한다."""
    spy = {"calls": 0}

    def _spy_train(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        spy["calls"] += 1
        raise AssertionError("Bandit training MUST NOT be called when truth binding is invalid")

    monkeypatch.setattr(BanditExperimentSelectorRL, "train_on_recorded_replay", _spy_train)

    gen = CombinatorialDynamicPolicyGenerator()
    fam = gen.generate_single_factor_counterfactual_family(seed=617, world_index=0)
    prop = compile_combinatorial_spec_to_proposal(fam[0]["spec"], control_sharing_scope="org_shared")
    validator = IndependentProblemValidator()
    tok_tr = mint_opaque_case_token("p02-tr", prop.proposal_id)
    aud, bnd = validator.validate_and_seal(
        prop,
        opaque_case_token=tok_tr,
        experiment_budget=4,
        available_actions=list(DEV_REGRESSION_ACTIONS_WITH_REGISTRY),
        enforce_structured_origin=True,
    )
    assert aud.status == "ACCEPTED" and bnd is not None
    tr_snap = record_case_snapshot_in_local_lab(bnd, actions_to_record=RECORD_ACTIONS_WITH_REGISTRY)
    tok_ev = f"{tok_tr}-eval"
    ev_snap = tr_snap.model_copy(
        deep=True,
        update={"public_brief": tr_snap.public_brief.model_copy(update={"case_token": tok_ev})},
    )
    valid_tr = bnd.sealed_truth.model_copy(deep=True, update={"case_token": tok_tr, "split": "train"})
    valid_ev = bnd.sealed_truth.model_copy(deep=True, update={"case_token": tok_ev, "split": "eval"})

    # 0) 정상 대조군: dataset audit 통과 확인
    ok_audit = audit_dataset_level_completeness(
        train_snapshots=[tr_snap],
        train_truths={tok_tr: valid_tr},
        eval_snapshots=[ev_snap],
        eval_truths={tok_ev: valid_ev},
        budget=2,
        bandit_seeds=[11],
    )
    assert ok_audit["passed"] is True

    # 1) 정답 None 연결 -> 차단
    res_none = run_gated_bandit_training_in_simulation(
        train_snaps=[tr_snap],
        train_truths={tok_tr: None},  # type: ignore[dict-item]
        eval_snaps=[ev_snap],
        eval_truths={tok_ev: valid_ev},
        bandit_seeds=[11],
        budget=2,
    )
    assert res_none["status"] == "BLOCKED_BY_DATASET_COMPLETENESS_AUDIT"
    assert res_none["training_called"] is False
    assert any("null_train_sealed_truth" in x for x in res_none["dataset_audit"]["violations"])

    # 2) 다른 사례의 정답 객체 연결(case_token 불일치) -> 차단
    wrong_tok_truth = valid_tr.model_copy(deep=True, update={"case_token": "tok_OTHER_999"})
    res_wrong_tok = run_gated_bandit_training_in_simulation(
        train_snaps=[tr_snap],
        train_truths={tok_tr: wrong_tok_truth},
        eval_snaps=[ev_snap],
        eval_truths={tok_ev: valid_ev},
        bandit_seeds=[11],
        budget=2,
    )
    assert res_wrong_tok["status"] == "BLOCKED_BY_DATASET_COMPLETENESS_AUDIT"
    assert res_wrong_tok["training_called"] is False
    assert any("mismatched_train_sealed_truth_case_token" in x for x in res_wrong_tok["dataset_audit"]["violations"])

    # 3) 데이터 분할(split) 불일치 (eval 분할에 train 정답 연결) -> 차단
    wrong_split_ev = valid_ev.model_copy(deep=True, update={"split": "train"})
    res_wrong_split = run_gated_bandit_training_in_simulation(
        train_snaps=[tr_snap],
        train_truths={tok_tr: valid_tr},
        eval_snaps=[ev_snap],
        eval_truths={tok_ev: wrong_split_ev},
        bandit_seeds=[11],
        budget=2,
    )
    assert res_wrong_split["status"] == "BLOCKED_BY_DATASET_COMPLETENESS_AUDIT"
    assert res_wrong_split["training_called"] is False
    assert any("mismatched_eval_sealed_truth_split" in x for x in res_wrong_split["dataset_audit"]["violations"])
    assert spy["calls"] == 0


# ---------------------------------------------------------------------------
# [P1-1] source_record_sha256 무결성 검증 & 4개 시점 필드 분리(미확인=UNKNOWN)
# ---------------------------------------------------------------------------


def test_p1_1_source_record_sha256_tamper_detection_and_four_timestamps() -> None:
    """source_record_sha256 변조를 탐지하고 배포·수집·색인·검증 4개 시점의 구분과 UNKNOWN 보존을 확인한다."""
    docs = load_full_official_knowledge_corpus(include_expanded_pack=False)
    official_kev = next(d for d in docs if d.category == "cisa_kev")
    official_cwe = next(d for d in docs if d.category == "mitre_cwe")

    # 4개 시점 구분 및 미확인 시점 UNKNOWN 정직 보존 확인
    assert official_kev.provenance.source_released_at_utc.startswith("2026-12-08")
    assert official_kev.provenance.collected_at_utc == "UNKNOWN"
    assert official_kev.provenance.indexed_at_utc == "UNKNOWN"
    assert official_kev.provenance.verified_at_utc == "UNKNOWN"
    assert official_cwe.provenance.collected_at_utc == "UNKNOWN"

    ok, issues = verify_document_content_integrity(official_kev)
    assert ok is True and issues == []

    # source_record_sha256 자체를 임의의 다른 64자리 16진수로 변조 시 실패
    tampered_hash = official_kev.model_copy(deep=True)
    tampered_hash.provenance.source_record_sha256 = "0" * 64
    ok_t, issues_t = verify_document_content_integrity(tampered_hash)
    assert ok_t is False
    assert any("source_record_sha256_mismatch" in i for i in issues_t)

    # source_record_sha256 형식 불량 시 실패
    malformed = official_kev.model_copy(deep=True)
    malformed.provenance.source_record_sha256 = "not-a-sha256"
    ok_m, issues_m = verify_document_content_integrity(malformed)
    assert ok_m is False
    assert any("invalid_source_record_sha256_format" in i for i in issues_m)


# ---------------------------------------------------------------------------
# [P1-2] 실행 코드 해시 기록 및 검색기 런타임 하이퍼파라미터 일치 검증
# ---------------------------------------------------------------------------


def test_p1_2_reproducibility_code_hashes_and_retriever_runtime_config() -> None:
    """실행 파이썬 모듈 SHA-256 해시와 검색기 인스턴스의 런타임 설정 노출을 검증한다."""
    meta = _collect_reproducibility_metadata(
        kb_index_path=Path("logs/kb_index.json"),
        skills_dir=Path("vsai/skills"),
        eval_sha="52e47c7eafb2718a88d0ee780112b43bb0e4286983733a10d1060461f48173ac",
    )
    code_hashes = meta["implementation_code_hashes"]
    per_file = code_hashes["per_file_sha256"]
    assert "vsai/knowledge/retrievers.py" in per_file
    assert "vsai/knowledge/benchmark_runner.py" in per_file
    assert "vsai/knowledge/corpus.py" in per_file
    assert "vsai/core/skill_router.py" in per_file
    assert all(len(v) == 64 for v in per_file.values())
    assert len(code_hashes["codebase_tree_sha256"]) == 64

    # 각 검색기 구현체의 get_runtime_config 검증 (모델 다운로드 없이 객체 설정 수준 검증)
    assert LegacyHashedBoWRetriever().get_runtime_config()["dim"] == 2048
    assert BM25OkapiRetriever().get_runtime_config()["min_grounding_score"] == 4.0
    assert MultilingualDenseInMemoryRetriever().get_runtime_config()["min_cosine_grounding"] == 0.34
    assert MultilingualFaissCpuRetriever().get_runtime_config()["index"] == "IndexFlatIP"
    assert HybridBm25FaissRetriever().get_runtime_config()["rrf_k"] == 60
    assert HybridWithCpuRerankerRetriever().get_runtime_config()["rerank_top_n"] == 12


# ---------------------------------------------------------------------------
# [v4.3 계약 1] 관측 모델 중첩 불변성 · 생성 시 자동 비식별화 · 해시 안정성
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_v43_observation_model_deep_immutability_and_direct_construction_redaction() -> None:
    """직접 생성 시에도 민감 헤더/URL/Bearer/JWT/이메일/전화번호를 자동 마스킹하고 중첩 가변 객체를 차단한다."""
    raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW5fYWxpY2UifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    req = NormalizedHttpRequest(
        request_id="req-obs-1",
        method="GET",
        raw_url=f"http://synuser:synpass@127.0.0.1:8000/api/items?token={raw_jwt}&email=syn.alice@example.test&page=1",
        canonical_path="/api/items",
        redacted_headers={
            "Authorization": f"Bearer {raw_jwt}",
            "Cookie": "vsai_stack_a_sid=syn-sess-secret123",
            "X-Note": "contact syn.alice@example.test or 010-1234-5678",
        },
        actor_role_id="syn_alice",
    )
    resp = NormalizedHttpResponse(
        first_status_code=200,
        final_status_code=200,
        final_url="http://127.0.0.1:8000/api/items?api_key=raw-key-999&page=1",
        content_type="application/json",
        security_headers={"X-Frame-Options": "DENY", "Set-Cookie": "vsai_stack_a_sid=raw-cookie-val"},
    )
    state = NormalizedApplicationState(
        route_path="/work-items",
        page_title="User syn.alice@example.test Workspace",
        actor_role_id="syn_alice",
        auth_state="authenticated",
        auth_state_basis=f"Bearer {raw_jwt} verified",
    )
    bundle = NormalizedObservationBundle(
        bundle_id="obs-protect-1",
        target_app_id="stack-a-test",
        collector_kind="httpx_client",
        collected_at_utc="2026-12-16T05:00:00Z",
        network_events=(
            NormalizedNetworkEvent(
                event_id="ev-p1",
                collector_kind="httpx_client",
                request=req,
                response=resp,
            ),
        ),
        application_states=(state,),
    )

    # 중첩 불변 확인 (tuple)
    assert isinstance(req.redacted_headers, tuple)
    assert isinstance(resp.security_headers, tuple)
    with pytest.raises((TypeError, AttributeError)):
        req.redacted_headers[0] = ("a", "b")  # type: ignore[index]

    # 원문 비밀·개인정보 잔존 0건 + 라운드트립 해시 안정성 + 계층 분리
    audit = audit_observation_bundle_protection(bundle)
    assert audit["passed"] is True, f"Bundle protection audit failed: {audit}"
    assert audit["hash_stable_after_roundtrip"] is True
    assert "synpass" not in req.raw_url
    assert raw_jwt not in req.raw_url
    assert "raw-key-999" not in resp.final_url
    assert "syn.alice@example.test" not in state.page_title
    assert raw_jwt not in state.auth_state_basis
    assert req.headers_as_readonly_dict()["authorization"] == "[REDACTED]"
    assert req.headers_as_readonly_dict()["cookie"] == "[REDACTED]"


# ---------------------------------------------------------------------------
# [v4.3 계약 2] Stack D 평가 전용 격리 강제 (직접 생성 & 실행 목적 차단)
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_v43_stack_d_isolation_enforced_at_construction_and_execution() -> None:
    """Stack D 및 (vue, express, sqlite) 조합의 dev/train/curriculum/memory 투입을 생성·실행 단계 모두에서 차단한다."""
    # 1) Stack D를 dev_and_train으로 직접 생성 시 즉시 실패
    with pytest.raises(ValidationError):
        StackProfileSpec(
            stack_id="stack_d_vue_express_sqlite_eval_only",
            frontend_framework="vue",
            backend_framework="express",
            usage_scope="dev_and_train",
        )

    # 2) 다른 stack_id로 위장해 (vue, express, sqlite) 조합을 dev_and_train에 넣어도 실패
    with pytest.raises(ValidationError):
        StackProfileSpec(
            stack_id="stack_b_vue_fastapi_sqlite",
            frontend_framework="vue",
            backend_framework="express",
            usage_scope="dev_and_train",
        )

    # 3) 실행 목적 가드: dev/train/curriculum/experience_memory 모두 PermissionError
    stack_d = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_d_vue_express_sqlite_eval_only")
    for forbidden_purpose in ("dev", "train", "curriculum", "experience_memory"):
        with pytest.raises(PermissionError):
            assert_stack_allowed_for_purpose(stack_d, forbidden_purpose)  # type: ignore[arg-type]

    # final_generalization_eval만 허용
    assert_stack_allowed_for_purpose(stack_d, "final_generalization_eval")

    # StackALifecycleManager도 Stack D 부팅을 거부
    mgr = StackALifecycleManager(purpose="dev")
    with pytest.raises(PermissionError):
        mgr.boot(build_default_stack_a_blueprint(), stack_d, seed=4301)


# ---------------------------------------------------------------------------
# [v4.3 Stack A] React+TS+FastAPI+SQLite 정상 업무 E2E + 초기화 재현성 + 중복 run_id 차단
# ---------------------------------------------------------------------------


def test_v43_stack_a_lifecycle_normal_workflows_collectors_and_reset_reproducibility(tmp_path: Path) -> None:
    """Stack A 정상 업무 앱의 부팅·React+TS SPA 서빙·다중 역할 CRUD·관측 수집·초기화 재현성·종료를 검증한다."""
    blueprint = build_default_stack_a_blueprint()
    stack_a = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")
    mgr = StackALifecycleManager(purpose="dev")
    handle = mgr.boot(blueprint, stack_a, seed=4302)

    try:
        assert mgr.healthcheck(handle) is True
        initial_sha = mgr.get_current_db_state_sha256(handle)

        # React+TS 빌드 번들 HTML 서빙 확인
        r_spa = httpx.get(f"{handle.frontend_base_url}/dashboard", timeout=3.0)
        assert r_spa.status_code == 200
        assert "VSAI Stack A" in r_spa.text

        # HttpxObservationCollector로 정상 로그인·항목 생성·비식별화 검증
        creds = {u["role_id"]: u["passcode"] for u in SYNTHETIC_USERS}
        col = HttpxObservationCollector(
            target_app_version=handle.policy_version,
            workflow_steps=[
                {
                    "method": "POST",
                    "url": f"{handle.backend_base_url}/api/auth/login",
                    "actor_role_id": "syn_alice",
                    "json": {"role_id": "syn_alice", "passcode": creds["syn_alice"]},
                },
                {
                    "method": "POST",
                    "url": f"{handle.backend_base_url}/api/work-items",
                    "actor_role_id": "syn_alice",
                    "json": {"title": "Pytest Normal Task", "description": "Synthetic", "scope": "private_owner", "status": "open"},
                },
                {
                    "method": "GET",
                    "url": f"{handle.backend_base_url}/api/work-items",
                    "actor_role_id": "syn_alice",
                },
            ],
        )
        hx_bundle = col.collect(
            target_app_id=blueprint.blueprint_id,
            actor_role_id="syn_alice",
            entry_url=f"{handle.backend_base_url}/api/health",
        )
        assert [e.response.final_status_code for e in hx_bundle.network_events] == [200, 201, 200]
        assert audit_observation_bundle_protection(hx_bundle)["passed"] is True

        # PlaywrightObservationCollector로 실제 SPA 접속 및 동일 계약 검증
        pw_col = PlaywrightObservationCollector(target_app_version=handle.policy_version, headless=True)
        pw_bundle = pw_col.collect(
            target_app_id=blueprint.blueprint_id,
            actor_role_id="anonymous",
            entry_url=f"{handle.frontend_base_url}/",
            max_steps=3,
        )
        assert len(pw_bundle.network_events) >= 1
        assert len(pw_bundle.application_states) == 1
        assert audit_observation_bundle_protection(pw_bundle)["passed"] is True

        # DB 변이 -> reset_state -> 초기 SHA-256과 100% 일치
        mutated_sha = mgr.get_current_db_state_sha256(handle)
        assert mutated_sha != initial_sha
        mgr.reset_state(handle, seed=4302)
        assert mgr.get_current_db_state_sha256(handle) == initial_sha

        # 원본 감사 로그 수집 확인
        audits = mgr.collect_raw_audit_events(handle)
        assert isinstance(audits, list)
    finally:
        mgr.stop(handle)

    assert mgr.healthcheck(handle) is False
    assert not Path(handle.sqlite_db_path).exists()

    # 파일럿 실행기의 신규 run_id 발급 및 중복 run_id 덮어쓰기 차단 확인
    pilot_out = run_stack_a_v43_normal_pilot(run_id="stack_a_pytest_smoke_01", runs_root=tmp_path, seed=4303)
    assert pilot_out["result"]["normal_business_completeness"]["overall_passed"] is True
    assert pilot_out["result"]["data_contract_consistency"]["all_bundles_protected"] is True
    assert pilot_out["result"]["reset_reproducibility"]["reset_matches_initial_deterministically"] is True
    with pytest.raises(FileExistsError):
        run_stack_a_v43_normal_pilot(run_id="stack_a_pytest_smoke_01", runs_root=tmp_path, seed=4303)
