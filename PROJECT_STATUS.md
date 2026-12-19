# VSAI / ACIP 프로젝트 진행 상태 대시보드 (`PROJECT_STATUS.md`)

> **최종 갱신** 2026-12-18 · M1 관측 기록 보호. 기존 v4.3 세부 실험 기록은 2026-12-16 기준이다.<br>
> **운용 원칙:** 매 작업 완료 시 본 문서를 갱신한다. 모든 항목은 **`구현 완료` · `검증 완료` · `효과 입증` · `미구현`** 4단계로 엄격 구분하며, **테스트 통과와 실제 효과 입증을 분리 기록**하고 미해결 항목은 완료로 표시하지 않는다.  
> **유료 API 운영 조건 (소유자 명시 승인 반영):** 필요한 실제 LLM 연구 실험에 한해 `.env` 기존 OpenAI 설정 기반 유료 API 호출을 허용한다(API 키 비출력·`.env` 무수정·호출 상한 및 연속오류 중단 조건 강제·토큰/지연/비용(`UNKNOWN` 명시) 기록·`REFUSED` 자동 우회 금지). 일반 단위·회귀 테스트는 Mock/로컬 우선이며, 실제 Fine-tuning 작업 및 GPU 서버 임대는 승인 범위에서 제외한다. 과거 실행의 유료 API `0회` 기록은 그대로 보존한다.

---

## 2026-12-19 · 브라우저 관측 범위와 M1 판정

- **구현**　[로컬 관측 보고서](vsai/web/browser_coverage.py)가 콘솔과 저장소 관측 범위를 표시한다. 로컬과 [VM](docs/arena-vm.md)에서 폼·숨김 입력·스크립트 태그와 쿠키 속성을 시점별로 집계하고 저장된 보고서를 검산한다. 새로고침 중단 시 확인하지 못한 단계를 구분한다.
- **검증**　Stack A에서 업무 성공과 관측 일부 차단이 함께 발생해도 미확인 항목을 0건으로 처리하지 않았다. 기존 19개 보고서의 133개 화면을 확인했고 불일치 복사본 5개를 모두 거부했다. 빠른 검사 584건이 양쪽에서 일치했다.
- **M1**　B·C는 정의만 남았다. A 실행기가 B를 받아들이던 문제를 수정했다. 실제 기동 가능 1/3, 공식 완료 근거 0/3이다. [남은 범위](VSAI_ROADMAP_CHECKLIST.md)를 참조한다.

## 2026-12-19 · VM 요청별 감사 대조

- **구현**　[VM 실행과 보고서 생성](docs/arena-vm.md)을 연결했다. 종료 후 SQLite에서 계정명과 본문을 제외한 다섯 항목을 추출하고 기존 오프라인 요약에서 다시 확인한다.
- **검증**　`4f4a1ca` 추출본에서 서버 8건과 브라우저 26건이 모두 일치했다. 잘못된 복사본 1,093개를 보류하고 정상 순서 256개를 허용했다. `3862a07`의 빠른 검사 561건이 작업 폴더와 Git 추출본에서 일치했다.
- **한계**　한 합성 업무에서 나온 기록의 일관성을 검증했다. 양쪽을 함께 바꾼 경우 원본 해시 없이 변경을 판별할 수 없었다. M1은 부분 구현이고 v5.0 완료는 0/4다.

## 2026-12-19 · VM 실행 기록 검산

- **구현**　`fa05b8b`에서 [VM 검산](vsai/web/vm_report.py)을 기존 보고서 저장과 오프라인 요약에 연결했다. 작성 완료와 판단 보류를 따로 기록한다.
- **검증**　기존 브라우저 기록 3개와 서버 기록 1개가 일치했다. 로그인 중단 1개와 잘못된 복사본 10개는 보류했다. 빠른 검사 522건이 작업 폴더와 Git 추출본에서 일치했다.
- **한계**　감사 건수까지 다시 확인했다. 개별 감사 행과 종료 시 폐기한 DB는 재검증할 수 없다. M1 부분 구현, v5.0 완료 0/4를 유지한다.

## 2026-12-19 · Linux VM 복원과 제품 참고 자료 추적

- **구현**　[독립 VM 검사](docs/arena-vm.md)와 [페이지별 참고 자료 기록](vsai/core/report_references.py)을 추가했다. 보고서와 대시보드가 자료 목록, 검색 후보와 요청에 포함된 자료를 구별한다.
- **검증**　`e91cf6e` 추출본에서 실제 Linux VM의 메모리·임시 디스크 시험 값을 함께 복원했다. 빠른 검사 407건은 작업 폴더와 추출본에서 일치했다. 대시보드 22건과 모의 요청의 성공·거절·실패를 확인했다. [단기 근거](VSAI_CHECKLIST.md) · [장기 계획](VSAI_ROADMAP_CHECKLIST.md)
- **효과 미확인**　`d76f145`에서 합성 보고서의 저장본 검토 5단계와 빠른 검사 422건이 통과했다. `c2259fb`에서 VM 내부의 합성 정상 업무 1건을 두 번 실행하고 두 번 복원했다. 빠른 검사 444건 통과. `0716e45`에서 VM 안의 Chromium으로 같은 합성 업무를 두 번 수행했다. 매회 API 응답 13건과 감사 기록이 일치했고 복원 뒤 초기 DB로 돌아왔다. 빠른 검사 479건이 통과했다. 이전 버전에서 한 차례 로그인이 멈춘 원인은 미확인이다. 모델 판단 개선과 검토 시간 절감은 미확인이다. M1 부분 구현, v5.0 완료 0/4를 유지한다.

## 2026-12-18 · M1 관측 기록 보호

- **구현·검증 완료** — URL 헤더 마스킹을 통합했다. [합성 회귀 검사](tests/test_observation_privacy.py) 22건을 포함한 오프라인 검사 33건 통과. 과거 관측 번들 21개도 로컬에서 재저장 값이 일치했다.
- **효과 입증 범위** — 민감한 표식 잔존 3/10 → 0/10, 정상 값 보존 10/10 유지. 모델 호출 0회. [처리 시간과 평가 방법](docs/observation-quality.md)
- **미검증** — AI의 검토 시간 절감, 실제 업무 오탐률, OS 수준 환경 격리. 전체 회귀와 브라우저 E2E는 이번 검증에서 제외했다.

## 1. 장기 목표
- **최종 제품 (`VSAI`):** 승인된 범위에서 작동하는 AI 기반 웹 애플리케이션 보안 진단, 취약점 원인 분석, 독립 증거 검증, 수정 권고 및 방어 효과 재검증 에이전트.
- **연구·개선 플랫폼 (`Arena`):** 합성 웹 환경 생성, 블라인드 풀이, 학습 및 독립 채점을 반복해 제품의 판단 능력을 객관적으로 검증·개선하는 플랫폼.
- **4단계 장기 확장 방향:** 1단계 웹 애플리케이션 보안 진단(현재 집중) → 2단계 화이트박스 소스코드 → 3단계 내부망 구성·접근통제 → 4단계 시스템 보안 설정.

---

## 2. 현재 개발 단계
- **현재 단계:** **1단계 — v4.3 `da083d` 독립 검증 후속 보완(`P0-1~P0-3`, `P1-1~P1-3`) + 56건 오프라인 재채점(`1b9bec`) + 공식 업무 규칙 vs 검증 경험 A/B/C/D 4조건 유료 LLM(`gpt-6-luna`) 효용성 재검증(`ba9551`) 완료 (Stack D 평가 전용 격리 유지)**
- **과거 Stack A / B / C 비교 실측:** `reports/runs/stack_abc_v43_pilot_20261216T075853Z_09ac8f/` (동일 업무 `seed=4401`/`alt=4402`, Stack A React+FastAPI / Stack B Vue+FastAPI / Stack C React+Express 전원 `overall_passed=True`, HTTP 필수 `26/26`, SPA 필수 `12/12`, 양방향 요청 ID `89/89`(`obs_only=0`, `sql_only=0`), 사용자 불일치 `0/0`, 초기 논리 DB SHA-256 `c826cf57b0f4c125...` 및 최종 논리 DB SHA-256 `a96cc253d241db6b...` 3스택 100% 일치, 유료 API `0회`)
- **최신 `da083d` 56건 일관 오프라인 재채점 (유료 API `0회`):** `reports/runs/da083d_rescore_v43_20261216T093447Z_1b9bec/`
  - **P0-1 입력 정합 기준(`official_rule_provided=False`) 50건 재채점:** `B_llm_alone` `7/10`, `D_stage1_real_exp_rag` `10/10`, `F_stage1_real_sqlite` `8/10`, `D_stage2_real_exp_rag` `5/10`, `F_stage2_real_sqlite` `6/10` (과제 10건: 관측 단독 확정 2 · 공식 규칙 필요 6 · 필수 보류 2).
  - **P1-1 5분류 Test 3B(6건) 분리 재채점:** 기존 정책 가정 기준 `D_injected_distractor_only` `0/3 → 1/3`(`배제후정답 1/3`, `불필요보류 2/3`, `간섭오류 0/3`), `D_injected_distractor_with_real_exp` `0/3 → 0/3`(`불필요보류 3/3`, `간섭오류 0/3`); 입력 정합 기준 `2/3` 및 `1/3`(전원 보류=100% 배제 착시 제거).
  - **P0-2 기존 실제 경험 8건 원자적 사실 완전성 감사:** `185504/domain_1` `4/4`(원자적 사실 10건, 이벤트 `44/44` 일치), `09ac8f/stack_c` `4/4`(원자적 사실 12건, 이벤트 `89/89` 일치), 누락 시 fail-closed 차단 검증 완료.
- **최신 A/B/C/D 4조건 공식 업무 규칙 vs 검증 경험 실측 (신규 `run_id`):** `reports/runs/llm_abcd_utility_v43_20261216T093517Z_ba9551/` (`gpt-6-luna`, `max_retries=0`, 와이어 상한 `55`, 논리 `40` / 앱 시도 `41`(재시도 `1`) / **실제 와이어 HTTP 전송 `41`** / SDK 내부 재시도 `0`, 입력 `63,348`·출력 `13,877` 토큰, 비용 `UNKNOWN`, 오류·거절 `0/0`, Python Peak RSS `721.2 MB`, 동일 `applicable_scope` 필터 적용):
  - `A(관측만)`: `4/10` (`상태 1.00`, `설명 1.00`, `적절보류 8/8`, `입력 8,293`)
  - `B(관측+공식규칙)`: **`8/10`** (`상태 0.80`, `설명 1.00`, `보고서사실 0.80`, `적절보류 2/2`, `불필요보류 0`, `입력 11,627`)
  - `C(관측+검증경험)`: `7/10` (`상태 0.90`, `설명 0.90`, `적절보류 7/8`, `입력 20,050`, 검색 `24.63ms` — 공식 규칙 없이 경험만으로 `v2_d2_04` 1건 과잉 추정 발생)
  - `D(관측+공식규칙+검증경험)`: **`6/10`** (`상태 0.80`, `설명 1.00`, `주장일치 1.00`, `보고서사실 0.60`, `적절보류 2/2`, `불필요보류 0`, `입력 23,378`, 검색 `27.64ms`)
  - **핵심 결론 (`B vs D`):** 공식 업무 규칙을 이미 제공한 상태에서 과거 검증 경험 추가 시 **개선된 과제 `0건`(`improved_tasks_B_to_D=[]`)**, 자동 채점 기준 `8/10 → 6/10 (-2)`(단, `D` 하락 2건 `v2_d1_04`·`v2_d2_01`은 규칙 기반 한국어 스크리너의 스키마 필드명 `team_id` 및 반박문구 `유효하지 않` 오탐이 원인 — 수동 감사 보정 시에도 **`B 8/10` vs `D 8/10 (+0)`** 동률이며 입력 토큰만 **`+11,751` 증가**). **공식 업무 규칙 대비 과거 경험 메모리의 순효용은 입증되지 않음.**
- **보존된 이전 기준선 및 실행 기록 (무수정 보존):**
  - `v3.18` (`de2371`, 3파일) · `v3.19` (`944678`, 4파일) SHA-256 `7/7` 일치
  - `v4.1` 3건(`2c6ae8`, `10d075`, `678a3a`), `v4.2` 3건(`ae5a1d`, `28ba6a`, `9f6e2f`, 동결 평가 SHA-256 `52e47c7eafb2718a...` 무수정), `v4.3` 선행 7건(`24de4a`, `bab79b`, `185504`, `c56304`, `09ac8f`, `404521`, `da083d`) 전량 무수정 보존

---

## 3. 구성요소별 상태 (구현 완료 / 검증 완료 / 효과 입증 / 미구현 엄격 구분)

| 영역 / 구성요소 | 상태 등급 | 구현 완료 | 검증 완료 | 효과 입증 | 미구현 / 한계 | 검증 근거 및 보고서 경로 |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **제품 웹 수집·관측 (`vsai/web`)** | `검증 완료 (3-1 양방향 완전성 보완)` | ✅ | ✅ | ⏳ 부분 (실앱 진단 종합 효과 미입증) | 실제 인증 응답 기반 관측 주체 추적·`UNKNOWN` 명시(`collectors.py`), 양방향(`observed_only` + `sqlite_only`) 요청 ID 완전성·양측 중복·사용자 일치 감사(`observation_model.py`) 검증 완료. `HAR` 어댑터 및 `vsai/main.py` 통합은 후속 대상 | `vsai/web/collectors.py`, `vsai/web/observation_model.py`, `reports/runs/stack_abc_v43_pilot_20261216T075853Z_09ac8f/report.md` |
| **정책·증거 경계 (`vsai/evidence`, `vsai/acip`)** | `검증 완료` | ✅ | ✅ | ⏳ N/A (안전 경계) | 제품 웹 진단→Arena 동결 정책 적용 브릿지 미구현(v4.5) | `tests/test_acip_v31.py`, `tests/test_remediation_pilot.py` |
| **보안 지식·Hybrid RAG (`vsai/knowledge`)** | `검증 완료 (벤치마크 개선 · 종합 제품 효과 미입증)` | ✅ (`2,883`건) | ✅ | ⏳ **벤치마크 한정** (실앱 진단 효과 미입증) | `source_record_sha256` 무결성 검증·4개 시점 분리·실행 파이썬 모듈 해시 및 검색기 `get_runtime_config()` 일치 검증 완료. **한계:** Reranker `F` 한국어 하락(`-0.1284`), `E` OOD 1건(`20%`), 제품 실앱 종합 효과 미입증 | `reports/runs/rag_v42_benchmark_20261216T033153Z_9f6e2f/report.md`, `tests/test_v43_stack_a_and_acceptance_fixes.py` |
| **3계층 메모리 · SQLite 경험 저장소 · 지식 브릿지 (`vsai/knowledge/{corpus,experience_extractor,memory_layers,arena_bridge}.py`)** | `검증 완료 (공식규칙 대비 순효용 미입증)` | ✅ | ✅ (P0-1~P1-3 보완·원자적 사실 완전성·와이어 전송 계측 통과) | ❌ **순효용 미입증** (`ba9551`: 공식규칙 `B 8/10` vs `+경험 D 6/10`[감사보정 `8/10`], 개선 `0건`, 입력 토큰 `+11,751`) | P0-2 개별 원자적 사실 누락 시 fail-closed 차단, P0-3 `EpisodicMemory.retrieve_rag(applicable_scope=...)` 동일 범위 필터, P1-1 5분류 간섭/보류 지표, P1-2 미확인 수치/부수효과/존재하지 않는 엔티티 규칙 기반 스크리너(완전한 NLI 증명 아님 명시), P1-3 `TransportCountingHttpxTransport` 와이어 HTTP 상한·계측 완료. **핵심 결론:** 정적 업무 규칙 해석에서는 공식 규칙 제공(`B`)이 결정적이며 과거 경험 추가(`D`)의 순효용이 입증되지 않음 | `vsai/knowledge/experience_extractor.py`, `vsai/learning/policy_vs_experience_pilot.py`, `reports/runs/da083d_rescore_v43_20261216T093447Z_1b9bec/report.md`, `reports/runs/llm_abcd_utility_v43_20261216T093517Z_ba9551/report.md` |
| **Arena 조합형 출제·반사실·실제 Shrinking** | `검증 완료 (회귀 범위)` | ✅ | ✅ | ⏳ 논리 다양성만 (RL 일반화 미입증) | 선언 외 추가 변경 차단(`clean`/`no-op`/`declared multi`/`undeclared extra` 4대 대조군) 및 정답 `None`/토큰·분할 불일치 차단 보완 완료. **단, 단일 요인 반사실 `8/8` 중복은 회귀 평가 전용(일반화 미주장)** | `tests/test_v43_stack_a_and_acceptance_fixes.py`, `reports/runs/arena_v41_reliability_pilot_20261216T033142Z_678a3a/report.md` |
| **Arena 판단 정책·RL (`vsai/learning`)** | `검증 완료 (효과 미입증)` | ✅ | ✅ | ❌ **RL 순우위 미달** | 빈 Train/Eval·잘못된 정답 연결 시 훈련 `0`회 차단 검증. 현 2-bit Bandit은 외부 테이블(`q_sum`/`q_cnt`) 갱신에 그치며 모델 가중치 학습 없음·고정 규칙 대비 순우위 미달 | `tests/test_v43_stack_a_and_acceptance_fixes.py` |
| **Arena 독립 방어 평가 (`vsai/defense`)** | `검증 완료` | ✅ | ✅ | ✅ (결함차단 6/6 · 과잉차단 0%) | `team_shared` vs `org_shared` 분리 + 4필드 감사 일치(`DF0~DF5` `6/6`). 독립 SOC 연동·방어 RL 미구현 | `vsai/arena/defense_evaluator.py` |
| **합성 웹 환경 (v4.3)** | 과거 비교 실험 완료 | Stack A 팀 업무 포털과 공통 런타임 유지 | Stack A·B·C의 최종 논리 DB 일치 | 정상 업무 이식성에 한정 | 비교용 앱과 실행기를 제거했다. Stack D는 평가 전용으로 유지한다. | `vsai/arena/environments/stack_a/`, 실험 기록 `09ac8f` |
| **적응형 커리큘럼 · 모델 가중치 학습(SFT/DPO/LoRA/RL)** | `미구현` | ❌ | ❌ | ❌ | 현재 노트북(Intel Core Ultra 7 258V, 30GiB RAM, NVIDIA GPU/CUDA 없음)에서 대형 LLM 직접 학습 불가; 실제 Fine-tuning·GPU 임대 보류 | `VSAI_PLAN.md §4.5` |

---

## 4. 보완 완료 항목 (P0-1~P0-3, P1-1~P1-3) vs 미해결 한계

### A. v4.3 잔여 결함 보완 · Stack C · 3계층 메모리 및 실제 LLM 비교 실측 완료
- [x] **[3-1 양방향 요청 ID 완전성]** `correlate_observation_with_audit_events` 및 `evaluate_domain_verification_gate`에 `observed_only_business_request_ids_count`·`sqlite_only_business_request_ids_count`·`bidirectional_completeness_passed`를 도입. 승인 관측 1건 누락(`88/89`) 부정 대조군에서 `overall_passed=False` 차단 검증.
- [x] **[3-2 필수 HTTP·SPA 업무 검사 키 집합 강제]** 도메인 1(`19`키)·도메인 2(`26`키) 필수 HTTP 키 및 SPA 필수 키를 선언·강제해 `26→25(25/25)` 축소 및 빈 입력 시 `overall_passed=False` 차단 검증.
- [x] **[3-3 빈 상태 전이 차단 및 최종 논리 DB 동일성]** `compute_sqlite_logical_business_state`(명시적 타임스탬프 열 `updated_at_utc`/`created_at_utc`만 제외·사유 기록)와 `evaluate_stacks_logical_equivalence`를 도입해 빈 `playwright_status_trace={}` 동시 통과 및 최종 DB 상태 불일치를 차단.
- [x] **[v4.3 비교 기록]** `09ac8f`에서 Stack A/B/C의 초기·최종 논리 DB 해시가 일치했다. 비교용 앱은 실험 종료 후 제거했다.
- [x] **[3계층 메모리 + 실제 유료 LLM 7개 비교군(A~G) 실측]** `VerifiedExperienceStore` SQLite 영속·메타데이터 14종·폐기/수정·자기확정/PII 차단 구현, `SemanticMemory`/`EpisodicMemory`/`WorkingMemory` 분리 및 `ArenaKnowledgeBridge` 연결 완료. 소유자 승인 실제 `gpt-6-luna` 72회 호출로 A~G 7개 비교군 실측(`llm_memory_v43_pilot_20261216T080805Z_404521`) 완료.

- [x] **[v4.3 `da083d` 후속 보완 6건 + A/B/C/D 공식 규칙 vs 경험 실측]** P0-1 답변 가능성 4분류 검증 및 `da083d` 56건 오프라인 재채점(`1b9bec`), P0-2 개별 원자적 사실 누락 fail-closed 차단·실제 8건 재감사, P0-3 `EpisodicMemory.retrieve_rag` 범위 필터 분리, P1-1 5분류 간섭/보류 지표, P1-2 규칙 기반 한국어 사실·환각 스크리너(한계 명시), P1-3 `TransportCountingHttpxTransport` 와이어 HTTP 계측/강제 상한, 및 A/B/C/D 4조건 유료 LLM 실측(`ba9551`, `41` 와이어 전송 / `0` SDK 재시도) 완료.

### B. 미해결 한계 (완료로 표시하지 않음)
1. **정적 정상 업무 해석에서 검증 경험 메모리의 순효용 미입증 (`ba9551`):** 공식 업무 규칙을 이미 제공한 조건(`B 8/10`, 설명 타당 `10/10`)에 동일 범위 검증 경험 8건을 추가(`D 6/10`, 감사 보정 `8/10`)해도 개선 과제 `0건`, 입력 토큰 `+11,751` 증가에 그쳤음.
2. **규칙 기반 한국어 보고서 스크리너의 구조적 한계 (`P1-2`):** 미확인 수치·관측 외 부수효과·존재하지 않는 엔티티를 1차 차단하지만 완전한 의미론적 사실 검증(NLI)은 아니며, 실제 `ba9551`에서 스키마 필드명(`team_id`)과 반박 문구(`유효하지 않`) 2건의 오탐이 확인됨.
3. **Stack D 평가 전용 미구현·미실행 및 취약점/방어 변형 미결합:** Stack A·B·C는 정상 업무·관측·감사·논리 DB 이식성 검증 범위까지이며, 선언형 취약점 주입/방어 시나리오 결합과 평가 전용 Stack D(`Vue+Express+SQLite`)는 미구현.
4. **모델 가중치 학습·RL 일반화·제품 실앱 종합 효과 미입증 유지:** 현재 모델 파라미터 업데이트는 0건(로컬 노트북 NVIDIA GPU 없음), 2-bit Bandit 순우위 미달, v4.2 Reranker(`F`) 한국어 하락(`-0.1284`), `E` OOD 1건(`20%`), `HAR` 수집기 미구현, Chromium/Node 서브프로세스 RSS 미포함.

---

## 5. 다음 단계 계획
1. **v4.3 실험 정리** — 비교 결과와 공통 코드는 유지하고, 삭제된 앱을 사용하는 실험은 종료했다.
2. **v4.4 — Track A 관측 조건부 정책 학습 & 외부 정책/메모리 비교:** 외부 소형 분류기/관측 조건부 정책을 공정 고정 규칙과 오프라인 `SIMULATION`에서 비교(실제 Fine-tuning·GPU 임대는 별도 승인 전 보류).
3. **v4.5 — 최종 제품 통합 및 미사용 승인 웹 앱 검증:** 동결 정책 + 정렬 `2,883`-카탈로그 Hybrid RAG + 검증 경험 메모리를 `vsai/main.py`와 `vsai/dashboard`에 연결해 종합 제품 효과 입증.

---

## 6. 최근 검증 기록
- **v4.3 `da083d` 독립 검증 후속 보완(`P0-1~P1-3`) + 56건 오프라인 재채점 + A/B/C/D 공식 규칙 vs 경험 효용성 실측 (2026-12-16):**
  - `da083d` 56건 오프라인 재채점(유료 API `0회`): `reports/runs/da083d_rescore_v43_20261216T093447Z_1b9bec/` (P0-1 입력 정합 재채점, P0-2 실제 8건 원자적 사실 완전성 감사, P1-1 Test 3B 5분류 분리 재채점).
  - 신규 실제 유료 LLM(`gpt-6-luna`) A/B/C/D 4조건 실측: `.venv/bin/python -m vsai.learning.policy_vs_experience_pilot` → `reports/runs/llm_abcd_utility_v43_20261216T093517Z_ba9551/` (`max_retries=0`, 와이어 상한 `55`, 논리 `40` / 앱 시도 `41`(앱 재시도 `1`) / **실제 와이어 HTTP 전송 `41`** / SDK 내부 재시도 `0`, 입력 `63,348`·출력 `13,877`, 비용 `UNKNOWN`, 오류·거절 `0/0`, Python Peak RSS `721.2 MB`, `B 8/10` vs `D 6/10`[감사보정 `8/10`], 개선 `0건`, 추가 토큰 `+11,751`).
  - `.venv/bin/python -m vsai.acip.sast_cli --target vsai --fail-on-high` → **`CONFIRMED 이슈=0건`**.
  - **최종 코드 변경 완료 후 단일 전체 회귀 테스트** `.venv/bin/pytest -q` → **`194 passed in 673.22s (0:11:13), 0 failures, 0 warnings`** (기존 `187`건 + 신규 [test_v43_da083d_audit_remediation.py](file:///home/jy/pen_agent/tests/test_v43_da083d_audit_remediation.py) `7`건 전원 통과, 테스트 중 유료 API `0회`).
  - 보존 기준선 대조: `v3.18`(3파일)·`v3.19`(4파일) SHA-256 `7/7` 일치, `09ac8f`·`404521`·`da083d` 포함 선행 실행 디렉터리 전량 무수정 보존, 동결 v4.2 평가 세트 SHA-256 `52e47c7eafb2718a88d0ee780112b43bb0e4286983733a10d1060461f48173ac` 일치.
