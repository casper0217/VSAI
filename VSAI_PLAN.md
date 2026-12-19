# VSAI · v5.0 M1 검증 계획과 기존 연구 기록

> **업데이트** 2026-12-18 · [진행 현황](PROJECT_STATUS.md) · [실험 상세](docs/observation-quality.md)

## M1 · 같은 초기 상태에서 다시 검토할 수 있는가 (2026-12-19)

[Linux VM 시험](docs/arena-vm.md)에서 메모리와 디스크의 시험 값을 복원했다. 합성 방어 보고서의 손상 두 종류를 거부하고 두 번 복원 후 원래 입력·판정·근거가 일치하는지 외부에서 확인했다. 기존 Stack A 정상 업무 한 건에서 두 차례 요청·응답·감사·저장 상태와 복원 결과를 대조했다. 같은 VM 안에서 Chromium의 React 화면, API 응답, 감사 기록과 저장값을 대조했다. 저장한 실행의 화면·응답·감사 건수·복원 해시를 오프라인으로 검산하고 누락·불일치·중단을 보고서에서 구분했다. 새 VM 기록에서 요청별 감사 대조를 구현했다. 건수가 같은 오류와 정상적인 동시 요청을 구분했다. 로컬 브라우저 보고서에서 콘솔·저장소의 0건과 수집 불가, 미기록을 구분했다. 로컬과 VM에서 주 문서의 폼·숨김 입력·스크립트 출처 구분과 현재 주소에 적용되는 쿠키 속성을 수치로 기록한다. 전체 DOM과 JWT 메타데이터는 이 경로에서 미수집이다. 현재 A만 실행 가능하며 세 환경의 수정 전후 비교는 미확인이다. VM 초기화와 여러 앱 환경의 검증은 [장기 체크리스트](VSAI_ROADMAP_CHECKLIST.md)에서 따로 판정한다.

## M1 · AI 도입과 검증 기준 (2026-12-18)

[관측 기록 품질 실험](docs/observation-quality.md)에서 공유용 저장본에 민감한 값이 남는 문제를 규칙으로 처리했다. 정적 코드 분석과 실행 기록 검증은 입력과 목적이 다르므로 같은 성능 지표로 순위를 매기지 않는다.

- 반복 가능한 필드 처리는 고정 규칙을 기본으로 둔다. AI가 검토 시간을 줄이면서 오경고와 누락을 늘리지 않는지 동일 기록으로 비교한다.
- 정상 대조군, 누락, 보류, 사람의 검토 시간, 시스템 지연과 비용을 함께 기록한다. 단순 통과 건수로 제품 효과를 주장하지 않는다.
- 테스트 중 통신 차단, 실행 환경 격리, 저장 데이터 보호를 각각 검증한다. 데이터 내보내기와 모델 학습·일반화 입증도 별개로 관리한다.

## 이전 기획 · v4.2 및 v4.3 설계 기록

아래는 이전 버전의 연구 목표와 당시 진행 상황이다. 현재 M1의 완료 여부는 상단 검증 기준과 진행 현황에서 확인한다.

## 1. 최종 목적 · 장기 확장 로드맵 · 안전 경계

### 1.1 제품과 연구 플랫폼의 역할 분리
- **VSAI (최종 제품):** 승인된 범위에서 작동하는 **AI 기반 웹 애플리케이션 보안 진단, 취약점 원인 분석, 독립 증거 검증, 수정 권고 및 방어 효과 재검증 에이전트**.
- **Arena (`vsai/arena/`, 연구·개선 플랫폼):** 최종 제품의 판단·증거 해석·가설 수정·방어 검증 능력을 지속적으로 평가하고 개선하기 위한 **합성 웹 환경 생성, 블라인드 풀이, 학습 및 독립 채점 플랫폼**.
- **기술 수단 원칙:** RAG, FAISS, LLM, RL, Fine-tuning은 목적이 아니라 기술적 수단이다. 모든 기술 도입은 **동일 평가 조건에서의 독립 실측 효과**로 채택 여부를 결정하며, 일반 노트북 CPU 및 메모리 환경을 우선 기준으로 삼는다.

### 1.2 4단계 장기 확장 방향 (현재 집중: 1단계 웹 애플리케이션)
| 단계 | 대상 영역 | 현재 상태 | 비고 |
| :---: | :--- | :---: | :--- |
| **1단계 (현재 집중)** | **웹 애플리케이션 보안 진단** | **진행 중 (기반 구현·검증)** | 블랙박스/그레이박스 비파괴 관측, 다중 기술 스택 합성 환경, Hybrid RAG, 지속 학습 |
| **2단계 (후속)** | **화이트박스 소스코드 보안 분석** | 기초 모듈 구현 (`sast_analyzer`, `semgrep_tool`, `correlator`) | 웹 진단과 DAST↔SAST 교차 검증으로 확장 |
| **3단계 (장기)** | **내부망 보안 구성 및 접근통제 평가** | 미구현 (계획) | 추상 디지털 트윈·정책 그래프 확장 |
| **4단계 (장기)** | **시스템 보안 설정 및 취약점 관리** | 미구현 (계획) | 호스트·컨테이너 설정 및 패치 우선순위화 |

### 1.3 금지 경계 및 안전 원칙 (`AGENTS.md` 준수)
- **무단 침해·자율 공격 영구 배제:** 실제 대상 대상 익스플로잇 자동 발사, 원격 셸 획득, 자격증명 수집, 자율 횡적 이동, 임의 호스트 코드 실행을 설계 차원에서 제외한다.
- **권한·신뢰 경계:** 모든 실행은 독립 Fail-closed `PolicyEngine`과 `Guardrail` 통제 하에서만 수행한다. HTTP 응답, 외부 문서, RAG 검색 결과, 도구 출력은 모두 신뢰할 수 없는 데이터로 취급한다.
- **판정 엄격성:** LLM의 자기 평가나 단독 추론만으로 `CONFIRMED`를 생성하지 않는다. **관측 사실 · 모델 추론 · 합성 실험 결과 · 독립 확정**을 데이터 모델과 보고서에서 분리한다.
- **정책 준수 및 유료 API 승인 조건:** `REFUSED` 또는 정책 차단 시 자동 우회(모델 변경·재질문·프롬프트 변형)를 금지한다. RL 학습은 오직 `SIMULATION`에만 연결한다. **소유자 명시 승인에 따라 필요한 실제 LLM 연구 실험에 한해 `.env` 기반 유료 API 호출을 허용**하되, API 키 비출력·`.env` 무수정·호출 상한 및 중단 조건 강제·모델/토큰/지연/비용(`UNKNOWN` 명시) 기록을 준수한다. 일반 단위·회귀 테스트는 Mock/로컬 우선이며, 실제 Fine-tuning 작업과 GPU 서버 임대는 승인 범위에서 제외한다(과거 실행의 유료 API `0회` 기록은 그대로 보존).
- **하드코딩 금지:** 특정 사이트명, URL, 사례 이름, 정답 유형에 맞춘 예외 규칙을 금지하며, 평가 결과를 보고 정적 예외를 추가한 경우 반드시 학습 효과와 분리 기록한다.

---

## 2. 제품의 핵심 워크플로 (브라우저 비종속 정규화 관측)

```text
승인된 정상 이용 기록 및 합성 환경
 → 웹 애플리케이션 구조와 관측 증거 정규화
 → Request / Response / Network / Application 정보 표현 (Chrome DevTools 개념 참고, 브라우저 비종속)
 → 사용자 · 업무 · 자원 관계 분석
 → 보안 지식 검색 (Hybrid RAG + 검증된 경험 메모리)
 → LLM 기반 경쟁 가설 및 정상 업무 대안 수립
 → 안전한 합성 정책 시뮬레이션
 → 독립 증거 검증 (원본 Evidence · 판정 규칙 · 요청 ID 대조)
 → CWE · OWASP 근거 분류
 → 수정 권고 및 방어 효과 평가 (정상 업무 보존·과잉 차단·감사 기록 분리)
 → 최종 보안 진단 보고서
 → 수정 후 동일 Finding ID 재검증
```

- **4계층 근거 분리 불변식:**
  1. **관측 사실 (Observed Fact):** 요청/응답 헤더·상태·본문 메타·역할 차분·요청 ID 감사 로그.
  2. **모델 추론 (Model Hypothesis):** 경쟁 가설(위반 vs 정상 업무), 추가 확인 계획, 불확실성.
  3. **합성 실험 결과 (Synthetic Simulation):** 격리 합성 환경에서의 반사실·방어 재현 결과.
  4. **독립 확정 (Independent Verdict):** 원본 증거·정책 규칙·독립 검토가 결합된 최종 판정.

---

## 3. 구조 리팩터링 및 제품·연구 분리 원칙 (v4.0 적용)

- **리팩터링 원칙:** 전면 재작성 금지, 중복·버전별 일회성 실행기 격리, 기존 import·CLI·131개 테스트 100% 호환성 유지, 불필요한 빈 폴더 금지, `.env`·`roles*.json`·`reports/` 기준선 보존.
- **실제 적용된 1차 정리 (v4.0):**
  1. `vsai/arena/`에 누적된 **버전별 실험 실행기 13개(`v3.11`~`v3.19`)를 `vsai/arena/experiments/`로 물리 분리**하고, 기존 `vsai/arena/<name>.py` 경로에는 얇은 호환성 래퍼(import + `runpy` CLI 포워더)만 남겨 기존 코드·테스트·재현 명령을 100% 보존했다.
  2. 제품 코드와 Arena·학습·연구 계층의 경계를 명확히 하는 **17개 응집형 도메인 패키지**를 도입했다(`vsai/web`, `vsai/knowledge`, `vsai/evidence`, `vsai/reasoning`, `vsai/defense`, `vsai/reporting`, `vsai/learning/{policies,replay}`, `vsai/arena/{environments,generators,setters,validators,solvers,graders,experiments}`, `vsai/research/benchmarks`). 구현이 없는 `curriculum/`, `experience/`, `legacy/` 빈 폴더는 만들지 않고 후속 구현 시점에 추가한다.
- **트랙 명칭 통일:**
  - 구 `ACIP Track A/B` → **`OFFLINE / ACIP 회귀 평가`** (`vsai/acip/benchmark.py`), **`추상 방어 시뮬레이터 (ACIP)`** (`vsai/acip/rl_experiment.py`).
  - Arena 3대 연구 트랙 → **`Arena Track A (판단 정책 연구)`**, **`Arena Track B (출제·환경 생성 품질 연구)`**, **`Arena Track C (독립 방어 효과 평가)`**.

---

## 4. 향후 핵심 설계 트랙 (단계별 점진 구현)

### 4.1 v3.19 인수 결함 보완 (v4.1 — ✅ 완료)
독립 검증에서 확인된 11개 결함과 v4.1 조건부 인수 추가 보완(감사 실패 시 Bandit 훈련 원천 차단, 빈 행동/예산 0/evidence_kind 불일치/중복 ID 검사, `insufficient_evidence` 원본 우회 차단 및 봉인 불변식, 실제 spec+표현 조건 반사실 검증, Shrinking 포함 검수 `59 vs 70`회 분리, `8/8` 중복 회귀 분류)을 완료했다 (`arena_v41_reliability_pilot_20261216T022029Z_10d075`, `13/13 PASS`).

### 4.2 합성 웹 환경과 브라우저 비종속 관측 모델 (v4.3 실험 기록)
- **강화된 계약 인터페이스 및 실구현 수집기:**
  - 브라우저 비종속 정규화 관측 모델 ([`vsai/web/observation_model.py`](./vsai/web/observation_model.py)): 전 필드 합성 PII/비밀 자동 마스킹, 직렬화 감사, **양방향(`observed_only` + `sqlite_only`) 요청 ID 완전성**·양측 중복·사용자 정확성 대조(`correlate_observation_with_audit_events`), 필수 HTTP/SPA 키 및 최종 논리 DB 동일성 종합 판정 게이트(`evaluate_domain_verification_gate`, `evaluate_stacks_logical_equivalence`).
  - 브라우저 비종속 수집 어댑터 ([`vsai/web/collectors.py`](./vsai/web/collectors.py)): 실제 인증 응답 기반 관측 주체 추적(`UNKNOWN` 명시, 최초 배정 주체와 분리)으로 `HttpxObservationCollector`·`PlaywrightObservationCollector` 실구현 완료(`HAR` 어댑터는 후속 대상).
  - 다중 스택 합성 웹 환경 계약 ([`vsai/arena/environments/stack_contracts.py`](./vsai/arena/environments/stack_contracts.py)): 직접 생성 시 `stack_id`↔기술 조합 일치 검증 + Stack D는 오직 `final_generalization_eval`만 허용(미정의 목적 `ValueError`).
- **Stack A / B / C 3중 스택 정상 업무 실측 (`stack_abc_v43_pilot_20261216T075853Z_09ac8f`):**
  - 동일한 업무를 세 환경에서 실행했다. Stack A(React+FastAPI), Stack B(Vue+FastAPI), Stack C(React+Express + `node:sqlite`, Stack A 프론트엔드 100% 재사용) 3스택 모두 HTTP 필수 `26/26`, SPA 필수 `12/12`, 양방향 요청 ID `89/89`(`0/0`), 사용자 불일치 `0/0`, 초기 논리 DB SHA-256(`c826cf57b0f4c125...`) 및 최종 논리 DB SHA-256(`a96cc253d241db6b...`) 100% 일치 검증 완료.
  - *(정상 업무 및 프론트엔드/백엔드 이식성 검증 범위 한정; AI 판단 능력·제품 종합 효과·일반화 효과 입증 아님.)*
- **현재 저장소에 남아 있는 구성**
  - `A` React + TypeScript + FastAPI + SQLite 팀 업무 포털과 공통 런타임
  - `B`와 `C`는 스택 정의와 과거 비교 결과만 유지한다. 비교용 앱과 실행기는 제거했다.
  - `D`: **Vue + Express + SQLite** (**미사용 기술 조합 일반화 평가 전용** — `final_generalization_eval` 외 목적 영구 차단, 미구현·미실행)
  - 이후 Spring Boot, Laravel, Next.js 등으로 확장.
  - **2축 일반화 측정:** ① 동일 업무의 기술 스택 변경 일반화, ② 새로운 업무 도메인 일반화.

### 4.3 Security Knowledge Base 및 Hybrid RAG (v4.2 — ✅ 구현·정량 실측 완료)
기존 `vsai/knowledge`(`kb_index.json` 2,819건, `SkillRouter`, `VectorStore`, `EmbeddingProvider`)를 무수정 보존한 위에 출처·버전·라이선스·수집시점·해시·신뢰수준을 관리하는 비실행형 보안 지식 64건(OWASP Top 10 / ASVS / Cheat Sheet / WSTG / NVD CVE / Vendor Advisories / Public Analysis Digests)을 확장해 총 `2,883`건을 구축하고, 자체 실험 경험(`VerifiedExperienceStore`)과 물리·스키마 분리했다.
- **교체 가능 검색 어댑터 A~F 정량 실측 (`rag_v42_benchmark_20261216T022452Z_28ba6a`, 동결 40질의·CWE 번호 미포함·유료 API 0회):**
  - 기존 2,819건 단독에서도 `A(HashedBoW nDCG@5 0.073)` → `C(CPU 다국어 임베딩 0.378)` → `D(FAISS CPU 0.378, p50 5.6ms 16x 가속)` → `E(Hybrid RRF 0.434, p50 13.9ms)` → `F(Hybrid+CPU Reranker 0.493, 근거없는 추천 0.0%)`로 임베딩·검색엔진·하이브리드·리랭커 효과를 분리 입증.
  - 확장 2,883건에서 `E(Hybrid RRF)`는 `MRR 0.798 / nDCG@5 0.492 / Unseen 0.481 / p50 14.3ms`, `F(Hybrid+CPU Reranker)`는 `MRR 0.867 / nDCG@5 0.514 / Unseen 0.528 / 근거없는 추천 0.0%(p50 1,954ms)` 달성.
  - **Arena 연결 경계 (`ArenaKnowledgeBridge`):** `is_independent_evidence=False`, `can_confirm_finding=False`를 스키마(`Literal[False]`)로 강제하며 원인·정상 대안·방어 요구사항·수정 권고를 구조화 제공(PPO·Fine-tuning 보류).

### 4.4 통합 출제자 인터페이스 (Phase 4 — 부분 구현)
세 출제 방식을 공통 인터페이스(`AbstractDynamicPolicySetter` 확장)로 통합하며, 출제자와 풀이자의 호출 문맥은 완전 분리한다.
- **LLM Setter (`llm_setter.py`):** 새로운 합성 업무 구조와 정책 관계 설계 (유료 API는 승인 시 실행).
- **Combinatorial Setter (`combinatorial_world_generator.py`):** 8차원 직교 조합 대량 변형 및 단일 요인 반사실 생성.
- **Adaptive Curriculum Setter (`vsai/learning/curriculum/`, 예정):** 훈련·개발 실패 경험을 기반으로 후속 문제 분포 조정 (최종 평가 풀은 완전 격리).

### 4.5 3계층 메모리 및 지속 학습 비교 프레임워크 (부분 구현 · 소규모 파일럿 실측)
- **3계층 메모리 분리 (`vsai/knowledge/memory_layers.py`, `corpus.py`):** Semantic Memory(공식 지식 RAG) · Episodic Memory(SQLite 영속 `VerifiedExperienceStore`, 14종 메타데이터·폐기/수정·자기확정/PII 차단, 선택적 분리 벡터 인덱스) · Working Memory(실행 단위 임시 문맥 `clear()`).
- **실제 유료 LLM(`gpt-6-luna`) A/B/C/D 4조건 공식 업무 규칙 vs 검증 경험 효용성 실측 (`llm_abcd_utility_v43_20261216T093517Z_ba9551`, `da083d` 56건 재채점 `da083d_rescore_v43_20261216T093447Z_1b9bec`):** `P0-1` 답변 가능성 4분류·`P0-2` 개별 원자적 사실 누락 fail-closed 차단·`P0-3` 동일 `applicable_scope` 검색 필터·`P1-1` 5분류 간섭/보류 지표·`P1-2` 규칙 기반 한국어 사실/환각 스크리너·`P1-3` 와이어 HTTP 전송 계측(`41`회, SDK 내부 재시도 `0`회) 적용 후, `A(관측만) 4/10` · `B(관측+공식규칙) 8/10` · `C(관측+검증경험) 7/10` · `D(관측+공식규칙+검증경험) 6/10`(규칙 스크리너 오탐 2건 감사 보정 시 `8/10`, 개선 과제 `0건`, 추가 입력 토큰 `+11,751`)으로 **공식 업무 규칙이 제공된 정적 정상 업무 해석에서는 과거 검증 경험 메모리의 순효용이 입증되지 않음**. *(선행 `da083d` 57회는 앱 계층 계측 시도 수이며 SDK 와이어 추가 전송 여부는 미계측으로 명시 보존.)*
- 동일한 평가 조건·예산·독립 채점기에서 장기 비교군을 순차 검증한다:
| 비교군 | 구성 | 현재 상태 |
| :---: | :--- | :---: |
| **A** | 고정 규칙 (최강 비학습 기준선 포함) | 구현·실측 완료 (`v3.17`~`v4.3`) |
| **B** | 실제 LLM 단독 | 파일럿 실측 완료 (`v3.13`~`v3.16`, `v4.3` 메모리 파일럿) |
| **C** | 실제 LLM + 공식 지식 RAG (Semantic) | 소규모 파일럿 실측 완료 (`llm_memory_v43_pilot_*`) |
| **D** | 실제 LLM + 검증된 경험 메모리 (Episodic RAG / SQLite 조회 / 요약) | 소규모 파일럿 실측 완료 (`D 10/12`, `F 8/12`, `G 7/12`; 대규모 미입증) |
| **E** | `SIMULATION` 학습 정책 (기존 2-bit Bandit → 관측 조건부 확장) | 2-bit Bandit 실측 완료 (**현 RL 순우위 미달**) |
| **F** | LLM + RAG + `SIMULATION` 학습 정책 | 미구현 (계획) |
| **G** | 독립 검증 데이터 기반 Fine-tuning (LoRA/QLoRA + SFT/DPO) | 장기 계획 (미구현 · 현 노트북 GPU 부재로 보류) |

- **격리 원칙:** 최종 미사용 평가 데이터는 학습, RAG 색인, 경험 메모리, 재출제 커리큘럼에서 영구 격리한다.

---

## 5. 보존된 연구 마일스톤 및 회귀 기준선 이력 (v3.11 ~ v3.19)

> 각 기준선의 수치는 해당 실험 조건의 실측 범위에서만 해석하며, 서로 다른 실험(Juice Shop/DVWA/crAPI vs Arena 합성)의 성적을 교차 인용하지 않는다.

| 버전 / 기준선 | 대표 `run_id` 또는 보고서 | 실측 확인 범위 | 현재 분류 |
| :--- | :--- | :--- | :---: |
| **웹 진단·컨설팅 (v3.5~v3.10)** | `reports/dev_collector_ablation_report.md`, `reports/crapi_zero_shot_eval_report.md`, `reports/runs/crapi_auth_cause_exp_01/` | Juice Shop·DVWA 수집 개선(step2), crAPI 로그인 세션 원인 A/B/C 검증, 23종 CWE 비파괴 규칙, Taint SAST(`F1 1.0`, 자체 코드 0건) | 제품 기반·회귀 보존 |
| **접근통제 Cycle 1·2** | `reports/access_control_cycle1_report.md`, `reports/access_control_cycle2_report.md` | 공유/개인/과잉차단 재점검, 오프라인 재생 계약 | 연구 회귀 보존 |
| **Arena v3.11~v3.16** | `arena_hardened_v2`, `arena_llm_pilot_*`, `arena_prompt_ablation_*`, `arena_rescore_v315b_*`, `arena_pre_v316_gate_*`, `arena_v316_*` | 신뢰 실행 기록 채점, 실제 LLM 풀이자·출제자 1사이클 파일럿(`gpt-6-luna`), 턴 사슬 단일 평가기, 7종 제출 상태 분리 (`U5` 실LLM `NOT_EXECUTED`) | Arena 회귀 보존 |
| **Arena v3.17~v3.18** | `arena_v317_reacceptance_20261215T132951Z_d0fddb`, `arena_v318_dynamic_pilot_20261215T141431Z_de2371` | 구조화 정책 원본, 레지스트리 엄격 검수, 시드 기반 동적 생성 1차, Track C 7지표 분리 | SHA-256 보존·회귀 재분류 |
| **Arena v3.19 (조합형 기준선)** | `arena_v319_combinatorial_pilot_20261215T231219Z_944678` | 정답 단서 제거(`24/24→12/24`, `lift=0.0`), fail-closed 실행 차단, 8차원 조합형(오프라인 고유 논리 `472/600`), 원본 세계 분할, 독립 방어 오라클·결함주입 `5/5`, `cross_team` 과잉차단 `3/9` 발견 | **기준선 보존 (SHA-256)** |
| **Arena v4.1 (보완 검증)** | `arena_v41_reliability_pilot_20261216T033142Z_678a3a` | 2단계 데이터집합+사례 감사(빈 Train/Eval 훈련 0회 차단), 반사실 실제 규칙·공개 정책 일치 검증(no-op 제외), `insufficient_evidence` 우회 차단·봉인 불변식, 검수 `59 vs 70` 분리, `8/8` 회귀 분류 | **v4.1 보완 검증 (`13/13 PASS`)** |
| **RAG v4.2 (보완·전달 감사)** | `rag_v42_benchmark_20261216T033153Z_9f6e2f` | 기존 `2,819`·확장 `2,883`건 A~F + 동일/합집합/확장 3종 정답 비교, 원문(`2,799`) vs 내부 요약(`78`) vs 비신뢰 요약(`6`)·`source_record_sha256` 무결성·4시점 분리, `SkillRouter` `175/175` 전달 감사, 실행 코드 해시·`get_runtime_config()` 일치 검증 | **v4.2 보완 완료 (종합 효과 입증은 실앱 연결 후 별도 판단)** |
| **Stack A·B·C v4.3 (3중 이식성 비교)** | `stack_abc_v43_pilot_20261216T075853Z_09ac8f`, `stack_a_vs_b_v43_pilot_20261216T062701Z_c56304` | `3-1` 양방향 요청 ID 완전성, `3-2` 필수 HTTP/SPA 키 강제, `3-3` 빈 상태 전이 차단 및 최종 논리 DB SHA-256 3스택 일치, Stack A(React+FastAPI)·B(Vue+FastAPI)·C(React+Express) 3중 비교(유료 API `0회`) | **v4.3 Stack A·B·C 검증 완료 (Stack D 평가 전용 격리)** |
| **실경험 누적·2단계 간섭 (v4.3 후속)** | `llm_exp_accum_v43_v2_20261216T085215Z_da083d` | 7대 독립 검증 결함 보완, `gpt-6-luna` 앱 시도 57회(와이어 추가 전송 미계측 주석), Test 3A(`D 5/10` vs `F 0/10`), Test 3B(`거부 3/3`) | **기준선 보존 (`1b9bec`에서 56건 재채점)** |
| **공식 규칙 vs 검증 경험 A/B/C/D (v4.3)** | `da083d_rescore_v43_20261216T093447Z_1b9bec`, `llm_abcd_utility_v43_20261216T093517Z_ba9551` | P0-1 답변 가능성·P0-2 원자적 사실 완전성·P0-3 범위 필터·P1-1 5분류·P1-2 규칙 기반 한국어 스크리너·P1-3 와이어 HTTP 계측(`41`회, SDK 재시도 `0`), `A 4/10 · B 8/10 · C 7/10 · D 6/10`(감사보정 `8/10`, 개선 `0건`, 토큰 `+11,751`) | **검증 완료 (공식 규칙 대비 경험 순효용 미입증)** |

---

## 6. 다음 개발 단계 우선순위

1. **[완료] v4.1:** v3.19 인수 결함 11건 및 잔여 보완(반사실 선언 외 추가 변경 차단, 정답 `None`/토큰·분할 불일치 차단) 종결.
2. **[완료] v4.2:** Security Knowledge Base(`2,883`건) provenance·`source_record_sha256`·4시점 분리 + 교체 가능 A~F 정량 실측 + 실행 코드 해시·설정 일치 검증 + `SkillRouter` `175/175` 전달 정합성 확보.
3. **v4.3 관측 모델** — 공통 계약, HTTP 및 브라우저 수집기, Stack A 팀 업무 포털을 유지한다.
4. **v4.4 — Track A 관측 조건부 정책 학습 & 비교군 A~F 평가:** 검증된 경험 메모리 + 관측 조건부 상태 공간 확장 후 최강 공정 고정 규칙 대비 순우위 검증.
5. **v4.5 — 최종 제품 통합 및 미사용 승인 웹 앱 검증:** 동결된 정책·Hybrid RAG를 `vsai/main.py`와 `vsai/dashboard`에 연결해 전이 효과 및 동일 Finding ID 재검증 입증.
