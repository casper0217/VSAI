# VSAI / ACIP v4.2 시스템 아키텍처 및 모듈 의존관계 명세

> **버전:** v4.2 Security Knowledge Base 고도화 & Hybrid RAG 구현 (v4.1 평가 신뢰성 보완 `13/13 PASS` + v4.2 `vsai/knowledge/` 실구현 전환 및 A~F 정량 검증; `v3.18`·`v3.19` 기준선 SHA-256 무수정 보존)  
> **원칙:** 본 문서는 **현재 구현·실측된 경로**와 **후속 단계 목표 구조(`⏳ 예정`)**를 모든 다이어그램과 표에서 명시적으로 구분한다. (`AGENTS.md` RL=`SIMULATION` 전용 및 Fail-closed `PolicyEngine` 경계 준수)  
> **Facade 및 실구현 전환 현황:** `vsai/knowledge/`는 v4.2에서 실구현 패키지(`schemas`, `corpus`, `eval_benchmark`, `retrievers`, `arena_bridge`, `benchmark_runner`)로 승격되었으며, 나머지 도메인 Facade(`vsai/{web,evidence,reasoning,defense,reporting}`, `vsai/learning/*`, `vsai/arena/{environments,generators,setters,validators,solvers,graders}`, `vsai/research/benchmarks`)는 기존 구현의 재수출 계층으로 유지하고 v4.3~v4.5 단계별 점진 전환한다.

---

## 2026-12-19 · 로컬 브라우저 관측 범위

[수집기](vsai/web/collectors.py)는 콘솔·페이지 리스너 등록 실패와 수집 한도로 생략한 화면 수를 기록한다. [관측 범위](vsai/web/browser_coverage.py)는 저장소별로 비어 있음·항목 있음·접근 불가·미기록인 시점 수를 계산한다. 로컬과 VM은 [주 문서 집계](vsai/web/page_counts.py)로 폼·숨김 입력·스크립트 태그를 세고 브라우저가 현재 주소에 적용하는 쿠키의 속성을 집계한다. 두 채널 중 한쪽만 실패해도 다른 쪽은 유지한다. 이전 로컬 보고서의 폼 식별자 수집 여부를 실제 폼 개수로 환산하지 않는다. [검산](vsai/web/report_evidence.py)은 이 집계와 저장된 화면별 항목 수, 새 보고서의 관측 범위 문단을 대조한다. 업무 판정과 관측 완전성을 구분한다. 이전 형식에서 측정하지 않은 수치를 추정하지 않는다.

[스택 목록](vsai/arena/environments/stack_contracts.py)에서 B·C는 `DEFINITION_ONLY`다. [Stack A 실행기](vsai/arena/environments/stack_a/common_runtime.py)는 임시 디렉터리를 만들기 전에 프런트엔드·백엔드·DB 조합과 스택 ID를 모두 확인한다. D의 평가 전용 제한은 유지한다.

## 2026-12-19 · 두 실행 경로의 경계

- **Arena**　[VM 검사](vsai/arena/environments/vm_check.py)는 별도 실행하는 선택 도구다. 네트워크 카드와 공유 폴더 없이 Linux를 부팅해 메모리와 임시 디스크의 시험 값을 복원한다. [실행 조건과 한계](docs/arena-vm.md)에 따른다. `--review`로 실행하면 VM 안에서 [제품 저장본 조회](vsai/dashboard/results.py)를 실행하고 [호스트](vsai/arena/environments/vm_review.py)가 합성 입력과 출력의 일치 여부를 대조한다. `--stack-a`는 [게스트](vsai/arena/environments/vm_stack_guest.py)에서 기존 FastAPI와 SQLite를 함께 실행한다. [호스트](vsai/arena/environments/vm_stack.py)가 종료 후 디스크의 다섯 시점에서 저장값과 감사를 대조한다. `--browser`는 같은 VM 안에서 [Playwright와 Chromium](vsai/arena/environments/vm_browser_guest.cjs)으로 기존 React 화면을 조작한다. [호스트 검증](vsai/arena/environments/vm_browser.py)은 화면 표시와 API 응답, 감사 기록을 대조한다.
- **저장 기록 검산**　[VM 보고서](vsai/web/vm_report.py)가 저장된 업무 기록을 같은 검사 규칙으로 대조한 뒤 [실행 관리](vsai/web/report_run.py)에 새 보고서를 남긴다. [오프라인 요약](vsai/web/run_summary.py)은 첨부 근거, 결과와 Markdown을 다시 확인한다. `--report-root`를 지정하면 VM 실행과 보고서 작성을 연결한다. [디스크 조회](vsai/arena/environments/vm_stack.py)에서 요청 번호·사용자 구분·메서드·경로·응답 코드를 추출한다. 기존 집계 전용 보고서는 그대로 읽고, 개별 감사 행이 없는 입력으로 새 검사를 요청하면 판단을 보류한다. 보류 시 원본 입력은 복사하지 않으며 보류 사유와 해시의 일관성만 확인한다. 모델 호출은 허용하지 않는다.
- **제품**　[라우터](vsai/core/skill_router.py)가 검색 후보와 선택 자료를 구분한다. [모델 호출부](vsai/core/llm_client.py)에서 요청을 구성한 시점까지 확인한다. [참고 자료 기록](vsai/core/report_references.py)을 문서와 저장본에서 대조한 뒤 대시보드에 표시한다. 모델 수신과 판단 기여는 추정하지 않는다.

## 1. 전체 프로젝트 통합 아키텍처 (제품 VSAI ↔ 연구 플랫폼 Arena)

```mermaid
flowchart TB
    subgraph Product["VSAI 최종 제품 — 승인 기반 웹 보안 진단 에이전트"]
        Entry["CLI & Workbench\nvsai/main.py · vsai/dashboard/server.py"]
        WebLayer["vsai/web (웹 관측·수집·세션·스캐너)\ningestor · explorer · session · scanners · asm_diff\nbridge · jwt_inspector · coverage_mapper"]
        NormObs["정규화 웹 관측 표현\nRequest / Response / Network / Application\n(Chrome DevTools 개념 참고 · 브라우저 비종속)"]
        KnowLayer["vsai/knowledge (보안 지식 & Hybrid RAG — v4.2 실구현)\n2,819 기존 + 64 확장 = 2,883 공식 지식 (provenance·비실행 감사)\nBM25Okapi · CPU 다국어 임베딩 · FAISS CPU · Hybrid RRF · CPU Reranker\nArenaKnowledgeBridge (is_independent_evidence=False 강제)"]
        ReasonLayer["vsai/reasoning (추론 · SAST · 교차검증)\nllm_client · llm_adapter · sast_analyzer\nsemgrep_tool · correlator"]
        EvidLayer["vsai/evidence (정책 · 증거 경계)\nFail-closed PolicyEngine · EvidenceEngine\nToolRegistry · ACIP schemas"]
        DefLayer["vsai/defense (방어 효과 · 퍼플팀)\nIndependentDefenseOracle · digital_twin\npurple_team · remediation_pilot · simulator"]
        RepLayer["vsai/reporting (보고 · 동일 Finding ID 재점검)\nMarkdownReporter · acip/report · case_pipeline"]
    end

    subgraph Arena["Arena 지속 개선 플랫폼 — vsai/arena/ & vsai/learning/"]
        Setters["arena/setters & generators\nCombinatorial · Seeded · LLM Setter\n(8차원 조합 · 반사실 · 메타모픽 · Shrinking)"]
        Env["arena/environments\nIsolatedWorkspaceApp (127.0.0.1)\n(⏳ 다중 스택 React/Vue+FastAPI/Express+SQLite 예정)"]
        Val["arena/validators\nIndependentProblemValidator\ndeclarative input · surface bias · split audit\n★ Fail-Closed 실행 차단 게이트 ★"]
        Solvers["arena/solvers & learning/{policies,replay}\nOfflineArenaReplayEnv (SIMULATION HTTP 0)\nBanditExperimentSelectorRL · OpenAIArenaSolver"]
        Graders["arena/graders\nArenaGrader · turn_chain_evaluator\n★ 비공개 봉인 정답 채점 ★"]
        Exps["arena/experiments (물리 분리 완료)\nv3.11~v4.1 버전별 실행기 14종\n(전 실행기 신규 run_id 발급 · 덮어쓰기 차단\n+ 구 경로 동일 모듈 객체 심 호환)"]
    end

    Entry --> WebLayer --> NormObs
    NormObs --> EvidLayer
    NormObs --> KnowLayer --> ReasonLayer
    ReasonLayer --> EvidLayer
    EvidLayer --> DefLayer --> RepLayer

    Setters --> Env --> Val
    Val -- "검수 통과 + 봉인 진실" --> Graders
    Val -- "불투명 공개 브리프만 전달" --> Solvers
    Solvers -- "TrustedExecutionTrace + 답안" --> Graders
    Graders -. "SIMULATION 전용 보상" .-> Solvers
    DefLayer -. "독립 방어 오라클 공유" .-> Env
    Solvers -. "⏳ 동결 정책 적용 브릿지 (예정)" .-> ReasonLayer
    Exps -. "재현 실행 전용" .-> Val
```

---

## 2. 제품 핵심 워크플로 및 4계층 근거 분리

```mermaid
flowchart LR
    A["승인된 정상 이용 기록\n및 합성 환경\n(RoE · PolicyEngine)"] --> B["웹 관측 정규화\nRequest/Response/\nNetwork/Application"]
    B --> C["사용자·업무·자원\n관계 분석\n(SessionManager)"]
    C --> D["보안 지식 검색\n(vsai/knowledge\nHybrid BM25+FAISS+Reranker\n★ 독립 Evidence 분리 ★)"]
    D --> E["LLM 경쟁 가설 &\n정상 업무 대안 수립\n(vsai/reasoning)"]
    E --> F["안전한 합성\n정책 시뮬레이션\n(vsai/arena)"]
    F --> G["독립 증거 검증\n원본 Evidence · 규칙 ·\nX-Request-Id 대조"]
    G --> H["CWE · OWASP\n근거 분류"]
    H --> I["수정 권고 &\n방어 효과 평가\n(vsai/defense)"]
    I --> J["최종 진단 보고서\n(vsai/reporting)"]
    J --> K["수정 후 동일\nFinding ID 재검증"]

    style B fill:#eef5ff,stroke:#3b6ea5
    style E fill:#fff8e6,stroke:#b58900
    style F fill:#f3ecff,stroke:#6c4ab6
    style G fill:#eaf7ee,stroke:#2e7d32
```

- **4계층 근거 분리 규칙:** ① 관측 사실(`Evidence`), ② 모델 추론(`LLMCandidateResult`/`SolverSubmission`), ③ 합성 실험 결과(`TrustedExecutionTrace`), ④ 독립 확정(`FindingStatus.CONFIRMED`/`RESOLVED`)을 서로 다른 스키마로 보존하며, 모델 단독 추론으로 `CONFIRMED` 전이를 허용하지 않는다.

---

## 3. 신뢰 경계 · Fail-Closed 실행 차단 · Arena 데이터 흐름

```mermaid
flowchart LR
    subgraph Gate0["0. P0 · 입력 · 독립성 Fail-Closed 게이트 (arena_auditors.py)"]
        P0G["P0 게이트\n• 표면 편향 감사(lift<=0.15)\n• 선언형 입력 감사(8/8)\n• 정책 원본·출처·팀·버전(11/11)"]
        Block0["실패 시 즉시 차단\nBLOCKED_BY_P0_GATE\n(Track B · Bandit 미호출)"]
    end

    subgraph GenVal["1. 조합형 생성 & 독립 검수 (LOCAL_LAB 127.0.0.1)"]
        Comb["CombinatorialDynamicPolicyGenerator\n8차원 직교 조합 · 단일 요인 반사실 검증\n실제 풀이자·채점기 재현 Shrinking\n(FrozenExperimentSeeds로 run_id 분리)"]
        IndVal["IndependentProblemValidator\n• 조합형 제안 legacy_compat 우회 차단\n• 헌장 + 레지스트리 동시 검증(충돌 거부)\n• 팀·버전·자원ID·요청ID 일치 검증"]
        Priv["비공개 봉인 저장소\nSealedGroundTruth +\nprivate_lineage.json\n★ 추론·평가 풀이자 접근 차단 ★"]
    end

    subgraph SimEval["2. SIMULATION 오프라인 학습·평가 (HTTP 0회 · 소켓 차단)"]
        SnapAud["선언형 재귀 입력·필수행동·증거완전성 감사 +\n공개/비공개 계보 분리 감사 +\n분할 간 논리 서명 중복도 집계"]
        Block1["실패 시 즉시 차단\nBLOCKED_BY_INPUT_AUDIT /\nBLOCKED_INDEPENDENT_EVAL_INELIGIBLE"]
        SimEnv["OfflineArenaReplayEnv\n불투명 case-12hex(token_salt_seed)\n★ 실제 HTTP = 0 ★"]
        Pol["고정 기준선 vs Bandit RL\n(Q/n 동결 · SIMULATION 보상 경계만\nGrader 채점 점수 전달)"]
    end

    subgraph DefEval["3. Arena Track C 독립 방어 검증 (LOCAL_LAB 127.0.0.1)"]
        Oracle["IndependentDefenseOracle\n(앱 인가 함수 분리 · team_shared vs org_shared 분리)"]
        Strict5["4필드 방어·감사 무결성 검증\n상태·본문·합성자원ID·\nX-Request-Id/actor/path/policy_version\n(DF0~DF5 6/6 · 내장 경보 vs 독립 SOC 분리)"]
    end

    P0G -- "FAIL" --> Block0
    P0G -- "PASS" --> Comb --> IndVal
    IndVal -- "통과 시 봉인" --> Priv
    IndVal -- "LOCAL_LAB 1회 녹화" --> SnapAud
    SnapAud -- "FAIL" --> Block1
    SnapAud -- "PASS" --> SimEnv <--> Pol
    Priv --> Oracle --> Strict5
```

---

## 4. 다중 기술 스택 합성 웹 환경 목표 아키텍처 (`⏳ Phase 2 예정`)

```mermaid
flowchart TB
    BP["Application Blueprint\n(페이지 · 사용자 · 업무 로직 · 데이터 관계 명세)"]
    PWG["Policy World Generator\n(기존 combinatorial_world_generator.py 재사용)"]
    Reg["Technology Stack Registry\nA: React+TS+FastAPI+SQLite (1차)\nB: Vue+FastAPI+SQLite\nC: React+Express+SQLite\nD: Vue+Express+SQLite (미사용 일반화 평가 전용)"]
    Builder["Environment Builder & Lifecycle Manager\n(격리 기동 · 상태 초기화 · X-Request-Id 계측 · 종료)"]
    FE["Frontend Adapter\n(React / Vue / Next.js)"]
    BE["Backend Adapter\n(FastAPI / Express / Spring / Laravel)"]
    DB["Database Adapter\n(SQLite / 합성 시드 데이터)"]

    BP --> Builder
    PWG --> Builder
    Reg --> Builder
    Builder --> FE & BE & DB
```

---

## 5. 리팩터링된 폴더 구조 및 모듈 소유권 대조표 (v4.0)

### 5.1 실제 디렉터리 구조 (빈 폴더 `0개` 검증)
```text
vsai/
  main.py                      # 제품 웹 진단 CLI 진입점
  requirements.txt
  configs/                     # 전역 설정 (settings.py)
  core/                        # 기존 핵심 구현 (ingestor, explorer, session, scanners, asm_diff, guardrail, vector_store, skill_*, llm_client, reporter)
  acip/                        # 기존 ACIP 엔진 (policy, evidence, schemas, bridge, jwt_inspector, kb_sync, llm_adapter, sast_*, semgrep_tool, correlator, digital_twin, purple_team, remediation_pilot, simulator, benchmark, external_loaders, report)
  consulting/                  # 컨설팅 워크플로 (schemas, coverage_mapper, case_pipeline)
  dashboard/                   # 로컬 웹 워크벤치 (server.py)
  skills/                      # 큐레이션 OWASP/CWE 스킬 문서 20종
  web/                         # [Facade + v4.3 실구현] 웹 관측·수집·세션·스캐너·JWT·커버리지
    observation_model.py       #   [v4.3 강화 완료] 브라우저 비종속 중첩 불변(`tuple`)·자동 비식별화·해시 안정성 감사 스키마
    collectors.py              #   [v4.3 실구현 완료] HttpxObservationCollector · PlaywrightObservationCollector (동일 번들 계약)
  knowledge/                   # [v4.2 실구현 완료] 보안 지식(2,883건)·Hybrid RAG·Arena 브릿지
    schemas.py                 #   Provenance · 비실행 페이로드 차단 · KnowledgeGuidanceBundle(Evidence 분리)
    corpus.py                  #   기존 2,819건 + 확장 64건 + SQLite 영속 VerifiedExperienceStore(fail-closed·행무결성·출처분리)
    experience_extractor.py    #   [v4.3 보완 완료] 실제 검증 산출물 전용 추출기(개별 원자적 사실 완전성·이벤트 수 일치 fail-closed 차단·관측/해석 분리)
    memory_layers.py           #   [v4.3 보완 완료] SemanticMemory · EpisodicMemory(applicable_scope+출처 필터·공용 CPU 임베더) · WorkingMemory(clear)
    eval_benchmark.py          #   동결 40질의 한·영 평가 세트 + Recall/Precision/MRR/nDCG/KO-EN/OOD/지연 집계
    retrievers.py              #   교체 가능 A~F 어댑터 (HashedBoW/BM25/CPU 다국어 임베딩/FAISS CPU/Hybrid/CPU Reranker)
    arena_bridge.py            #   ArenaKnowledgeBridge (공식 지식 + consult_episodic_memory, CONFIRMED 단독 전이 차단)
    benchmark_runner.py        #   v4.2 정량 비교 벤치마크 실행기 (reports/runs/rag_v42_benchmark_*/)
  evidence/                    # [신규 Facade] PolicyEngine·EvidenceEngine·ACIP 스키마 통합 진입점
  reasoning/                   # [신규 Facade] LLM·Taint SAST·Semgrep·DAST↔SAST 교차검증 통합 진입점
  defense/                     # [신규 Facade] IndependentDefenseOracle·DigitalTwin·PurpleTeam·Remediation 통합 진입점
  reporting/                   # [신규 Facade] MarkdownReporter·ACIP 보고·컨설팅 보고 통합 진입점
  learning/                    # [신규] SIMULATION 전용 학습 및 3계층 메모리 평가 계층
    policies/                  #   BanditExperimentSelectorRL (외부 Q/n 테이블, 모델 가중치 미변경)
    replay/                    #   OfflineArenaReplayEnv · ReplayHarness · ReplayContract
    memory_eval_pilot.py       #   [v4.3] 7개 비교군(`404521` 보존) + `TransportCountingHttpxTransport` 와이어 HTTP 계측·상한(`max_retries=0`)
    real_experience_eval_v2.py #   [v4.3 보완 완료] P0-1 답변 가능성·P1-1 5분류 간섭/보류·P1-2 규칙 기반 한국어 사실/환각 스크리너
    policy_vs_experience_pilot.py # [v4.3 실구현] `da083d` 56건 오프라인 재채점(`1b9bec`) + A/B/C/D 공식 규칙 vs 검증 경험 실측(`ba9551`)
  arena/                       # Arena 합성 환경·출제·검수·풀이·채점 플랫폼
    schemas.py                 #   공통 선언형 스키마
    isolated_workspace_app.py  #   격리 합성 앱 런타임
    dynamic_world_generator.py #   v3.18 시드 기반 동적 생성기
    combinatorial_world_generator.py # v3.19 8차원 조합형 생성기 + Shrinking
    setter_and_validator.py    #   Mock 출제자 + IndependentProblemValidator
    llm_setter.py              #   실제 LLM 출제 어댑터
    llm_solver.py              #   실제 LLM 풀이 어댑터
    solver_and_grader.py       #   Sandbox · OfflineReplay · Bandit · ArenaGrader
    turn_chain_evaluator.py    #   라이브/오프라인 단일 턴 사슬·구조화 정책 평가기
    arena_auditors.py          #   선언형 입력 감사 · 표면 편향 감사 · 분할 독립성 · fail-closed 게이트
    defense_evaluator.py       #   IndependentDefenseOracle · 5계층 방어 무결성 · 결함 주입
    environments/              #   [Facade + v4.3 실구현] IsolatedWorkspaceApp + stack_contracts.py(Stack D 엄격 화이트리스트) + stack_a/
      stack_a/                 #     [v4.3 Stack A + 공통 FastAPI/SQLite 런타임] common_runtime(양방향/필수키/논리DB 게이트), 팀 업무 포털
    generators/                #   [Facade] Combinatorial/Seeded 생성기 · Shrinking
    setters/                   #   [Facade] AbstractDynamicPolicySetter · LLM/Mock/Combinatorial Setter
    validators/                #   [Facade] IndependentProblemValidator · Auditors
    solvers/                   #   [Facade] Sandbox · Replay · LLM/Bandit Solver
    graders/                   #   [Facade] ArenaGrader · TurnChainEvaluator
    experiments/               #   [물리 이동 완료] v3.11~v4.1 버전별 실험 실행기 14종 (전원 신규 run_id 발급·덮어쓰기 차단)
    <14 legacy shims>.py       #   기존 import·CLI·monkeypatch 동일 모듈 객체 호환 래퍼 (`sys.modules` 바인딩 + `runpy`)
  research/                    # 접근통제 Cycle 1·2, Triage, crAPI 연구 모듈 (15종 보존)
    benchmarks/                #   [신규 Facade] ACIP/OWASP/Juliet/Triage/crAPI 벤치마크 진입점
```

*(후속 구현 시 추가 예정 폴더: `vsai/learning/curriculum/`, `vsai/learning/experience/`, `vsai/arena/environments/stacks/` — 현재는 빈 폴더 방지 원칙에 따라 미생성.)*

### 5.2 봉인 정답(`SealedGroundTruth`) 접근 권한 경계 (실제 코드 일치 명세)

| 컴포넌트 / 계층 | 실제 HTTP 발신 | `SealedGroundTruth` 접근 | 허용 목적 및 엄격 경계 |
| :--- | :---: | :---: | :--- |
| **`IndependentProblemValidator`** (`vsai/arena/setter_and_validator.py`) | 예 (`127.0.0.1` 격리 앱) | **생성·봉인 (예)** | 독립 검수 통과 사례의 정답 봉인 및 3자 일관성 확인 |
| **`ArenaGrader`** (`vsai/arena/solver_and_grader.py`) | 아니오 | **열람 (예)** | 풀이 제출물과 `TrustedExecutionTrace`를 봉인 정답과 대조해 독립 채점 |
| **`IndependentDefenseOracle`** (`vsai/arena/defense_evaluator.py`) | 예 (`127.0.0.1` 격리 앱) | **열람 (예)** | 앱 인가 함수와 독립적으로 패치 후 기대 정책(`team_shared`/`org_shared`) 및 4필드 감사 대조 |
| **신뢰된 실험 러너** (`vsai/arena/experiments/*.py`) | 검수·녹화·방어만 `127.0.0.1` (`SIMULATION` = 0회) | **오케스트레이션 전달 (예)** | 검수 결과 보관 및 `ArenaGrader`·`IndependentDefenseOracle`·`SIMULATION` 보상 계산에 전달 (`private_lineage.json` 별도 저장, 공개 브리프/스냅샷 주입 금지) |
| **`BanditExperimentSelectorRL.train_on_recorded_replay`** (`vsai/arena/solver_and_grader.py`) | **아니오 (HTTP 0회, 소켓 차단)** | **SIMULATION 훈련 보상 계산 경계만 (예)** | 오프라인 훈련 에피소드 종료 후 `grader.grade(sub, truth, trusted_trace).score` 스칼라 보상 산출용으로만 전달. 행동 선택·동결 추론(`solve_frozen`)·평가 입력에는 정답이 일절 전달되지 않음 |
| **풀이 환경·어댑터 (`OfflineArenaReplayEnv`, `OpenAIArenaSolver`, 고정 규칙)** | `OfflineArenaReplayEnv` = 0회 / `IsolatedProblemSandbox` = `127.0.0.1` | **차단 (아니오)** | 불투명 `case-12hex` 공개 브리프와 허용 관측 결과만 수신 (`audit_policy_input_strict_recursive` + `audit_public_vs_private_separation` 검증) |
| **제품 웹 진단·대시보드·SAST (`vsai/main.py`, `vsai/dashboard`, `sast_cli`)** | `vsai/main` = `LOCAL_LAB`(`PolicyEngine` 통제) / `sast_cli` = 아니오 | **해당 없음 (아니오)** | 승인된 실앱·로컬 코드 분석 전용 |

### 5.3 사전 백업 범위 및 복구 가능성 검증 (비-Git 작업트리 안전망)
- **백업 아카이브:** `/home/jy/.gemini/antigravity/brain/48921fd9-a5c4-406a-b903-7a0911041617/scratch/vsai_pre_refactor_backup_20261216.tar.gz` (`602 KB`, 총 `161`개 파일 엔트리)
- **포함 범위:** `.github`, `.gitignore`, `AGENTS.md`, `VSAI_ARCHITECTURE.md`, `VSAI_PLAN.md`, `pyproject.toml`, `tests/`, `vsai/`
- **제외 범위:** `.venv/`, `reports/`, `logs/`, `data/`, `.env`, `roles*.json` (실행 산출물·가상환경·민감 설정 제외)
- **복구 검증:** 임시 디렉터리(`tar -xzf`)에 압축 해제해 원본 파일 구조와 주요 소스(`vsai/`, `tests/`, 문서) 복구 가능성을 확인함.

### 5.4 주요 실행 진입점 및 최신 검증 상태
| 계층 / 진입점 | 실행 경계 | 최신 검증 근거 |
| :--- | :--- | :--- |
| `python -m vsai.main` (`vsai/web`, `vsai/evidence`) | `LOCAL_LAB` (`PolicyEngine` 통제) | ✅ Juice Shop·DVWA·crAPI 실측 완료 |
| `python -m vsai.dashboard.server` (`vsai/dashboard`) | 로컬 UI (`127.0.0.1:8787`) | ✅ 5탭 워크벤치 회귀 통과 |
| `python -m vsai.acip.sast_cli --target vsai --fail-on-high` | 오프라인 AST 분석 | ✅ `CONFIRMED 이슈=0건` 통과 |
| `python -m vsai.arena.experiments.v41_reliability_pilot` (또는 구 경로 `vsai.arena.v41_reliability_pilot`) | 검수·녹화·방어 `127.0.0.1` / `SIMULATION` HTTP `0회` | ✅ `arena_v41_reliability_pilot_20261216T033142Z_678a3a` (`13/13 PASS`, 2단계 데이터집합+사례 게이트, 실제 규칙 반사실 검증, `v3.18`·`v3.19` SHA-256 무수정) |
| `python -m vsai.knowledge.benchmark_runner` (`vsai/knowledge`) | 오프라인 CPU 로컬 전용 (유료 API `0회`, 네트워크 `0회`) | ✅ `rag_v42_benchmark_20261216T033153Z_9f6e2f` (동일/합집합/확장 3종 정답 + `SkillRouter` `175/175` 전달 감사 + `source_record_sha256`·4시점 분리 + 실행 코드 해시·`get_runtime_config()` 검증) |
| `python -m vsai.learning.policy_vs_experience_pilot` (`vsai/learning`) | 소유자 승인 유료 OpenAI API (`max_retries=0`, 와이어 HTTP 상한 강제) / 오프라인 재채점(`0회`) | ✅ `1b9bec`(`da083d` 56건 오프라인 재채점) + `ba9551`(`gpt-6-luna`, 와이어 HTTP `41`회/SDK 재시도 `0`, 입력 `63,348`/출력 `13,877`, 비용 `UNKNOWN`, `A 4/10 · B 8/10 · C 7/10 · D 6/10`[감사보정 `8/10`], 개선 `0건` — 공식 규칙 대비 경험 순효용 미입증) |
| 전체 회귀 테스트 `.venv/bin/pytest -q` | 로컬 `127.0.0.1` 합성 + 소켓 차단 `SIMULATION` + 오프라인 CPU RAG + Playwright Chromium (유료 API `0회`) | ✅ 최종 코드 변경 후 단일 전체 실행 **`194 passed in 673.22s (0:11:13), 0 warnings`** ([PROJECT_STATUS.md §6](./PROJECT_STATUS.md)) |
