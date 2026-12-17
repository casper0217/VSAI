<p align="center">
  <img src="docs/assets/vsai.png" width="100%" alt="VSAI · ACIP v4.3 — Evidence for AI security decisions">
</p>

<p align="center">
  <a href="README.md">한국어</a> · <strong>English</strong>　│　<a href="https://vsai-evidence.rubyatoll64.chatgpt.site/">Interactive demo</a> · <a href="VSAI_ARCHITECTURE.md">Architecture</a> · <a href="PROJECT_STATUS.md">Research log</a> · <a href="VSAI_PLAN.md">Roadmap</a>
</p>

# VSAI · AI agent for web security assessment

**VSAI** aims to support authorized assessments across web frameworks. The goal is to give users a concise account of the issue, the affected feature, the evidence and the proposed fix. Red and blue teams can then review the same records when checking the result.

**Arena** is the research platform behind VSAI. Can a model make sound judgments in unfamiliar environments? When performance improves, did the model learn, or did it receive better context?

> **v4.3 · In development** — We reproduced one workflow across three synthetic apps and separately measured the effect of past examples on LLM answers. Neither study establishes better performance on unseen applications or continuous learning by the solver.

## Project design

The long-term design gives separate roles to a model that creates synthetic applications and tasks, a solver that never sees the answer key, and an independent grader. The solver cannot certify its own answer.

```mermaid
flowchart TD
    subgraph Arena["Arena · Research and evaluation"]
        A["Task author · Synthetic apps and cases"] --> B["Task and answer review"]
        B --> C["Task and observations"]
        B --> D["Held-back answers and evidence"]
        C --> E["Solver · Answer and supporting evidence"]
        E --> F["Independent grading"]
        D --> F
        F --> G["Compare correct answers, errors and abstentions"]
    end
    G -.->|Only after validation| V["VSAI · Web security assessment"]
    V --> U["Users · Findings and remediation"]
    V --> T["Red and blue teams · Review evidence and fixes"]
    classDef core fill:#D7F6EE,stroke:#087969,color:#103D34
    classDef key fill:#E9EEFF,stroke:#627ABC,color:#263E76
    class F,V core
    class D key
```

The dotted connection represents planned product integration. The current apps are research fixtures. End-to-end generation of arbitrary web stacks and sustained improvement of the solver remain unverified.

## What changes between experiments

| Research direction | What changes | Current evidence |
| --- | --- | --- |
| Retrieval and experience memory | Context supplied to the same model | Adding examples left the corrected score unchanged on the ten tasks below. |
| CPU classifiers | Parameters of a small auxiliary model | Training and checkpoint reload were verified locally. The solver LLM weights stayed fixed. |
| Fine-tuning or reinforcement learning for open-weight models | The solver's weights or policy | A research goal. Learning to select experiments in simulation is a separate result. |

With limited compute, retrieval and small auxiliary models can be evaluated separately. Better answers with extra context alone do not demonstrate that the solver learned.

## Implemented components and studies

[Workflow demo](https://vsai-evidence.rubyatoll64.chatgpt.site/#process) · [LLM comparison](https://vsai-evidence.rubyatoll64.chatgpt.site/#results) · [Offline review example](https://vsai-evidence.rubyatoll64.chatgpt.site/#research)

For offline viewing, open [site/index.html](site/index.html) in a browser after cloning the repository. The studies below measure workflow consistency and the effect of past examples.

The **offline report reviewer** is one supporting component. If a booking was saved but the approval record is missing, it withholds judgment. A rejection for that same booking and time contradicts a claim of approval.

| Component | What it checks |
| --- | --- |
| [Collectors](vsai/web/collectors.py) and [observation model](vsai/web/observation_model.py) | Normalize browser and HTTP observations, mask sensitive fields and distinguish the assigned role from the observed actor. |
| [Workflow checks](vsai/arena/environments/stack_a/common_runtime.py) | Reconcile request IDs in both directions and reject incomplete workflows, duplicate events and actor mismatches. |
| [Memory layers](vsai/knowledge/memory_layers.py) and [evaluation](vsai/learning/policy_vs_experience_pilot.py) | Separate reference knowledge, past experience and current observations to measure the contribution of each input. |

A confirmed judgment requires original evidence, a decision rule and independent review. A model's explanation or a retrieved memory alone cannot establish a finding.

## Do different implementations leave consistent records?

The same meeting-room booking moved through pending, approved and cancelled states on three applications. All three used SQLite.

| Stack | Frontend | Backend | HTTP checks | Browser checks | Matched requests |
| :--- | :--- | :--- | ---: | ---: | ---: |
| A | React | FastAPI | 26/26 | 12/12 | 89/89 |
| B | Vue | FastAPI | 26/26 | 12/12 | 89/89 |
| C | React | Express | 26/26 | 12/12 | 89/89 |

The final business records matched after excluding creation and update timestamps. This measures consistency on a normal booking workflow. Stack D remained held out. [Run 09ac8f](PROJECT_STATUS.md)

## Does verified experience improve judgment?

Each condition covered the same ten tasks. Withholding judgment is correct for some tasks when official rules are missing. To isolate the effect of memory **with rules available**, compare B with D.

| Inputs | Automatic score | B/D manual review | Total input tokens |
| :--- | ---: | ---: | ---: |
| A · Observations | 4/10 | — | 8,293 |
| **B · Observations + rules** | **8/10** | **8/10** | **11,627** |
| C · Observations + experience | 7/10 | — | 20,050 |
| **D · Observations + rules + experience** | **6/10** | **8/10** | **23,378** |

The Korean-language grader incorrectly flagged a field name and a rebuttal in D. Correcting those two errors left B and D tied. Experience added **11,751 input tokens** without a measured accuracy gain in this sample. [Run ba9551](PROJECT_STATUS.md)

These small synthetic studies leave production performance, improvements from weight updates and generalization to unseen environments open.

## Run four offline checks

Use Python 3.11 or later on Linux or macOS. Once dependencies are installed, these checks run without credentials, a browser or prior experiment records.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r vsai/requirements.txt
python -m pytest -q tests/test_v43_da083d_audit_remediation.py \
  -k 'test_p0_1 or test_p1_1 or test_p1_2 or test_p1_3'
```

The checks cover answerability, abstention classification, Korean report screening and simulated HTTP request counting. Full experiments can require local models, a browser and prior run data. Local settings and raw records are excluded from the repository. [Development guidelines](AGENTS.md)
