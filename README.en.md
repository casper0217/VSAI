<p align="center">
  <img src="docs/assets/vsai.png" width="100%" alt="VSAI · ACIP v4.3 — Evidence for AI security decisions">
</p>

<p align="center">
  <a href="README.md">한국어</a> · <strong>English</strong>　│　<a href="site/index.html">Interactive overview</a> · <a href="VSAI_ARCHITECTURE.md">Architecture</a> · <a href="PROJECT_STATUS.md">Research log</a> · <a href="VSAI_PLAN.md">Roadmap</a>
</p>

# VSAI · Verifying AI judgments about web security

A booking page says “Approved.” **Who approved the request, and what did the server actually save?** VSAI compares browser and HTTP observations with audit events, stored business state and official rules. It also evaluates whether a model can withhold judgment when evidence runs out.

In the v4.3 booking study, all **89 request IDs** matched the audit log on each of three web stacks. In a separate study, adding verified experience left the corrected score unchanged at **8/10**.

## Explore the project

Open [site/index.html](site/index.html) in a browser after cloning the repository. GitHub displays its source. The Korean-language page runs locally without a build, API key or model download. Step through a synthetic booking, then switch between automatic scores, manually reviewed scores and input tokens from the study.

## How evidence reaches a decision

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
