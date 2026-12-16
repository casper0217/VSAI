from __future__ import annotations

import math
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse


@dataclass
class ArmStats:
    """경로 그룹(Arm: 예 /ftp, /rest, /api, /profile)별 강화학습 통계."""

    visits: int = 0
    reward_sum: float = 0.0

    @property
    def avg_reward(self) -> float:
        return self.reward_sum / self.visits if self.visits > 0 else 0.0


@dataclass
class StateNode:
    """탐색 그래프(State Graph)의 각 URL 노드."""

    url: str
    arm: str
    depth: int = 0
    visits: int = 0
    reward_sum: float = 0.0
    analyzed: bool = False
    reflections: list[str] = field(default_factory=list)
    raw_url: str = ""


DESTRUCTIVE_PATH_TOKENS = (
    "logout",
    "signout",
    "sign-out",
    "logoff",
    "log-off",
    "delete_account",
    "delete-account",
    "reset_db",
)


BUSINESS_ROUTING_QUERY_KEYS = frozenset(
    {
        "action",
        "mode",
        "view",
        "tab",
        "op",
        "cmd",
        "route",
        "controller",
        "module",
        "section",
        "page_name",
    }
)


class ExplorationEngine:
    """경로 탐색 엔진 — LOCAL_LAB 기본 결정론적 우선순위 큐(Option A) + SIMULATION 비교용 UCB1."""

    def __init__(
        self,
        allowed_hosts: list[str],
        exploration_weight: float = 1.41,
        db_path: str | Path = "logs/state_graph.db",
        target_netloc: str | None = None,
        strategy: str = "deterministic",
        filter_malformed_syntax: bool = False,
        dedup_query_params: bool = False,
        max_per_query_signature: int = 1,
        diversify_arms: bool = False,
    ) -> None:
        if strategy not in ("deterministic", "ucb1"):
            raise ValueError(f"지원하지 않는 탐색 전략입니다: {strategy}")
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.target_netloc = target_netloc.lower() if target_netloc else None
        self.strategy = strategy
        self.filter_malformed_syntax = filter_malformed_syntax
        self.dedup_query_params = dedup_query_params
        self.max_per_query_signature = max(1, max_per_query_signature)
        self.diversify_arms = diversify_arms
        self.filtered_malformed_urls: list[tuple[str, str]] = []
        self.deduped_query_urls: list[tuple[str, str]] = []
        self._query_sig_counts: dict[str, int] = {}
        self.exploration_weight = exploration_weight
        self.nodes: dict[str, StateNode] = {}
        self.arm_stats: dict[str, ArmStats] = {}
        self.total_steps = 0

        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        # AGENTS.md 원칙: LOCAL_LAB(deterministic)에서는 과거 RL 보상 이력으로 순서를 바꾸지 않음
        if self.strategy == "ucb1":
            self._warm_start_from_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS exploration_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    url TEXT NOT NULL,
                    depth INTEGER NOT NULL,
                    reward REAL NOT NULL,
                    reflection TEXT NOT NULL
                )
                """
            )

    def _warm_start_from_db(self) -> None:
        """과거 탐색 히스토리(SQLite)에서 동일 대상(target_netloc)의 Arm별 보상만 격리 로드."""
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute("SELECT url, reward FROM exploration_history").fetchall()
        for url, reward in rows:
            parsed = urlparse(url)
            if self.target_netloc and parsed.netloc.lower() != self.target_netloc:
                continue
            arm = self.extract_arm(self.normalize_url(url))
            stat = self.arm_stats.setdefault(arm, ArmStats())
            stat.visits += 1
            stat.reward_sum += float(reward)
            self.total_steps += 1

    @staticmethod
    def normalize_url(url: str) -> str:
        """트레일링 슬래시를 정규화하되 SPA 해시 라우트(/#/...)는 보존."""
        parsed = urlparse(url)
        path = parsed.path or "/"
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        query = f"?{parsed.query}" if parsed.query else ""
        # Angular/Vue 등의 SPA 해시 라우트(#/search, #/profile)는 유지
        fragment = f"#{parsed.fragment}" if parsed.fragment.startswith("/") else ""
        return f"{parsed.scheme}://{parsed.netloc}{path}{query}{fragment}"

    @staticmethod
    def extract_arm(norm_url: str) -> str:
        """URL에서 1단계 경로 그룹(Arm)을 추출 (예: /ftp, /rest, /#/search, /)."""
        parsed = urlparse(norm_url)
        if parsed.fragment.startswith("/"):
            frag_parts = [p for p in parsed.fragment.split("/") if p]
            return f"#/{frag_parts[0]}" if frag_parts else "#/"
        parts = [p for p in parsed.path.split("/") if p]
        return f"/{parts[0]}" if parts else "/"

    @staticmethod
    def is_destructive_url(url: str) -> bool:
        """인증 세션을 파괴하거나 상태를 초기화하는 위험 경로(예: /logout.php) 여부 판정."""
        parsed = urlparse(url)
        target = f"{parsed.path}?{parsed.query}".lower()
        return any(tok in target for tok in DESTRUCTIVE_PATH_TOKENS)

    @staticmethod
    def is_malformed_queue_url(url: str) -> tuple[bool, str | None]:
        """큐 등록 전 경로(path) 구문 잡음 판별.

        주의:
        - 오직 parsed.path만 검사한다.
        - SPA 해시 라우트(#/photo-wall), 정상 퍼센트 인코딩(/docs/%EA%B3%B5%EC%A7%80.pdf, %20),
          쿼리 문자열에 URL이 포함된 정상 링크(/redirect?to=https://example.org)는 절대 제거하지 않는다.
        """
        parsed = urlparse(url)
        raw_path = parsed.path or ""
        low_path = raw_path.lower()
        if any(tok in low_path for tok in ('"', "'", "\\", "%22", "%5c")):
            return True, "path_contains_quote_or_backslash"
        if "http:/" in low_path or "https:/" in low_path:
            return True, "path_contains_embedded_url_scheme"
        if any(tok in raw_path for tok in ("<", ">", "{", "}", "`")):
            return True, "path_contains_template_or_markup_chars"
        if any(ch.isspace() or ord(ch) < 32 for ch in raw_path):
            return True, "path_contains_raw_whitespace_or_control"
        return False, None

    @staticmethod
    def query_signature(url: str) -> str | None:
        """쿼리 중복 억제용 시그니처 계산.

        설계 원칙:
        - 쿼리가 없으면 None(중복 억제 비적용).
        - 서로 다른 파라미터 키 조합(?q= vs ?category=)은 서로 다른 시그니처로 보존.
        - 업무 라우팅 선택자 키(action, mode, view, tab, op 등)는 값까지 포함해
          같은 경로의 서로 다른 업무 쿼리(?action=profile vs ?action=orders)를 보존.
        - 일반 값 파라미터(?doc=readme, ?doc=changelog 등)만 동일 키 시그니처로 묶어 중복을 제한.
        """
        parsed = urlparse(url)
        if not parsed.query:
            return None
        path = parsed.path or "/"
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if not qs:
            return None
        parts: list[str] = []
        for key in sorted(qs.keys()):
            low_k = key.lower()
            if low_k in BUSINESS_ROUTING_QUERY_KEYS:
                vals = ",".join(sorted(qs[key]))
                parts.append(f"{low_k}={vals}")
            else:
                parts.append(low_k)
        frag = f"#{parsed.fragment}" if parsed.fragment.startswith("/") else ""
        return f"{path.lower()}{frag}?{'&'.join(parts)}"

    def add_candidate(self, url: str, depth: int = 0) -> bool:
        """Allowlist·포트 경계·비파괴 정책 내의 새로운 URL을 정규화하여 탐색 그래프에 추가."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if (parsed.hostname or "").lower() not in self.allowed_hosts:
            return False
        if self.target_netloc and parsed.netloc.lower() != self.target_netloc:
            return False
        if self.is_destructive_url(url):
            return False
        if self.filter_malformed_syntax:
            is_bad, reason = self.is_malformed_queue_url(url)
            if is_bad:
                self.filtered_malformed_urls.append((url, reason or "malformed_path"))
                return False

        norm_url = self.normalize_url(url)
        if norm_url in self.nodes:
            return False

        if self.dedup_query_params:
            qsig = self.query_signature(url)
            if qsig is not None:
                cnt = self._query_sig_counts.get(qsig, 0)
                if cnt >= self.max_per_query_signature:
                    self.deduped_query_urls.append((url, qsig))
                    return False
                self._query_sig_counts[qsig] = cnt + 1

        arm = self.extract_arm(norm_url)
        self.arm_stats.setdefault(arm, ArmStats())
        self.nodes[norm_url] = StateNode(url=norm_url, arm=arm, depth=depth, raw_url=url)
        return True

    def arm_ucb1_score(self, arm: str) -> float:
        """경로 그룹(Arm) 단위의 UCB1 점수 계산 (탐색 vs 활용 균형)."""
        stats = self.arm_stats.get(arm, ArmStats())
        if stats.visits == 0:
            return float("inf")
        return stats.avg_reward + self.exploration_weight * math.sqrt(
            math.log(max(self.total_steps, 1)) / stats.visits
        )

    @staticmethod
    def contextual_prior(url: str) -> float:
        """블랙박스 URL 구조 특징 기반 컨텍스트 보너스 (취약점 고밀도 경로 우선 탐색)."""
        lower = url.lower()
        bonus = 0.0
        if "?" in lower:
            bonus += 1.5
        if any(
            k in lower
            for k in (
                "/admin",
                "/api/",
                "/rest/",
                "/graphql",
                "/v1/",
                "/v2/",
                "/upload",
                "/files",
                "/download",
                "/redirect",
                "/oauth",
                "/auth",
            )
        ):
            bonus += 2.0
        if any(k in lower for k in ("socket.io", "/assets/", ".css", ".png", ".svg")):
            bonus -= 2.0
        return bonus

    def select_next(self) -> StateNode | None:
        """전략에 따라 다음 탐색 노드를 선택.

        - deterministic (LOCAL_LAB 기본, Option A): 동일 입력/설정에 항상 동일한 순서 보장
          (우선순위 = contextual_prior 내림차순 → depth 오름차순 → URL 사전순 동점 처리).
        - ucb1 (SIMULATION 비교 실험 전용): Arm 단위 UCB1 + 컨텍스트 보너스.
        """
        candidates = [n for n in self.nodes.values() if not n.analyzed]
        if not candidates:
            return None

        if self.strategy == "deterministic":
            if not self.diversify_arms:
                return min(
                    candidates,
                    key=lambda n: (-self.contextual_prior(n.url), n.depth, n.url),
                )
            arm_visited: dict[str, int] = {}
            for node in self.nodes.values():
                if node.analyzed:
                    arm_visited[node.arm] = arm_visited.get(node.arm, 0) + 1
            return min(
                candidates,
                key=lambda n: (
                    -(self.contextual_prior(n.url) - 0.75 * arm_visited.get(n.arm, 0)),
                    n.depth,
                    n.url,
                ),
            )

        def ucb_score(n: StateNode) -> tuple[float, float, int, str]:
            ucb = self.arm_ucb1_score(n.arm)
            ctx = self.contextual_prior(n.url)
            if ucb == float("inf"):
                return (float("inf"), ctx, -n.depth, n.url)
            return (ucb + ctx, ctx, -n.depth, n.url)

        return max(candidates, key=ucb_score)

    def record_outcome(self, url: str, reward: float, reflection: str) -> None:
        """탐색 결과(보상 및 자기 성찰 메모)를 노드·Arm 통계·SQLite에 기록."""
        self.total_steps += 1
        norm_url = self.normalize_url(url)
        node = self.nodes[norm_url]
        node.visits += 1
        node.reward_sum += reward
        node.analyzed = True
        node.reflections.append(reflection)

        arm_stat = self.arm_stats.setdefault(node.arm, ArmStats())
        arm_stat.visits += 1
        arm_stat.reward_sum += reward

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO exploration_history (timestamp, url, depth, reward, reflection)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    datetime.now(timezone.utc).isoformat(),
                    norm_url,
                    node.depth,
                    reward,
                    reflection,
                ),
            )

    @staticmethod
    def compute_reward(
        new_links_count: int,
        missing_headers_count: int,
        interesting_params_count: int,
        status_code: int,
    ) -> tuple[float, str]:
        """기획서 v2 기준에 따른 보상(Reward) 및 Reflexion 메모 계산."""
        if status_code >= 500 or status_code == 0:
            return -2.0, f"HTTP {status_code} 오류 발생 — 다른 경로 우선 탐색 권장"

        reward = 0.0
        reasons: list[str] = []

        if new_links_count > 0:
            reward += min(new_links_count, 5) * 1.0
            reasons.append(f"신규 링크 {new_links_count}건 발견")
        if missing_headers_count > 0:
            reward += 3.0
            reasons.append(f"보안 헤더 {missing_headers_count}건 누락 확인")
        if interesting_params_count > 0:
            reward += 3.0
            reasons.append(f"검토 대상 파라미터 {interesting_params_count}건 식별")

        if reward == 0.0:
            reward = -0.5
            reasons.append("특이 사항 없음 — 탐색 우선순위 하향")

        return reward, " / ".join(reasons)
