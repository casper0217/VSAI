from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, Field

from vsai.core.guardrail import Guardrail


class RoleSession(BaseModel):
    """권한별 인증 컨텍스트(헤더/쿠키) 정의."""

    name: str
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)


class ResourcePolicy(BaseModel):
    """서비스 담당자가 사전에 정의하는 자원 기대 권한 정책 (소유권 근거)."""

    path_prefix: str
    visibility: Literal["public", "shared_authenticated", "private_owner"]
    expected_owner: str | None = None
    description: str = ""


class RoleComparisonResult(BaseModel):
    """동일 URL에 대한 다중 권한 응답 비교 결과 (소유권 정책 기반 판정)."""

    url: str
    results: dict[str, dict[str, Any]] = Field(
        default_factory=dict,
        description="role_name -> {'status_code': int, 'content_length': int, 'body_hash': str}",
    )
    policy_visibility: str = "unspecified"
    expected_owner: str | None = None
    idor_suspected: bool = False
    ownership_violation: bool = False
    idor_confirmed: bool = False  # 하위 호환 필드: 소유권 정책 위반 시에만 True
    owner_access_ok: bool | None = None
    unauthorized_blocked: bool | None = None
    observation: str = ""


class SessionManager:
    """Multi-Role 세션 관리 및 소유권 정책 기반 읽기 전용 권한 경계 비교기."""

    def __init__(
        self,
        guardrail: Guardrail,
        roles: list[RoleSession] | None = None,
        resource_policies: list[ResourcePolicy] | None = None,
    ) -> None:
        self.guardrail = guardrail
        self.roles: list[RoleSession] = roles or [RoleSession(name="anonymous")]
        self.resource_policies: list[ResourcePolicy] = resource_policies or []

    @classmethod
    def from_json(
        cls,
        guardrail: Guardrail,
        path: str | Path,
        policies_path: str | Path | None = None,
    ) -> SessionManager:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            roles = [RoleSession(**item) for item in raw.get("roles", [])]
            policies = [ResourcePolicy(**p) for p in raw.get("resource_policies", [])]
        else:
            roles = [RoleSession(**item) for item in raw]
            policies = []
        if policies_path and Path(policies_path).exists():
            raw_p = json.loads(Path(policies_path).read_text(encoding="utf-8"))
            policies.extend(ResourcePolicy(**p) for p in raw_p)
        return cls(guardrail=guardrail, roles=roles, resource_policies=policies)

    def match_policy(self, url: str) -> ResourcePolicy | None:
        path = urlparse(url).path or "/"
        best: ResourcePolicy | None = None
        for pol in self.resource_policies:
            if path.startswith(pol.path_prefix):
                if best is None or len(pol.path_prefix) > len(best.path_prefix):
                    best = pol
        return best

    async def compare_access(self, url: str) -> RoleComparisonResult:
        """등록된 모든 권한으로 동일 URL에 GET 요청을 보내 기대 권한 정책 대비 응답을 비교."""
        results: dict[str, dict[str, Any]] = {}

        for role in self.roles:
            await self.guardrail.acquire(url)
            async with httpx.AsyncClient(
                timeout=self.guardrail.config.timeout_seconds,
                verify=self.guardrail.config.verify_ssl,
                proxy=self.guardrail.config.proxy_url,
                cookies=role.cookies,
                follow_redirects=False,
            ) as client:
                request_id = uuid4().hex
                headers = httpx.Headers(role.headers)
                headers["X-VSAI-Request-ID"] = request_id
                resp = await client.get(url, headers=headers)
            body_hash = hashlib.sha256(resp.content).hexdigest()[:16]
            results[role.name] = {
                "request_id": request_id,
                "status_code": resp.status_code,
                "content_length": len(resp.content),
                "body_hash": body_hash,
            }
            self.guardrail.record_audit(
                "ROLE_COMPARE",
                url,
                role=role.name,
                status_code=resp.status_code,
            )

        policy = self.match_policy(url)
        policy_vis = policy.visibility if policy else "unspecified"
        expected_owner = policy.expected_owner if policy else None

        anon = results.get("anonymous")
        peer_users = [
            (name, info)
            for name, info in results.items()
            if name not in ("anonymous", "admin")
        ]

        idor_suspected = False
        ownership_violation = False
        owner_access_ok: bool | None = None
        unauthorized_blocked: bool | None = None
        observation = ""

        # 1. 명시적 공유 자원(shared_authenticated): 모든 로그인 사용자 동일 200은 정상 동작 (오탐 차단)
        if policy_vis == "shared_authenticated":
            all_peers_200 = bool(peer_users) and all(u["status_code"] == 200 for _, u in peer_users)
            anon_blocked = anon is None or anon["status_code"] in (401, 403, 302)
            if all_peers_200 and anon_blocked:
                observation = (
                    "기대 권한 정책(shared_authenticated) 충족: 비인증은 차단되고 로그인 사용자 모두 "
                    "공유 자원에 정상 접근함 (취약점 아님)."
                )
            else:
                observation = (
                    "기대 권한 정책(shared_authenticated)과 응답 상태가 불일치함 — 접근 제어 확인 권장."
                )

        # 2. 명시적 개인 소유 자원(private_owner): 소유자 유지 + 비소유자 차단 여부를 동시 평가
        elif policy_vis == "private_owner" and expected_owner and expected_owner in results:
            owner_res = results[expected_owner]
            others = [
                (name, info)
                for name, info in peer_users
                if name != expected_owner
            ]
            owner_access_ok = owner_res["status_code"] == 200 and owner_res["content_length"] > 0
            unauthorized_blocked = bool(others) and all(
                info["status_code"] in (401, 403, 404) for _, info in others
            )
            leaked_peers = [
                name
                for name, info in others
                if info["status_code"] == 200
                and info["content_length"] > 0
                and (not owner_access_ok or info["body_hash"] == owner_res["body_hash"])
            ]
            if leaked_peers:
                ownership_violation = True
                idor_suspected = True
                observation = (
                    f"개인 소유 자원(owner={expected_owner})에 비소유자 {leaked_peers}가 "
                    f"HTTP 200 동일 본문({owner_res['content_length']} Bytes, hash={owner_res['body_hash']})으로 접근함 "
                    "(수평 접근통제 위반 관측 — 독립 검토 대상)."
                )
            elif owner_access_ok and unauthorized_blocked:
                observation = (
                    f"개인 소유 자원(owner={expected_owner}) 접근 제어 정상: "
                    f"소유자 HTTP 200 유지, 비소유자 차단 확인."
                )
            elif not owner_access_ok and unauthorized_blocked:
                observation = (
                    f"주의: 비소유자는 차단되었으나 소유자({expected_owner})까지 HTTP {owner_res['status_code']}로 "
                    "차단됨 (과잉 차단 패치 — 종결 불가)."
                )
            else:
                observation = f"개인 소유 자원(owner={expected_owner}) 응답 상태 추가 확인 필요."

        # 3. 소유권 정책 미지정 경로: 3자 동일 200이어도 공유 공지일 수 있으므로 SUSPECTED까지만 허용
        else:
            if (
                anon is not None
                and anon["status_code"] in (401, 403)
                and len(peer_users) >= 2
            ):
                u1_name, u1 = peer_users[0]
                u2_name, u2 = peer_users[1]
                if (
                    u1["status_code"] == 200
                    and u2["status_code"] == 200
                    and u1["content_length"] > 0
                    and u1["body_hash"] == u2["body_hash"]
                ):
                    idor_suspected = True
                    observation = (
                        f"수평 접근통제 검토 후보(SUSPECTED): 비인증은 차단({anon['status_code']})되나 "
                        f"`{u1_name}`과 `{u2_name}`이 동일 본문({u1['content_length']} Bytes)을 수신함 — "
                        "정상 공유 자원(공지 등)인지 개인 소유 자원인지 소유권 정책 확인 필요."
                    )

            if not observation:
                statuses = {r["status_code"] for r in results.values()}
                lengths = {r["content_length"] for r in results.values()}
                if len(results) > 1 and len(statuses) == 1 and 200 in statuses:
                    if len(lengths) == 1:
                        observation = (
                            "모든 권한에서 HTTP 200 및 동일한 응답 크기를 반환함 — "
                            "보호가 필요한 리소스인지 접근 제어(A01:2025) 검토 권장."
                        )
                    else:
                        observation = (
                            "모든 권한에서 HTTP 200을 반환했으나 응답 크기(Bytes)가 다름 — "
                            "권한별 데이터 분기가 동작 중인 것으로 추정(세부 내용 확인 권장)."
                        )
                elif len(results) > 1 and len(statuses) > 1:
                    observation = "권한별로 서로 다른 HTTP 상태 코드가 반환됨 (접근 제어 분기 확인)."
                elif len(results) > 1:
                    only_status = next(iter(statuses))
                    observation = f"모든 권한에서 동일하게 HTTP {only_status} 응답을 반환함."
                else:
                    observation = "단일 권한만 설정되어 비교 생략."

        return RoleComparisonResult(
            url=url,
            results=results,
            policy_visibility=policy_vis,
            expected_owner=expected_owner,
            idor_suspected=idor_suspected,
            ownership_violation=ownership_violation,
            idor_confirmed=ownership_violation,
            owner_access_ok=owner_access_ok,
            unauthorized_blocked=unauthorized_blocked,
            observation=observation,
        )
