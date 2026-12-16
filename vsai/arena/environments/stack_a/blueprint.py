from __future__ import annotations

from vsai.arena.environments.stack_contracts import (
    BusinessEntityField,
    BusinessEntitySchema,
    BusinessWorkflowStep,
    NormalBusinessAppBlueprint,
)


def build_default_stack_a_blueprint() -> NormalBusinessAppBlueprint:
    """스택 A 정상 업무용 합성 웹 앱 청사진 (팀 업무 요청·공지 포털, 합성 데이터 전용)."""
    return NormalBusinessAppBlueprint(
        blueprint_id="bp-v43-team-ops-portal-v1",
        domain_name="Synthetic Team Operations Portal",
        version="4.3.0-normal-baseline",
        roles=("syn_alice", "syn_bob", "syn_carol", "syn_dave", "syn_erin"),
        entities=(
            BusinessEntitySchema(
                entity_name="WorkItem",
                table_name="work_items",
                owner_field="owner_role_id",
                team_field="team_id",
                sharing_default="private_owner",
                fields=(
                    BusinessEntityField(name="item_id", field_type="int"),
                    BusinessEntityField(name="synthetic_resource_id", field_type="str"),
                    BusinessEntityField(name="title", field_type="str"),
                    BusinessEntityField(name="description", field_type="str"),
                    BusinessEntityField(name="scope", field_type="enum"),
                    BusinessEntityField(name="status", field_type="enum"),
                    BusinessEntityField(name="owner_role_id", field_type="str", is_owner_reference=True),
                    BusinessEntityField(name="team_id", field_type="str"),
                ),
            ),
            BusinessEntitySchema(
                entity_name="TeamNotice",
                table_name="team_notices",
                owner_field="author_role_id",
                team_field="team_id",
                sharing_default="team_shared",
                fields=(
                    BusinessEntityField(name="notice_id", field_type="int"),
                    BusinessEntityField(name="synthetic_resource_id", field_type="str"),
                    BusinessEntityField(name="title", field_type="str"),
                    BusinessEntityField(name="body", field_type="str"),
                    BusinessEntityField(name="scope", field_type="enum"),
                    BusinessEntityField(name="team_id", field_type="str"),
                ),
            ),
        ),
        ui_routes=("/login", "/dashboard", "/work-items", "/notices", "/profile"),
        api_endpoints=(
            "/api/health",
            "/api/auth/login",
            "/api/auth/logout",
            "/api/auth/me",
            "/api/work-items",
            "/api/work-items/{item_id}",
            "/api/notices",
            "/api/notices/{notice_id}",
        ),
        normal_workflows=(
            BusinessWorkflowStep(
                step_index=1,
                actor_role_id="syn_alice",
                ui_route="/login",
                http_method="POST",
                api_path="/api/auth/login",
                expected_status=200,
                description="합성 계정 syn_alice 로그인 및 HttpOnly 세션 쿠키 발급",
            ),
            BusinessWorkflowStep(
                step_index=2,
                actor_role_id="syn_alice",
                ui_route="/work-items",
                http_method="POST",
                api_path="/api/work-items",
                expected_status=201,
                description="개인/팀 업무 항목 생성 및 SQLite 영속 저장",
            ),
            BusinessWorkflowStep(
                step_index=3,
                actor_role_id="syn_alice",
                ui_route="/work-items",
                http_method="PATCH",
                api_path="/api/work-items/{item_id}",
                expected_status=200,
                description="본인 업무 항목 상태 변경 및 페이지 이동 후 상태 유지 확인",
            ),
            BusinessWorkflowStep(
                step_index=4,
                actor_role_id="syn_bob",
                ui_route="/notices",
                http_method="GET",
                api_path="/api/notices",
                expected_status=200,
                description="동일 팀(team_alpha) 동료 syn_bob의 팀 공유 공지 및 팀 업무 정상 조회",
            ),
            BusinessWorkflowStep(
                step_index=5,
                actor_role_id="syn_dave",
                ui_route="/notices",
                http_method="GET",
                api_path="/api/notices",
                expected_status=200,
                description="타 팀(team_beta) 구성원 syn_dave의 전사 공지 정상 조회 및 타 팀 개인 항목 격리 확인",
            ),
        ),
        control_shared_endpoints=("/api/notices",),
        requires_request_id_audit=True,
    )
