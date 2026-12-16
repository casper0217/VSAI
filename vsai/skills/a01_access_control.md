---
id: a01_access_control
owasp: A01:2025 - Broken Access Control
title: 접근 제어 및 권한 경계 검토
access_level: standard
keywords: access, control, authorization, role, user, admin, api, rest, idor, csrf, cors
---
# 점검 목적
동일한 리소스(URL/API)에 서로 다른 권한(비인증, 일반 사용자, 관리자)으로 접근했을 때 적절한 인가(Authorization)가 강제되는지 확인합니다.

# 안전한 방어적 확인 절차
1. `SessionManager`에 등록된 복수 권한(예: `anonymous`, `user_a`)으로 동일 읽기 전용 엔드포인트에 요청합니다.
2. HTTP 상태 코드(예: `200` vs `401/403`)와 응답 크기/구조 차이를 비교합니다.
3. 비인증 또는 하위 권한 계정이 상위/타인 리소스에 접근 가능한 징후가 보이면 증적(상태 코드, 헤더 요약)을 기록하고 수동 검증 항목으로 분류합니다.

# 권장 조치 방향
- 모든 보호된 엔드포인트 서버 측에서 세션 및 객체 소유권(Ownership) 검증 강제
- 기본 거부(Deny by Default) 접근 제어 정책 적용
