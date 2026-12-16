---
id: cwe639_idor_bola
owasp: A01:2025 - Broken Access Control
title: CWE-639 IDOR / BOLA 객체 수준 인가 방어 점검
access_level: standard
keywords: cwe-639, idor, bola, object, basket, order, invoice, user_id, ownership, authorization
---
# 점검 기준
`/rest/basket/{id}`, `/api/orders/{id}` 등 객체 식별자 기반 API에서 타 사용자 리소스 접근을 서버가 차단하는지 확인합니다.
# 방어 조치
- 모든 객체 조회/수정 쿼리에 `owner_id == current_user.id` 소유권 조건을 강제
- 예측 가능한 순차 정수 ID 대신 UUIDv4 사용 병행
