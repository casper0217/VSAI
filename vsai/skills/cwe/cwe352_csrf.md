---
id: cwe352_csrf
owasp: A01:2025 - Broken Access Control
title: CWE-352 CSRF(교차 사이트 요청 위조) 방어 점검
access_level: standard
keywords: cwe-352, csrf, xsrf, form, post, samesite, cookie, state-changing
---
# 점검 기준
쿠키 인증을 사용하는 상태 변경 POST/PUT/DELETE 요청에 Anti-CSRF 토큰과 SameSite 속성이 적용되었는지 확인합니다.
# 방어 조치
- Synchronizer Token 또는 Double-Submit Cookie 패턴 적용
- 세션 쿠키에 `SameSite=Lax` 또는 `Strict` 및 서버 측 `Origin`/`Referer` 검증 적용
