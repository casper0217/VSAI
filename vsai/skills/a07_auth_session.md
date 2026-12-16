---
id: a07_auth_session
owasp: A07:2025 - Authentication Failures
title: 인증 및 세션 쿠키 속성 검토
access_level: standard
keywords: auth, authentication, login, session, cookie, set-cookie, httponly, secure, samesite, token, jwt
---
# 점검 목적
인증 관련 `Set-Cookie` 헤더와 로그인 폼의 기본 보안 속성이 안전하게 구성되어 있는지 확인합니다.

# 안전한 방어적 확인 절차
1. 응답 헤더의 `Set-Cookie`에 `HttpOnly`, `Secure`, `SameSite` 속성이 누락되었는지 확인합니다.
2. 로그인/인증 관련 폼이 평문 HTTP로 전송되는지 여부를 확인합니다.

# 권장 조치 방향
- 모든 세션 쿠키에 `HttpOnly; Secure; SameSite=Lax` (또는 `Strict`) 속성 부여
- 인증 구간 전체 HTTPS 강제 적용
