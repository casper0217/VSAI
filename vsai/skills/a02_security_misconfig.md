---
id: a02_security_misconfig
owasp: A02:2025 - Security Misconfiguration
title: 보안 헤더 및 기본 구성 검토
access_level: standard
keywords: misconfiguration, header, csp, hsts, content-security-policy, strict-transport-security, referrer-policy, x-frame-options, server, debug
---
# 점검 목적
웹 서버 및 애플리케이션 응답 헤더에서 필수 보안 헤더 누락, 불필요한 서버 버전 노출, 디버그 정보 노출 여부를 확인합니다.

# 안전한 방어적 확인 절차
1. 응답 헤더에서 `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` 존재 여부를 확인합니다.
2. `Server`, `X-Powered-By` 헤더에 상세 버전 정보가 노출되는지 확인합니다.
3. HTML 본문이나 에러 응답에 스택 트레이스/디버그 메시지가 포함되어 있는지 확인합니다.

# 권장 조치 방향
- 누락된 보안 헤더를 리버스 프록시(Nginx/Apache) 또는 애플리케이션 미들웨어에 일괄 적용
- 운영 환경에서 디버그 모드 비활성화 및 서버 배너 숨김 처리
