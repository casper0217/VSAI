---
id: cwe918_ssrf
owasp: A01:2025 - Broken Access Control
title: CWE-918 SSRF(서버 측 요청 위조) 방어 점검
access_level: standard
keywords: cwe-918, ssrf, url, webhook, callback, proxy, metadata, outbound, internal
---
# 점검 기준
서버가 사용자 제공 URL로 아웃바운드 HTTP 요청을 보낼 때 내부망(127.0.0.1, 169.254.169.254 등) 접근이 차단되는지 확인합니다.
# 방어 조치
- 허용 도메인 Allowlist 및 DNS 해석 후 사설/루프백/링크로컬 IP 대역 원천 차단
- 리다이렉트 추적 비활성화 및 아웃바운드 프록시 격리
