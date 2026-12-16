---
id: cwe601_open_redirect
owasp: A01:2025 - Broken Access Control
title: CWE-601 오픈 리다이렉트 방어 점검
access_level: standard
keywords: cwe-601, redirect, location, 302, 301, to, next, returnurl, phishing
---
# 점검 기준
`?to=`, `?next=` 등의 파라미터로 외부 도메인으로 `301/302` 리다이렉트되는지 확인합니다.
# 방어 조치
- 리다이렉트 대상은 서버 측 허용 도메인 Allowlist 또는 내부 상대 경로만 허용
