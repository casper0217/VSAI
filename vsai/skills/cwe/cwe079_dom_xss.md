---
id: cwe079_dom_xss
owasp: A05:2025 - Injection
title: CWE-79 DOM XSS 및 프론트엔드 싱크 방어 점검
access_level: standard
keywords: cwe-79, xss, dom, innerhtml, bypasssecuritytrusthtml, dangerouslysetinnerhtml, document.write, eval, csp
---
# 점검 기준
프론트엔드 JS 번들 내 비안전 DOM 싱크 사용과 CSP(Content-Security-Policy) 누락 여부를 확인합니다.
# 방어 조치
- `bypassSecurityTrustHtml`·`innerHTML`·`document.write` 사용을 제거하고 안전한 텍스트 바인딩 사용
- 불가피한 HTML 렌더링 시 DOMPurify 새니타이징 및 엄격한 nonce 기반 CSP 적용
