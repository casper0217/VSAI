---
id: a05_injection
owasp: A05:2025 - Injection
title: 입력값 검증 및 인젝션 방어 구조 검토
access_level: standard
keywords: injection, form, input, search, query, parameter, sql, sqli, xss, ssti, csti, jinja, angular, template, complain, contact
---
# 점검 목적
사용자 입력을 받는 폼(`<form>`, `<input>`)과 쿼리 파라미터에서 입력값 검증, 출력 인코딩, 템플릿 엔진 안전 설정이 필요한 지점을 식별합니다.

# 안전한 방어적 확인 절차
1. 페이지 내 모든 `<form>`의 `action`, `method`, 입력 필드(`input`, `textarea`)와 URL 쿼리 파라미터를 목록화합니다.
2. 사용 중인 프론트엔드/백엔드 템플릿 엔진(Angular, Jinja2 등)을 식별하고, 서버 측 파라미터화 쿼리 및 컨텍스트별 출력 인코딩 적용 여부를 검토 항목으로 제시합니다.

# 권장 조치 방향
- DB 접근 시 반드시 Parameterized Query(Prepared Statement) 또는 ORM 바인딩 사용
- HTML/JS/템플릿 출력 시 자동 이스케이프(Auto-escaping) 및 엄격한 CSP 적용
