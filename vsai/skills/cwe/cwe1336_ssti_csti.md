---
id: cwe1336_ssti_csti
owasp: A05:2025 - Injection
title: CWE-1336 SSTI / CSTI 템플릿 인젝션 방어 점검
access_level: standard
keywords: cwe-1336, ssti, csti, template, jinja, angular, render_template_string, sandbox
---
# 점검 기준
서버 템플릿(Jinja2 등)이나 클라이언트 템플릿(Angular 등)에 사용자 입력이 템플릿 표현식으로 직접 컴파일되는지 확인합니다.
# 방어 조치
- 사용자 입력을 `render_template_string` 등 동적 템플릿 소스에 직접 결합하지 말고 정적 템플릿의 데이터 변수로만 전달
- 논리 없는(Logic-less) 템플릿 또는 엄격한 샌드박스 및 자동 이스케이프 활성화
