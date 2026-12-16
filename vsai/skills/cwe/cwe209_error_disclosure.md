---
id: cwe209_error_disclosure
owasp: A10:2025 - Mishandling of Exceptional Conditions
title: CWE-209 오류 메시지 정보 노출 방어 점검
access_level: standard
keywords: cwe-209, error, traceback, exception, stack, 403, 500, debug, filter
---
# 점검 기준
4xx/5xx 응답에 내부 검증 규칙(`Only .md and .pdf files`), 스택 트레이스, DB 오류가 노출되는지 확인합니다.
# 방어 조치
- 사용자에게는 일반화된 오류 코드·메시지만 반환하고 상세 내용은 서버 내부 로그에만 기록
