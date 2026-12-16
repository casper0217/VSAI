---
id: cwe089_sqli
owasp: A05:2025 - Injection
title: CWE-89 SQL 인젝션 방어 점검
access_level: standard
keywords: cwe-89, sql, sqli, query, search, filter, sort, parameterized, orm, database
---
# 점검 기준
검색·필터·정렬 파라미터와 백엔드 DB 조회 로직에서 문자열 결합 대신 파라미터 바인딩이 강제되는지 확인합니다.
# 방어 조치
- 모든 SQL 실행에 Prepared Statement / Parameterized Query 적용
- 정렬 컬럼(`sort`/`order`)은 허용 컬럼명 Allowlist로 엄격히 제한
