---
id: cwe022_path_traversal
owasp: A01:2025 - Broken Access Control
title: CWE-22 경로 조작(Path Traversal) 방어 점검
access_level: standard
keywords: cwe-22, path, traversal, file, filename, download, filepath, directory, dotdot
---
# 점검 기준
파일명이나 경로를 입력받는 엔드포인트에서 기준 디렉터리 외부 파일 접근 가능성을 방어 관점에서 점검합니다.
# 방어 조치
- `Path.resolve()` 후 `is_relative_to(BASE_DIR)` 검증 강제
- 가능하면 파일 경로 대신 DB UUID 매핑 테이블을 통해 허용된 파일만 반환
