---
id: cwe434_file_upload
owasp: A08:2025 - Software or Data Integrity Failures
title: CWE-434 위험 파일 업로드 방어 점검
access_level: standard
keywords: cwe-434, upload, file, multipart, accept, extension, mime, magic, photo, invoice
---
# 점검 기준
`<input type="file">` 업로드 기능에서 클라이언트 `accept` 속성에만 의존하지 않고 서버 측 파일 검증·격리가 구현되었는지 확인합니다.
# 방어 조치
- 서버 측 허용 확장자 Allowlist + Magic Bytes(MIME 내용) 검증
- 파일명 UUID 치환, 실행 권한 제거, 웹 루트 외부(또는 별도 객체 스토리지) 저장
