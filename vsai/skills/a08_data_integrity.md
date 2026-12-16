---
id: a08_data_integrity
owasp: A08:2025 - Software or Data Integrity Failures
title: 소프트웨어 및 데이터 무결성 검토
access_level: standard
keywords: integrity, sri, cdn, external, script, json, config, update, deserialization, signature, hash
---
# 점검 목적
외부 스크립트 로드 시 무결성 검증(SRI) 누락, 신뢰할 수 없는 외부 리소스 참조, 무결성 보호가 필요한 설정/데이터 노출 여부를 확인합니다.

# 안전한 방어적 확인 절차
1. 외부 도메인에서 불러오는 `<script>` 또는 `<link>` 태그에 `integrity`(SRI) 속성이 누락되었는지 확인합니다.
2. 클라이언트에서 신뢰해서는 안 되는 설정 파일이나 직렬화 데이터 처리 지점을 식별합니다.

# 권장 조치 방향
- 외부 CDN 리소스에 Subresource Integrity(`integrity` + `crossorigin`) 속성 필수 적용
- CI/CD 파이프라인 및 배포 산출물에 디지털 서명과 해시 검증 도입
