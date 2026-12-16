---
id: a04_cryptographic_failures
owasp: A04:2025 - Cryptographic Failures
title: 암호화 전송 및 민감정보 노출 검토
access_level: standard
keywords: crypto, cryptographic, http, https, tls, ssl, hsts, plaintext, password, secret, token, key, encrypted, backup, bak
---
# 점검 목적
평문(HTTP) 전송, 민감정보(비밀번호, 키, 백업 파일 등) 노출, 전송 계층 보안(HSTS/TLS) 미흡 여부를 확인합니다.

# 안전한 방어적 확인 절차
1. 대상 URL이 HTTPS 대신 평문 HTTP로 제공되는지, `Strict-Transport-Security`(HSTS) 헤더가 누락되었는지 확인합니다.
2. 응답 본문이나 공개 디렉터리(`/ftp` 등)에 백업 파일(`.bak`, `.md.bak`)이나 암호화되지 않은 민감 설정이 노출되는지 확인합니다.

# 권장 조치 방향
- 전 구간 HTTPS 강제 및 HSTS 적용
- 민감 설정·백업 파일을 웹 루트 외부로 격리하고 안전한 암호화 알고리즘(AES-GCM, Argon2 등) 사용
