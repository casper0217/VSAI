---
id: a10_exceptional_conditions
owasp: A10:2025 - Mishandling of Exceptional Conditions
title: 예외 처리 및 오류 응답 안전성 검토
access_level: standard
keywords: exception, error, stack, trace, 500, 404, debug, fail, crash, redirect, unhandled
---
# 점검 목적
예외 상황(4xx/5xx 오류, 잘못된 경로, 리다이렉트 등)에서 내부 스택 트레이스·프레임워크 경로 정보가 노출되거나 안전하지 않은 기본 상태(Fail-open)로 동작하는지 확인합니다.

# 안전한 방어적 확인 절차
1. 비정상 상태 코드(500 등)나 리다이렉트(302) 응답에서 내부 파일 경로, DB 오류 메시지, 스택 트레이스 노출 여부를 확인합니다.
2. 존재하지 않는 경로에 대해 일관된 오류 처리(또는 안전한 Fallback)가 이루어지는지 점검합니다.

# 권장 조치 방향
- 사용자에게는 일반화된 오류 메시지만 반환하고 상세 예외 정보는 서버 내부 로그에만 기록
- 모든 보안/인가 예외는 반드시 차단(Fail-closed)으로 처리되도록 설계
