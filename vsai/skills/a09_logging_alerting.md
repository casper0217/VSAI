---
id: a09_logging_alerting
owasp: A09:2025 - Security Logging and Alerting Failures
title: 보안 로깅 및 모니터링 체계 검토
access_level: standard
keywords: logging, log, audit, monitoring, alert, admin, configuration, failed, login, security
---
# 점검 목적
블랙박스/그레이박스 점검의 한계를 명시하고, 인증 실패·권한 거부·관리자 설정 변경 등 핵심 보안 이벤트에 대한 로깅 및 알림 체크리스트를 제공합니다.

# 안전한 방어적 확인 절차
1. 인증/인가 경계 및 관리자 기능(`/rest/admin/...` 등)이 존재하는 엔드포인트를 식별합니다.
2. 외부에서는 내부 로그 저장 여부를 직접 확인할 수 없으므로, 운영팀과 함께 확인해야 할 핵심 로깅·SIEM 알림 항목을 리포트에 포함합니다.

# 권장 조치 방향
- 로그인 실패, 접근 거부(401/403), 권한 변경, 관리자 설정 조회/수정 이벤트를 중앙 로그(SIEM)에 기록
- 비정상 패턴 탐지 시 실시간 알림 및 로그 위변조 방지(Append-only) 적용
