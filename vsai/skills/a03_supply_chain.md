---
id: a03_supply_chain
owasp: A03:2025 - Software Supply Chain Failures
title: 소프트웨어 공급망 및 프론트엔드 라이브러리 버전 검토
access_level: standard
keywords: supply, chain, library, script, vendor, angular, jquery, bootstrap, version, cve, package, dependency
---
# 점검 목적
외부 라이브러리(JS 번들, CDN 스크립트, 서버 컴포넌트)의 버전 노출 여부와 지원 종료(EOL) 또는 알려진 취약 버전 사용 가능성을 점검합니다.

# 안전한 방어적 확인 절차
1. HTML `<script src="...">` 및 응답 헤더(`Server`, `X-Powered-By`)에서 라이브러리/프레임워크 명칭과 버전 정보를 식별합니다.
2. 불필요한 소스맵(`.js.map`)이나 내부 패키지 메타데이터(`package.json`) 노출 여부를 확인합니다.

# 권장 조치 방향
- SBOM(Software Bill of Materials) 기반 정기 의존성 취약점 점검(SCA) 파이프라인 적용
- 운영 빌드에서 소스맵 및 불필요한 버전 배너 제거
