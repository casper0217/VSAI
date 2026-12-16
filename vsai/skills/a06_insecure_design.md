---
id: a06_insecure_design
owasp: A06:2025 - Insecure Design
title: 비즈니스 로직 및 안전 설계 검토
access_level: standard
keywords: design, business, logic, workflow, basket, cart, order, payment, coupon, discount, membership, chatbot, rate, limit
---
# 점검 목적
장바구니, 결제, 쿠폰, 멤버십, 챗봇 등 핵심 업무 흐름에서 설계 수준의 보안 통제(서버 측 검증, 요청 빈도 제한 등)가 필요한 포인트를 도출합니다.

# 안전한 방어적 확인 절차
1. 멀티스텝 업무 흐름(장바구니→주문→결제, 멤버십 업그레이드 등)과 관련된 라우트 및 API를 식별합니다.
2. 클라이언트 측 검증에만 의존할 위험이 있는 상태 전이(가격, 수량, 권한 등급)와 자동화 남용(Rate Limit 누락) 검토 포인트를 정리합니다.

# 권장 조치 방향
- 모든 가격·수량·권한 계산 및 상태 전이 검증을 서버 측에서 재수행
- 민감 비즈니스 API에 사용자/IP 기반 Rate Limiting 및 위협 모델링(Threat Modeling) 적용
