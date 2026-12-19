"""VSAI v4.3 Track A — 제품용 HAR 오프라인 관측 가져오기 및 정상 업무 흐름 보고서 (`har_importer.py`).

안전 및 설계 원칙:
- 승인된 합성 HAR(1.2) 및 비식별 정상 업무 기록의 **순수 오프라인 파싱**만 수행한다.
- 외부 URL 자동 접속 및 기록된 HTTP 요청의 자동 재전송을 영구 금지한다(`network_calls_made=0`).
- 모든 민감 헤더(`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key` 등), URL 자격증명·민감 쿼리,
  요청 본문 값(필드명만 유지), 응답 본문 원문(구조 해시·비민감 식별자만 추출 후 폐기)을 강제 비식별화한다.
- 요청·응답의 시간 순서(`startedDateTime` + 원본 인덱스 동점 처리)를 보존하고,
  화면(`pages` / HTML 내비게이션 / `pageref` / `Referer`)과 업무 API 이벤트의 관계를 표현한다.
- 출처(SHA-256, HAR 버전, 생성기)와 데이터 완전성을 명시하며, 확인 불가능한 주체·속성은 `UNKNOWN`으로 기록한다.
- 기존 `HttpxObservationCollector`·`PlaywrightObservationCollector`와 동일한 `NormalizedObservationBundle`
  계약을 반환하여 `audit_observation_bundle_protection` 및 `correlate_observation_with_audit_events`와 100% 호환된다.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from vsai.learning.real_experience_eval_v2 import OFFICIAL_DOMAIN_BUSINESS_RULES
from vsai.web.collectors import (
    _canonicalize_path,
    _extract_security_headers,
    _extract_synthetic_resource_ids,
    _resolve_request_and_next_actor,
    compute_json_structure_hash,
    parse_set_cookie_flags,
)
from vsai.web.report_evidence import har_completeness_grade, verify_har
from vsai.web.report_run import HAR_REPORT, ReportRun, publish_artifacts, record_run, utc_now
from vsai.web.observation_model import (
    AuthSessionState,
    NetworkInitiatorKind,
    NormalizedApplicationState,
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    ObservationCollectorAdapter,
    audit_observation_bundle_protection,
    redact_inline_secrets_and_pii,
    redact_url_secrets,
)


def _parse_iso_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _headers_list_to_dict_and_set_cookies(raw_headers: Any) -> tuple[dict[str, str], list[str]]:
    headers_map: dict[str, str] = {}
    set_cookies: list[str] = []
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            lk = str(k).strip().lower()
            sv = str(v)
            if lk == "set-cookie":
                set_cookies.append(sv)
            headers_map[lk] = sv
        return headers_map, set_cookies
    if isinstance(raw_headers, list):
        for item in raw_headers:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            val = str(item.get("value") or "")
            lk = name.lower()
            if lk == "set-cookie":
                set_cookies.append(val)
            headers_map[lk] = val
    return headers_map, set_cookies


def _extract_post_body_field_names(post_data: Any) -> tuple[str, ...]:
    """요청 본문 값은 버리고 JSON/폼 필드 이름만 비식별 추출한다."""
    if not isinstance(post_data, dict):
        return ()
    names: set[str] = set()
    params = post_data.get("params")
    if isinstance(params, list):
        for p in params:
            if isinstance(p, dict) and p.get("name"):
                names.add(str(p["name"]))
    text = post_data.get("text")
    mime = str(post_data.get("mimeType") or "").lower()
    if isinstance(text, str) and text.strip():
        if "json" in mime or text.strip().startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    names.update(str(k) for k in parsed.keys())
            except Exception:
                pass
        elif "x-www-form-urlencoded" in mime:
            for k, _ in parse_qsl(text, keep_blank_values=True):
                if k:
                    names.add(k)
    return tuple(sorted(names))


def _infer_initiator(entry: dict[str, Any], req_headers: dict[str, str], resp_ctype: str, canonical_path: str) -> NetworkInitiatorKind:
    raw_init = str(entry.get("_initiator_kind") or "").strip().lower()
    if raw_init in ("navigation", "xhr", "fetch", "form_submit", "api_client", "unknown"):
        return raw_init  # type: ignore[return-value]
    rt = str(entry.get("_resourceType") or "").strip().lower()
    if rt == "document":
        return "navigation"
    if rt in ("xhr", "fetch"):
        return rt  # type: ignore[return-value]
    if req_headers.get("x-requested-with", "").lower() == "xmlhttprequest":
        return "xhr"
    if canonical_path.startswith("/api/"):
        return "fetch" if req_headers.get("referer") else "api_client"
    if "text/html" in resp_ctype.lower():
        return "navigation"
    return "unknown"


def _http_status_or_unknown(value: Any) -> int:
    """Keep the importer's zero sentinel for missing or invalid response status."""
    return value if type(value) is int and 100 <= value <= 599 else 0


class HarObservationCollector(ObservationCollectorAdapter):
    """HAR 1.2 오프라인 관측 가져오기 어댑터 (네트워크 발신 0회, NormalizedObservationBundle 호환)."""

    collector_kind = "har_archive"

    def __init__(
        self,
        *,
        har_source: str | Path | dict[str, Any],
        target_app_version: str = "UNKNOWN",
        source_label: str | None = None,
    ) -> None:
        self._har_source = har_source
        self._target_app_version = target_app_version
        self._source_label = source_label
        self.last_import_report: dict[str, Any] | None = None

    def _load_har_payload(self) -> tuple[dict[str, Any], str, str]:
        if isinstance(self._har_source, (str, Path)):
            p = Path(self._har_source)
            raw_bytes = p.read_bytes()
            sha = hashlib.sha256(raw_bytes).hexdigest()
            data = json.loads(raw_bytes.decode("utf-8"))
            return data, sha, self._source_label or str(p)
        if isinstance(self._har_source, dict):
            canonical = json.dumps(self._har_source, ensure_ascii=False, sort_keys=True).encode("utf-8")
            sha = hashlib.sha256(canonical).hexdigest()
            return self._har_source, sha, self._source_label or "in_memory_har_dict"
        raise TypeError(f"Unsupported har_source type: {type(self._har_source).__name__}")

    def import_har_with_metadata(
        self,
        *,
        target_app_id: str,
        assigned_actor_role_id: str | None = None,
        entry_url: str | None = None,
        max_steps: int = 500,
    ) -> dict[str, Any]:
        """HAR 파일을 순수 오프라인으로 가져와 번들·출처·완전성·화면↔API 관계 요약을 함께 반환한다."""
        raw_har, source_sha256, source_path = self._load_har_payload()
        log_obj = raw_har.get("log")
        if not isinstance(log_obj, dict):
            raise ValueError("Invalid HAR archive: top-level 'log' object is missing")

        har_version = str(log_obj.get("version") or "UNKNOWN")
        creator_obj = log_obj.get("creator") if isinstance(log_obj.get("creator"), dict) else {}
        creator_name = str(creator_obj.get("name") or "UNKNOWN")
        creator_version = str(creator_obj.get("version") or "UNKNOWN")

        raw_pages = log_obj.get("pages") if isinstance(log_obj.get("pages"), list) else []
        page_by_id: dict[str, dict[str, Any]] = {}
        for pg in raw_pages:
            if isinstance(pg, dict) and pg.get("id"):
                page_by_id[str(pg["id"])] = {
                    "id": str(pg["id"]),
                    "title": redact_inline_secrets_and_pii(str(pg.get("title") or "")),
                    "startedDateTime": str(pg.get("startedDateTime") or ""),
                    "route_path": str(pg.get("_route_path") or ""),
                    "page_origin": str(pg.get("_page_origin") or "observed_browser_page"),
                }

        raw_entries = log_obj.get("entries")
        if not isinstance(raw_entries, list):
            raise ValueError("Invalid HAR archive: 'log.entries' must be a list")

        # P0-2: 전체 입력·처리 대상·max_steps 제한 미처리 건수를 명확히 분리 집계
        effective_limit = max(0, int(max_steps))
        selected_raw_entries = raw_entries[:effective_limit]
        truncated_by_max_steps_count = max(0, len(raw_entries) - len(selected_raw_entries))

        # 1) 시간 순서 정렬 (startedDateTime 오름차순 + 누락 시 원본 순번 유지)
        indexed_entries: list[tuple[int, datetime | None, Any]] = []
        missing_timestamp_count = 0
        for idx, ent in enumerate(selected_raw_entries):
            dt = _parse_iso_timestamp(ent.get("startedDateTime")) if isinstance(ent, dict) else None
            if dt is None:
                missing_timestamp_count += 1
            indexed_entries.append((idx, dt, ent))

        # 유효 타임스탬프가 있는 항목들 간 역전 여부 확인 후 안정 정렬
        valid_dts = [dt for _, dt, _ in indexed_entries if dt is not None]
        reordered_count = 0
        if len(valid_dts) >= 2 and any(valid_dts[i] > valid_dts[i + 1] for i in range(len(valid_dts) - 1)):
            # 타임스탬프 누락 항목은 직전 유효 시각 또는 최소 시각 기준으로 상대 위치 유지
            fallback_dt = min(valid_dts)
            sort_keys: list[tuple[datetime, int, int, Any]] = []
            last_seen = fallback_dt
            for idx, dt, ent in indexed_entries:
                eff = dt if dt is not None else last_seen
                if dt is not None:
                    last_seen = dt
                sort_keys.append((eff, idx, 0 if dt is not None else 1, ent))
            ordered_pairs = sorted(sort_keys, key=lambda x: (x[0], x[1]))
            reordered_count = sum(1 for new_pos, item in enumerate(ordered_pairs) if item[1] != new_pos)
            ordered_entries = [(item[1], item[0] if isinstance(item[3], dict) and _parse_iso_timestamp(item[3].get("startedDateTime")) else None, item[3]) for item in ordered_pairs]
        else:
            ordered_entries = indexed_entries

        origin_netloc = urlsplit(entry_url).netloc if entry_url else None
        if origin_netloc is None:
            for _, _, ent in ordered_entries:
                if isinstance(ent, dict):
                    u = str((ent.get("request") or {}).get("url") or "")
                    if u:
                        origin_netloc = urlsplit(u).netloc or None
                        if origin_netloc:
                            break

        events: list[NormalizedNetworkEvent] = []
        timeline_records: list[dict[str, Any]] = []
        observed_screen_api_map: dict[str, dict[str, Any]] = {}
        synthetic_screen_api_map: dict[str, dict[str, Any]] = {}
        skipped_malformed: list[dict[str, Any]] = []
        incomplete_entries: list[dict[str, Any]] = []
        missing_status_count = 0
        missing_request_id_count = 0
        missing_response_body_count = 0
        unknown_actor_count = 0
        observed_screen_linked_count = 0
        synthetic_preassigned_only_count = 0
        unknown_screen_count = 0

        # 관측 주체 초기값: 인증 전 쿠키 헤더 존재 여부를 보고 UNKNOWN 또는 anonymous로 시작(추측 금지)
        current_actor = "UNKNOWN"
        seen_auth_signal = False
        collected_cookie_flags: list[Any] = []

        for orig_idx, parsed_dt, ent in ordered_entries:
            if not isinstance(ent, dict):
                skipped_malformed.append({"entry_index": orig_idx, "reason": "entry_not_object"})
                continue
            req_obj = ent.get("request")
            resp_obj = ent.get("response")
            if not isinstance(req_obj, dict) or not isinstance(resp_obj, dict):
                skipped_malformed.append({"entry_index": orig_idx, "reason": "missing_request_or_response_object"})
                continue

            raw_url = str(req_obj.get("url") or "").strip()
            method = str(req_obj.get("method") or "").strip().upper()
            if not raw_url or not method:
                skipped_malformed.append({"entry_index": orig_idx, "reason": "missing_method_or_url"})
                continue

            canonical_path, qnames = _canonicalize_path(raw_url)
            req_headers, _ = _headers_list_to_dict_and_set_cookies(req_obj.get("headers"))
            resp_headers, set_cookie_vals = _headers_list_to_dict_and_set_cookies(resp_obj.get("headers"))

            # 불완전 응답 상태 코드 처리
            status_code = _http_status_or_unknown(resp_obj.get("status"))
            entry_gaps: list[str] = []
            if not status_code:
                missing_status_count += 1
                entry_gaps.append("missing_or_invalid_status_code")

            if parsed_dt is None:
                entry_gaps.append("missing_startedDateTime")

            # 요청/응답 본문 메타데이터 추출 (원문 비밀 미보존)
            body_fields = _extract_post_body_field_names(req_obj.get("postData"))
            content_obj = resp_obj.get("content") if isinstance(resp_obj.get("content"), dict) else {}
            resp_ctype = str(content_obj.get("mimeType") or resp_headers.get("content-type") or "")
            raw_resp_text = content_obj.get("text")
            if raw_resp_text is None:
                missing_response_body_count += 1
                entry_gaps.append("missing_response_body")
            body_size = int(content_obj.get("size") or (len(str(raw_resp_text).encode("utf-8")) if isinstance(raw_resp_text, str) else 0))

            parsed_json: Any = None
            struct_hash: str | None = None
            res_ids: tuple[str, ...] = ()
            if isinstance(raw_resp_text, str) and raw_resp_text.strip() and (
                "json" in resp_ctype.lower() or raw_resp_text.strip().startswith(("{", "["))
            ):
                try:
                    parsed_json = json.loads(raw_resp_text)
                    struct_hash = compute_json_structure_hash(parsed_json)
                    res_ids = _extract_synthetic_resource_ids(parsed_json)
                except Exception:
                    parsed_json = None

            # 주체 추적: 명시적 비민감 관측 주체가 없는 경우 쿠키 유무·인증 응답(/auth/login, /auth/me, /auth/logout, 401)으로만 결정, 확인 불가 시 UNKNOWN
            has_cookie_or_auth = ("cookie" in req_headers) or ("authorization" in req_headers) or bool(req_obj.get("cookies"))
            if not seen_auth_signal and not has_cookie_or_auth and current_actor == "UNKNOWN":
                current_actor = "anonymous"

            if isinstance(ent.get("_observed_actor_role_id"), str) and ent["_observed_actor_role_id"].strip():
                req_actor = ent["_observed_actor_role_id"].strip()
                next_actor = req_actor
                seen_auth_signal = True
            else:
                req_actor, next_actor = _resolve_request_and_next_actor(
                    canonical_path=canonical_path,
                    status_code=status_code,
                    parsed_json=parsed_json,
                    current_actor=current_actor,
                )
                is_auth_ep = canonical_path.lower().endswith(("/auth/login", "/auth/me", "/auth/logout"))
                if is_auth_ep or status_code == 401:
                    seen_auth_signal = True
                elif has_cookie_or_auth and current_actor in ("UNKNOWN", "anonymous"):
                    # 자격증명 헤더/쿠키가 있으나 식별자 확인(/auth/login, /auth/me)이 관측되지 않은 경우 UNKNOWN
                    req_actor = "UNKNOWN"
                    next_actor = "UNKNOWN"
            current_actor = next_actor

            if req_actor == "UNKNOWN":
                unknown_actor_count += 1
                entry_gaps.append("actor_unknown")

            req_id = req_headers.get("x-request-id") or (str(ent.get("_request_id")) if ent.get("_request_id") else None)
            resp_req_id = resp_headers.get("x-request-id") or req_id
            if not req_id and not resp_req_id:
                missing_request_id_count += 1
                entry_gaps.append("missing_request_id")

            sec_present, sec_missing = _extract_security_headers(resp_headers)
            cookie_flags = parse_set_cookie_flags(set_cookie_vals)
            collected_cookie_flags.extend(cookie_flags)

            redirect_url = str(resp_obj.get("redirectURL") or "").strip()
            redirect_chain = (redirect_url,) if redirect_url else ()
            final_url = redirect_url if redirect_url else raw_url
            req_netloc = urlsplit(raw_url).netloc
            same_origin = (origin_netloc is None) or (req_netloc == origin_netloc)

            raw_time = ent.get("time")
            latency_ms = round(float(raw_time), 3) if isinstance(raw_time, (int, float)) and raw_time >= 0 else 0.0
            initiator = _infer_initiator(ent, req_headers, resp_ctype, canonical_path)

            event_id = f"net-har-{len(events) + 1:04d}-{uuid.uuid4().hex[:6]}"
            ev = NormalizedNetworkEvent(
                event_id=event_id,
                collector_kind="har_archive",
                initiator=initiator,
                request=NormalizedHttpRequest(
                    request_id=req_id,
                    method=method,
                    raw_url=raw_url,
                    canonical_path=canonical_path,
                    query_param_names=qnames,
                    redacted_headers=req_headers,
                    content_type=req_headers.get("content-type"),
                    body_field_names=body_fields,
                    actor_role_id=req_actor,
                    assigned_actor_role_id=assigned_actor_role_id,
                ),
                response=NormalizedHttpResponse(
                    first_status_code=status_code,
                    final_status_code=status_code,
                    redirect_chain=redirect_chain,
                    final_url=final_url,
                    content_type=resp_ctype,
                    body_size_bytes=max(0, body_size),
                    structural_schema_hash=struct_hash,
                    observed_resource_ids=res_ids,
                    security_headers=sec_present,
                    missing_security_headers=sec_missing,
                    set_cookie_flags=cookie_flags,
                    response_request_id=resp_req_id,
                ),
                latency_ms=latency_ms,
                same_origin=same_origin,
                tls_protocol="https" if urlsplit(final_url).scheme == "https" else None,
            )
            events.append(ev)

            # P1-1: 실제 관측된 화면 연결 vs 합성 HAR 사전 배정 화면 분리 (근거 부족 시 observed_screen_route="UNKNOWN")
            pageref = str(ent.get("pageref") or "")
            referer_path = ""
            if req_headers.get("referer"):
                referer_path = urlsplit(redact_url_secrets(req_headers["referer"])).path or "/"
            preassigned_screen = str(ent.get("_synthetic_preassigned_screen") or "").strip() or None
            pg_info = page_by_id.get(pageref) if pageref in page_by_id else None
            pg_is_synthetic = bool(pg_info and pg_info.get("page_origin") == "synthetic_preassigned")
            if pg_is_synthetic and pg_info and preassigned_screen is None:
                preassigned_screen = pg_info["route_path"] or f"/{pageref}"

            observed_screen_route = "UNKNOWN"
            observed_screen_title = ""
            screen_link_provenance = "UNKNOWN"

            if initiator == "navigation":
                observed_screen_route = canonical_path
                observed_screen_title = pg_info["title"] if (pg_info and not pg_is_synthetic) else ""
                screen_link_provenance = "observed_navigation"
                observed_screen_linked_count += 1
            elif referer_path:
                observed_screen_route = referer_path
                observed_screen_title = pg_info["title"] if (pg_info and not pg_is_synthetic) else ""
                screen_link_provenance = "observed_referer"
                observed_screen_linked_count += 1
            elif pg_info is not None and not pg_is_synthetic:
                observed_screen_route = pg_info["route_path"] or f"/{pageref}"
                observed_screen_title = pg_info["title"]
                screen_link_provenance = "observed_pageref"
                observed_screen_linked_count += 1
            elif preassigned_screen is not None:
                observed_screen_route = "UNKNOWN"
                screen_link_provenance = "synthetic_preassigned_only"
                synthetic_preassigned_only_count += 1
                unknown_screen_count += 1
                entry_gaps.append("observed_screen_unknown_synthetic_preassigned_only")
            else:
                observed_screen_route = "UNKNOWN"
                screen_link_provenance = "UNKNOWN"
                unknown_screen_count += 1
                entry_gaps.append("observed_screen_unknown")

            ev_summary_row = {
                "seq": len(events),
                "event_id": event_id,
                "started_at_utc": parsed_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if parsed_dt else "UNKNOWN",
                "actor_role_id": req_actor,
                "method": method,
                "canonical_path": canonical_path,
                "status_code": status_code,
                "initiator": initiator,
                "request_id": req_id or "UNKNOWN",
                "body_field_names": list(body_fields),
                "latency_ms": latency_ms,
                "screen_link_provenance": screen_link_provenance,
            }

            srec = observed_screen_api_map.setdefault(
                observed_screen_route,
                {
                    "route_path": observed_screen_route,
                    "page_title": observed_screen_title,
                    "screen_origin": "observed" if observed_screen_route != "UNKNOWN" else "unknown_unlinked",
                    "actors": [],
                    "api_endpoints": [],
                    "events": [],
                },
            )
            if observed_screen_title and not srec["page_title"]:
                srec["page_title"] = observed_screen_title
            if req_actor not in srec["actors"]:
                srec["actors"].append(req_actor)
            if canonical_path.startswith("/api/") and canonical_path not in srec["api_endpoints"]:
                srec["api_endpoints"].append(canonical_path)
            srec["events"].append(ev_summary_row)

            if preassigned_screen is not None:
                syn_rec = synthetic_screen_api_map.setdefault(
                    preassigned_screen,
                    {
                        "route_path": preassigned_screen,
                        "page_title": pg_info["title"] if pg_info else "",
                        "screen_origin": "synthetic_preassigned",
                        "actors": [],
                        "api_endpoints": [],
                        "events": [],
                    },
                )
                if req_actor not in syn_rec["actors"]:
                    syn_rec["actors"].append(req_actor)
                if canonical_path.startswith("/api/") and canonical_path not in syn_rec["api_endpoints"]:
                    syn_rec["api_endpoints"].append(canonical_path)
                syn_rec["events"].append(ev_summary_row)

            timeline_records.append(
                {
                    "seq": len(events),
                    "orig_entry_index": orig_idx,
                    "started_at_utc": parsed_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if parsed_dt else "UNKNOWN",
                    "screen_route": observed_screen_route,
                    "observed_screen_route": observed_screen_route,
                    "synthetic_preassigned_screen_route": preassigned_screen,
                    "screen_link_provenance": screen_link_provenance,
                    "event_id": event_id,
                    "actor_role_id": req_actor,
                    "method": method,
                    "canonical_path": canonical_path,
                    "status_code": status_code,
                    "request_id": req_id or "UNKNOWN",
                    "data_gaps": entry_gaps,
                }
            )
            if entry_gaps:
                incomplete_entries.append({"seq": len(events), "orig_entry_index": orig_idx, "gaps": entry_gaps})

        # NormalizedApplicationState 구성 (실제 관측 화면 연결 기준만 사용, 미연결은 UNKNOWN)
        app_states: list[NormalizedApplicationState] = []
        for sroute, srec in observed_screen_api_map.items():
            primary_actor = srec["actors"][-1] if srec["actors"] else "UNKNOWN"
            auth_state: AuthSessionState
            if primary_actor == "anonymous":
                auth_state = "anonymous"
            elif primary_actor == "UNKNOWN":
                auth_state = "unknown"
            else:
                auth_state = "authenticated"
            app_states.append(
                NormalizedApplicationState(
                    route_path=sroute,
                    page_title=srec["page_title"],
                    actor_role_id=primary_actor,
                    assigned_actor_role_id=assigned_actor_role_id,
                    auth_state=auth_state,
                    auth_state_basis=f"har_offline_import(origin={srec['screen_origin']},actors={','.join(srec['actors'])},events={len(srec['events'])})",
                    visible_api_endpoints=tuple(sorted(srec["api_endpoints"])),
                    cookie_flags=tuple(collected_cookie_flags[:10]),
                )
            )

        notes: list[str] = [
            f"source_type=har_offline_import",
            f"source_sha256={source_sha256}",
            f"har_version={har_version}",
            f"network_calls_made=0",
            f"reordered_entries={reordered_count}",
            f"truncated_by_max_steps={truncated_by_max_steps_count}",
            f"observed_screen_linked={observed_screen_linked_count}",
            f"synthetic_preassigned_only={synthetic_preassigned_only_count}",
            f"unknown_screen={unknown_screen_count}",
        ]
        if missing_timestamp_count > 0:
            notes.append(f"missing_timestamps={missing_timestamp_count}")
        if unknown_actor_count > 0:
            notes.append(f"unknown_actor_events={unknown_actor_count}")
        if skipped_malformed:
            notes.append(f"skipped_malformed_entries={len(skipped_malformed)}")

        bundle = NormalizedObservationBundle(
            bundle_id=f"obs-har-{uuid.uuid4().hex[:10]}",
            target_app_id=target_app_id,
            target_app_version=self._target_app_version,
            collector_kind="har_archive",
            collected_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            network_events=tuple(events),
            application_states=tuple(app_states),
            unmeasured_cost_notes=tuple(notes),
        )
        protection_audit = audit_observation_bundle_protection(bundle)

        report = {
            "provenance": {
                "source_type": "har_offline_import",
                "source_path": source_path,
                "source_sha256": source_sha256,
                "har_version": har_version,
                "creator_name": creator_name,
                "creator_version": creator_version,
                "network_calls_made": 0,
                "replay_executed": False,
            },
            "completeness": {
                "max_steps_applied": effective_limit,
                "total_raw_entries": len(raw_entries),
                "processed_entries_count": len(selected_raw_entries),
                "parsed_events_count": len(events),
                "skipped_malformed_entries_count": len(skipped_malformed),
                "skipped_malformed_entries": skipped_malformed,
                "truncated_by_max_steps_count": truncated_by_max_steps_count,
                "chronological_order_preserved": True,
                "out_of_order_entries_reordered_count": reordered_count,
                "missing_timestamp_count": missing_timestamp_count,
                "missing_status_count": missing_status_count,
                "missing_request_id_count": missing_request_id_count,
                "missing_response_body_count": missing_response_body_count,
                "unknown_actor_events_count": unknown_actor_count,
                "observed_screen_linked_events_count": observed_screen_linked_count,
                "synthetic_preassigned_only_events_count": synthetic_preassigned_only_count,
                "unknown_screen_events_count": unknown_screen_count,
                "incomplete_entries_count": len(incomplete_entries),
            },
            "protection_audit": protection_audit,
            "screen_workflow_relations": list(observed_screen_api_map.values()),
            "observed_screen_workflow_relations": list(observed_screen_api_map.values()),
            "synthetic_preassigned_screen_workflow_relations": list(synthetic_screen_api_map.values()),
            "chronological_timeline": timeline_records,
            "bundle": bundle,
        }
        grade = har_completeness_grade(report["completeness"])
        report["completeness"].update(completeness_grade=grade, is_complete=grade == "complete")
        self.last_import_report = report
        return report

    def collect(
        self,
        *,
        target_app_id: str,
        actor_role_id: str,
        entry_url: str,
        max_steps: int = 500,
    ) -> NormalizedObservationBundle:
        out = self.import_har_with_metadata(
            target_app_id=target_app_id,
            assigned_actor_role_id=actor_role_id,
            entry_url=entry_url,
            max_steps=max_steps,
        )
        return out["bundle"]


def build_synthetic_har_from_stack_run(
    run_dir: str | Path,
    *,
    group_label: str,
    output_har_path: str | Path | None = None,
    inject_synthetic_redaction_probe_headers: bool = True,
) -> dict[str, Any]:
    """기존 검증 완료 Stack A/B/C 실행의 비식별 관측 번들을 표준 HAR 1.2 합성 아카이브로 변환한다."""
    rdir = Path(run_dir)
    raw_bundles = json.loads((rdir / "sanitized_observation_bundles.json").read_text(encoding="utf-8"))
    if group_label not in raw_bundles:
        raise KeyError(f"Group '{group_label}' not found in {rdir / 'sanitized_observation_bundles.json'}")
    group_bundles = raw_bundles[group_label]

    base_dt = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    pages: list[dict[str, Any]] = []
    seen_pages: dict[str, str] = {}
    entries: list[dict[str, Any]] = []
    step_ms = 0

    for bun in group_bundles:
        app_states = bun.get("application_states") or []
        default_route = str(app_states[0].get("route_path")) if app_states else "/"
        for st in app_states:
            rp = str(st.get("route_path") or "/")
            if rp not in seen_pages:
                pid = f"page_{len(seen_pages) + 1}"
                seen_pages[rp] = pid
                pages.append(
                    {
                        "startedDateTime": (base_dt + timedelta(milliseconds=step_ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "id": pid,
                        "title": str(st.get("page_title") or f"Screen {rp}"),
                        "_route_path": rp,
                        "_page_origin": "synthetic_preassigned",
                        "pageTimings": {"onContentLoad": 120, "onLoad": 240},
                    }
                )
        if default_route not in seen_pages:
            pid = f"page_{len(seen_pages) + 1}"
            seen_pages[default_route] = pid
            pages.append(
                {
                    "startedDateTime": base_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "id": pid,
                    "title": f"Screen {default_route}",
                    "_route_path": default_route,
                    "_page_origin": "synthetic_preassigned",
                    "pageTimings": {"onContentLoad": 100, "onLoad": 200},
                }
            )

        for ev in bun.get("network_events") or []:
            step_ms += 150
            req = ev.get("request") or {}
            resp = ev.get("response") or {}
            status = _http_status_or_unknown(resp.get("final_status_code"))
            try:
                phrase = HTTPStatus(status).phrase
            except ValueError:
                phrase = ""
            cpath = str(req.get("canonical_path") or "/")
            ev_initiator = str(ev.get("initiator") or "unknown")
            # P1-1: 실제 관측된 Referer/내비게이션만 observed로 유지하고, 경로 추정 매핑은 synthetic_preassigned로 분리
            if "/approvals" in cpath or "/decision" in cpath:
                chosen_route = "/approvals" if "/approvals" in seen_pages else default_route
            elif "/bookings" in cpath or "/schedules" in cpath:
                chosen_route = "/my-bookings" if "/my-bookings" in seen_pages else default_route
            elif "/rooms" in cpath:
                chosen_route = "/rooms" if "/rooms" in seen_pages else default_route
            elif "/notices" in cpath:
                chosen_route = "/notices" if "/notices" in seen_pages else default_route
            elif "/work-items" in cpath:
                chosen_route = "/dashboard" if "/dashboard" in seen_pages else default_route
            elif "/auth/" in cpath:
                chosen_route = "/login" if "/login" in seen_pages else default_route
            else:
                chosen_route = default_route
            pageref = seen_pages.get(chosen_route, seen_pages[default_route])

            req_headers = [{"name": k, "value": v} for k, v in (req.get("redacted_headers") or [])]
            if req.get("request_id") and not any(h["name"].lower() == "x-request-id" for h in req_headers):
                req_headers.append({"name": "x-request-id", "value": str(req["request_id"])})
            # P1-1: 원본에 실제 비어있지 않은 Referer가 없는데 가짜 Referer 헤더를 주입하지 않음(합성 배정은 _synthetic_preassigned_screen으로만 명시)
            has_real_referer = any(h["name"].lower() == "referer" and str(h.get("value") or "").strip() for h in req_headers)
            if inject_synthetic_redaction_probe_headers and req.get("actor_role_id") not in ("anonymous", "UNKNOWN", None):
                # 합성 비식별 검증용 더미 자격증명 헤더(임포트 시 반드시 [REDACTED] 처리되어야 함)
                req_headers.append({"name": "Cookie", "value": "syn_session=syn-sess-dummy123456789"})
                req_headers.append({"name": "Authorization", "value": "Bearer syn-sess-bearer987654321"})

            resp_headers = [{"name": k, "value": v} for k, v in (resp.get("security_headers") or [])]
            if resp.get("content_type"):
                resp_headers.append({"name": "content-type", "value": str(resp["content_type"])})
            if resp.get("response_request_id"):
                resp_headers.append({"name": "x-request-id", "value": str(resp["response_request_id"])})
            for cf in resp.get("set_cookie_flags") or []:
                attrs = [f"{cf['cookie_name']}=syn-sess-setcookie123456", f"Path={cf.get('path', '/')}"]
                if cf.get("http_only"):
                    attrs.append("HttpOnly")
                if cf.get("secure"):
                    attrs.append("Secure")
                if cf.get("same_site") and cf["same_site"] != "Missing":
                    attrs.append(f"SameSite={cf['same_site']}")
                resp_headers.append({"name": "Set-Cookie", "value": "; ".join(attrs)})

            # 인증 응답에는 비민감 합성 주체 JSON만 재구성해 HAR 주체 추적을 재현
            resp_text: str | None = None
            if cpath.endswith(("/auth/login", "/auth/me")) and status == 200:
                actor = str(req.get("actor_role_id") or "anonymous")
                if actor not in ("anonymous", "UNKNOWN"):
                    resp_text = json.dumps({"authenticated": True, "user": {"role_id": actor}}, ensure_ascii=False)
            elif "json" in str(resp.get("content_type") or "").lower():
                resp_text = json.dumps(
                    {
                        "synthetic_resource_ids": list(resp.get("observed_resource_ids") or []),
                        "status_code": status,
                    },
                    ensure_ascii=False,
                )

            post_data = None
            if req.get("body_field_names"):
                post_data = {
                    "mimeType": "application/json",
                    "text": json.dumps({f: "[SYNTHETIC_FIELD_VALUE]" for f in req["body_field_names"]}),
                }

            entry: dict[str, Any] = {
                "pageref": pageref,
                "startedDateTime": (base_dt + timedelta(milliseconds=step_ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "time": float(ev.get("latency_ms") or 1.0),
                "_initiator_kind": ev_initiator,
                "_observed_actor_role_id": str(req.get("actor_role_id") or "UNKNOWN"),
                **({"_synthetic_preassigned_screen": chosen_route} if (not has_real_referer and ev_initiator != "navigation") else {}),
                "request": {
                    "method": str(req.get("method") or "GET"),
                    "url": str(req.get("raw_url") or f"http://127.0.0.1:8000{cpath}"),
                    "httpVersion": "HTTP/1.1",
                    "headers": req_headers,
                    "queryString": [],
                    "cookies": [],
                    "headersSize": -1,
                    "bodySize": len(post_data["text"]) if post_data else 0,
                    **({"postData": post_data} if post_data else {}),
                },
                "response": {
                    "status": status,
                    "statusText": phrase,
                    "httpVersion": "HTTP/1.1",
                    "headers": resp_headers,
                    "cookies": [],
                    "content": {
                        "size": int(resp.get("body_size_bytes") or 0),
                        "mimeType": str(resp.get("content_type") or "application/json"),
                        **({"text": resp_text} if resp_text is not None else {}),
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": int(resp.get("body_size_bytes") or 0),
                },
                "cache": {},
                "timings": {"send": 0.1, "wait": float(ev.get("latency_ms") or 1.0), "receive": 0.1},
            }
            entries.append(entry)

    har_archive = {
        "log": {
            "version": "1.2",
            "creator": {"name": "vsai-synthetic-har-exporter", "version": "4.3"},
            "pages": pages,
            "entries": entries,
        }
    }
    if output_har_path is not None:
        out_p = Path(output_har_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(har_archive, ensure_ascii=False, indent=2), encoding="utf-8")
    return har_archive


def generate_business_workflow_report(
    import_result: dict[str, Any],
    *,
    applicable_scope: str | None = None,
    output_dir: str | Path | None = None,
    runs_root: str | Path | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """관측 사실 · 공식 업무 규칙 · 해석 결과(남은 불확실성 포함)를 엄격 분리한 사용자 확인용 업무 흐름 보고서 생성."""
    with record_run(HAR_REPORT, run_id=run_id, runs_root=runs_root, output_dir=output_dir) as run:
        return _render_workflow_report(import_result, applicable_scope, run)


def _render_workflow_report(
    import_result: dict[str, Any], applicable_scope: str | None, run: ReportRun,
) -> dict[str, Any]:
    bundle: NormalizedObservationBundle = import_result["bundle"]
    prov = import_result["provenance"]
    comp = import_result["completeness"]
    prot = import_result["protection_audit"]
    screens = import_result["observed_screen_workflow_relations"]
    synthetic_screens = import_result.get("synthetic_preassigned_screen_workflow_relations") or []
    timeline = import_result["chronological_timeline"]

    # 1) 관측 사실 요약 (추측 배제 — P1-2: UNKNOWN은 실제 화면 수에 포함하지 않고 업무 API 화면 연결 수 별도 집계)
    status_counts: dict[str, int] = {}
    actor_counts: dict[str, int] = {}
    api_events = [e for e in bundle.network_events if e.request.canonical_path.startswith("/api/")]
    for e in bundle.network_events:
        sc = str(e.response.final_status_code)
        status_counts[sc] = status_counts.get(sc, 0) + 1
        ac = e.request.actor_role_id
        actor_counts[ac] = actor_counts.get(ac, 0) + 1

    real_observed_screens = [s for s in screens if s.get("route_path") != "UNKNOWN" and s.get("screen_origin") != "unknown_unlinked"]
    unknown_screen_events = sum(len(s.get("events") or []) for s in screens if s.get("route_path") == "UNKNOWN")
    business_api_screen_linked_count = sum(
        1
        for row in timeline
        if str(row.get("canonical_path") or "").startswith("/api/")
        and str(row.get("observed_screen_route") or "UNKNOWN") != "UNKNOWN"
    )

    observed_facts = {
        "bundle_id": bundle.bundle_id,
        "bundle_sha256": bundle.compute_bundle_sha256(),
        "target_app_id": bundle.target_app_id,
        "collector_kind": bundle.collector_kind,
        "total_network_events": len(bundle.network_events),
        "business_api_events_count": len(api_events),
        "screens_observed_count": len(real_observed_screens),
        "unique_observed_screen_paths": [s["route_path"] for s in real_observed_screens],
        "observed_screen_linked_events_count": int(comp.get("observed_screen_linked_events_count", 0)),
        "unknown_screen_events_count": unknown_screen_events,
        "business_api_screen_linked_events_count": business_api_screen_linked_count,
        "business_api_screen_link_ratio": f"{business_api_screen_linked_count}/{len(api_events)}",
        "status_code_distribution": dict(sorted(status_counts.items())),
        "observed_actor_distribution": dict(sorted(actor_counts.items())),
        "screens_to_api_summary": [
            {
                "route_path": s["route_path"],
                "page_title": s["page_title"],
                "screen_origin": s.get("screen_origin", "observed"),
                "actors": s["actors"],
                "api_endpoints": s["api_endpoints"],
                "event_count": len(s["events"]),
            }
            for s in screens
        ],
        "synthetic_preassigned_screens_summary": [
            {
                "route_path": s["route_path"],
                "page_title": s["page_title"],
                "screen_origin": "synthetic_preassigned",
                "actors": s["actors"],
                "api_endpoints": s["api_endpoints"],
                "event_count": len(s["events"]),
            }
            for s in synthetic_screens
        ],
    }

    # 2) 적용 공식 업무 규칙 (지정된 범위의 공식 규칙만 인용, 미지정 시 UNKNOWN)
    rules = list(OFFICIAL_DOMAIN_BUSINESS_RULES.get(applicable_scope, [])) if applicable_scope else []
    business_rules_section = {
        "applicable_scope": applicable_scope or "UNKNOWN",
        "official_rules_provided": len(rules) > 0,
        "rules_count": len(rules),
        "rules": rules,
    }

    # 3) 해석 결과 및 남은 불확실성 (관측 사실과 엄격 분리, 단독 CONFIRMED 금지)
    interpretations: list[dict[str, Any]] = []
    uncertainties: list[str] = []

    if comp.get("truncated_by_max_steps_count", 0) > 0:
        uncertainties.append(
            f"max_steps({comp.get('max_steps_applied')}) 제한으로 미처리된 항목 {comp['truncated_by_max_steps_count']}건이 있어 전체 흐름 완전성을 보장할 수 없음."
        )
    if comp.get("unknown_screen_events_count", 0) > 0:
        uncertainties.append(
            f"실제 화면 연결 근거(navigation/referer/관측 pageref)가 부족해 observed_screen_route=UNKNOWN인 이벤트 {comp['unknown_screen_events_count']}건 존재(합성 사전 배정과 분리 기록)."
        )
    if comp["unknown_actor_events_count"] > 0:
        uncertainties.append(
            f"관측 주체가 확인되지 않은 이벤트 {comp['unknown_actor_events_count']}건(actor=UNKNOWN)이 존재해 주체 기반 권한 해석을 보류함."
        )
    if comp["missing_timestamp_count"] > 0:
        uncertainties.append(
            f"타임스탬프 누락 항목 {comp['missing_timestamp_count']}건이 있어 정확한 시간 간격 기반 해석을 보류함."
        )
    if comp["skipped_malformed_entries_count"] > 0:
        uncertainties.append(
            f"형식 불완전으로 제외된 HAR 항목 {comp['skipped_malformed_entries_count']}건이 존재함."
        )
    if not rules:
        uncertainties.append("적용할 공식 업무 규칙이 지정되지 않아(applicable_scope=UNKNOWN) 정책 위반/정상 허용 확정을 보류함.")

    blocked_401 = [e for e in api_events if e.response.final_status_code == 401]
    blocked_403 = [e for e in api_events if e.response.final_status_code == 403]
    conflict_409 = [e for e in api_events if e.response.final_status_code == 409]
    bad_400 = [e for e in api_events if e.response.final_status_code == 400]
    server_5xx = [e for e in api_events if e.response.final_status_code >= 500]

    if blocked_401:
        interpretations.append(
            {
                "category": "auth_gate_observation",
                "status": "normal_auth_gate_candidate" if rules else "deferred_no_official_rule",
                "observed_count": len(blocked_401),
                "summary": f"비인증/세션 만료 상태의 API 요청 {len(blocked_401)}건이 HTTP 401로 차단됨.",
                "sample_event_ids": [e.event_id for e in blocked_401[:3]],
            }
        )
    if blocked_403:
        interpretations.append(
            {
                "category": "authorization_boundary_observation",
                "status": "policy_block_candidate_requires_resource_attr_review",
                "observed_count": len(blocked_403),
                "summary": f"인증된 주체의 API 요청 {len(blocked_403)}건이 HTTP 403으로 차단됨(공식 규칙 및 자원 소유권/가시성 속성 대조 필요).",
                "sample_event_ids": [e.event_id for e in blocked_403[:3]],
            }
        )
    if conflict_409:
        interpretations.append(
            {
                "category": "state_conflict_guard_observation",
                "status": "normal_conflict_guard_candidate" if rules else "deferred_no_official_rule",
                "observed_count": len(conflict_409),
                "summary": f"중복 예약 또는 기결정 재결정 등 경합 요청 {len(conflict_409)}건이 HTTP 409 Conflict로 차단됨.",
                "sample_event_ids": [e.event_id for e in conflict_409[:3]],
            }
        )
    if bad_400:
        interpretations.append(
            {
                "category": "input_validation_guard_observation",
                "status": "normal_validation_block_candidate" if rules else "deferred_no_official_rule",
                "observed_count": len(bad_400),
                "summary": f"입력 조건(예: 정원 초과) 위반 요청 {len(bad_400)}건이 HTTP 400으로 거부됨.",
                "sample_event_ids": [e.event_id for e in bad_400[:3]],
            }
        )
    if server_5xx:
        interpretations.append(
            {
                "category": "server_error_observation",
                "status": "needs_investigation",
                "observed_count": len(server_5xx),
                "summary": f"HTTP 5xx 서버 오류 {len(server_5xx)}건이 관측되어 원인 조사 필요.",
                "sample_event_ids": [e.event_id for e in server_5xx[:3]],
            }
        )

    interpretation_section = {
        "evidence_separation_notice": "해석 결과는 관측 사실(OBSERVED_FACT)과 분리된 참고 요약이며, 단독으로 취약점 CONFIRMED를 부여하지 않음.",
        "interpretations": interpretations,
        "remaining_uncertainties": uncertainties,
    }

    report_payload = {
        "run_id": run.run_id,
        "generated_at_utc": utc_now(),
        "provenance": prov,
        "completeness": comp,
        "protection_audit": prot,
        "section_1_observed_facts": observed_facts,
        "section_2_official_business_rules": business_rules_section,
        "section_3_interpretation_and_uncertainties": interpretation_section,
        "chronological_timeline_sample": timeline[:25],
    }

    md_lines = [
        f"# VSAI 정상 업무 관측 흐름 보고서 — HAR 오프라인 가져오기 ({report_payload['run_id']})",
        "",
        "## 0. 출처 · 보호 감사 · 데이터 완전성",
        f"- **출처 유형:** `{prov['source_type']}` (`HAR {prov['har_version']}`, 생성기 `{prov['creator_name']} {prov['creator_version']}`)",
        f"- **원본 파일 / SHA-256:** `{prov['source_path']}` (`{prov['source_sha256'][:16]}...`)",
        f"- **오프라인 안전 경계:** 외부 네트워크 요청 `{prov['network_calls_made']}회` · 자동 재전송 `{prov['replay_executed']}` · 비식별 보호 감사 `passed={prot['passed']}` (이슈 `{prot['issues_count']}건`)",
        f"- **데이터 완전성 등급:** `{comp['completeness_grade']}` (`is_complete={comp.get('is_complete')}` | 전체 입력 `{comp['total_raw_entries']}`건 · 처리 `{comp.get('processed_entries_count', comp['parsed_events_count'])}`건 · 정규화 `{comp['parsed_events_count']}`건 · 형식 오류 제외 `{comp['skipped_malformed_entries_count']}`건 · `max_steps` 제한 미처리 `{comp.get('truncated_by_max_steps_count', 0)}`건 · 시간 재정렬 `{comp['out_of_order_entries_reordered_count']}`건 · 주체 `UNKNOWN` `{comp['unknown_actor_events_count']}`건 · 실제 관측 화면 연결 `{comp.get('observed_screen_linked_events_count', 0)}`건 / 합성 사전 배정만 `{comp.get('synthetic_preassigned_only_events_count', 0)}`건 / 화면 `UNKNOWN` `{comp.get('unknown_screen_events_count', 0)}`건)",
        "",
        "## 1. 관측 사실 (Observed Facts — 추측 배제)",
        f"- **대상 앱 / 번들 해시:** `{observed_facts['target_app_id']}` / `{observed_facts['bundle_sha256'][:16]}...` (`collector_kind={observed_facts['collector_kind']}`)",
        f"- **관측 건수:** 전체 네트워크 이벤트 `{observed_facts['total_network_events']}`건 (업무 API `{observed_facts['business_api_events_count']}`건) · 실제 고유 관측 화면 `{observed_facts['screens_observed_count']}`개(`{observed_facts['unique_observed_screen_paths']}`, `UNKNOWN` 미포함) · 실제 화면 연결 이벤트 `{observed_facts['observed_screen_linked_events_count']}`건 · `UNKNOWN` 화면 이벤트 `{observed_facts['unknown_screen_events_count']}`건 · 업무 API 화면 연결 `{observed_facts['business_api_screen_link_ratio']}`",
        f"- **응답 상태 미확인:** {comp['missing_status_count']}건 (상태 코드 0으로 집계)",
        f"- **HTTP 상태 코드 분포:** `{observed_facts['status_code_distribution']}`",
        f"- **관측 주체 분포:** `{observed_facts['observed_actor_distribution']}`",
        "",
        "### 화면 ↔ 업무 API 관계표",
        "| 화면 라우트 | 화면 제목 | 관측 주체 | 연결 API 경로 | 이벤트 수 |",
        "| :--- | :--- | :--- | :--- | ---: |",
    ]
    for s in observed_facts["screens_to_api_summary"]:
        apis_txt = ", ".join(s["api_endpoints"][:6]) + (" ..." if len(s["api_endpoints"]) > 6 else "")
        md_lines.append(
            f"| `{s['route_path']}` | {s['page_title'] or '-'} | `{', '.join(s['actors'])}` | `{apis_txt or '-'}` | {s['event_count']} |"
        )

    md_lines.extend(
        [
            "",
            "### 시간 순서 업무 이벤트 발췌 (최대 15건)",
            "| 순번 | 시각(UTC) | 화면 | 주체 | 메서드 | 경로 | 상태 | Request ID |",
            "| ---: | :--- | :--- | :--- | :---: | :--- | ---: | :--- |",
        ]
    )
    for row in timeline[:15]:
        md_lines.append(
            f"| {row['seq']} | `{row['started_at_utc']}` | `{row['screen_route']}` | `{row['actor_role_id']}` "
            f"| `{row['method']}` | `{row['canonical_path']}` | {row['status_code']} | `{row['request_id']}` |"
        )

    md_lines.extend(
        [
            "",
            f"## 2. 적용 공식 업무 규칙 (`applicable_scope={business_rules_section['applicable_scope']}`)",
        ]
    )
    if rules:
        md_lines.append("| 규칙 ID | 버전 | 출처 | 규칙 요약 |")
        md_lines.append("| :--- | :--- | :--- | :--- |")
        for r in rules:
            md_lines.append(
                f"| `{r['rule_id']}` | `{r['rule_version']}` | `{r['rule_source']}` | {r['rule']} |"
            )
    else:
        md_lines.append("- `UNKNOWN`: 적용할 공식 업무 규칙이 제공되지 않았습니다.")

    md_lines.extend(
        [
            "",
            "## 3. 해석 결과 및 남은 불확실성 (관측 사실과 분리)",
            f"> {interpretation_section['evidence_separation_notice']}",
            "",
        ]
    )
    for it in interpretations:
        md_lines.append(
            f"- **[{it['category']}]** (`{it['status']}`, `{it['observed_count']}건`): {it['summary']} (예시 근거: `{', '.join(it['sample_event_ids'])}`)"
        )
    if uncertainties:
        md_lines.append("")
        md_lines.append("### 남은 불확실성 및 보류 항목")
        for u in uncertainties:
            md_lines.append(f"- {u}")
    else:
        md_lines.append("- 데이터 완전성 및 주체 식별 상의 미확인 항목 없음(단, 개별 403/409의 업무 적합성은 자원 속성 대조 필요).")
    md_lines.append("")

    markdown_text = "\n".join(md_lines)
    if run.directory is None:
        verify_har(report_payload, None, bundle.model_dump(mode="json"))
    else:
        manifest = {
            **run.manifest(report_payload["generated_at_utc"]),
            "source_sha256": prov["source_sha256"],
            "network_calls_made": 0,
            "paid_api_calls": 0,
        }
        documents = {
            "manifest.json": manifest,
            "normalized_bundle.json": bundle.model_dump(mode="json"),
            run.format.result: report_payload,
        }
        files = {name: json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False)
                 for name, doc in documents.items()}
        files[run.format.markdown] = markdown_text
        publish_artifacts(run.directory, files)

    return {
        "output_dir": str(run.directory) if run.directory is not None else None,
        "report": report_payload,
        "markdown": markdown_text,
    }
