"""Authenticated API boundary for the Mini SOC operational workflows."""
import os
import sqlite3
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, UUID, uuid5

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from minisoc.assets import Asset, AssetCreate, AssetUpdate
from minisoc.ai_advisor import AIAdvisoryError, request_local_advisory
from minisoc.ai_requests import AnalystAIQuery
from minisoc.ai_limits import AIRequestLimiter
from minisoc.auth import (
    ApiKeyAuthenticator,
    AuthenticationError,
    AuthorizationError,
    Principal,
    Role,
)
from minisoc.collectors import CollectorIdentity, SyslogAdapter, SyslogPayload
from minisoc.collector_registry import CollectorCreate, CollectorEnrollment, CollectorRecord, CollectorRegistry
from minisoc.detection import Alert, FailedAuthenticationBurstRule
from minisoc.findings import (
    FindingCsvImport, FindingImportBatch, FindingSarifImport, FindingStatus, FindingUpdate,
    parse_finding_csv, parse_finding_sarif,
)
from minisoc.correlation import FailedThenSuccessfulAuthenticationRule
from minisoc.detection_catalog import DetectionCatalogEntry, list_detection_catalog
from minisoc.host_telemetry import HostTelemetryAdapter, HostTelemetryPayload
from minisoc.models import SecurityEvent, SecurityEventSummary
from minisoc.request_limits import DEFAULT_MAX_REQUEST_BODY_BYTES, RequestBodyLimitMiddleware
from minisoc.security_headers import SecurityHeadersMiddleware
from minisoc.rate_limits import RequestRateLimitMiddleware
from minisoc.observability import RequestMetrics, RequestObservabilityMiddleware
from minisoc.ot_logs import (
    OTDeviceLogBatch, OTDeviceLogRecord, OTLogIngestResult,
)
from minisoc.playbooks import Playbook, get_playbook, list_playbooks
from minisoc.ot_visibility import (
    OTFlowBatch, OTFlowRecord, OTIngestResult, OTTopologyEdge, OTProtocol,
    identify_protocol, service_endpoint_ip,
)
from minisoc.sigma import (
    SigmaRuleEngine,
    SigmaRuleImport,
    SigmaRuleParser,
    SigmaRuleRecord,
    SigmaRuleStateUpdate,
    SigmaMatch,
)
from minisoc.store import EventStore, StorageBudgetExceeded
from minisoc.workflows import (
    AlertRecord,
    AlertStatus,
    AlertStatusUpdate,
    AuditIntegrity,
    AuditRecord,
    Incident,
    IncidentCreate,
    IncidentNoteCreate,
    PlaybookApprovalCreate,
    IncidentStatus,
    IncidentUpdate,
)


def _principal(request: Request, token: str | None) -> Principal:
    authenticator: ApiKeyAuthenticator = request.app.state.authenticator
    if authenticator.configured:
        try:
            return authenticator.authenticate(token)
        except AuthenticationError:
            pass
    collector = request.app.state.collectors.authenticate(token)
    if collector is not None:
        return collector
    if not authenticator.configured and not request.app.state.collectors.configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No API credentials are configured; set MINISOC_API_TOKENS or enroll a collector",
        )
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")


def _require(principal: Principal, *roles: Role) -> None:
    try:
        ApiKeyAuthenticator.require(principal, *roles)
    except AuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


def _present_event(principal: Principal, event: SecurityEvent) -> SecurityEvent | SecurityEventSummary:
    """Expose raw event details only to analysts and administrators."""
    if principal.role == Role.VIEWER:
        return SecurityEventSummary.from_event(event)
    return event


def _generate_local_ai_advisory(
    request: Request,
    principal: Principal,
    alert: Alert,
    events: list[SecurityEvent],
    *,
    action: str,
    entity_type: str,
    entity_id: str,
    model_environment_variable: str = "MINISOC_OLLAMA_MODEL",
) -> dict[str, object]:
    """Run a bounded local advisory and audit metadata without persisting model output."""
    if os.getenv("MINISOC_AI_ENABLED", "0").casefold() not in {"1", "true", "yes"}:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Local AI advisory is disabled; set MINISOC_AI_ENABLED=1 to enable it",
        )
    bounded_events = events[:20]
    model = os.getenv(
        model_environment_variable,
        os.getenv("MINISOC_OLLAMA_MODEL", "minisoc-ai"),
    )
    retry_after = request.app.state.ai_limiter.acquire(principal.subject)
    if retry_after is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="AI advisory rate or concurrency limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    try:
        try:
            timeout = int(os.getenv("MINISOC_AI_TIMEOUT_SECONDS", "20"))
            advisory = request_local_advisory(
                alert,
                bounded_events,
                base_url=os.getenv("MINISOC_OLLAMA_URL", "http://127.0.0.1:11434"),
                model=model,
                timeout=timeout,
            )
        except (ValueError, AIAdvisoryError) as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Local AI advisory is unavailable or its configuration is invalid",
            ) from exc
    finally:
        request.app.state.ai_limiter.release(principal.subject)
    request.app.state.store.record_audit(
        principal.subject,
        action,
        entity_type,
        entity_id,
        {"model": model[:100], "evidence_events": str(len(bounded_events))},
    )
    return {
        "model": model,
        "advisory": advisory,
        "evidence_event_count": len(bounded_events),
        "advisory_only": True,
    }


def create_app(
    event_store: EventStore | None = None,
    api_tokens: dict[str, str] | None = None,
) -> FastAPI:
    """Build an API instance; secrets are injected or read from environment."""
    application = FastAPI(title="Mini SOC Center API", version="0.2.0")
    application.state.request_metrics = RequestMetrics()
    try:
        rate_limit_per_minute = int(os.getenv("MINISOC_RATE_LIMIT_PER_MINUTE", "0"))
        burst_default = (
            min(20, rate_limit_per_minute) if rate_limit_per_minute > 0 else 20
        )
        rate_limit_burst = int(
            os.getenv("MINISOC_RATE_LIMIT_BURST", str(burst_default))
        )
    except ValueError as exc:
        raise RuntimeError("Mini SOC rate-limit settings must be integers") from exc
    if rate_limit_per_minute < 0 or rate_limit_burst < 1:
        raise RuntimeError("Mini SOC rate-limit settings are outside valid bounds")
    application.add_middleware(
        RequestBodyLimitMiddleware, max_bytes=DEFAULT_MAX_REQUEST_BODY_BYTES
    )
    application.add_middleware(
        RequestRateLimitMiddleware,
        requests_per_minute=rate_limit_per_minute,
        burst=rate_limit_burst,
    )
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(
        RequestObservabilityMiddleware,
        metrics=application.state.request_metrics,
    )
    database_path = os.getenv("MINISOC_DB_PATH", "data/minisoc.db")
    application.state.store = event_store or EventStore(database_path)
    application.state.authenticator = ApiKeyAuthenticator(api_tokens)
    application.state.collectors = CollectorRegistry(application.state.store.path)
    try:
        ai_requests_per_minute = int(os.getenv("MINISOC_AI_RATE_LIMIT_PER_MINUTE", "5"))
        ai_max_concurrent = int(os.getenv("MINISOC_AI_MAX_CONCURRENT", "2"))
    except ValueError as exc:
        raise RuntimeError("Mini SOC AI rate-limit settings must be integers") from exc
    if ai_requests_per_minute < 1 or ai_max_concurrent < 1:
        raise RuntimeError("Mini SOC AI rate-limit settings must be positive")
    application.state.ai_limiter = AIRequestLimiter(
        requests_per_window=ai_requests_per_minute,
        max_concurrent=ai_max_concurrent,
        max_concurrent_per_principal=1,
    )

    @application.exception_handler(StorageBudgetExceeded)
    async def storage_budget_exceeded(_request: Request, _exc: StorageBudgetExceeded):
        return JSONResponse(
            status_code=507,
            content={
                "detail": "Mini SOC storage capacity limit reached; ingestion is paused."
            },
        )

    @application.exception_handler(sqlite3.OperationalError)
    async def sqlite_operational_error(_request: Request, exc: sqlite3.OperationalError):
        if "full" in str(exc).casefold() or "disk" in str(exc).casefold():
            return JSONResponse(
                status_code=507,
                content={
                    "detail": "Mini SOC storage capacity limit reached; ingestion is paused."
                },
            )
        return JSONResponse(
            status_code=500,
            content={"detail": "Mini SOC database operation failed."},
        )

    @application.get("/health")
    def health() -> dict[str, str | bool]:
        return {
            "status": "ok",
            "service": "mini-soc-center",
            "authentication_configured": (
                application.state.authenticator.configured or application.state.collectors.configured
            ),
        }

    @application.get("/api/v1/me")
    def get_current_principal(
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, str]:
        principal = _principal(request, x_soc_token)
        return {"subject": principal.subject, "role": principal.role.value}

    @application.post("/api/v1/events", status_code=status.HTTP_202_ACCEPTED)
    def ingest_event(
        event: SecurityEvent,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.COLLECTOR)
        if principal.role == Role.COLLECTOR and event.source != principal.subject:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="event source must match the authenticated collector identity",
            )
        event = event.model_copy(update={"received_at": datetime.now(UTC)})
        inserted = request.app.state.store.add(event)
        return {"accepted": True, "inserted": inserted, "event_id": str(event.event_id)}

    @application.get(
        "/api/v1/events",
        response_model=list[SecurityEvent | SecurityEventSummary],
    )
    def get_events(
        request: Request,
        limit: int = Query(default=100, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[SecurityEvent | SecurityEventSummary]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return [
            _present_event(principal, event)
            for event in request.app.state.store.list_events(limit)
        ]

    @application.get("/api/v1/events/{event_id}/evidence", response_model=SecurityEvent)
    def get_event_evidence(
        event_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> SecurityEvent:
        """Return raw evidence to analysts only and audit the access."""
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        events = request.app.state.store.get_events_by_ids([event_id])
        if not events:
            raise HTTPException(status_code=404, detail="event not found")
        request.app.state.store.record_audit(
            principal.subject, "event.evidence.read", "event", str(event_id), {}
        )
        return events[0]

    @application.post("/api/v1/assets", status_code=status.HTTP_201_CREATED)
    def create_asset(
        asset_data: AssetCreate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Asset:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        try:
            asset = Asset(**asset_data.model_dump())
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not request.app.state.store.add_asset(asset):
            raise HTTPException(status_code=409, detail="asset_id already exists")
        request.app.state.store.record_audit(
            principal.subject, "asset.created", "asset", str(asset.asset_id),
            {"name": asset.name, "environment": asset.environment},
        )
        return asset

    @application.get("/api/v1/assets", response_model=list[Asset])
    def get_assets(
        request: Request,
        limit: int = Query(default=500, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[Asset]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return request.app.state.store.list_assets(limit)

    @application.patch("/api/v1/assets/{asset_id}", response_model=Asset)
    def update_asset(
        asset_id: UUID,
        update: AssetUpdate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Asset:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        try:
            asset = request.app.state.store.update_asset(
                asset_id, update, principal.subject
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if asset is None:
            raise HTTPException(
                status_code=409, detail="asset missing or version conflict; reload before updating"
            )
        return asset

    @application.get("/api/v1/assets/{asset_id}", response_model=Asset)
    def get_asset(
        asset_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Asset:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        asset = request.app.state.store.get_asset(asset_id)
        if asset is None:
            raise HTTPException(status_code=404, detail="asset not found")
        return asset

    @application.get(
        "/api/v1/detections/catalog", response_model=list[DetectionCatalogEntry]
    )
    def get_detection_catalog(
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[DetectionCatalogEntry]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return list_detection_catalog()

    @application.post("/api/v1/detections/evaluate", response_model=list[Alert])
    def evaluate_detections(
        request: Request,
        limit: int = Query(default=1000, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[Alert]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        events = request.app.state.store.list_events(limit)
        alerts = (
            FailedAuthenticationBurstRule().evaluate(events)
            + FailedThenSuccessfulAuthenticationRule().evaluate(events)
        )
        for alert in alerts:
            request.app.state.store.save_alert(alert)
        request.app.state.store.record_audit(
            principal.subject, "detection.evaluated", "detection", "authentication-correlation",
            {"events_reviewed": str(len(events)), "alerts_found": str(len(alerts)),
             "rule_ids": "MINISOC-AUTH-001,MINISOC-AUTH-002"},
        )
        return alerts

    @application.post("/api/v1/collectors/syslog", status_code=status.HTTP_202_ACCEPTED)
    def ingest_syslog(
        payload: SyslogPayload,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.COLLECTOR)
        event = SyslogAdapter(CollectorIdentity(source_id=principal.subject)).parse(
            payload.message
        )
        inserted = request.app.state.store.add(event)
        request.app.state.store.record_audit(
            principal.subject, "collector.syslog_ingested", "event", str(event.event_id),
            {"inserted": str(inserted), "host": event.host or ""},
        )
        return {"accepted": True, "inserted": inserted, "event_id": str(event.event_id)}

    @application.post("/api/v1/collectors/host", status_code=status.HTTP_202_ACCEPTED)
    def ingest_host_telemetry(
        payload: HostTelemetryPayload,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.COLLECTOR)
        event = HostTelemetryAdapter(
            CollectorIdentity(source_id=principal.subject)
        ).normalize(payload)
        inserted = request.app.state.store.add(event)
        request.app.state.store.record_audit(
            principal.subject, "collector.host_event_ingested", "event", str(event.event_id),
            {"inserted": str(inserted), "platform": payload.platform, "host": payload.host},
        )
        return {"accepted": True, "inserted": inserted, "event_id": str(event.event_id)}

    @application.post("/api/v1/ot/logs", response_model=OTLogIngestResult,
                      status_code=status.HTTP_202_ACCEPTED)
    def ingest_ot_device_logs(
        batch: OTDeviceLogBatch,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> OTLogIngestResult:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.COLLECTOR)
        records = [
            OTDeviceLogRecord(
                observation=observation,
                sensor_id=principal.subject,
            )
            for observation in batch.observations
        ]
        try:
            outcomes = request.app.state.store.ingest_ot_device_logs_batch(records)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        accepted = sum(inserted for inserted, _ in outcomes)
        duplicates = len(outcomes) - accepted
        alerts_created = sum(alert_created for inserted, alert_created in outcomes if inserted)
        return OTLogIngestResult(
            accepted=accepted, duplicates=duplicates, alerts_created=alerts_created,
        )

    @application.get(
        "/api/v1/ot/logs",
        response_model=list[SecurityEvent | SecurityEventSummary],
    )
    def get_ot_device_logs(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[SecurityEvent | SecurityEventSummary]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return [
            _present_event(principal, event)
            for event in request.app.state.store.list_ot_device_logs(limit)
        ]

    @application.post("/api/v1/ot/flows", response_model=OTIngestResult,
                      status_code=status.HTTP_202_ACCEPTED)
    def ingest_ot_flows(
        batch: OTFlowBatch,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> OTIngestResult:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.COLLECTOR)
        records = [
            OTFlowRecord(
                flow=flow,
                sensor_id=principal.subject,
                protocol=identify_protocol(flow),
            )
            for flow in batch.observations
        ]
        try:
            outcomes = request.app.state.store.ingest_ot_flows_batch(records)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        accepted = duplicates = discovered_assets = alerts_created = 0
        protocols: dict[str, int] = {}
        for record, (inserted, alert_created) in zip(records, outcomes, strict=True):
            flow = record.flow
            protocol = record.protocol
            if inserted:
                accepted += 1
                protocols[protocol.value] = protocols.get(protocol.value, 0) + 1
                alerts_created += int(alert_created)
            else:
                duplicates += 1

            # Asset enrichment is idempotent and deliberately runs on replays too.
            # A previous request may have committed flows/events but failed while
            # enriching passive inventory; the replay must be able to repair it.
            if protocol != OTProtocol.UNKNOWN:
                service_ip = service_endpoint_ip(flow)
                service_is_destination = service_ip == flow.destination_ip
                segment = (
                    flow.destination_segment
                    if service_is_destination else flow.source_segment
                )
                zone = (
                    flow.destination_zone
                    if service_is_destination else flow.source_zone
                )
                _, created = request.app.state.store.upsert_passive_ot_asset(
                    service_ip, protocol, segment, zone, principal.subject,
                )
                discovered_assets += int(created)
        return OTIngestResult(
            accepted=accepted, duplicates=duplicates,
            discovered_assets=discovered_assets, alerts_created=alerts_created,
            protocols=protocols,
        )

    @application.get("/api/v1/ot/flows", response_model=list[OTFlowRecord])
    def get_ot_flows(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[OTFlowRecord]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return request.app.state.store.list_ot_flows(limit)

    @application.get("/api/v1/ot/topology")
    def get_ot_topology(
        request: Request,
        limit: int = Query(default=1000, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[OTTopologyEdge]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return request.app.state.store.ot_topology(limit)

    @application.get("/api/v1/alerts", response_model=list[AlertRecord])
    def get_alerts(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        alert_status: AlertStatus | None = Query(default=None, alias="status"),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[AlertRecord]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return request.app.state.store.list_alerts(limit, alert_status)

    @application.get(
        "/api/v1/alerts/{alert_id}/timeline",
        response_model=list[SecurityEvent | SecurityEventSummary],
    )
    def get_alert_timeline(
        alert_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[SecurityEvent | SecurityEventSummary]:
        """Return original event summaries to viewers and full evidence to analysts."""
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        record = request.app.state.store.get_alert(alert_id)
        if record is None:
            raise HTTPException(status_code=404, detail="alert not found")
        return [
            _present_event(principal, event)
            for event in request.app.state.store.get_events_by_ids(record.alert.event_ids)
        ]

    @application.patch("/api/v1/alerts/{alert_id}", response_model=AlertRecord)
    def update_alert_status(
        alert_id: UUID,
        update: AlertStatusUpdate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> AlertRecord:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        record = request.app.state.store.update_alert_status(
            alert_id, update, principal.subject
        )
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="alert missing or version conflict; reload before updating",
            )
        return record

    @application.post("/api/v1/rules/import", response_model=SigmaRuleRecord)
    def import_sigma_rule(
        payload: SigmaRuleImport,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> SigmaRuleRecord:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        try:
            rule = SigmaRuleParser().parse(payload.document)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return request.app.state.store.upsert_sigma_rule(rule, principal.subject)

    @application.get("/api/v1/rules", response_model=list[SigmaRuleRecord])
    def get_sigma_rules(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[SigmaRuleRecord]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return request.app.state.store.list_sigma_rules(limit)

    @application.patch("/api/v1/rules/{rule_id}", response_model=SigmaRuleRecord)
    def set_sigma_rule_state(
        rule_id: str,
        update: SigmaRuleStateUpdate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> SigmaRuleRecord:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        record = request.app.state.store.set_sigma_rule_enabled(
            rule_id, update, principal.subject
        )
        if record is None:
            raise HTTPException(
                status_code=409, detail="rule missing or version conflict; reload before updating"
            )
        return record

    @application.post("/api/v1/rules/{rule_id}/evaluate", response_model=list[SigmaMatch])
    def evaluate_sigma_rule(
        rule_id: str,
        request: Request,
        limit: int = Query(default=1000, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[SigmaMatch]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        record = request.app.state.store.get_sigma_rule(rule_id)
        if record is None:
            raise HTTPException(status_code=404, detail="rule not found")
        if not record.enabled:
            raise HTTPException(status_code=409, detail="rule is disabled")
        events = request.app.state.store.list_events(limit)
        matches = SigmaRuleEngine().evaluate(record.rule, events)
        event_by_id = {str(event.event_id): event for event in events}
        for match in matches:
            event = event_by_id[match.event_id]
            request.app.state.store.save_alert(Alert(
                alert_id=uuid5(NAMESPACE_URL, f"SIGMA:{rule_id}:{match.event_id}"),
                rule_id=rule_id,
                title=record.rule.title,
                severity=record.rule.level,
                description=f"Sigma rule matched event {match.event_id}.",
                event_ids=[event.event_id],
                asset_id=event.asset_id,
                host=event.host,
            ))
        request.app.state.store.record_audit(
            principal.subject, "sigma_rule.evaluated", "sigma_rule", rule_id,
            {"events_reviewed": str(len(events)), "matches": str(len(matches)),
             "version": str(record.version)},
        )
        return matches

    @application.post(
        "/api/v1/incidents", response_model=Incident, status_code=status.HTTP_201_CREATED
    )
    def create_incident(
        incident: IncidentCreate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Incident:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        try:
            return request.app.state.store.create_incident(incident, principal.subject)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @application.get("/api/v1/incidents", response_model=list[Incident])
    def get_incidents(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        incident_status: IncidentStatus | None = Query(default=None, alias="status"),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[Incident]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return request.app.state.store.list_incidents(limit, incident_status)

    @application.get("/api/v1/incidents/{incident_id}", response_model=Incident)
    def get_incident(
        incident_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Incident:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        incident = request.app.state.store.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return incident

    @application.patch("/api/v1/incidents/{incident_id}", response_model=Incident)
    def update_incident(
        incident_id: UUID,
        update: IncidentUpdate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Incident:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        incident = request.app.state.store.update_incident(
            incident_id, update, principal.subject
        )
        if incident is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="incident missing or version conflict; reload before updating",
            )
        return incident

    @application.post("/api/v1/alerts/{alert_id}/ai-advisory")
    def create_alert_ai_advisory(
        alert_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        """Generate an optional local alert explanation without changing SOC state."""
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        record = request.app.state.store.get_alert(alert_id)
        if record is None:
            raise HTTPException(status_code=404, detail="alert not found")
        events = request.app.state.store.get_events_by_ids(record.alert.event_ids)
        result = _generate_local_ai_advisory(
            request, principal, record.alert, events,
            action="ai.advisory.generated",
            entity_type="alert",
            entity_id=str(alert_id),
        )
        return {"alert_id": str(alert_id), **result}

    @application.post("/api/v1/incidents/{incident_id}/ai-summary")
    def create_incident_ai_summary(
        incident_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        """Summarize only the selected incident's linked event evidence; do not mutate it."""
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        incident = request.app.state.store.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")

        evidence_ids = list(incident.event_ids)
        for linked_alert_id in incident.alert_ids:
            linked_alert = request.app.state.store.get_alert(linked_alert_id)
            if linked_alert is not None:
                evidence_ids.extend(linked_alert.alert.event_ids)
        evidence_ids = list(dict.fromkeys(evidence_ids))[:20]
        events = request.app.state.store.get_events_by_ids(evidence_ids)
        if not events:
            raise HTTPException(
                status_code=422,
                detail="incident has no available linked event evidence to summarize",
            )
        summary_alert = Alert(
            rule_id="MINISOC-INCIDENT-SUMMARY",
            title=incident.title,
            severity=incident.severity,
            description=incident.description or "Summarize the linked incident evidence.",
            event_ids=[event.event_id for event in events],
        )
        result = _generate_local_ai_advisory(
            request, principal, summary_alert, events,
            action="ai.incident_summary.generated",
            entity_type="incident",
            entity_id=str(incident_id),
            model_environment_variable="MINISOC_OLLAMA_INCIDENT_MODEL",
        )
        return {"incident_id": str(incident_id), **result}

    @application.post("/api/v1/ai/analyst-query")
    def create_analyst_ai_query(
        payload: AnalystAIQuery,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        """Answer an analyst's bounded question using only explicitly selected events."""
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        events = request.app.state.store.get_events_by_ids(payload.event_ids)
        if len(events) != len(payload.event_ids):
            raise HTTPException(
                status_code=422,
                detail="one or more selected evidence events do not exist",
            )
        query_alert = Alert(
            rule_id="MINISOC-ANALYST-QUERY",
            title="Analyst evidence question",
            severity=events[0].severity,
            description=payload.question,
            event_ids=[event.event_id for event in events],
        )
        query_id = str(uuid5(
            NAMESPACE_URL,
            "MINISOC-ANALYST-QUERY:" + principal.subject + ":"
            + ":".join(str(event_id) for event_id in payload.event_ids),
        ))
        result = _generate_local_ai_advisory(
            request, principal, query_alert, events,
            action="ai.analyst_query.generated",
            entity_type="ai_query",
            entity_id=query_id,
            model_environment_variable="MINISOC_OLLAMA_QUERY_MODEL",
        )
        return {"query_id": query_id, **result}

    @application.get("/api/v1/incidents/{incident_id}/activity", response_model=list[AuditRecord])
    def get_incident_activity(
        incident_id: UUID,
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[AuditRecord]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        incident = request.app.state.store.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return request.app.state.store.list_audit(
            limit, entity_type="incident", entity_id=str(incident_id)
        )

    @application.post(
        "/api/v1/incidents/{incident_id}/notes",
        response_model=AuditRecord,
        status_code=status.HTTP_201_CREATED,
    )
    def add_incident_note(
        incident_id: UUID,
        note: IncidentNoteCreate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> AuditRecord:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        incident = request.app.state.store.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return request.app.state.store.record_audit(
            principal.subject, "incident.note_added", "incident", str(incident_id),
            {"note": note.body},
        )

    @application.get("/api/v1/incidents/{incident_id}/report")
    def export_incident_report(
        incident_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        incident = request.app.state.store.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        activity = request.app.state.store.list_audit(
            500, entity_type="incident", entity_id=str(incident_id)
        )
        return {
            "incident": incident,
            "activity": activity,
            "exported_at": datetime.now(UTC),
            "evidence_note": "Original event evidence remains in the event store; this report contains references and case activity.",
        }

    @application.get("/api/v1/playbooks", response_model=list[Playbook])
    def get_playbooks(
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[Playbook]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return list_playbooks()

    @application.get("/api/v1/playbooks/{playbook_id}", response_model=Playbook)
    def get_playbook_template(
        playbook_id: str,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Playbook:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        playbook = get_playbook(playbook_id)
        if playbook is None:
            raise HTTPException(status_code=404, detail="playbook not found")
        return playbook

    @application.post(
        "/api/v1/incidents/{incident_id}/playbook-approvals",
        response_model=AuditRecord,
        status_code=status.HTTP_201_CREATED,
    )
    def record_playbook_approval(
        incident_id: UUID,
        approval: PlaybookApprovalCreate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> AuditRecord:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        incident = request.app.state.store.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        playbook = get_playbook(approval.playbook_id)
        if playbook is None:
            raise HTTPException(status_code=404, detail="playbook not found")
        step = next((item for item in playbook.steps if item.step_id == approval.step_id), None)
        if step is None:
            raise HTTPException(status_code=404, detail="playbook step not found")
        if not step.approval_required:
            raise HTTPException(
                status_code=422, detail="this playbook step does not require an approval record"
            )
        return request.app.state.store.record_audit(
            principal.subject, "incident.playbook_approval_recorded", "incident",
            str(incident_id),
            {
                "playbook_id": approval.playbook_id,
                "step_id": approval.step_id,
                "decision": approval.decision.value,
                "rationale": approval.rationale,
                "execution": "not_performed",
            },
        )

    def _persist_finding_import(
        items: list,
        request: Request,
        principal: Principal,
    ) -> dict[str, object]:
        """Persist a validated import as one transaction."""
        try:
            findings = [item.to_finding() for item in items]
            inserted = request.app.state.store.add_findings_batch(
                findings, principal.subject,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        accepted = sum(inserted)
        return {
            "accepted": accepted,
            "duplicates": len(inserted) - accepted,
            "finding_ids": [str(item.finding_id) for item in findings],
        }

    @application.post("/api/v1/findings/import", status_code=status.HTTP_202_ACCEPTED)
    def import_findings(
        batch: FindingImportBatch,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        return _persist_finding_import(batch.findings, request, principal)

    @application.post("/api/v1/findings/import-csv", status_code=status.HTTP_202_ACCEPTED)
    def import_findings_csv(
        payload: FindingCsvImport,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        try:
            batch = FindingImportBatch(findings=parse_finding_csv(payload.csv_text))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return _persist_finding_import(batch.findings, request, principal)

    @application.post("/api/v1/findings/import-sarif", status_code=status.HTTP_202_ACCEPTED)
    def import_findings_sarif(
        payload: FindingSarifImport,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        """Import SARIF findings with an explicit artifact-URI to asset-ID mapping."""
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        try:
            parsed = parse_finding_sarif(payload.sarif_json, payload.asset_mapping)
            batch = FindingImportBatch(findings=parsed)
        except (ValueError, ValidationError) as exc:
            raise HTTPException(status_code=422, detail="SARIF import failed validation") from exc
        return _persist_finding_import(batch.findings, request, principal)

    @application.get("/api/v1/findings")
    def get_findings(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        finding_status: FindingStatus | None = Query(default=None, alias="status"),
        asset_id: UUID | None = None,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[dict[str, object]]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return [
            item.model_dump(mode="json")
            for item in request.app.state.store.list_findings(limit, finding_status, asset_id)
        ]

    @application.patch("/api/v1/findings/{finding_id}")
    def update_finding(
        finding_id: UUID,
        update: FindingUpdate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> dict[str, object]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ANALYST)
        finding = request.app.state.store.update_finding(
            finding_id, update, principal.subject
        )
        if finding is None:
            if request.app.state.store.get_finding(finding_id) is None:
                raise HTTPException(status_code=404, detail="finding not found")
            raise HTTPException(status_code=409, detail="finding version conflict; reload before updating")
        return finding.model_dump(mode="json")

    @application.get("/metrics", response_class=Response)
    def get_metrics(
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> Response:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ADMIN)
        snapshot = request.app.state.store.metrics_snapshot()
        audit_integrity = request.app.state.store.verify_audit_chain()
        lines = [
            *request.app.state.request_metrics.prometheus_lines(),
            "# HELP minisoc_events_total Persisted event records.",
            "# TYPE minisoc_events_total gauge",
            f"minisoc_events_total {snapshot['events']}",
            "# HELP minisoc_assets_total Registered asset records.",
            "# TYPE minisoc_assets_total gauge",
            f"minisoc_assets_total {snapshot['assets']}",
            "# HELP minisoc_ot_flows_total Persisted passive OT network flow records.",
            "# TYPE minisoc_ot_flows_total gauge",
            f"minisoc_ot_flows_total {snapshot['ot_flows']}",
            "# HELP minisoc_ot_device_logs_total Persisted PLC, SCADA and engineering workstation log events.",
            "# TYPE minisoc_ot_device_logs_total gauge",
            f"minisoc_ot_device_logs_total {snapshot['ot_device_logs']}",
            "# HELP minisoc_audit_entries_total Audit log records.",
            "# TYPE minisoc_audit_entries_total gauge",
            f"minisoc_audit_entries_total {snapshot['audit_entries']}",
            "# HELP minisoc_audit_chain_valid Whether the audit hash chain verifies.",
            "# TYPE minisoc_audit_chain_valid gauge",
            f"minisoc_audit_chain_valid {1 if audit_integrity.valid else 0}",
        ]
        for protocol, count in sorted(snapshot["ot_protocols"].items()):
            lines.append(f'minisoc_ot_flows{{protocol="{protocol}"}} {count}')
        for status_name, count in sorted(snapshot["alerts"].items()):
            lines.append(f'minisoc_alerts{{status="{status_name}"}} {count}')
        for status_name, count in sorted(snapshot["incidents"].items()):
            lines.append(f'minisoc_incidents{{status="{status_name}"}} {count}')
        for state, count in sorted(snapshot["sigma_rules"].items()):
            lines.append(f'minisoc_sigma_rules{{state="{state}"}} {count}')
        return Response(
            content="\n".join(lines) + "\n",
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @application.get("/api/v1/audit/integrity", response_model=AuditIntegrity)
    def get_audit_integrity(
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> AuditIntegrity:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ADMIN)
        return request.app.state.store.verify_audit_chain()

    @application.get("/api/v1/audit", response_model=list[AuditRecord])
    def get_audit(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        entity_type: str | None = Query(default=None, max_length=64),
        entity_id: str | None = Query(default=None, max_length=128),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[AuditRecord]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ADMIN)
        return request.app.state.store.list_audit(limit, entity_type, entity_id)

    @application.post(
        "/api/v1/collectors", response_model=CollectorEnrollment,
        status_code=status.HTTP_201_CREATED,
    )
    def enroll_collector(
        payload: CollectorCreate,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> CollectorEnrollment:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ADMIN)
        enrollment = request.app.state.collectors.enroll(payload)
        request.app.state.store.record_audit(
            principal.subject, "collector.enrolled", "collector",
            str(enrollment.collector.collector_id),
            {"name": enrollment.collector.name, "site": enrollment.collector.site or ""},
        )
        return enrollment

    @application.get("/api/v1/collectors/health")
    def collector_health(
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[dict[str, object]]:
        """Expose collector health metadata without credential material."""
        principal = _principal(request, x_soc_token)
        _require(principal, Role.VIEWER, Role.ANALYST)
        return [
            {
                "collector_id": str(item.collector_id),
                "subject": item.subject,
                "name": item.name,
                "site": item.site,
                "status": item.status,
                "created_at": item.created_at,
                "last_seen_at": item.last_seen_at,
                "has_heartbeat": item.last_seen_at is not None,
            }
            for item in request.app.state.collectors.list_collectors(1000)
        ]

    @application.get("/api/v1/collectors")
    def list_collectors(
        request: Request,
        limit: int = Query(default=200, ge=1, le=1000),
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> list[CollectorRecord]:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ADMIN)
        return request.app.state.collectors.list_collectors(limit)

    @application.post(
        "/api/v1/collectors/{collector_id}/rotate", response_model=CollectorEnrollment,
    )
    def rotate_collector(
        collector_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> CollectorEnrollment:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ADMIN)
        enrollment = request.app.state.collectors.rotate(collector_id)
        if enrollment is None:
            raise HTTPException(status_code=404, detail="active collector not found")
        request.app.state.store.record_audit(
            principal.subject, "collector.credential_rotated", "collector",
            str(collector_id), {},
        )
        return enrollment

    @application.delete("/api/v1/collectors/{collector_id}")
    def revoke_collector(
        collector_id: UUID,
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ) -> CollectorRecord:
        principal = _principal(request, x_soc_token)
        _require(principal, Role.ADMIN)
        record = request.app.state.collectors.revoke(collector_id)
        if record is None:
            raise HTTPException(status_code=404, detail="collector not found")
        request.app.state.store.record_audit(
            principal.subject, "collector.revoked", "collector", str(collector_id),
            {"status": record.status},
        )
        return record

    @application.post("/api/v1/collectors/heartbeat")
    def collector_heartbeat(
        request: Request,
        x_soc_token: str | None = Header(default=None, alias="X-SOC-Token"),
    ):
        principal = _principal(request, x_soc_token)
        _require(principal, Role.COLLECTOR)
        # Successful authentication already updates the collector's last_seen_at.
        return {"status": "ok", "collector": principal.subject, "received_at": datetime.now(UTC)}

    return application


app = create_app()
