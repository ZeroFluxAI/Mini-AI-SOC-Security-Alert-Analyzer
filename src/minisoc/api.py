"""Minimal API boundary; production authentication is a release gate, not implied here."""
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query, Request, status

from minisoc.assets import Asset
from minisoc.detection import Alert, FailedAuthenticationBurstRule
from minisoc.models import SecurityEvent
from minisoc.store import EventStore


def create_app(event_store: EventStore | None = None) -> FastAPI:
    """Build an API instance with an explicit store for predictable lifecycle and tests."""
    application = FastAPI(title="Mini SOC Center API", version="0.1.0")
    application.state.store = event_store or EventStore()

    @application.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "mini-soc-center"}

    @application.post("/api/v1/events", status_code=status.HTTP_202_ACCEPTED)
    def ingest_event(event: SecurityEvent, request: Request) -> dict[str, object]:
        inserted = request.app.state.store.add(event)
        return {"accepted": True, "inserted": inserted, "event_id": str(event.event_id)}

    @application.get("/api/v1/events", response_model=list[SecurityEvent])
    def get_events(
        request: Request, limit: int = Query(default=100, ge=1, le=1000)
    ) -> list[SecurityEvent]:
        return request.app.state.store.list_events(limit)

    @application.post("/api/v1/assets", status_code=status.HTTP_201_CREATED)
    def create_asset(asset: Asset, request: Request) -> Asset:
        if not request.app.state.store.add_asset(asset):
            raise HTTPException(status_code=409, detail="asset_id already exists")
        return asset

    @application.get("/api/v1/assets", response_model=list[Asset])
    def get_assets(
        request: Request, limit: int = Query(default=500, ge=1, le=1000)
    ) -> list[Asset]:
        return request.app.state.store.list_assets(limit)

    @application.get("/api/v1/assets/{asset_id}", response_model=Asset)
    def get_asset(asset_id: UUID, request: Request) -> Asset:
        asset = request.app.state.store.get_asset(asset_id)
        if asset is None:
            raise HTTPException(status_code=404, detail="asset not found")
        return asset

    @application.post("/api/v1/detections/evaluate", response_model=list[Alert])
    def evaluate_detections(
        request: Request, limit: int = Query(default=1000, ge=1, le=1000)
    ) -> list[Alert]:
        """Run deterministic starter rules against stored events; this endpoint is not auth-hardened."""
        events = request.app.state.store.list_events(limit)
        return FailedAuthenticationBurstRule().evaluate(events)

    return application


app = create_app()
