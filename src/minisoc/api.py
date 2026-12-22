"""Minimal API boundary; production authentication is a release gate, not implied here."""
from fastapi import FastAPI, HTTPException, Query

from minisoc.detection import Alert, FailedAuthenticationBurstRule
from minisoc.models import SecurityEvent
from minisoc.store import EventStore

app = FastAPI(title="Mini SOC Center API", version="0.1.0")
store = EventStore()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "mini-soc-center"}


@app.post("/api/v1/events", status_code=202)
def ingest_event(event: SecurityEvent) -> dict[str, object]:
    inserted = store.add(event)
    return {"accepted": True, "inserted": inserted, "event_id": str(event.event_id)}


@app.get("/api/v1/events", response_model=list[SecurityEvent])
def get_events(limit: int = Query(default=100, ge=1, le=1000)) -> list[SecurityEvent]:
    try:
        return store.list_events(limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/detections/evaluate", response_model=list[Alert])
def evaluate_detections(
    limit: int = Query(default=1000, ge=1, le=1000),
) -> list[Alert]:
    """Run deterministic starter rules against stored events; this endpoint is not auth-hardened."""
    events = store.list_events(limit)
    return FailedAuthenticationBurstRule().evaluate(events)
