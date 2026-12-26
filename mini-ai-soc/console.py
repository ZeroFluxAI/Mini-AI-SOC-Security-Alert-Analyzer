"""API-backed analyst console for a local Mini SOC Center deployment."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlparse

import pandas as pd
import requests
import streamlit as st


MAX_RESPONSE_BYTES = 8 * 1024 * 1024
REQUEST_TIMEOUT = (3, 12)


def filter_ot_flows_by_window(
    records: list[dict], window: str, *, now: datetime | None = None
) -> list[dict]:
    """Filter the API's bounded OT flow page by observation time."""
    durations = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
    }
    if window == "all":
        return list(records)
    if window not in durations:
        raise ValueError("window must be one of: 1h, 24h, 7d, all")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    cutoff = current.astimezone(timezone.utc) - durations[window]
    filtered = []
    for item in records:
        flow = item.get("flow", {}) if isinstance(item, dict) else {}
        observed = flow.get("observed_at") if isinstance(flow, dict) else None
        try:
            parsed = observed if isinstance(observed, datetime) else datetime.fromisoformat(
                str(observed).replace("Z", "+00:00")
            )
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                continue
            if parsed.astimezone(timezone.utc) >= cutoff:
                filtered.append(item)
        except (TypeError, ValueError, OverflowError):
            continue
    return filtered


def collector_health_rows(records: list[dict], *, stale_after_seconds: int = 300,
                          now: datetime | None = None) -> list[dict]:
    """Classify collector heartbeat freshness for display; never creates an alert."""
    if not 1 <= stale_after_seconds <= 86_400:
        raise ValueError("stale_after_seconds must be between 1 and 86400")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    rows = []
    for item in records:
        seen = item.get("last_seen_at")
        age_seconds = None
        if item.get("status") != "active":
            state = "inactive"
        elif not seen:
            state = "never"
        else:
            try:
                parsed = seen if isinstance(seen, datetime) else datetime.fromisoformat(
                    str(seen).replace("Z", "+00:00")
                )
                if parsed.tzinfo is None or parsed.utcoffset() is None:
                    raise ValueError("heartbeat timestamp must include a timezone")
                age_seconds = max(0, int((current - parsed.astimezone(timezone.utc)).total_seconds()))
                state = "stale" if age_seconds > stale_after_seconds else "healthy"
            except (TypeError, ValueError, OverflowError):
                state = "unknown_timestamp"
        rows.append({
            "collector": item.get("name", item.get("subject", "unnamed")),
            "site": item.get("site"),
            "status": item.get("status"),
            "last_seen_at": seen,
            "heartbeat_state": state,
            "seconds_since_heartbeat": age_seconds,
        })
    return rows


def validate_api_url(value: str) -> str:
    parsed = urlparse(value.strip())
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Use a plain HTTP(S) API base URL without credentials or query parameters.")
    host = parsed.hostname.casefold()
    try:
        is_loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loopback = host == "localhost"
    if parsed.scheme != "https" and not is_loopback:
        raise ValueError("Non-local API endpoints must use HTTPS.")
    return value.strip().rstrip("/")


def api_request(base_url: str, token: str, method: str, path: str, payload=None):
    url = validate_api_url(base_url) + path
    headers = {"X-SOC-Token": token, "Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    try:
        # The console commonly talks to a loopback HTTP API. Ignore ambient proxy
        # variables so API keys and local telemetry cannot be sent to a proxy.
        with requests.Session() as session:
            session.trust_env = False
            with session.request(
                method,
                url,
                headers=headers,
                json=payload,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
            ) as response:
                content_length = response.headers.get("Content-Length")
                if content_length and int(content_length) > MAX_RESPONSE_BYTES:
                    raise ValueError("API response exceeds the 8 MiB console limit.")
                chunks = []
                total = 0
                for chunk in response.iter_content(chunk_size=65_536):
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        raise ValueError("API response exceeds the 8 MiB console limit.")
                    chunks.append(chunk)
                body = b"".join(chunks)
                data = json.loads(body) if body else None
                if not 200 <= response.status_code < 300:
                    detail = data.get("detail", response.reason) if isinstance(data, dict) else response.reason
                    raise RuntimeError(f"API returned HTTP {response.status_code}: {detail}")
                return data
    except requests.RequestException as exc:
        raise RuntimeError(f"API connection failed: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError("API returned invalid JSON.") from exc


def flatten_alert(record: dict) -> dict:
    alert = record.get("alert", {})
    return {
        "alert_id": alert.get("alert_id"),
        "rule_id": alert.get("rule_id"),
        "title": alert.get("title"),
        "severity": alert.get("severity"),
        "host": alert.get("host"),
        "status": record.get("status"),
        "version": record.get("version"),
        "updated_by": record.get("updated_by"),
    }


def flatten_incident(item: dict) -> dict:
    return {
        "incident_id": item.get("incident_id"),
        "title": item.get("title"),
        "severity": item.get("severity"),
        "status": item.get("status"),
        "assigned_to": item.get("assigned_to"),
        "version": item.get("version"),
        "updated_at": item.get("updated_at"),
    }


def show_api_error(exc: Exception) -> None:
    st.error(str(exc))


def main() -> None:
    st.set_page_config(page_title="Mini SOC Center", page_icon="🛡️", layout="wide")
    st.title("Mini SOC Center")
    st.caption("API-backed analyst console · manual refresh · defensive monitoring only")

    with st.sidebar:
        st.subheader("API connection")
        base_url = st.text_input("API base URL", "http://127.0.0.1:8765")
        token = st.text_input("API key", type="password")
        if st.button("Connect", type="primary", use_container_width=True):
            st.session_state["minisoc_connected"] = True
        if st.button("Disconnect", use_container_width=True):
            st.session_state["minisoc_connected"] = False

    if not st.session_state.get("minisoc_connected", False):
        st.info("Start the Mini SOC API, enter an API key and select Connect.")
        st.markdown(
            "The API key stays in this Streamlit session. It is not written to a file "
            "or placed in the request URL."
        )
        return
    if not token:
        st.warning("Enter an API key to continue.")
        return

    try:
        safe_url = validate_api_url(base_url)
        with requests.Session() as session:
            session.trust_env = False
            with session.get(
                safe_url + "/health", timeout=REQUEST_TIMEOUT, allow_redirects=False,
                stream=True,
            ) as health:
                health.raise_for_status()
                content_length = health.headers.get("Content-Length")
                if content_length and int(content_length) > MAX_RESPONSE_BYTES:
                    raise ValueError("API health response exceeds the 8 MiB console limit.")
                health_chunks = []
                health_total = 0
                for chunk in health.iter_content(chunk_size=4096):
                    health_total += len(chunk)
                    if health_total > MAX_RESPONSE_BYTES:
                        raise ValueError("API health response exceeds the 8 MiB console limit.")
                    health_chunks.append(chunk)
                health_data = json.loads(b"".join(health_chunks))
        if not health_data.get("authentication_configured"):
            st.error("The API has no configured keys. Set MINISOC_API_TOKENS and restart it.")
            return
        # Verify the supplied key before loading any operational data.
        identity = api_request(safe_url, token, "GET", "/api/v1/me")
        can_write = identity.get("role") in {"analyst", "admin"}
        events = api_request(safe_url, token, "GET", "/api/v1/events?limit=100")
    except Exception as exc:
        show_api_error(exc)
        return

    if st.sidebar.button("Refresh data", use_container_width=True):
        st.rerun()

    try:
        assets = api_request(safe_url, token, "GET", "/api/v1/assets?limit=500")
        alerts = api_request(safe_url, token, "GET", "/api/v1/alerts?limit=500")
        incidents = api_request(safe_url, token, "GET", "/api/v1/incidents?limit=500")
        findings = api_request(safe_url, token, "GET", "/api/v1/findings?limit=500")
        rules = api_request(safe_url, token, "GET", "/api/v1/rules?limit=500")
        detection_catalog = api_request(safe_url, token, "GET", "/api/v1/detections/catalog")
        playbooks = api_request(safe_url, token, "GET", "/api/v1/playbooks")
        ot_flows = api_request(safe_url, token, "GET", "/api/v1/ot/flows?limit=500")
        ot_topology = api_request(safe_url, token, "GET", "/api/v1/ot/topology?limit=1000")
        ot_logs = api_request(safe_url, token, "GET", "/api/v1/ot/logs?limit=500")
        collector_health = api_request(safe_url, token, "GET", "/api/v1/collectors/health")
    except Exception as exc:
        show_api_error(exc)
        return

    open_alerts = [item for item in alerts if item.get("status") in {"new", "acknowledged"}]
    open_incidents = [
        item for item in incidents if item.get("status") not in {"resolved", "closed"}
    ]
    st.caption(
        f"Signed in as {identity.get('subject')} ({identity.get('role')}) · "
        f"Connected to {safe_url} · {len(events)} recent events · "
        f"{len(assets)} assets · {len(rules)} rules"
    )

    if not can_write:
        st.info("Viewer role: data is read-only. Analyst or admin role is required for changes.")

    overview, event_tab, asset_tab, alert_tab, incident_tab, finding_tab, rule_tab, ai_tab, ot_tab = st.tabs(
        ["Overview", "Events", "Assets", "Alerts", "Incidents", "Findings", "Detection rules", "AI analyst", "OT visibility"]
    )

    with overview:
        c1, c2, c3, c4, c5, c6, c7 = st.columns(7)
        c1.metric("Recent events", len(events))
        c2.metric("Inventory assets", len(assets))
        c3.metric("Open alerts", len(open_alerts))
        c4.metric("Active incidents", len(open_incidents))
        c5.metric("Open findings", sum(item["status"] not in {"remediated", "false_positive"} for item in findings))
        c6.metric("OT flow records", len(ot_flows))
        c7.metric("Active collectors", sum(item["status"] == "active" for item in collector_health))
        st.info(
            "This console reads persisted API records. It does not imply real-time telemetry; "
            "use Refresh data to retrieve the latest records."
        )
        if alerts:
            st.subheader("Latest alerts")
            st.dataframe(pd.DataFrame([flatten_alert(item) for item in alerts[:20]]), hide_index=True)
        if incidents:
            st.subheader("Active incidents")
            st.dataframe(
                pd.DataFrame([flatten_incident(item) for item in open_incidents[:20]]),
                hide_index=True,
            )

    with event_tab:
        st.subheader("Recent event evidence")
        if events:
            st.dataframe(pd.DataFrame(events), hide_index=True)
        else:
            st.info("No events have been ingested.")

    with asset_tab:
        st.subheader("Asset inventory")
        if assets:
            st.dataframe(pd.DataFrame(assets), hide_index=True)
        else:
            st.info("No assets have been registered.")
        with st.form("create_asset_form"):
            st.markdown("**Register an asset**")
            new_asset_name = st.text_input("Asset name")
            new_asset_type = st.text_input("Asset type", value="server")
            new_environment = st.selectbox("Environment", ["it", "ot", "hybrid", "other"])
            new_criticality = st.selectbox(
                "Business criticality", ["low", "medium", "high", "critical"]
            )
            new_hostname = st.text_input("Hostname")
            new_ips = st.text_input("IP addresses, comma-separated")
            new_site = st.text_input("Site")
            new_zone = st.text_input("OT zone")
            new_segment = st.text_input("Network segment / VLAN")
            new_vendor = st.text_input("Manufacturer")
            new_model = st.text_input("Device model")
            new_protocols = st.text_input("Protocols, comma-separated")
            create_asset = st.form_submit_button("Register asset", disabled=not can_write)
        if create_asset:
            try:
                payload = {
                    "name": new_asset_name,
                    "asset_type": new_asset_type,
                    "environment": new_environment,
                    "criticality": new_criticality,
                    "ip_addresses": [item.strip() for item in new_ips.split(",") if item.strip()],
                    "protocols": [
                        item.strip() for item in new_protocols.split(",") if item.strip()
                    ],
                }
                optional_fields = {
                    "hostname": new_hostname,
                    "site": new_site,
                    "zone": new_zone,
                    "network_segment": new_segment,
                    "manufacturer": new_vendor,
                    "model": new_model,
                }
                payload.update({
                    key: value.strip()
                    for key, value in optional_fields.items()
                    if value.strip()
                })
                created = api_request(
                    safe_url, token, "POST", "/api/v1/assets", payload
                )
                st.success(f"Registered asset {created['asset_id']}.")
            except Exception as exc:
                show_api_error(exc)

        with st.form("update_asset_form"):
            asset_id = st.text_input("Asset ID to update")
            asset_version = st.number_input("Expected asset version", min_value=1, value=1)
            asset_criticality = st.selectbox(
                "Asset criticality", ["low", "medium", "high", "critical"]
            )
            asset_site = st.text_input("Site (leave blank to keep unchanged)")
            asset_owner = st.text_input("Owner (leave blank to keep unchanged)")
            asset_zone = st.text_input("OT zone (leave blank to keep unchanged)")
            network_segment = st.text_input("Network segment / VLAN (leave blank to keep unchanged)")
            manufacturer = st.text_input("Manufacturer (leave blank to keep unchanged)")
            model_name = st.text_input("Device model (leave blank to keep unchanged)")
            protocols = st.text_input("Observed protocols, comma-separated (leave blank to keep unchanged)")
            update_asset = st.form_submit_button("Update asset", disabled=not can_write)
        if update_asset:
            try:
                payload = {
                    "criticality": asset_criticality,
                    "expected_version": int(asset_version),
                }
                if asset_site.strip():
                    payload["site"] = asset_site.strip()
                if asset_owner.strip():
                    payload["owner"] = asset_owner.strip()
                if asset_zone.strip():
                    payload["zone"] = asset_zone.strip()
                if network_segment.strip():
                    payload["network_segment"] = network_segment.strip()
                if manufacturer.strip():
                    payload["manufacturer"] = manufacturer.strip()
                if model_name.strip():
                    payload["model"] = model_name.strip()
                if protocols.strip():
                    payload["protocols"] = [
                        item.strip() for item in protocols.split(",") if item.strip()
                    ]
                updated = api_request(
                    safe_url, token, "PATCH",
                    f"/api/v1/assets/{quote(asset_id.strip(), safe='')}", payload,
                )
                st.success(
                    f"Asset updated (version {updated['version']})."
                )
            except Exception as exc:
                show_api_error(exc)

    with alert_tab:
        st.subheader("Persistent alerts")
        if alerts:
            st.dataframe(pd.DataFrame([flatten_alert(item) for item in alerts]), hide_index=True)
            alert_choices = {
                f'{item["alert"]["rule_id"]} · {item["alert"]["title"]} · {item["alert"]["alert_id"]}':
                item["alert"]["alert_id"]
                for item in alerts
            }
            selected_alert_label = st.selectbox(
                "Inspect related evidence timeline",
                list(alert_choices),
                key="alert_timeline_selection",
            )
            if selected_alert_label:
                try:
                    timeline = api_request(
                        safe_url, token, "GET",
                        f'/api/v1/alerts/{quote(alert_choices[selected_alert_label], safe="")}/timeline',
                    )
                    st.markdown("**Original evidence events linked to this alert**")
                    if timeline:
                        st.dataframe(pd.DataFrame([
                            {
                                "observed_at": item["observed_at"],
                                "source": item.get("source", "[redacted]"),
                                "source_type": item["source_type"],
                                "event_type": item["event_type"],
                                "severity": item["severity"],
                                "host": item.get("host"),
                                "message": item.get("message", "[redacted — analyst role required for raw evidence]"),
                                "event_id": item["event_id"],
                            }
                            for item in timeline
                        ]), hide_index=True)
                    else:
                        st.warning("The alert references evidence that is no longer present in the event store.")
                except Exception as exc:
                    show_api_error(exc)
                if can_write and st.button(
                    "Generate local AI advisory",
                    key="generate_alert_ai_advisory",
                    help="Sends bounded alert evidence to the configured loopback Ollama service.",
                ):
                    try:
                        result = api_request(
                            safe_url, token, "POST",
                            f'/api/v1/alerts/{quote(alert_choices[selected_alert_label], safe="")}/ai-advisory',
                        )
                        st.caption(
                            f"Optional local model: {result['model']} · "
                            f"{result['evidence_event_count']} evidence events · advisory only"
                        )
                        st.markdown(result["advisory"])
                    except Exception as exc:
                        show_api_error(exc)
        else:
            st.info("No alerts have been generated.")
        with st.form("alert_status_form"):
            alert_id = st.text_input("Alert ID")
            alert_version = st.number_input("Expected alert version", min_value=1, value=1)
            alert_status = st.selectbox(
                "New alert status", ["acknowledged", "suppressed", "closed"]
            )
            update_alert = st.form_submit_button("Update alert", disabled=not can_write)
        if update_alert:
            try:
                result = api_request(
                    safe_url, token, "PATCH", f"/api/v1/alerts/{quote(alert_id.strip(), safe='')}",
                    {"status": alert_status, "expected_version": int(alert_version)},
                )
                st.success(f"Alert updated to {result['status']} (version {result['version']}).")
            except Exception as exc:
                show_api_error(exc)

    with incident_tab:
        st.subheader("Incident management")
        if incidents:
            st.dataframe(pd.DataFrame([flatten_incident(item) for item in incidents]), hide_index=True)
        else:
            st.info("No incidents have been created.")
        if incidents:
            incident_choices = {
                f'{item["title"]} · {item["incident_id"]}': item["incident_id"]
                for item in incidents
            }
            selected_incident_label = st.selectbox(
                "Inspect incident case activity",
                list(incident_choices),
                key="incident_activity_selection",
            )
            selected_incident_id = incident_choices[selected_incident_label]
            if can_write and st.button(
                "Generate local AI incident summary",
                key="generate_incident_ai_summary",
                help="Sends only this incident's linked normalized evidence to the configured loopback Ollama service.",
            ):
                try:
                    summary = api_request(
                        safe_url, token, "POST",
                        f'/api/v1/incidents/{quote(selected_incident_id, safe="")}/ai-summary',
                    )
                    st.caption(
                        f"Optional local model: {summary['model']} · "
                        f"{summary['evidence_event_count']} evidence events · advisory only"
                    )
                    st.json(json.loads(summary["advisory"]))
                except Exception as exc:
                    show_api_error(exc)
            try:
                activity = api_request(
                    safe_url, token, "GET",
                    f'/api/v1/incidents/{quote(selected_incident_id, safe="")}/activity',
                )
                st.markdown("**Append-only case activity and analyst notes**")
                if activity:
                    st.dataframe(pd.DataFrame([{
                        "occurred_at": item["occurred_at"],
                        "actor": item["actor"],
                        "action": item["action"],
                        "details": item["details"],
                    } for item in activity]), hide_index=True)
                else:
                    st.info("No case activity has been recorded.")
            except Exception as exc:
                show_api_error(exc)
            with st.form("incident_note_form"):
                note_body = st.text_area("Add an analyst case note", max_chars=4000)
                add_note = st.form_submit_button("Append case note", disabled=not can_write)
            if add_note:
                try:
                    api_request(
                        safe_url, token, "POST",
                        f'/api/v1/incidents/{quote(selected_incident_id, safe="")}/notes',
                        {"body": note_body},
                    )
                    st.success("Case note appended to the audit timeline.")
                    st.rerun()
                except Exception as exc:
                    show_api_error(exc)
            try:
                report = api_request(
                    safe_url, token, "GET",
                    f'/api/v1/incidents/{quote(selected_incident_id, safe="")}/report',
                )
                st.download_button(
                    "Download incident case report (JSON)",
                    data=json.dumps(report, indent=2),
                    file_name=f"incident-{selected_incident_id}.json",
                    mime="application/json",
                )
            except Exception as exc:
                show_api_error(exc)
            if playbooks:
                st.markdown("**Manual response playbooks**")
                st.caption(
                    "Templates are guidance only. Approval records do not execute actions; "
                    "any intervention remains outside Mini SOC and follows site policy."
                )
                playbook_choices = {
                    f'{item["title"]} · {item["playbook_id"]}': item
                    for item in playbooks
                }
                selected_playbook_label = st.selectbox(
                    "Playbook template", list(playbook_choices),
                    key="incident_playbook_selection",
                )
                selected_playbook = playbook_choices[selected_playbook_label]
                st.write(selected_playbook["summary"])
                approval_steps = [
                    item for item in selected_playbook["steps"]
                    if item["approval_required"]
                ]
                if approval_steps:
                    with st.form("playbook_approval_form"):
                        approval_step_labels = {
                            f'{item["title"]} · {item["step_id"]}': item
                            for item in approval_steps
                        }
                        selected_step_label = st.selectbox(
                            "Step requiring human approval",
                            list(approval_step_labels),
                        )
                        decision = st.selectbox("Decision", ["approved", "rejected"])
                        rationale = st.text_area("Approval rationale", max_chars=1000)
                        record_approval = st.form_submit_button(
                            "Record approval decision", disabled=not can_write
                        )
                    if record_approval:
                        try:
                            step = approval_step_labels[selected_step_label]
                            result = api_request(
                                safe_url, token, "POST",
                                f'/api/v1/incidents/{quote(selected_incident_id, safe="")}/playbook-approvals',
                                {
                                    "playbook_id": selected_playbook["playbook_id"],
                                    "step_id": step["step_id"],
                                    "decision": decision,
                                    "rationale": rationale,
                                },
                            )
                            st.success(
                                f"Approval decision recorded ({result['details']['decision']}); "
                                "no action was executed."
                            )
                        except Exception as exc:
                            show_api_error(exc)
        with st.form("create_incident_form"):
            title = st.text_input("Incident title")
            description = st.text_area("Description")
            severity = st.selectbox("Severity", ["low", "medium", "high", "critical"])
            linked_alert_ids = st.text_input("Linked alert IDs (comma-separated)")
            linked_event_ids = st.text_input("Linked event IDs (comma-separated)")
            create_incident = st.form_submit_button("Create incident", disabled=not can_write)
        if create_incident:
            try:
                created = api_request(
                    safe_url, token, "POST", "/api/v1/incidents",
                    {
                        "title": title,
                        "description": description,
                        "severity": severity,
                        "alert_ids": [item.strip() for item in linked_alert_ids.split(",") if item.strip()],
                        "event_ids": [item.strip() for item in linked_event_ids.split(",") if item.strip()],
                    },
                )
                st.success(f"Created incident {created['incident_id']}.")
            except Exception as exc:
                show_api_error(exc)
        with st.form("update_incident_form"):
            incident_id = st.text_input("Incident ID to update")
            incident_version = st.number_input(
                "Expected incident version", min_value=1, value=1
            )
            incident_status = st.selectbox(
                "Incident status",
                ["investigating", "contained", "resolved", "closed"],
            )
            assignee = st.text_input("Assigned analyst (leave blank to keep unchanged)")
            update_incident = st.form_submit_button("Update incident", disabled=not can_write)
        if update_incident:
            try:
                payload = {
                    "status": incident_status,
                    "expected_version": int(incident_version),
                }
                if assignee.strip():
                    payload["assigned_to"] = assignee.strip()
                updated = api_request(
                    safe_url, token, "PATCH", f"/api/v1/incidents/{quote(incident_id.strip(), safe='')}", payload
                )
                st.success(
                    f"Incident updated to {updated['status']} (version {updated['version']})."
                )
            except Exception as exc:
                show_api_error(exc)

    with finding_tab:
        st.subheader("Vulnerability and configuration findings")
        st.caption(
            "Imported assessment/baseline records only. Mini SOC does not actively scan assets "
            "or change endpoint configuration."
        )
        if findings:
            st.dataframe(pd.DataFrame([{
                "finding_id": item["finding_id"],
                "asset_id": item["asset_id"],
                "category": item["category"],
                "title": item["title"],
                "severity": item["severity"],
                "status": item["status"],
                "source": item.get("source", "[redacted]"),
                "external_id": item.get("external_id"),
                "assigned_to": item.get("assigned_to"),
                "version": item["version"],
            } for item in findings]), hide_index=True)
        else:
            st.info("No vulnerability or configuration findings have been imported.")

        if assets:
            asset_choices = {
                f'{item["name"]} · {item["asset_id"]}': item["asset_id"]
                for item in assets
            }
            with st.form("create_finding_form"):
                st.markdown("**Import an asset-linked finding**")
                selected_asset_label = st.selectbox("Affected asset", list(asset_choices))
                category = st.selectbox("Finding category", ["vulnerability", "configuration"])
                source = st.text_input("Source", value="operator-import")
                external_id = st.text_input("External finding ID (optional)")
                finding_title = st.text_input("Finding title")
                finding_severity = st.selectbox(
                    "Finding severity", ["info", "low", "medium", "high", "critical"],
                    index=3,
                )
                finding_description = st.text_area("Description", max_chars=4000)
                finding_remediation = st.text_area("Remediation guidance", max_chars=4000)
                create_finding = st.form_submit_button(
                    "Import finding", disabled=not can_write
                )
            if create_finding:
                try:
                    item = {
                        "asset_id": asset_choices[selected_asset_label],
                        "category": category,
                        "source": source,
                        "title": finding_title,
                        "severity": finding_severity,
                        "description": finding_description,
                        "remediation": finding_remediation,
                    }
                    if external_id.strip():
                        item["external_id"] = external_id.strip()
                    result = api_request(
                        safe_url, token, "POST", "/api/v1/findings/import",
                        {"findings": [item]},
                    )
                    st.success(
                        f"Finding import accepted: {result['accepted']} new, "
                        f"{result['duplicates']} duplicate."
                    )
                except Exception as exc:
                    show_api_error(exc)

        if findings:
            finding_choices = {
                f'{item["title"]} · {item["finding_id"]}': item
                for item in findings
            }
            with st.form("update_finding_form"):
                selected_finding_label = st.selectbox(
                    "Finding to update", list(finding_choices)
                )
                selected_finding = finding_choices[selected_finding_label]
                new_finding_status = st.selectbox(
                    "Remediation status",
                    [
                        "open", "triaged", "accepted",
                        "remediation_in_progress", "remediated", "false_positive",
                    ],
                    index=[
                        "open", "triaged", "accepted",
                        "remediation_in_progress", "remediated", "false_positive",
                    ].index(selected_finding["status"]),
                )
                finding_assignee = st.text_input(
                    "Assigned owner (leave blank to keep unchanged)"
                )
                remediation_text = st.text_area(
                    "Updated remediation guidance (leave blank to keep unchanged)",
                    max_chars=4000,
                )
                update_finding_action = st.form_submit_button(
                    "Update finding", disabled=not can_write
                )
            if update_finding_action:
                try:
                    payload = {
                        "status": new_finding_status,
                        "expected_version": selected_finding["version"],
                    }
                    if finding_assignee.strip():
                        payload["assigned_to"] = finding_assignee.strip()
                    if remediation_text.strip():
                        payload["remediation"] = remediation_text.strip()
                    updated = api_request(
                        safe_url, token, "PATCH",
                        f'/api/v1/findings/{quote(selected_finding["finding_id"], safe="")}',
                        payload,
                    )
                    st.success(
                        f"Finding updated to {updated['status']} "
                        f"(version {updated['version']})."
                    )
                except Exception as exc:
                    show_api_error(exc)
        else:
            st.info("Import a finding to enable remediation tracking.")

    with ai_tab:
        st.subheader("Evidence-scoped local AI analyst")
        st.caption(
            "Select up to 20 events and ask a bounded question. The request is analyst-triggered, "
            "uses the configured loopback Ollama service, and cannot change SOC records."
        )
        if not can_write:
            st.info("Analyst or admin role is required to submit a local AI query.")
        else:
            event_choices = {
                f'{item.get("observed_at", "unknown time")} · {item.get("event_type", "event")} · {item.get("event_id")}':
                item.get("event_id")
                for item in events
                if item.get("event_id")
            }
            with st.form("local_ai_query_form"):
                selected_evidence_labels = st.multiselect(
                    "Evidence events",
                    options=list(event_choices),
                    max_selections=20,
                )
                analyst_question = st.text_area(
                    "Question about the selected evidence",
                    max_chars=500,
                    placeholder="What sequence is supported by these events, and what evidence is missing?",
                )
                submit_ai_query = st.form_submit_button(
                    "Ask local AI analyst",
                    disabled=not bool(event_choices),
                )
            if submit_ai_query:
                if not selected_evidence_labels:
                    st.error("Select at least one evidence event.")
                elif not analyst_question.strip():
                    st.error("Enter a question about the selected evidence.")
                else:
                    try:
                        query_result = api_request(
                            safe_url, token, "POST", "/api/v1/ai/analyst-query",
                            {
                                "question": analyst_question,
                                "event_ids": [
                                    event_choices[label] for label in selected_evidence_labels
                                ],
                            },
                        )
                        st.caption(
                            f"Optional local model: {query_result['model']} · "
                            f"{query_result['evidence_event_count']} evidence events · advisory only"
                        )
                        st.json(json.loads(query_result["advisory"]))
                    except Exception as exc:
                        show_api_error(exc)

    with ot_tab:
        st.subheader("Passive industrial network visibility")
        st.caption(
            "Sensor-reported connection metadata only. This view does not scan devices, "
            "inspect control payloads or issue commands to industrial equipment."
        )
        ot_assets = [item for item in assets if item.get("environment") == "ot"]
        time_window = st.selectbox(
            "OT flow observation window",
            ["1h", "24h", "7d", "all"],
            index=1,
            format_func=lambda value: {
                "1h": "Last hour", "24h": "Last 24 hours",
                "7d": "Last 7 days", "all": "All returned records",
            }[value],
            key="ot_flow_time_window",
        )
        window_flows = filter_ot_flows_by_window(ot_flows, time_window)
        st.caption(
            f"Time filter applies to the latest {len(ot_flows)} flow records returned by the API; "
            "it is not a full-database historical query."
        )
        protocol_counts = {}
        for item in window_flows:
            protocol = item.get("protocol", "unknown")
            protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
        left, middle, right = st.columns(3)
        left.metric("Observed OT flows in window", len(window_flows))
        middle.metric("Passively discovered OT assets", len(ot_assets))
        right.metric("Zone conduits", len(ot_topology))
        st.metric("PLC / SCADA / engineering logs", len(ot_logs))
        st.markdown("**Collector and sensor health**")
        stale_after_seconds = st.selectbox(
            "Heartbeat stale threshold (display only)",
            [60, 300, 900, 3600],
            index=1,
            format_func=lambda value: f"{value // 60} min" if value % 60 == 0 else f"{value} sec",
            key="ot_heartbeat_stale_threshold",
            help="A dashboard classification only; it does not change collector state or create an incident.",
        )
        health_rows = collector_health_rows(
            collector_health, stale_after_seconds=stale_after_seconds
        )
        if health_rows:
            st.dataframe(pd.DataFrame(health_rows), hide_index=True)
            stale_active = sum(
                row["status"] == "active"
                and row["heartbeat_state"] in {"stale", "never", "unknown_timestamp"}
                for row in health_rows
            )
            if stale_active:
                st.warning(
                    f"{stale_active} active collector(s) have stale, missing or invalid heartbeat "
                    "timestamps. Verify sensor placement and upstream collection independently."
                )
        else:
            st.info("No collectors are enrolled. Enroll sensors from the administrator workflow.")

        if protocol_counts:
            st.markdown("**Observed protocol distribution**")
            protocol_frame = pd.DataFrame([
                {"protocol": protocol, "observations": count}
                for protocol, count in sorted(protocol_counts.items())
            ]).set_index("protocol")
            st.bar_chart(protocol_frame)
            protocol_filter = st.selectbox(
                "Filter OT flows by protocol",
                ["all"] + sorted(protocol_counts),
                key="ot_protocol_filter",
            )
            zone_values = sorted({
                zone
                for item in window_flows
                for zone in (item["flow"].get("source_zone"), item["flow"].get("destination_zone"))
                if zone
            })
            zone_filter = st.selectbox(
                "Filter OT flows by zone",
                ["all"] + zone_values,
                key="ot_zone_filter",
            )
        else:
            protocol_filter = "all"
            zone_filter = "all"
        if ot_topology:
            st.markdown("**Observed zone-to-zone communication**")
            st.dataframe(pd.DataFrame(ot_topology), hide_index=True)
        else:
            st.info(
                "No zone-to-zone edges yet. Sensor metadata must include both source_zone "
                "and destination_zone before a conduit can be mapped."
            )
        if ot_logs:
            st.markdown("**PLC, SCADA and engineering-workstation events**")
            st.dataframe(pd.DataFrame([
                {
                    "observed_at": item["observed_at"],
                    "device_role": item.get("raw", {}).get("device_role", "[redacted]"),
                    "event_code": item.get("raw", {}).get("event_code", item.get("event_type", "")),
                    "severity": item["severity"],
                    "host": item.get("host", "[redacted]"),
                    "message": item.get("message", "[redacted — analyst role required for raw evidence]"),
                }
                for item in ot_logs
            ]), hide_index=True)
        else:
            st.info("No PLC, SCADA or engineering-workstation log events have been ingested.")

        if window_flows:
            st.markdown("**Recent passive OT flow evidence**")
            visible_flows = [
                item for item in window_flows
                if (protocol_filter == "all" or item["protocol"] == protocol_filter)
                and (
                    zone_filter == "all"
                    or zone_filter in {
                        item["flow"].get("source_zone"),
                        item["flow"].get("destination_zone"),
                    }
                )
            ]
            st.caption(f"Showing {len(visible_flows)} of {len(window_flows)} records in this time window.")
            st.dataframe(pd.DataFrame([
                {
                    "observed_at": item["flow"]["observed_at"],
                    "sensor": item["sensor_id"],
                    "protocol": item["protocol"],
                    "source": f'{item["flow"]["source_ip"]}:{item["flow"]["source_port"]}',
                    "destination": (
                        f'{item["flow"]["destination_ip"]}:{item["flow"]["destination_port"]}'
                    ),
                    "source_zone": item["flow"].get("source_zone"),
                    "destination_zone": item["flow"].get("destination_zone"),
                    "packets": item["flow"]["packet_count"],
                    "bytes": item["flow"]["byte_count"],
                }
                for item in visible_flows
            ]), hide_index=True)
        else:
            st.info("No passive OT flow metadata was returned in the selected time window.")
        if ot_assets:
            st.markdown("**OT inventory enriched from passive observations**")
            st.dataframe(pd.DataFrame(ot_assets), hide_index=True)
        st.warning(
            "Automatically discovered endpoints are marked classification-unverified and "
            "criticality-unassessed. Confirm identity, ownership, zone and business criticality "
            "with approved engineering records before relying on them."
        )

    with rule_tab:
        st.subheader("Built-in detection catalog")
        if detection_catalog:
            st.dataframe(pd.DataFrame([{
                "rule_id": item["rule_id"],
                "title": item["title"],
                "version": item["version"],
                "severity": item["severity"],
                "prerequisites": "; ".join(item["prerequisites"]),
                "evidence": "; ".join(item["evidence_requirements"]),
                "false positives": "; ".join(item["false_positive_guidance"]),
                "ATT&CK": ", ".join(item.get("attack_techniques", [])) or "Not mapped",
            } for item in detection_catalog]), hide_index=True)
        st.subheader("Sigma-style rule registry")
        if rules:
            st.dataframe(
                pd.DataFrame([{
                    "rule_id": item["rule"]["rule_id"],
                    "title": item["rule"]["title"],
                    "enabled": item["enabled"],
                    "version": item["version"],
                    "updated_by": item["updated_by"],
                } for item in rules]),
                hide_index=True,
            )
        else:
            st.info("No Sigma-style rules have been imported.")
        with st.form("import_rule_form"):
            rule_document = st.text_area(
                "Rule YAML",
                value=(
                    "title: Failed SSH authentication\n"
                    "id: minisoc-local-ssh-failure\n"
                    "logsource:\n  category: syslog\n"
                    "detection:\n  selection:\n"
                    "    event_type: authentication.failed\n"
                    "  condition: selection\n"
                    "level: high\n"
                ),
                height=220,
            )
            import_rule = st.form_submit_button("Import or update rule", disabled=not can_write)
        if import_rule:
            try:
                imported = api_request(
                    safe_url, token, "POST", "/api/v1/rules/import",
                    {"document": rule_document},
                )
                st.success(
                    f"Imported {imported['rule']['rule_id']} at version {imported['version']}."
                )
            except Exception as exc:
                show_api_error(exc)
        with st.form("evaluate_rule_form"):
            evaluate_rule_id = st.text_input("Rule ID to evaluate")
            evaluate_rule = st.form_submit_button(
                "Evaluate rule against stored events", disabled=not can_write
            )
        if evaluate_rule:
            try:
                matches = api_request(
                    safe_url, token, "POST",
                    f"/api/v1/rules/{quote(evaluate_rule_id.strip(), safe='')}/evaluate",
                )
                st.success(f"Rule produced {len(matches)} evidence-linked matches.")
            except Exception as exc:
                show_api_error(exc)
        with st.form("rule_state_form"):
            rule_id = st.text_input("Rule ID to enable or disable")
            rule_version = st.number_input("Expected rule version", min_value=1, value=1)
            enabled = st.selectbox("Rule state", ["enabled", "disabled"])
            update_rule = st.form_submit_button("Update rule state", disabled=not can_write)
        if update_rule:
            try:
                result = api_request(
                    safe_url, token, "PATCH", f"/api/v1/rules/{quote(rule_id.strip(), safe='')}",
                    {"enabled": enabled == "enabled", "expected_version": int(rule_version)},
                )
                st.success(f"Rule state updated (version {result['version']}).")
            except Exception as exc:
                show_api_error(exc)


if __name__ == "__main__":
    main()
