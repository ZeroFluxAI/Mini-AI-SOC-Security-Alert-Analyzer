"""Read-only manual incident playbook templates; Mini SOC never executes their actions."""
from pydantic import BaseModel, ConfigDict, Field


class PlaybookStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    step_id: str = Field(min_length=3, max_length=80)
    title: str = Field(min_length=3, max_length=160)
    guidance: str = Field(min_length=5, max_length=1000)
    approval_required: bool = False
    manual_only: bool = True


class Playbook(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    playbook_id: str = Field(min_length=3, max_length=80)
    title: str = Field(min_length=3, max_length=160)
    summary: str = Field(min_length=5, max_length=500)
    steps: tuple[PlaybookStep, ...]


_CATALOG = (
    Playbook(
        playbook_id="account-compromise-triage",
        title="Account compromise triage",
        summary="Review suspicious authentication activity and preserve evidence before any identity change.",
        steps=(
            PlaybookStep(
                step_id="validate-identity", title="Validate the account owner",
                guidance="Confirm the account and expected activity with the approved identity owner.",
            ),
            PlaybookStep(
                step_id="review-auth-evidence", title="Review authentication evidence",
                guidance="Compare source, host, timestamps, MFA outcomes and successful sessions against original events.",
            ),
            PlaybookStep(
                step_id="preserve-case-evidence", title="Preserve case evidence",
                guidance="Link relevant event and alert IDs to the incident and record the investigation rationale.",
            ),
            PlaybookStep(
                step_id="identity-control-change", title="Consider an identity control change",
                guidance="If policy requires disabling sessions or credentials, obtain the organization's explicit approval and perform it in the approved identity platform, outside Mini SOC.",
                approval_required=True,
            ),
        ),
    ),
    Playbook(
        playbook_id="endpoint-malware-triage",
        title="Endpoint malware alert triage",
        summary="Validate endpoint telemetry, preserve evidence and use the organization's approved endpoint response process.",
        steps=(
            PlaybookStep(
                step_id="validate-detection", title="Validate the detection",
                guidance="Review the original alert evidence, detection prerequisites and benign explanations.",
            ),
            PlaybookStep(
                step_id="collect-host-context", title="Collect host context",
                guidance="Review authorized process, authentication and endpoint telemetry for the affected asset.",
            ),
            PlaybookStep(
                step_id="preserve-artifacts", title="Preserve investigation artifacts",
                guidance="Record evidence identifiers, timestamps, hashes supplied by trusted tools and chain-of-custody notes.",
            ),
            PlaybookStep(
                step_id="endpoint-containment", title="Consider endpoint containment",
                guidance="Any endpoint isolation or remediation must be approved under organizational policy and carried out through the approved EDR/endpoint platform, not by Mini SOC.",
                approval_required=True,
            ),
        ),
    ),
    Playbook(
        playbook_id="ot-anomaly-review",
        title="Industrial OT anomaly review",
        summary="Investigate passive OT observations without probing or changing industrial equipment.",
        steps=(
            PlaybookStep(
                step_id="confirm-asset", title="Confirm the observed asset",
                guidance="Verify the endpoint identity, owner, role, zone and criticality against approved engineering records.",
            ),
            PlaybookStep(
                step_id="review-passive-evidence", title="Review passive network evidence",
                guidance="Compare observed flow metadata, timestamps, protocol classification and known communication patterns.",
            ),
            PlaybookStep(
                step_id="coordinate-engineering", title="Coordinate with OT engineering",
                guidance="Have the authorized engineering owner validate whether the observation matches an approved process or maintenance window.",
            ),
            PlaybookStep(
                step_id="ot-change-approval", title="Consider any OT change",
                guidance="Do not scan, block, reconfigure or send commands to OT assets from Mini SOC. Any intervention requires formal site change control and execution by authorized OT personnel.",
                approval_required=True,
            ),
        ),
    ),
)


def list_playbooks() -> list[Playbook]:
    return list(_CATALOG)


def get_playbook(playbook_id: str) -> Playbook | None:
    return next((item for item in _CATALOG if item.playbook_id == playbook_id), None)
