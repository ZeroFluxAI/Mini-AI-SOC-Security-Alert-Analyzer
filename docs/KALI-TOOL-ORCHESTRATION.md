# Kali Linux tool orchestration

Mini SOC can invoke a fixed catalogue of defensive tools on Kali Linux through the PowerShell module in powershell/MiniSOC. It supports SSH to a Kali VM (recommended for VMware) or a WSL Kali distribution.

## Prepare Kali
Install Mini SOC in the Kali environment and create a private evidence directory:
    
    python3 -m pip install -e .
    mkdir -p ~/minisoc-evidence
    chmod 700 ~/minisoc-evidence

For offline packet captures or filesystem audits, place the input under ~/minisoc-evidence. Set MINISOC_EVIDENCE_ROOT to another trusted directory if required. The runner does not install third-party tools automatically.

## PowerShell (Windows PowerShell 5.1 or PowerShell 7)
From the repository root:

    Import-Module .\powershell\MiniSOC\MiniSOC.psd1 -Force
    Get-MiniSOCKaliToolStatus -Transport SSH -ComputerName 192.0.2.20 -User kali
    Open-MiniSOCKali -Transport SSH -ComputerName 192.0.2.20 -User kali
    Invoke-MiniSOCKali -Profile host-audit -Transport SSH -ComputerName 192.0.2.20 -User kali

Replace the documentation-only address with your authorized Kali VM address. SSH keys are recommended; passwords are not collected or stored. For WSL, use -Transport WSL -Distro kali-linux.

## Profiles
- host-audit: Lynis, ss and journalctl for local read-only host posture and service inventory.
- filesystem-audit: Trivy filesystem scanner for vulnerabilities, misconfigurations and secret patterns in a selected directory.
- offline-pcap: Zeek, Suricata and TShark analysis of a capture file; no live capture or active probes.

Tool output is saved as bounded stdout/stderr files plus JSON and Markdown reports. Tool exit status is not a security verdict. Validate tool versions, scope and evidence before importing findings.

## Safety
- Only named profiles and fixed argument templates are accepted; arbitrary shell commands are not supported.
- Python uses argument arrays with shell=False.
- Evidence paths must resolve under MINISOC_EVIDENCE_ROOT.
- Execution time and captured output are bounded.
- No Nmap active scans, exploitation, password attacks, PLC writes, OT protocol commands, remediation or service restarts are included.
- Offline PCAP analysis is preferred for OT. Never run active scans against production OT or safety-critical equipment.

## AI deployment tiers
1. Small deployments use deterministic detections, correlation, Sigma rules and report generation without AI or external services.
2. Larger local deployments may use the existing loopback-only Ollama advisor after deterministic processing. AI is advisory and cannot execute tools or change detections.
3. Industrial/multi-site deployments may later add a managed AI gateway combining local inference with an authenticated enterprise API. This requires tenant isolation, minimized evidence, explicit egress allowlists, audit logs, retention controls and operator approval. The external API tier is not implemented here; customer telemetry is not sent to third parties.
