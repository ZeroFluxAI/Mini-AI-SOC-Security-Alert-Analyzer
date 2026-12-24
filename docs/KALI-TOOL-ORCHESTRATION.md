# Kali Linux tool orchestration

Mini SOC can invoke a fixed catalogue of defensive tools on Kali Linux through the PowerShell module in powershell/MiniSOC. It supports SSH to a Kali VM (recommended for VMware) or a WSL Kali distribution.

## Prepare Kali
Install the Pillow build prerequisites, then install Mini SOC in an isolated Kali virtual environment and create a private evidence directory:
    
    sudo apt update && sudo apt install -y libjpeg-dev zlib1g-dev python3-venv git
    git clone --branch audit/reliability-hardening-20261224 https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer.git ~/Mini-AI-SOC
    python3 -m venv ~/.venvs/minisoc
    ~/.venvs/minisoc/bin/python -m pip install -e ~/Mini-AI-SOC
    mkdir -p ~/minisoc-evidence
    chmod 700 ~/minisoc-evidence

For offline packet captures or filesystem audits, place the input under ~/minisoc-evidence. Set MINISOC_EVIDENCE_ROOT to another trusted directory if required. The runner does not install third-party tools automatically.

## PowerShell (Windows PowerShell 5.1 or PowerShell 7)
From the repository root:

    Import-Module .\powershell\MiniSOC\MiniSOC.psd1 -Force
    Get-MiniSOCKaliToolStatus -Transport SSH -ComputerName 192.0.2.20 -User kali -PythonExecutable /home/kali/.venvs/minisoc/bin/python
    Open-MiniSOCKali -Transport SSH -ComputerName 192.0.2.20 -User kali
    Invoke-MiniSOCKali -Profile host-audit -Transport SSH -ComputerName 192.0.2.20 -User kali -PythonExecutable /home/kali/.venvs/minisoc/bin/python

Replace the documentation-only address with your authorized Kali VM address. SSH keys are recommended; passwords are not collected or stored. For WSL, use -Transport WSL -Distro kali-linux.

## Profiles
- host-audit: Lynis, ss and journalctl for local read-only host posture and service inventory.
- filesystem-audit: Trivy filesystem scanner for vulnerabilities, misconfigurations and secret patterns in a selected directory.
- endpoint-audit: fixed, read-only osquery queries for process inventory, listening ports and logged-in users.
- malware-scan: ClamAV recursive detection-only scan of a selected directory; no quarantine or deletion flags are used.
- offline-pcap: Zeek, Suricata and TShark analysis of a capture file; no live capture or active probes.

Tool output is saved as bounded stdout/stderr files plus JSON and Markdown reports. Tool exit status is not a security verdict. Validate tool versions, scope and evidence before importing findings.

## Safety
- Only named profiles and fixed argument templates are accepted; arbitrary shell commands are not supported.
- Python uses argument arrays with shell=False.
- Evidence paths must resolve under MINISOC_EVIDENCE_ROOT.
- Execution time and captured output are bounded; timed-out process groups are terminated.\n- Mini SOC/API/AI credentials are not inherited by launched security-tool processes.\n- Report directories/files are restricted to owner access on POSIX; symlink output redirection is rejected.
- No Nmap active scans, exploitation, password attacks, PLC writes, OT protocol commands, remediation, quarantine or service restarts are included.
- Offline PCAP analysis is preferred for OT. Never run active scans against production OT or safety-critical equipment.

## AI deployment tiers
1. Small deployments use deterministic detections, correlation, Sigma rules and report generation without AI or external services. This is the default.
2. Larger local deployments can select `-AITier local`; the runner sends bounded tool output to the existing loopback-only Ollama advisor.
3. Industrial deployments can select `-AITier industrial -AllowRemoteEvidence`. This runs local Ollama first and then an optional OpenAI-compatible enterprise chat-completions API. The remote endpoint must use HTTPS and its exact hostname must be configured in the allowlist.

Configure the industrial API on the Kali host using protected environment variables (never commit them):

    MINISOC_REMOTE_AI_ENABLED=true
    MINISOC_REMOTE_AI_URL=https://api.example.com/v1/chat/completions
    MINISOC_REMOTE_AI_ALLOWED_HOSTS=api.example.com
    MINISOC_REMOTE_AI_API_KEY=your-secret
    MINISOC_REMOTE_AI_MODEL=your-approved-model

The runner sends only bounded, normalized tool-output excerpts; raw event payloads and credentials are not included. Remote transfer requires both the environment enable switch and the explicit PowerShell `-AllowRemoteEvidence` switch. Requests disable ambient proxies, reject redirects, enforce HTTPS hostname allowlisting, timeouts and response limits. AI output remains advisory and cannot execute tools or change detections.

This first integration is an operator-triggered AI review of tool output, not an autonomous browsing agent. It does not let a model invent shell commands, browse arbitrary websites, run unapproved tools or perform remediation. A governed threat-intelligence browsing connector and approval-gated AI tool selection remain separate future work.
