# Hybrid AD + Entra ID Lab

This lab simulates real-world initial access and privilege escalation attacks in hybrid Active
Directory / Entra ID environments, focused on regulated sectors like healthcare and critical
infrastructure.

## Focus Areas
- Password spraying and account discovery
- Kerberoasting, delegation abuse, and shadow-credential (key-trust) persistence
- DC Sync attacks with overprivileged users
- Entra ID MFA bypass & Conditional Access abuse
- Purple team detection with KQL and Sigma

## MITRE Coverage
- TA0001: Initial Access (password spray, PetitPotam/relay-driven access)
- TA0003: Persistence (shadow credentials, golden ticket)
- TA0004: Privilege Escalation (RBCD, unconstrained delegation)
- TA0006: Credential Access (Kerberoasting, DCSync)
- TA0008: Lateral Movement (NTLM relay, token theft)

## Lab Setup
The environment includes:
- 1 Domain Controller (Windows Server 2025)
- 1 Entra ID-joined Windows 11 (24H2+) workstation
- 1 Entra Connect host (Connect Sync or Cloud Sync — classic AAD Connect v1 is retired)
- Defender for Identity + Sentinel (Optional)

[Lab Setup Instructions →](lab-setup.md)

## Attack Scenarios
- [Password Spray](./attack-scenarios/password-spray.md)
- [NTLM Relay](./attack-scenarios/NTLM-relay.md)
- [Kerberos Attacks](./attack-scenarios/kerberos/)
    - [Kerberoasting](./attack-scenarios/kerberos/kerberoasting.md)
    - [Golden Ticket](./attack-scenarios/kerberos/golden-ticket.md)
    - [Resource-Based Constrained Delegation](./attack-scenarios/kerberos/rbcd.md)
    - [Unconstrained Delegation](./attack-scenarios/kerberos/unconstrained-delegation.md)
    - [Shadow Credentials (msDS-KeyCredentialLink)](./attack-scenarios/kerberos/shadow-credentials.md)
- [DC Sync Misuse](./attack-scenarios/DCSync.md)
- [PetitPotam](attack-scenarios/petitpotam.md)
- Azure/Entra
    - [AD Connect / Password Hash Sync abuse](./attack-scenarios/azure/ADConnect-PHS.md)
    - [Token theft](./attack-scenarios/azure/token-theft.md)

## Detection Coverage
- KQL (Sentinel/Log Analytics): [Kerberoasting](./detection/KQL/kerberoast.kql),
  [password spray](./detection/KQL/password-spray.kql), [DCSync](./detection/KQL/dcsync.kql),
  [shadow credentials](./detection/KQL/shadow-credentials.kql)
- Sigma (portable EDR/SIEM rules): [Kerberoasting](./detection/Sigma/kerberoasting.yml),
  [DCSync](./detection/Sigma/dcsync.yml)
- Still open: Sigma/KQL for NTLM relay, PetitPotam, golden ticket, RBCD, unconstrained
  delegation, and the Azure/Entra scenarios — scenario write-ups exist, detections don't yet.
  Tracked in [lab-setup.md](lab-setup.md#to-do--coming-soon).

---

> 💡 This project is intended for educational and research purposes only. All simulated attacks are executed in isolated lab environments.

## Contributions Welcome
Suggestions, improvements, or PRs are appreciated!
