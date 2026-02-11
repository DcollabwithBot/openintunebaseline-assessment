# OpenIntuneBaseline Security Assessment - Executive Summary

## Overview

This assessment analyzes the OpenIntuneBaseline (OIB) security framework and maps all controls to security levels based on the 'Sikkerhedstrappe' model.

OIB is a community-driven security baseline for Microsoft Intune that provides pre-configured policies for device security, compliance, and hardening.

## Assessment Scope

- **Total OIB Controls Analyzed**: 112
- **Windows Controls**: 70
- **macOS Controls**: 37
- **Windows 365 Controls**: 5

## Security Level Distribution

The OIB controls are classified into three security levels:

| Security Level | Count | Percentage | Description |
|----------------|-------|------------|-------------|
| **Høj (High)** | 34 | 30.4% | Strict security with reduced attack surface |
| **Mellem (Medium)** | 61 | 54.5% | Recommended standard |
| **Lav (Low)** | 17 | 15.2% | Basic security, minimal hardening |

## User Impact Distribution

| Impact Level | Count | Description |
|--------------|-------|-------------|
| **Høj (High)** | 4 | Changes workflows significantly |
| **Mellem (Medium)** | 81 | Noticeable change (MFA, changed login flow) |
| **Lav (Low)** | 27 | User won't notice (background hardening) |

## Control Area Coverage

| Control Area | Number of Policies |
|--------------|-------------------|
| Device Security | 28 |
| Browser | 16 |
| Updates | 12 |
| Defender | 10 |
| Other | 9 |
| Compliance | 8 |
| Office | 6 |
| Cloud Storage | 6 |
| Authentication | 5 |
| Encryption | 4 |
| Firewall | 3 |
| LAPS | 2 |
| Attack Surface Reduction | 2 |
| Application Management | 1 |

## Key High-Security Controls

The following OIB controls implement 'Høj' (High) security level:

- **Win - OIB - SC - Device Security - D - Security Hardening - v3.7** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Windows Subsystem for Linux - v3.2** (Windows) - Impact: Mellem
- **Win - OIB - SC - Device Security - D - Windows Package Manager  - v3.5** (Windows) - Impact: Mellem
- **Win - OIB - ES - Defender Antivirus - D - AV Configuration - v3.3** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Administrator Protection - v3.7** (Windows) - Impact: Mellem
- **Win - OIB - ES - Encryption - U - Personal Data Encryption - v3.4** (Windows) - Impact: Mellem
- **Win - OIB - SC - Device Security - D - Login and Lock Screen - v3.1** (Windows) - Impact: Mellem
- **Win - OIB - ES - Defender Antivirus Updates - Ring 2 - UAT - v3.4** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Config Refresh - v3.2** (Windows) - Impact: Mellem
- **Win - OIB - SC - Device Security - D - Enhanced Phishing Protection - v3.0** (Windows) - Impact: Mellem
- **Win - OIB - ES - Defender Antivirus Updates - Ring 3 - Production - v3.4** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Location and Privacy - v3.2** (Windows) - Impact: Mellem
- **Win - OIB - ES - Windows LAPS - D - LAPS Configuration (24H2+) - v3.6** (Windows) - Impact: Lav
- **Win - OIB - ES - Defender Antivirus - D - Security Experience - v3.3** (Windows) - Impact: Lav
- **Win - OIB - ES - Attack Surface Reduction - D - ASR Rules (L2) - v3.7** (Windows) - Impact: Høj
- **Win - OIB - SC - Device Security - D - Printing - v3.7** (Windows) - Impact: Mellem
- **Win - OIB - SC - Device Security - D - User Rights - v3.7** (Windows) - Impact: Høj
- **Win - OIB - ES - Windows LAPS - D - LAPS Configuration - v3.1** (Windows) - Impact: Lav
- **Win - OIB - SC - Credential Management - D - Passwordless - v3.3** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Script File Associations - v3.4** (Windows) - Impact: Høj
- **Win - OIB - SC - Device Security - D - Timezone - v3.4** (Windows) - Impact: Mellem
- **Win - OIB - ES - Encryption - D - BitLocker (OS Disk) - v3.7** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Audit and Event Logging - v3.7** (Windows) - Impact: Lav
- **Win - OIB - ES - Defender Antivirus Updates - Ring 1 - Pilot - v3.4** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Remote Desktop Services and RPC - v3.0** (Windows) - Impact: Mellem
- **Win - OIB - SC - Defender Antivirus - D - Additional Configuration - v3.6** (Windows) - Impact: Lav
- **Win - OIB - SC - Device Security - D - Local Security Policies - v3.0** (Windows) - Impact: Mellem
- **Win - OIB - SC - Device Security - D - Local Security Policies (24H2+) - v3.6** (Windows) - Impact: Mellem
- **MacOS - OIB - Disk Encryption - D - FileVault - v1.0** (macOS) - Impact: Lav
- **MacOS - OIB - Defender Antivirus - D - Antivirus Configuration - v1.0** (macOS) - Impact: Lav
- **MacOS - OIB - Defender Antivirus - D - MDE Configuration - v1.0** (macOS) - Impact: Lav
- **MacOS - OIB - Disk Encryption - D - FileVault - v1.0** (macOS) - Impact: Lav
- **MacOS - OIB - Defender Antivirus - D - Antivirus Configuration - v1.0** (macOS) - Impact: Lav
- **MacOS - OIB - Defender Antivirus - D - MDE Configuration - v1.0** (macOS) - Impact: Lav

## Assumptions and Methodology

### Security Level Classification

Security levels are determined based on:

1. **Høj (High)**: ASR rules in block mode, BitLocker encryption, security hardening policies, strict device compliance
2. **Mellem (Medium)**: Compliance policies, browser configurations, update policies, authentication settings
3. **Lav (Low)**: Basic device configurations, telemetry settings

### Impact Assessment

Impact levels are determined based on:

- **Low Impact**: Background hardening, security features with no user interaction
- **Medium Impact**: Authentication changes, browser settings, update notifications
- **High Impact**: Application restrictions, script blocking, significant workflow changes

## Coverage Analysis

### What OIB Covers Well

- **Device Security**: Comprehensive hardening settings for Windows and macOS
- **Compliance**: Device health attestation policies
- **Encryption**: BitLocker (Windows) and FileVault (macOS) configurations
- **Endpoint Protection**: Defender Antivirus and ASR rule configurations
- **Authentication**: Windows Hello for Business and Platform SSO support

### Gaps Relative to Full Security Framework

The following areas are NOT covered by OIB (by design):

- **Conditional Access policies**: Must be configured separately in Entra ID
- **Identity Protection**: Entra ID Protection and risk policies
- **Email/Domain Protection**: Defender for Office 365, DMARC/DKIM/SPF
- **Backup Strategy**: Not included in endpoint hardening
- **Network Protection**: Firewall rules and network segmentation
- **Incident Response**: Processes and procedures

## Recommendations for OIB Adoption

1. **Start with Low-Impact, High-Security controls** for quick wins
2. **Test ASR rules in Audit mode** before enabling Block mode
3. **Combine OIB with Conditional Access** for comprehensive protection
4. **Implement phased rollout** using the ring deployment approach
5. **Monitor compliance metrics** to ensure policy effectiveness

