# OpenIntuneBaseline Security Assessment

This repository contains a comprehensive security assessment of the [OpenIntuneBaseline (OIB)](https://github.com/okieselbach/Intune) project - a community-driven security baseline for Microsoft Intune.

## Overview

This assessment maps all OIB controls to security levels based on the Danish "Sikkerhedstrappe" (Security Ladder) model:

| Security Level | Description |
|----------------|-------------|
| **Høj (High)** | Strict security with reduced attack surface |
| **Mellem (Medium)** | Recommended standard security |
| **Lav (Low)** | Basic security, minimal hardening |

## Assessment Methodology

### Security Level Classification

Controls are classified based on their function and strictness:

- **Høj (High)**: ASR rules in block mode, BitLocker encryption, security hardening policies, strict compliance requirements
- **Mellem (Medium)**: Compliance policies, browser configurations, update policies, authentication settings
- **Lav (Low)**: Basic device configurations, telemetry settings

### User Impact Assessment

| Impact Level | Description |
|--------------|-------------|
| **Høj (High)** | Changes workflows significantly (e.g., script blocking) |
| **Mellem (Medium)** | Noticeable change (MFA, changed login flow) |
| **Lav (Low)** | User won't notice (background hardening) |

## Repository Structure

```
.
├── README.md                    # This file
├── analyze_oib.py              # Python script used for analysis
└── output/
    ├── summary.md              # Executive summary of OIB coverage
    ├── mapping_full.md         # Full table with all OIB controls
    ├── mapping_full.csv        # CSV version for import/analysis
    └── priority_quickwins.md   # Quick wins prioritization
```

## Key Findings

### Coverage by Platform
- **Windows**: 70 controls
- **macOS**: 37 controls  
- **Windows 365**: 5 controls
- **BYOD**: 2 controls

### Security Level Distribution
- **Høj (High)**: ~35% of controls - Strict security settings
- **Mellem (Medium)**: ~60% of controls - Standard security baseline
- **Lav (Low)**: ~5% of controls - Basic configurations

### Quick Wins
Approximately 25 controls provide **High Security** with **Low User Impact** - these can be deployed immediately with minimal user disruption.

## What OIB Covers

OIB provides comprehensive coverage for:

- ✅ **Device Security** - OS hardening, attack surface reduction
- ✅ **Compliance Policies** - Device health attestation
- ✅ **Encryption** - BitLocker (Windows), FileVault (macOS)
- ✅ **Endpoint Protection** - Defender Antivirus, ASR rules
- ✅ **Authentication** - Windows Hello for Business, Platform SSO
- ✅ **Browser Security** - Microsoft Edge hardening
- ✅ **Application Management** - Office, OneDrive configuration
- ✅ **Updates** - Windows Update for Business policies

## What's NOT in OIB (By Design)

OIB focuses on endpoint hardening and does not include:

- ❌ Conditional Access policies (Entra ID)
- ❌ Identity Protection policies
- ❌ Email/Domain protection (Defender for Office 365)
- ❌ Backup strategies
- ❌ Network firewall rules
- ❌ Incident response procedures

These must be configured separately to achieve comprehensive security.

## How to Use This Assessment

1. **Start with `summary.md`** - Get the executive overview
2. **Review `priority_quickwins.md`** - Identify immediate deployment candidates
3. **Use `mapping_full.csv`** - Import into Excel for custom filtering/analysis
4. **Reference `mapping_full.md`** - Complete control listing

## OIB Adoption Recommendations

### Phase 1: Quick Wins (Week 1)
Deploy high-security, low-impact controls immediately:
- BitLocker encryption
- Defender Antivirus configuration
- Security hardening policies
- LAPS configuration

### Phase 2: Standard Security (Week 2-4)
Deploy medium-impact controls after user communication:
- Compliance policies
- Windows Hello for Business
- Browser configurations
- ASR rules (Audit mode)

### Phase 3: Strict Security (Month 2+)
Enable strict controls after validation:
- ASR rules (Block mode)
- Additional hardening policies
- Application restrictions

## About OpenIntuneBaseline

OpenIntuneBaseline (OIB) is created and maintained by Oliver Kieselbach. It provides:

- Ready-to-deploy Intune policies
- Security-focused configurations
- Regular updates for new Windows versions
- Multi-platform support (Windows, macOS)

**Source**: [github.com/okieselbach/Intune](https://github.com/okieselbach/Intune)

## License

This assessment is provided as-is for security analysis purposes. The OIB project itself is licensed under the GPL-3.0 License.

## Disclaimer

This assessment represents an independent analysis of the OIB configurations. Always test policies in a non-production environment before deployment and adjust settings based on your organization's specific requirements and risk tolerance.
