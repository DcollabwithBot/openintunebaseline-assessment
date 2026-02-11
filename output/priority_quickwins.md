# OpenIntuneBaseline - Priority Quick Wins

Controls sorted by security gain and user impact.

**Definition**: Quick wins are controls that provide high security value with minimal or no user impact.

## Very High Priority (High Security + Low Impact)

These controls should be implemented first as they provide maximum security with minimal user disruption:

| Setting | Platform | Security Level | Impact | Notes |
|---------|----------|----------------|--------|-------|
| Win - OIB - SC - Device Security - D - Security Hardening - v3.7 | Windows | Høj | Lav | OS hardening and attack surface reduction |
| Win - OIB - ES - Defender Antivirus - D - AV Configuration - v3.3 | Windows | Høj | Lav | Antivirus and real-time protection |
| Win - OIB - ES - Defender Antivirus Updates - Ring 2 - UAT - v3.4 | Windows | Høj | Lav | Standard configuration |
| Win - OIB - ES - Defender Antivirus Updates - Ring 3 - Production - v3.4 | Windows | Høj | Lav | Standard configuration |
| Win - OIB - ES - Windows LAPS - D - LAPS Configuration (24H2+) - v3.6 | Windows | Høj | Lav | Local admin password management and rotation |
| Win - OIB - ES - Defender Antivirus - D - Security Experience - v3.3 | Windows | Høj | Lav | Standard configuration |
| Win - OIB - ES - Windows LAPS - D - LAPS Configuration - v3.1 | Windows | Høj | Lav | Local admin password management and rotation |
| Win - OIB - SC - Credential Management - D - Passwordless - v3.3 | Windows | Høj | Lav | Standard configuration |
| Win - OIB - ES - Encryption - D - BitLocker (OS Disk) - v3.7 | Windows | Høj | Lav | Full disk encryption for data protection |
| Win - OIB - SC - Device Security - D - Audit and Event Logging - v3.7 | Windows | Høj | Lav | Standard configuration |
| Win - OIB - ES - Defender Antivirus Updates - Ring 1 - Pilot - v3.4 | Windows | Høj | Lav | Standard configuration |
| Win - OIB - SC - Defender Antivirus - D - Additional Configuration - v3.6 | Windows | Høj | Lav | Standard configuration |
| MacOS - OIB - Disk Encryption - D - FileVault - v1.0 | macOS | Høj | Lav | Standard configuration |
| MacOS - OIB - Defender Antivirus - D - Antivirus Configuration - v1.0 | macOS | Høj | Lav | Standard configuration |
| MacOS - OIB - Defender Antivirus - D - MDE Configuration - v1.0 | macOS | Høj | Lav | Standard configuration |
| MacOS - OIB - Disk Encryption - D - FileVault - v1.0 | macOS | Høj | Lav | Standard configuration |
| MacOS - OIB - Defender Antivirus - D - Antivirus Configuration - v1.0 | macOS | Høj | Lav | Standard configuration |
| MacOS - OIB - Defender Antivirus - D - MDE Configuration - v1.0 | macOS | Høj | Lav | Standard configuration |

**Total Quick Wins**: 18

## High Priority (High Security + Medium Impact)

These controls provide high security value but may require user communication:

| Setting | Platform | Security Level | Impact | Notes |
|---------|----------|----------------|--------|-------|
| Win - OIB - SC - Device Security - D - Windows Subsystem for Linux - v3.2 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Windows Package Manager  - v3.5 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Administrator Protection - v3.7 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - ES - Encryption - U - Personal Data Encryption - v3.4 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Login and Lock Screen - v3.1 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Config Refresh - v3.2 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Enhanced Phishing Protection - v3.0 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Location and Privacy - v3.2 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Printing - v3.7 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Timezone - v3.4 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Remote Desktop Services and RPC - v3.0 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Local Security Policies - v3.0 | Windows | Høj | Mellem | Standard configuration |
| Win - OIB - SC - Device Security - D - Local Security Policies (24H2+) - v3.6 | Windows | Høj | Mellem | Standard configuration |

**Total High Priority**: 13

## Implementation Recommendations

### Phase 1: Quick Wins (Immediate)

Deploy these configurations immediately with minimal testing:

- Win - OIB - SC - Device Security - D - Security Hardening - v3.7
- Win - OIB - ES - Defender Antivirus - D - AV Configuration - v3.3
- Win - OIB - ES - Defender Antivirus Updates - Ring 2 - UAT - v3.4
- Win - OIB - ES - Defender Antivirus Updates - Ring 3 - Production - v3.4
- Win - OIB - ES - Windows LAPS - D - LAPS Configuration (24H2+) - v3.6

### Phase 2: High Priority (Week 2-4)

Deploy after user communication and pilot testing:

- Win - OIB - SC - Device Security - D - Windows Subsystem for Linux - v3.2
- Win - OIB - SC - Device Security - D - Windows Package Manager  - v3.5
- Win - OIB - SC - Device Security - D - Administrator Protection - v3.7
- Win - OIB - ES - Encryption - U - Personal Data Encryption - v3.4
- Win - OIB - SC - Device Security - D - Login and Lock Screen - v3.1

### Phase 3: Remaining Controls

Implement remaining controls based on organizational risk tolerance.

## Communication Template

### For Quick Wins (No User Communication Required)

```
[IT Department]

We have enhanced the security of your device with background updates. No action is required from you.

Changes include:
- Enhanced device security protection
- Enhanced defender protection
- Enhanced defender protection
```

### For Medium Impact Changes

```
[IT Department]

We are implementing security enhancements that may affect your experience.

What to expect:
- Changes to login/authentication flow
- Browser configuration updates
- Application update notifications

Support: Contact IT if you experience any issues.
```

