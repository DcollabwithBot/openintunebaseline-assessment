#!/usr/bin/env python3
"""
OpenIntuneBaseline (OIB) Security Assessment
Analyzes OIB configurations and maps them to security levels
"""

import json
import os
import re
import csv
from pathlib import Path
from collections import defaultdict

class OIBSecurityAssessment:
    def __init__(self, oib_path):
        self.oib_path = Path(oib_path)
        self.windows_configs = []
        self.macos_configs = []
        self.windows365_configs = []
        self.byod_configs = []
        self.findings = []
        
    def load_all_configs(self):
        """Load all OIB configuration files"""
        print("Loading OIB configurations...")
        
        # Load Windows configs
        windows_path = self.oib_path / "WINDOWS"
        if windows_path.exists():
            for f in windows_path.rglob("*.json"):
                try:
                    with open(f, 'r', encoding='utf-16') as file:
                        config = json.load(file)
                        config['_source_file'] = str(f.relative_to(self.oib_path))
                        config['_platform'] = 'Windows'
                        self.windows_configs.append(config)
                except:
                    try:
                        with open(f, 'r', encoding='utf-8') as file:
                            config = json.load(file)
                            config['_source_file'] = str(f.relative_to(self.oib_path))
                            config['_platform'] = 'Windows'
                            self.windows_configs.append(config)
                    except Exception as e:
                        print(f"Error loading {f}: {e}")
        
        # Load macOS configs
        macos_path = self.oib_path / "MACOS"
        if macos_path.exists():
            for f in macos_path.rglob("*.json"):
                try:
                    # Try utf-8-sig first (handles BOM)
                    with open(f, 'r', encoding='utf-8-sig') as file:
                        config = json.load(file)
                        config['_source_file'] = str(f.relative_to(self.oib_path))
                        config['_platform'] = 'macOS'
                        self.macos_configs.append(config)
                except Exception as e:
                    try:
                        with open(f, 'r', encoding='utf-16') as file:
                            config = json.load(file)
                            config['_source_file'] = str(f.relative_to(self.oib_path))
                            config['_platform'] = 'macOS'
                            self.macos_configs.append(config)
                    except Exception as e2:
                        print(f"Error loading {f}: {e2}")
        
        # Load Windows 365 configs
        win365_path = self.oib_path / "WINDOWS365"
        if win365_path.exists():
            for f in win365_path.rglob("*.json"):
                try:
                    with open(f, 'r', encoding='utf-8-sig') as file:
                        config = json.load(file)
                        config['_source_file'] = str(f.relative_to(self.oib_path))
                        config['_platform'] = 'Windows 365'
                        self.windows365_configs.append(config)
                except Exception as e:
                    try:
                        with open(f, 'r', encoding='utf-16') as file:
                            config = json.load(file)
                            config['_source_file'] = str(f.relative_to(self.oib_path))
                            config['_platform'] = 'Windows 365'
                            self.windows365_configs.append(config)
                    except Exception as e2:
                        print(f"Error loading {f}: {e2}")
        
        # Load BYOD configs
        byod_path = self.oib_path / "BYOD"
        if byod_path.exists():
            for f in byod_path.rglob("*.json"):
                try:
                    with open(f, 'r', encoding='utf-8-sig') as file:
                        config = json.load(file)
                        config['_source_file'] = str(f.relative_to(self.oib_path))
                        config['_platform'] = 'BYOD'
                        self.byod_configs.append(config)
                except Exception as e:
                    try:
                        with open(f, 'r', encoding='utf-16') as file:
                            config = json.load(file)
                            config['_source_file'] = str(f.relative_to(self.oib_path))
                            config['_platform'] = 'BYOD'
                            self.byod_configs.append(config)
                    except Exception as e2:
                        print(f"Error loading {f}: {e2}")
        
        print(f"Loaded: Windows={len(self.windows_configs)}, macOS={len(self.macos_configs)}, "
              f"Win365={len(self.windows365_configs)}, BYOD={len(self.byod_configs)}")
    
    def get_policy_name(self, config):
        """Extract policy name from config"""
        return config.get('name') or config.get('displayName') or 'Unknown'
    
    def get_policy_category(self, config):
        """Categorize policy based on name and content"""
        name = self.get_policy_name(config).lower()
        
        if 'compliance' in name:
            return 'Compliance'
        elif 'defender' in name or 'antivirus' in name:
            return 'Defender'
        elif 'asr' in name or 'attack surface' in name:
            return 'Attack Surface Reduction'
        elif 'bitlocker' in name or 'encryption' in name:
            return 'Encryption'
        elif 'hello' in name or 'whfb' in name or 'authentication' in name:
            return 'Authentication'
        elif 'firewall' in name:
            return 'Firewall'
        elif 'laps' in name:
            return 'LAPS'
        elif 'edge' in name:
            return 'Browser'
        elif 'office' in name:
            return 'Office'
        elif 'update' in name or 'wufb' in name:
            return 'Updates'
        elif 'device security' in name or 'hardening' in name:
            return 'Device Security'
        elif 'passwordless' in name:
            return 'Authentication'
        elif 'one drive' in name or 'onedrive' in name:
            return 'Cloud Storage'
        elif 'app' in name:
            return 'Application Management'
        else:
            return 'Other'
    
    def assess_security_level(self, config):
        """
        Assess security level based on OIB naming convention and settings
        OIB uses: D = Device, U = User
        Prefixes: SC = Security Config, ES = Endpoint Security
        """
        name = self.get_policy_name(config)
        category = self.get_policy_category(config)
        
        # Determine level based on policy type and content
        # Security Hardening policies are typically High
        if 'Security Hardening' in name:
            return 'Høj'
        elif 'ASR Rules (L2)' in name:
            return 'Høj'  # Level 2 ASR is strict
        elif 'ASR Rules (Audit)' in name:
            return 'Mellem'  # Audit mode is medium
        elif 'Compliance' in category:
            return 'Mellem'  # Compliance is medium baseline
        elif 'Device Security' in name and 'U -' in name:
            return 'Mellem'  # User device security
        elif 'Device Security' in name and 'D -' in name:
            return 'Høj'  # Device security settings are strict
        elif 'BitLocker' in name or 'Encryption' in category:
            return 'Høj'
        elif 'Defender' in category:
            return 'Høj'
        elif 'LAPS' in category:
            return 'Høj'
        elif 'Passwordless' in name:
            return 'Høj'
        elif 'Hello for Business' in name:
            return 'Mellem'
        elif 'Firewall' in category:
            return 'Mellem'
        elif 'Updates' in category:
            return 'Mellem'
        elif 'Browser' in category:
            return 'Mellem'
        else:
            return 'Lav'
    
    def assess_impact(self, config):
        """
        Assess user impact level
        Lav: Background hardening, user won't notice
        Mellem: Noticeable changes (MFA, login flow)
        Høj: Significant workflow changes
        """
        name = self.get_policy_name(config)
        category = self.get_policy_category(config)
        
        # Low impact - background hardening
        if any(x in name for x in ['Security Hardening', 'Audit', 'Telemetry', 
                                    'TimeZone', 'Event Logging', 'Firewall',
                                    'BitLocker', 'LAPS', 'ASR (Audit)', 'Passwordless',
                                    'Gatekeeper', 'Antivirus', 'Defender']):
            return 'Lav'
        
        # Medium impact - noticeable but manageable
        if any(x in name for x in ['Compliance', 'Updates', 'Hello for Business',
                                    'Edge', 'Office', 'OneDrive', 'Extension',
                                    'App Removal', 'Browser', 'Platform SSO']):
            return 'Mellem'
        
        # High impact - significant workflow changes
        if any(x in name for x in ['ASR Rules (L2)', 'Block', 'Restrict', 'Device Guard',
                                    'Credential Guard', 'User Rights', 'Script']):
            return 'Høj'
        
        return 'Mellem'
    
    def analyze_windows_configs(self):
        """Analyze Windows configurations"""
        print("Analyzing Windows configurations...")
        
        for config in self.windows_configs:
            name = self.get_policy_name(config)
            category = self.get_policy_category(config)
            security_level = self.assess_security_level(config)
            impact = self.assess_impact(config)
            platform = config.get('_platform', 'Windows')
            source = config.get('_source_file', '')
            
            # Count settings if available
            setting_count = config.get('settingCount', 'N/A')
            
            # Determine deployment scope
            if ' - D -' in name:
                scope = 'Device'
            elif ' - U -' in name:
                scope = 'User'
            elif ' - ES -' in name:
                scope = 'Endpoint Security'
            elif ' - SC -' in name:
                scope = 'Settings Catalog'
            else:
                scope = 'Device'
            
            self.findings.append({
                'Control Area': category,
                'Setting': name,
                'Platform': platform,
                'Scope': scope,
                'OIB Status': 'Configured',
                'Security Level': security_level,
                'Impact': impact,
                'Setting Count': setting_count,
                'Source File': source,
                'Notes': self.get_policy_notes(config, category)
            })
    
    def analyze_macos_configs(self):
        """Analyze macOS configurations"""
        print("Analyzing macOS configurations...")
        
        for config in self.macos_configs:
            name = self.get_policy_name(config)
            category = self.get_policy_category(config)
            platform = config.get('_platform', 'macOS')
            source = config.get('_source_file', '')
            
            # Adjust security level for macOS
            if 'FileVault' in name or 'Defender' in category:
                security_level = 'Høj'
            elif 'Compliance' in category or 'Gatekeeper' in name:
                security_level = 'Mellem'
            else:
                security_level = 'Mellem'
            
            # Adjust impact for macOS
            if 'FileVault' in name or 'Defender' in category:
                impact = 'Lav'
            elif 'Platform SSO' in name:
                impact = 'Mellem'
            else:
                impact = 'Mellem'
            
            self.findings.append({
                'Control Area': category,
                'Setting': name,
                'Platform': platform,
                'Scope': 'Device',
                'OIB Status': 'Configured',
                'Security Level': security_level,
                'Impact': impact,
                'Setting Count': config.get('settingCount', 'N/A'),
                'Source File': source,
                'Notes': self.get_policy_notes(config, category)
            })
    
    def analyze_windows365_configs(self):
        """Analyze Windows 365 configurations"""
        print("Analyzing Windows 365 configurations...")
        
        for config in self.windows365_configs:
            name = self.get_policy_name(config)
            category = self.get_policy_category(config)
            platform = config.get('_platform', 'Windows 365')
            source = config.get('_source_file', '')
            
            self.findings.append({
                'Control Area': category,
                'Setting': name,
                'Platform': platform,
                'Scope': 'Cloud PC',
                'OIB Status': 'Configured',
                'Security Level': 'Mellem',
                'Impact': 'Lav',
                'Setting Count': config.get('settingCount', 'N/A'),
                'Source File': source,
                'Notes': 'Windows 365 specific configuration'
            })
    
    def get_policy_notes(self, config, category):
        """Generate notes about the policy"""
        name = self.get_policy_name(config)
        notes = []
        
        # Add specific notes based on policy type
        if 'ASR' in name:
            if 'L2' in name:
                notes.append('Level 2 ASR rules - Strict enforcement')
            elif 'Audit' in name:
                notes.append('ASR rules in audit mode - Monitor before enforcement')
        
        if 'BitLocker' in name:
            notes.append('Full disk encryption for data protection')
        
        if 'Defender' in category and 'AV' in name:
            notes.append('Antivirus and real-time protection')
        
        if 'LAPS' in name:
            notes.append('Local admin password management and rotation')
        
        if 'Hello for Business' in name:
            notes.append('Phishing-resistant passwordless authentication')
        
        if 'Compliance' in category:
            notes.append('Device health attestation and access control')
        
        if 'Security Hardening' in name:
            notes.append('OS hardening and attack surface reduction')
        
        if 'ASR Rules' in name and 'L2' in name:
            notes.append('ASR rules in block mode - May block legitimate software')
        
        if 'Gatekeeper' in name:
            notes.append('macOS application execution control')
        
        if 'Platform SSO' in name:
            notes.append('Single sign-on for macOS applications')
        
        return '; '.join(notes) if notes else 'Standard configuration'
    
    def run_assessment(self):
        """Run full assessment"""
        self.load_all_configs()
        self.analyze_windows_configs()
        self.analyze_macos_configs()
        self.analyze_windows365_configs()
        
        print(f"Assessment complete. {len(self.findings)} OIB controls analyzed.")
        return self.findings
    
    def generate_csv(self, output_path):
        """Generate CSV output"""
        if not self.findings:
            print("No findings to export")
            return
        
        fieldnames = ['Control Area', 'Setting', 'Platform', 'Scope', 'OIB Status',
                      'Security Level', 'Impact', 'Setting Count', 'Notes']
        
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for finding in self.findings:
                row = {k: v for k, v in finding.items() if k in fieldnames}
                writer.writerow(row)
        print(f"CSV generated: {output_path}")
    
    def generate_markdown(self, output_path):
        """Generate Markdown table output"""
        if not self.findings:
            print("No findings to export")
            return
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write("# OpenIntuneBaseline Security Assessment - Full Mapping\n\n")
            f.write("| Control Area | Setting | Platform | Scope | OIB Status | Security Level | Impact | Notes |\n")
            f.write("|-------------|---------|----------|-------|------------|----------------|--------|-------|\n")
            
            for finding in self.findings:
                f.write(f"| {finding['Control Area']} | {finding['Setting']} | "
                       f"{finding['Platform']} | {finding['Scope']} | "
                       f"{finding['OIB Status']} | {finding['Security Level']} | "
                       f"{finding['Impact']} | {finding['Notes']} |\n")
        
        print(f"Markdown generated: {output_path}")
    
    def generate_summary(self, output_path):
        """Generate executive summary"""
        if not self.findings:
            print("No findings to export")
            return
        
        # Calculate statistics
        total_controls = len(self.findings)
        high_security = len([f for f in self.findings if f['Security Level'] == 'Høj'])
        medium_security = len([f for f in self.findings if f['Security Level'] == 'Mellem'])
        low_security = len([f for f in self.findings if f['Security Level'] == 'Lav'])
        
        high_impact = len([f for f in self.findings if f['Impact'] == 'Høj'])
        medium_impact = len([f for f in self.findings if f['Impact'] == 'Mellem'])
        low_impact = len([f for f in self.findings if f['Impact'] == 'Lav'])
        
        windows_controls = len([f for f in self.findings if f['Platform'] == 'Windows'])
        macos_controls = len([f for f in self.findings if f['Platform'] == 'macOS'])
        win365_controls = len([f for f in self.findings if f['Platform'] == 'Windows 365'])
        
        # Group by control area
        areas = defaultdict(int)
        for f in self.findings:
            areas[f['Control Area']] += 1
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write("# OpenIntuneBaseline Security Assessment - Executive Summary\n\n")
            
            f.write("## Overview\n\n")
            f.write("This assessment analyzes the OpenIntuneBaseline (OIB) security framework ")
            f.write("and maps all controls to security levels based on the 'Sikkerhedstrappe' model.\n\n")
            f.write("OIB is a community-driven security baseline for Microsoft Intune that provides ")
            f.write("pre-configured policies for device security, compliance, and hardening.\n\n")
            
            f.write("## Assessment Scope\n\n")
            f.write(f"- **Total OIB Controls Analyzed**: {total_controls}\n")
            f.write(f"- **Windows Controls**: {windows_controls}\n")
            f.write(f"- **macOS Controls**: {macos_controls}\n")
            f.write(f"- **Windows 365 Controls**: {win365_controls}\n\n")
            
            f.write("## Security Level Distribution\n\n")
            f.write("The OIB controls are classified into three security levels:\n\n")
            f.write("| Security Level | Count | Percentage | Description |\n")
            f.write("|----------------|-------|------------|-------------|\n")
            f.write(f"| **Høj (High)** | {high_security} | {high_security/total_controls*100:.1f}% | Strict security with reduced attack surface |\n")
            f.write(f"| **Mellem (Medium)** | {medium_security} | {medium_security/total_controls*100:.1f}% | Recommended standard |\n")
            f.write(f"| **Lav (Low)** | {low_security} | {low_security/total_controls*100:.1f}% | Basic security, minimal hardening |\n\n")
            
            f.write("## User Impact Distribution\n\n")
            f.write("| Impact Level | Count | Description |\n")
            f.write("|--------------|-------|-------------|\n")
            f.write(f"| **Høj (High)** | {high_impact} | Changes workflows significantly |\n")
            f.write(f"| **Mellem (Medium)** | {medium_impact} | Noticeable change (MFA, changed login flow) |\n")
            f.write(f"| **Lav (Low)** | {low_impact} | User won't notice (background hardening) |\n\n")
            
            f.write("## Control Area Coverage\n\n")
            f.write("| Control Area | Number of Policies |\n")
            f.write("|--------------|-------------------|\n")
            for area, count in sorted(areas.items(), key=lambda x: x[1], reverse=True):
                f.write(f"| {area} | {count} |\n")
            f.write("\n")
            
            f.write("## Key High-Security Controls\n\n")
            f.write("The following OIB controls implement 'Høj' (High) security level:\n\n")
            for finding in self.findings:
                if finding['Security Level'] == 'Høj':
                    f.write(f"- **{finding['Setting']}** ({finding['Platform']}) - "
                           f"Impact: {finding['Impact']}\n")
            
            f.write("\n## Assumptions and Methodology\n\n")
            f.write("### Security Level Classification\n\n")
            f.write("Security levels are determined based on:\n\n")
            f.write("1. **Høj (High)**: ASR rules in block mode, BitLocker encryption, "
                   "security hardening policies, strict device compliance\n")
            f.write("2. **Mellem (Medium)**: Compliance policies, browser configurations, "
                   "update policies, authentication settings\n")
            f.write("3. **Lav (Low)**: Basic device configurations, telemetry settings\n\n")
            
            f.write("### Impact Assessment\n\n")
            f.write("Impact levels are determined based on:\n\n")
            f.write("- **Low Impact**: Background hardening, security features with no user interaction\n")
            f.write("- **Medium Impact**: Authentication changes, browser settings, update notifications\n")
            f.write("- **High Impact**: Application restrictions, script blocking, significant workflow changes\n\n")
            
            f.write("## Coverage Analysis\n\n")
            f.write("### What OIB Covers Well\n\n")
            f.write("- **Device Security**: Comprehensive hardening settings for Windows and macOS\n")
            f.write("- **Compliance**: Device health attestation policies\n")
            f.write("- **Encryption**: BitLocker (Windows) and FileVault (macOS) configurations\n")
            f.write("- **Endpoint Protection**: Defender Antivirus and ASR rule configurations\n")
            f.write("- **Authentication**: Windows Hello for Business and Platform SSO support\n\n")
            
            f.write("### Gaps Relative to Full Security Framework\n\n")
            f.write("The following areas are NOT covered by OIB (by design):\n\n")
            f.write("- **Conditional Access policies**: Must be configured separately in Entra ID\n")
            f.write("- **Identity Protection**: Entra ID Protection and risk policies\n")
            f.write("- **Email/Domain Protection**: Defender for Office 365, DMARC/DKIM/SPF\n")
            f.write("- **Backup Strategy**: Not included in endpoint hardening\n")
            f.write("- **Network Protection**: Firewall rules and network segmentation\n")
            f.write("- **Incident Response**: Processes and procedures\n\n")
            
            f.write("## Recommendations for OIB Adoption\n\n")
            f.write("1. **Start with Low-Impact, High-Security controls** for quick wins\n")
            f.write("2. **Test ASR rules in Audit mode** before enabling Block mode\n")
            f.write("3. **Combine OIB with Conditional Access** for comprehensive protection\n")
            f.write("4. **Implement phased rollout** using the ring deployment approach\n")
            f.write("5. **Monitor compliance metrics** to ensure policy effectiveness\n\n")
        
        print(f"Summary generated: {output_path}")
    
    def generate_quick_wins(self, output_path):
        """Generate quick wins markdown"""
        if not self.findings:
            print("No findings to export")
            return
        
        # Find quick wins: High security + Low impact
        quick_wins = [f for f in self.findings if f['Security Level'] == 'Høj' and f['Impact'] == 'Lav']
        high_security_medium_impact = [f for f in self.findings if f['Security Level'] == 'Høj' and f['Impact'] == 'Mellem']
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write("# OpenIntuneBaseline - Priority Quick Wins\n\n")
            f.write("Controls sorted by security gain and user impact.\n\n")
            f.write("**Definition**: Quick wins are controls that provide high security value ")
            f.write("with minimal or no user impact.\n\n")
            
            f.write("## Very High Priority (High Security + Low Impact)\n\n")
            f.write("These controls should be implemented first as they provide maximum security ")
            f.write("with minimal user disruption:\n\n")
            f.write("| Setting | Platform | Security Level | Impact | Notes |\n")
            f.write("|---------|----------|----------------|--------|-------|\n")
            for finding in quick_wins:
                f.write(f"| {finding['Setting']} | {finding['Platform']} | "
                       f"{finding['Security Level']} | {finding['Impact']} | {finding['Notes']} |\n")
            
            f.write(f"\n**Total Quick Wins**: {len(quick_wins)}\n\n")
            
            f.write("## High Priority (High Security + Medium Impact)\n\n")
            f.write("These controls provide high security value but may require user communication:\n\n")
            f.write("| Setting | Platform | Security Level | Impact | Notes |\n")
            f.write("|---------|----------|----------------|--------|-------|\n")
            for finding in high_security_medium_impact:
                f.write(f"| {finding['Setting']} | {finding['Platform']} | "
                       f"{finding['Security Level']} | {finding['Impact']} | {finding['Notes']} |\n")
            
            f.write(f"\n**Total High Priority**: {len(high_security_medium_impact)}\n\n")
            
            f.write("## Implementation Recommendations\n\n")
            f.write("### Phase 1: Quick Wins (Immediate)\n\n")
            f.write("Deploy these configurations immediately with minimal testing:\n\n")
            for finding in quick_wins[:5]:
                f.write(f"- {finding['Setting']}\n")
            
            f.write("\n### Phase 2: High Priority (Week 2-4)\n\n")
            f.write("Deploy after user communication and pilot testing:\n\n")
            for finding in high_security_medium_impact[:5]:
                f.write(f"- {finding['Setting']}\n")
            
            f.write("\n### Phase 3: Remaining Controls\n\n")
            f.write("Implement remaining controls based on organizational risk tolerance.\n\n")
            
            f.write("## Communication Template\n\n")
            f.write("### For Quick Wins (No User Communication Required)\n\n")
            f.write("```\n[IT Department]\n\n")
            f.write("We have enhanced the security of your device with background updates. ")
            f.write("No action is required from you.\n\n")
            f.write("Changes include:\n")
            for finding in quick_wins[:3]:
                f.write(f"- Enhanced {finding['Control Area'].lower()} protection\n")
            f.write("```\n\n")
            
            f.write("### For Medium Impact Changes\n\n")
            f.write("```\n[IT Department]\n\n")
            f.write("We are implementing security enhancements that may affect your experience.\n\n")
            f.write("What to expect:\n")
            f.write("- Changes to login/authentication flow\n")
            f.write("- Browser configuration updates\n")
            f.write("- Application update notifications\n\n")
            f.write("Support: Contact IT if you experience any issues.\n")
            f.write("```\n\n")
        
        print(f"Quick wins generated: {output_path}")


def main():
    oib_path = "/root/.openclaw/workspace/projects/intune-security-assessment/OIB"
    output_dir = Path("/root/.openclaw/workspace/projects/openintunebaseline-assessment/output")
    output_dir.mkdir(exist_ok=True)
    
    assessment = OIBSecurityAssessment(oib_path)
    assessment.run_assessment()
    
    # Generate outputs
    assessment.generate_csv(output_dir / "mapping_full.csv")
    assessment.generate_markdown(output_dir / "mapping_full.md")
    assessment.generate_quick_wins(output_dir / "priority_quickwins.md")
    assessment.generate_summary(output_dir / "summary.md")
    
    print("\nAssessment complete. Output files generated in:", output_dir)

if __name__ == "__main__":
    main()
