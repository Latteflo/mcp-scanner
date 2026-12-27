"""
Compliance Framework Definitions
ISO 27001, NIST CSF, NIST 800-53, MITRE ATT&CK, PCI DSS, SOC2
"""

from enum import Enum
from dataclasses import dataclass


class ComplianceFramework(str, Enum):
    """Supported compliance frameworks"""
    ISO27001 = "ISO27001"
    NIST_CSF = "NIST_CSF"
    NIST_800_53 = "NIST_800_53"
    MITRE_ATTCK = "MITRE_ATTCK"
    PCI_DSS = "PCI_DSS"
    SOC2 = "SOC2"
    GDPR = "GDPR"
    HIPAA = "HIPAA"


@dataclass
class FrameworkControl:
    """Represents a control from a compliance framework"""
    id: str
    name: str
    description: str
    framework: ComplianceFramework
    category: str
    
    def __hash__(self):
        return hash(f"{self.framework.value}-{self.id}")
    
    def __eq__(self, other):
        if not isinstance(other, FrameworkControl):
            return False
        return self.framework == other.framework and self.id == other.id
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'framework': self.framework.value,
            'category': self.category
        }


# ISO/IEC 27001:2022 Annex A. The descriptions are summaries, not the text of the standard.
ISO27001_CONTROLS = {
    "A.5.14": FrameworkControl(
        id="A.5.14",
        name="Information Transfer",
        description="Rules, procedures or agreements protect information in transfer, inside the organization and with others",
        framework=ComplianceFramework.ISO27001,
        category="Organizational Controls"
    ),
    "A.5.16": FrameworkControl(
        id="A.5.16",
        name="Identity Management",
        description="The full life cycle of identities is managed",
        framework=ComplianceFramework.ISO27001,
        category="Organizational Controls"
    ),
    "A.8.3": FrameworkControl(
        id="A.8.3",
        name="Information Access Restriction",
        description="Access to information and other assets is restricted according to the access control policy",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.5": FrameworkControl(
        id="A.8.5",
        name="Secure Authentication",
        description="Secure authentication technologies and procedures are used, based on access restrictions and policy",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.6": FrameworkControl(
        id="A.8.6",
        name="Capacity Management",
        description="The use of resources is monitored and adjusted to current and expected needs",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.8": FrameworkControl(
        id="A.8.8",
        name="Management of Technical Vulnerabilities",
        description="Technical vulnerabilities of systems in use are identified, evaluated and dealt with",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.9": FrameworkControl(
        id="A.8.9",
        name="Configuration Management",
        description="Configurations, including security configurations, are established, documented, monitored and reviewed",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.14": FrameworkControl(
        id="A.8.14",
        name="Redundancy of Information Processing Facilities",
        description="Facilities have enough redundancy to meet availability requirements",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.20": FrameworkControl(
        id="A.8.20",
        name="Networks Security",
        description="Networks and network devices are secured, managed and controlled to protect information",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.24": FrameworkControl(
        id="A.8.24",
        name="Use of Cryptography",
        description="Rules for the effective use of cryptography, including key management, are defined and applied",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.25": FrameworkControl(
        id="A.8.25",
        name="Secure Development Life Cycle",
        description="Rules for the secure development of software and systems are established and applied",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.27": FrameworkControl(
        id="A.8.27",
        name="Secure System Architecture and Engineering Principles",
        description="Principles for engineering secure systems are established, maintained and applied to development",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
    "A.8.28": FrameworkControl(
        id="A.8.28",
        name="Secure Coding",
        description="Secure coding principles are applied to software development",
        framework=ComplianceFramework.ISO27001,
        category="Technological Controls"
    ),
}

# NIST Cybersecurity Framework 2.0
NIST_CSF_CONTROLS = {
    "PR.AA-01": FrameworkControl(
        id="PR.AA-01",
        name="Identities and Credentials Management",
        description="Identities and credentials for authorized users, services, and hardware are managed by the organization",
        framework=ComplianceFramework.NIST_CSF,
        category="Protect - Identity Management, Authentication, and Access Control"
    ),
    "PR.AA-03": FrameworkControl(
        id="PR.AA-03",
        name="Authentication",
        description="Users, services, and hardware are authenticated",
        framework=ComplianceFramework.NIST_CSF,
        category="Protect - Identity Management, Authentication, and Access Control"
    ),
    "PR.DS-02": FrameworkControl(
        id="PR.DS-02",
        name="Data-in-transit Protection",
        description="The confidentiality, integrity, and availability of data-in-transit are protected",
        framework=ComplianceFramework.NIST_CSF,
        category="Protect - Data Security"
    ),
    "PR.DS-10": FrameworkControl(
        id="PR.DS-10",
        name="Data-in-use Protection",
        description="The confidentiality, integrity, and availability of data-in-use are protected",
        framework=ComplianceFramework.NIST_CSF,
        category="Protect - Data Security"
    ),
    "PR.PS-01": FrameworkControl(
        id="PR.PS-01",
        name="Configuration Management",
        description="Configuration management practices are established and applied",
        framework=ComplianceFramework.NIST_CSF,
        category="Protect - Platform Security"
    ),
    "PR.IR-04": FrameworkControl(
        id="PR.IR-04",
        name="Resource Capacity",
        description="Adequate resource capacity to ensure availability is maintained",
        framework=ComplianceFramework.NIST_CSF,
        category="Protect - Technology Infrastructure Resilience"
    ),
    "DE.CM-01": FrameworkControl(
        id="DE.CM-01",
        name="Network Monitoring",
        description="Networks and network services are monitored to find potentially adverse events",
        framework=ComplianceFramework.NIST_CSF,
        category="Detect - Continuous Monitoring"
    ),
}

# NIST 800-53 Rev 5
NIST_800_53_CONTROLS = {
    "IA-2": FrameworkControl(
        id="IA-2",
        name="Identification and Authentication",
        description="Uniquely identify and authenticate organizational users and processes acting on behalf of organizational users",
        framework=ComplianceFramework.NIST_800_53,
        category="Identification and Authentication"
    ),
    "SI-3": FrameworkControl(
        id="SI-3",
        name="Malicious Code Protection",
        description="Implement malicious code protection mechanisms at system entry and exit points",
        framework=ComplianceFramework.NIST_800_53,
        category="System and Information Integrity"
    ),
    "AC-2": FrameworkControl(
        id="AC-2",
        name="Account Management",
        description="Manage system accounts, including establishing, activating, modifying, reviewing, disabling, and removing accounts",
        framework=ComplianceFramework.NIST_800_53,
        category="Access Control"
    ),
    "AC-3": FrameworkControl(
        id="AC-3",
        name="Access Enforcement",
        description="Enforce approved authorizations for logical access to information and system resources",
        framework=ComplianceFramework.NIST_800_53,
        category="Access Control"
    ),
    "AC-6": FrameworkControl(
        id="AC-6",
        name="Least Privilege",
        description="Employ the principle of least privilege, allowing only authorized accesses for users",
        framework=ComplianceFramework.NIST_800_53,
        category="Access Control"
    ),
    "SC-8": FrameworkControl(
        id="SC-8",
        name="Transmission Confidentiality and Integrity",
        description="Protect the confidentiality and integrity of transmitted information",
        framework=ComplianceFramework.NIST_800_53,
        category="System and Communications Protection"
    ),
    "SC-13": FrameworkControl(
        id="SC-13",
        name="Cryptographic Protection",
        description="Implement required cryptographic protections using cryptographic modules",
        framework=ComplianceFramework.NIST_800_53,
        category="System and Communications Protection"
    ),
    "SC-5": FrameworkControl(
        id="SC-5",
        name="Denial of Service Protection",
        description="Protect against or limit the effects of denial of service attacks",
        framework=ComplianceFramework.NIST_800_53,
        category="System and Communications Protection"
    ),
    "SI-10": FrameworkControl(
        id="SI-10",
        name="Information Input Validation",
        description="Check the validity of information inputs",
        framework=ComplianceFramework.NIST_800_53,
        category="System and Information Integrity"
    ),
    "CM-7": FrameworkControl(
        id="CM-7",
        name="Least Functionality",
        description="Configure systems to provide only essential capabilities",
        framework=ComplianceFramework.NIST_800_53,
        category="Configuration Management"
    ),
}

# MITRE ATT&CK Techniques
MITRE_ATTCK_TECHNIQUES = {
    "T1078": FrameworkControl(
        id="T1078",
        name="Valid Accounts",
        description="Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Initial Access, Persistence, Privilege Escalation, Defense Evasion"
    ),
    "T1040": FrameworkControl(
        id="T1040",
        name="Network Sniffing",
        description="Adversaries may sniff network traffic to capture information about an environment",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Credential Access, Discovery"
    ),
    "T1557": FrameworkControl(
        id="T1557",
        name="Adversary-in-the-Middle",
        description="Adversaries may attempt to position themselves between two or more networked devices",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Credential Access, Collection"
    ),
    "T1189": FrameworkControl(
        id="T1189",
        name="Drive-by Compromise",
        description="Adversaries may gain access to a system through a user visiting a website over the normal course of browsing",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Initial Access"
    ),
    "T1499": FrameworkControl(
        id="T1499",
        name="Endpoint Denial of Service",
        description="Adversaries may perform Endpoint Denial of Service (DoS) attacks to degrade or block the availability of services",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Impact"
    ),
    "T1190": FrameworkControl(
        id="T1190",
        name="Exploit Public-Facing Application",
        description="Adversaries may attempt to exploit a weakness in an Internet-facing host or system",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Initial Access"
    ),
    "T1059": FrameworkControl(
        id="T1059",
        name="Command and Scripting Interpreter",
        description="Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Execution"
    ),
    "T1083": FrameworkControl(
        id="T1083",
        name="File and Directory Discovery",
        description="Adversaries may enumerate files and directories or may search in specific locations of a host or network share",
        framework=ComplianceFramework.MITRE_ATTCK,
        category="Discovery"
    ),
}

# PCI DSS 4.0.1 Requirements
PCI_DSS_CONTROLS = {
    "4.2.1": FrameworkControl(
        id="4.2.1",
        name="Strong Cryptography During Transmission",
        description="Strong cryptography and security protocols safeguard cardholder data during transmission over open, public networks",
        framework=ComplianceFramework.PCI_DSS,
        category="Requirement 4 - Protect cardholder data with strong cryptography during transmission"
    ),
    "6.2.4": FrameworkControl(
        id="6.2.4",
        name="Prevention of Common Software Attacks",
        description="Software engineering techniques prevent or mitigate common attacks, including injection, in bespoke and custom software",
        framework=ComplianceFramework.PCI_DSS,
        category="Requirement 6 - Develop and maintain secure systems and software"
    ),
    "8.3.1": FrameworkControl(
        id="8.3.1",
        name="User Authentication",
        description="All user access to system components is authenticated with at least one authentication factor",
        framework=ComplianceFramework.PCI_DSS,
        category="Requirement 8 - Identify users and authenticate access to system components"
    ),
}

# SOC 2 Criteria
SOC2_CONTROLS = {
    "CC6.1": FrameworkControl(
        id="CC6.1",
        name="Logical and Physical Access Controls",
        description="The entity implements logical access security software, infrastructure, and architectures",
        framework=ComplianceFramework.SOC2,
        category="Common Criteria - Logical and Physical Access Controls"
    ),
    "CC6.7": FrameworkControl(
        id="CC6.7",
        name="Transmission of Data",
        description="The entity restricts the transmission of information to authorized users and processes, and protects it during transmission",
        framework=ComplianceFramework.SOC2,
        category="Common Criteria - Logical and Physical Access Controls"
    ),
    "CC7.2": FrameworkControl(
        id="CC7.2",
        name="System Monitoring",
        description="The entity monitors system components and the operation of those components for anomalies",
        framework=ComplianceFramework.SOC2,
        category="Common Criteria - System Operations"
    ),
}
