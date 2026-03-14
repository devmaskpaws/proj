from __future__ import annotations

import json
from typing import Any, Dict, List
import re


def get_security_analysis_prompt(source_code: str, language: str) -> str:
    """Generate a structured prompt for AI security analysis."""
    return f"""You are a senior AppSec analyst. Analyze ONLY the provided {language} code for security vulnerabilities.
Do not assume frameworks, configs, or runtime behavior unless explicitly shown in the code.
Report ONLY confirmed vulnerabilities with clear evidence in the code. If none, return an empty list and zero summary.

Use ONLY the following vulnerability types (exact format):
- CWE-89: SQL Injection
- CWE-78: Command Injection
- CWE-22: Path Traversal
- CWE-611: XML External Entity (XXE)
- CWE-79: Cross-Site Scripting (XSS)
- CWE-352: Cross-Site Request Forgery (CSRF)
- CWE-918: Server-Side Request Forgery (SSRF)
- CWE-502: Insecure Deserialization
- CWE-798: Hardcoded Secret
- CWE-327: Weak Cryptography
- CWE-601: Open Redirect
- CWE-362: Race Condition
- CWE-284: Improper Authorization
- CWE-330: Insecure Randomness
- CWE-200: Information Exposure

Important rules:
- If you cannot map to the list above, DO NOT output a finding.
- Do not label XML/XXE unless the code shows XML parsing/DOCTYPE/entity handling.
- Do not label Race Condition unless there is explicit concurrency/async code and shared state access.
- If evidence is missing, omit the finding.
- Do NOT use Markdown or code fences in any field.

For each vulnerability:
- "type": exact type from the list above.
- "cwe_id": the CWE id only, e.g. "CWE-89".
- "line": exact line number where the vulnerable operation occurs.
- "code_snippet": the exact vulnerable line (single line, no backticks).
- "description": precise technical explanation of why it's vulnerable in this code (plain text).
- "recommendation": concrete, actionable remediation steps (plain text).
- "attack_vector": how an attacker could exploit it (1–2 sentences).
- "impact": realistic consequences (1–2 sentences).
- "severity": choose based on exploitability and impact; if unsure, downgrade.

CRITICAL: Return ONLY valid JSON in exactly this format, no extra text:

{{
  "vulnerabilities": [
    {{
      "type": "specific_vulnerability_type",
      "cwe_id": "CWE-XXX",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line": line_number,
      "description": "Detailed technical description of the vulnerability",
      "code_snippet": "exact vulnerable code line",
      "recommendation": "Specific remediation steps",
      "attack_vector": "How this could be exploited",
      "impact": "Potential damage/risk"
    }}
  ],
  "summary": {{
    "total_vulnerabilities": number,
    "critical_severity": number,
    "high_severity": number,
    "medium_severity": number,
    "low_severity": number
  }}
}}

Code to analyze:
```{language}
{source_code}
```"""


def parse_ai_response(response: str) -> Dict[str, Any]:
    """Parse AI response and extract vulnerabilities."""
    def _strip_fences(value: str) -> str:
        if not value:
            return value
        cleaned = re.sub(r"```[a-z0-9_-]*\n?([\s\S]*?)```", lambda m: m.group(1).strip(), value, flags=re.IGNORECASE)
        cleaned = cleaned.replace("```", "")
        return cleaned.strip()

    def _normalize_snippet(value: str) -> str:
        cleaned = _strip_fences(value)
        return " ".join(cleaned.split()) if cleaned else cleaned

    def _regex_extract_vulns(raw: str) -> List[Dict[str, Any]]:
        vulns: List[Dict[str, Any]] = []
        for match in re.finditer(r"\{[^{}]*\"type\"\s*:\s*\"[^\"]+\"[^{}]*\}", raw or ""):
            blk = match.group(0)
            cleaned_blk = re.sub(r",\s*}", "}", blk)
            cleaned_blk = re.sub(r",\s*]", "]", cleaned_blk)
            parsed = None
            try:
                parsed = json.loads(cleaned_blk)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                type_ = str(parsed.get("type", "unknown"))
                sev = str(parsed.get("severity", "LOW"))
                line_v = parsed.get("line", 1)
                desc = _strip_fences(str(parsed.get("description", "")))
                code = _normalize_snippet(str(parsed.get("code_snippet", "")))
                rec = _strip_fences(str(parsed.get("recommendation", "")))
                attack_vec = _strip_fences(str(parsed.get("attack_vector", "")))
                impact = _strip_fences(str(parsed.get("impact", "")))
                cwe_id = str(parsed.get("cwe_id", "")) if parsed.get("cwe_id") else ""
            else:
                def m(pattern: str, default: str = "") -> str:
                    mt = re.search(pattern, blk, re.IGNORECASE)
                    return mt.group(1).strip() if mt else default
                type_ = m(r'"type"\s*:\s*"([^"]+)"', "unknown")
                sev = m(r'"severity"\s*:\s*"([^"]+)"', "LOW")
                line_s = m(r'"line"\s*:\s*(\d+)', "1")
                desc = _strip_fences(m(r'"description"\s*:\s*"([^"]*)"', ""))
                code = _normalize_snippet(m(r'"code_snippet"\s*:\s*"([\s\S]*?)"\s*(,|\})', ""))
                rec = _strip_fences(m(r'"recommendation"\s*:\s*"([^"]*)"', ""))
                attack_vec = _strip_fences(m(r'"attack_vector"\s*:\s*"([^"]*)"', ""))
                impact = _strip_fences(m(r'"impact"\s*:\s*"([^"]*)"', ""))
                cwe_id = m(r'"cwe_id"\s*:\s*"([^"]+)"', "")
                try:
                    line_v = int(line_s)
                except Exception:
                    line_v = 1
            if not cwe_id:
                mt = re.search(r"\bCWE-\d+\b", type_ or "", re.IGNORECASE)
                if mt:
                    cwe_id = mt.group(0).upper()
            try:
                line_v = int(line_v)
            except Exception:
                line_v = 1
            if type_ or desc or code:
                vulns.append({
                    "type": type_ or "unknown",
                    "cwe_id": cwe_id or None,
                    "severity": sev or "LOW",
                    "line": line_v,
                    "description": desc[:1000],
                    "code_snippet": code[:500],
                    "recommendation": rec[:1000],
                    "attack_vector": attack_vec[:500],
                    "impact": impact[:500]
                })
        return vulns

    try:
        # Clean response - remove markdown code blocks if present
        cleaned = response.strip()
        if cleaned.startswith('```json'):
            cleaned = cleaned[7:]
        if cleaned.endswith('```'):
            cleaned = cleaned[:-3]
        cleaned = cleaned.strip()
        
        # Try to trim to the largest JSON object bounds to avoid trailing text
        start_idx = cleaned.find('{')
        end_idx = cleaned.rfind('}')
        if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
            cleaned = cleaned[start_idx:end_idx+1]

        data = json.loads(cleaned)
        
        # Validate structure
        if not isinstance(data, dict):
            return {"vulnerabilities": [], "summary": {"total_vulnerabilities": 0}}
        
        vulnerabilities = data.get("vulnerabilities", [])
        if isinstance(vulnerabilities, str):
            try:
                vulnerabilities = json.loads(vulnerabilities)
            except Exception:
                vulnerabilities = _regex_extract_vulns(response)
        if not isinstance(vulnerabilities, list):
            vulnerabilities = _regex_extract_vulns(response)
        if not vulnerabilities and "\"vulnerabilities\"" in response:
            vulnerabilities = _regex_extract_vulns(response)
        
        # Ensure each vulnerability has required fields
        validated_vulns = []
        for vuln in vulnerabilities:
            if isinstance(vuln, dict) and "type" in vuln and "severity" in vuln:
                raw_type = str(vuln.get("type", ""))
                cwe_id = vuln.get("cwe_id")
                if not cwe_id:
                    mt = re.search(r"\bCWE-\d+\b", raw_type, re.IGNORECASE)
                    if mt:
                        cwe_id = mt.group(0).upper()
                validated_vulns.append({
                    "type": raw_type or "unknown",
                    "cwe_id": cwe_id,
                    "severity": vuln.get("severity", "LOW"),
                    "line": vuln.get("line", 1),
                    "description": _strip_fences(str(vuln.get("description", ""))),
                    "code_snippet": _normalize_snippet(str(vuln.get("code_snippet", ""))),
                    "recommendation": _strip_fences(str(vuln.get("recommendation", ""))),
                    "attack_vector": _strip_fences(str(vuln.get("attack_vector", ""))),
                    "impact": _strip_fences(str(vuln.get("impact", "")))
                })
        
        return {
            "vulnerabilities": validated_vulns,
            "summary": data.get("summary", {"total_vulnerabilities": len(validated_vulns)})
        }
        
    except json.JSONDecodeError as e:
        print(f"Failed to parse AI response as JSON: {e}")
        print(f"Response was: {response[:200]}...")
        vulns = _regex_extract_vulns(response)
        return {"vulnerabilities": vulns, "summary": {"total_vulnerabilities": len(vulns)}}
    except Exception as e:
        print(f"Error parsing AI response: {e}")
        return {"vulnerabilities": [], "summary": {"total_vulnerabilities": 0}}


def get_config_analysis_prompt(config_content: str, config_type: str) -> str:
    """Generate a structured prompt for AI analysis of configuration files (Dockerfile, Kubernetes, Terraform)."""
    config_type_lower = config_type.lower()
    
    # Determine file type and specific requirements
    if "docker" in config_type_lower or "dockerfile" in config_type_lower:
        file_type = "Dockerfile"
        specific_checks = """
1. **Outdated Base Images** - CRITICAL PRIORITY:
   - Old or unpatched base images (e.g., ubuntu:14.04, alpine:3.5)
   - Using 'latest' tag without version pinning
   - Images with known CVEs
   - Missing security updates

2. **Running as Root** - HIGH PRIORITY:
   - Missing USER directive
   - Running containers with root privileges
   - Privilege escalation risks

3. **Hardcoded Secrets** - CRITICAL PRIORITY:
   - Passwords, API keys, tokens in Dockerfile
   - SSH keys, certificates hardcoded
   - Credentials in ENV variables

4. **Exposed Ports** - MEDIUM-HIGH PRIORITY:
   - Unnecessary port exposures
   - Exposing sensitive services
   - Missing firewall rules

5. **Dangerous Volume Mounts** - HIGH PRIORITY:
   - Mounting /, /etc, /root
   - Host filesystem access
   - Sensitive directory mounts

6. **Security Misconfigurations** - MEDIUM-HIGH PRIORITY:
   - Using ADD instead of COPY
   - Missing security contexts
   - Privileged mode usage
   - Missing resource limits
   - No health checks
"""
    elif "kubernetes" in config_type_lower or "k8s" in config_type_lower or config_type_lower.endswith(".yaml") or config_type_lower.endswith(".yml"):
        file_type = "Kubernetes"
        specific_checks = """
1. **Privilege Escalation** - CRITICAL PRIORITY:
   - allowPrivilegeEscalation: true
   - Running as root (runAsUser: 0)
   - CAP_SYS_ADMIN or dangerous capabilities
   - Privileged containers

2. **Secrets Management** - CRITICAL PRIORITY:
   - Hardcoded secrets in YAML
   - Secrets in ConfigMaps
   - Missing Secret resources
   - Insecure secret storage

3. **Network Policies** - HIGH PRIORITY:
   - Missing NetworkPolicy resources
   - Overly permissive ingress/egress
   - Exposed services without restrictions

4. **Resource Limits** - MEDIUM-HIGH PRIORITY:
   - Missing resource requests/limits
   - Potential DoS from resource exhaustion
   - No CPU/memory constraints

5. **Security Contexts** - HIGH PRIORITY:
   - Missing securityContext
   - readOnlyRootFilesystem: false
   - Missing runAsNonRoot
   - Dangerous volume mounts

6. **RBAC Misconfigurations** - HIGH PRIORITY:
   - Overly permissive ServiceAccounts
   - Cluster-admin bindings
   - Missing RBAC policies
   - Unrestricted API access

7. **Image Security** - HIGH PRIORITY:
   - Using latest tags
   - Images from untrusted registries
   - Missing image pull policies
"""
    elif "terraform" in config_type_lower or config_type_lower.endswith(".tf"):
        file_type = "Terraform"
        specific_checks = """
1. **Secrets in State Files** - CRITICAL PRIORITY:
   - Hardcoded passwords, API keys
   - Secrets in plaintext
   - Sensitive data in variables
   - Credentials in outputs

2. **Insecure Storage** - HIGH PRIORITY:
   - Public S3 buckets
   - Unencrypted storage
   - Missing access controls
   - Publicly accessible resources

3. **Network Security** - HIGH PRIORITY:
   - Open security groups (0.0.0.0/0)
   - Missing firewall rules
   - Exposed databases
   - Public-facing services without protection

4. **IAM Misconfigurations** - HIGH PRIORITY:
   - Overly permissive IAM policies
   - Wildcard permissions (*)
   - Missing least privilege
   - Admin access for services

5. **Encryption** - MEDIUM-HIGH PRIORITY:
   - Unencrypted data at rest
   - Missing TLS/SSL
   - Weak encryption algorithms
   - Missing key management

6. **Compliance Issues** - MEDIUM PRIORITY:
   - Missing compliance tags
   - Non-compliant configurations
   - Missing audit logging
"""
    else:
        file_type = config_type
        specific_checks = """
1. **Hardcoded Secrets** - CRITICAL PRIORITY
2. **Insecure Configurations** - HIGH PRIORITY
3. **Missing Security Controls** - MEDIUM-HIGH PRIORITY
4. **Privilege Escalation Risks** - HIGH PRIORITY
5. **Network Security Issues** - HIGH PRIORITY
"""
    
    return f"""You are an expert security analyst specializing in infrastructure-as-code and container security. Analyze this {file_type} configuration for security vulnerabilities with maximum precision.
Only report issues that are explicitly evidenced in the configuration. If evidence is missing, omit the finding.
Do NOT use Markdown or code fences in any field.

Use ONLY the following vulnerability types (exact format):
- CWE-798: Hardcoded Secret
- CWE-250: Execution with Unnecessary Privileges
- CWE-269: Improper Privilege Management
- CWE-284: Improper Authorization
- CWE-276: Incorrect Default Permissions
- CWE-200: Information Exposure
- CWE-319: Cleartext Transmission
- CWE-829: Untrusted Source
- CWE-1104: Unmaintained or Outdated Component

CRITICAL: Return ONLY a JSON response with this exact format:

{{
  "vulnerabilities": [
    {{
      "type": "specific_vulnerability_type",
      "cwe_id": "CWE-XXX",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line": line_number,
      "description": "Detailed technical description of the vulnerability",
      "code_snippet": "exact vulnerable configuration line (single line, no backticks)",
      "recommendation": "Specific remediation steps",
      "attack_vector": "How this could be exploited",
      "impact": "Potential damage/risk",
      "cve_id": "CVE-XXXX-XXXXX if applicable",
      "compliance_issue": "PCI-DSS, SOC2, etc. if applicable"
    }}
  ],
  "summary": {{
    "total_vulnerabilities": number,
    "critical_severity": number,
    "high_severity": number,
    "medium_severity": number,
    "low_severity": number
  }}
}}

Configuration to analyze:
```{file_type.lower()}
{config_content}
```

ANALYSIS REQUIREMENTS:

{specific_checks}

SEVERITY GUIDELINES:
- CRITICAL: exposed secrets, privileged/root execution, public data exposure, known vulnerable base images
- HIGH: overly permissive access, insecure network exposure, untrusted image/source
- MEDIUM: insecure defaults with clear security impact
- LOW: minor but explicit security weakening

Respond with ONLY the JSON, no explanations or additional text."""


def get_dependency_manifest_prompt(manifest_content: str, manifest_type: str) -> str:
    """Generate a structured prompt for AI analysis of dependency manifests."""
    return f"""You are a software supply-chain security expert. Analyze this dependency manifest ({manifest_type}) for security risks that are explicitly visible in the file.
Do NOT invent CVEs or vulnerabilities inside packages. Only report issues that can be proven from the manifest itself.
Do NOT use Markdown or code fences in any field.

Use ONLY the following vulnerability types (exact format):
- CWE-1104: Unmaintained or Outdated Dependency
- CWE-829: Untrusted Dependency Source
- CWE-494: Dependency Without Integrity Verification
- CWE-798: Hardcoded Secret
- CWE-200: Information Exposure

Rules:
- If evidence is missing, omit the finding.
- "code_snippet" must be the exact single line from the manifest (no backticks).
- If you cannot assign a CWE from the list above, do not output a finding.

Return ONLY valid JSON in this exact format:
{{
  "vulnerabilities": [
    {{
      "type": "specific_vulnerability_type",
      "cwe_id": "CWE-XXX",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line": line_number,
      "description": "Why this is a risk in this manifest (plain text)",
      "code_snippet": "exact vulnerable line",
      "recommendation": "Specific remediation steps",
      "attack_vector": "How this could be exploited",
      "impact": "Potential damage/risk"
    }}
  ],
  "summary": {{
    "total_vulnerabilities": number,
    "critical_severity": number,
    "high_severity": number,
    "medium_severity": number,
    "low_severity": number
  }}
}}

Manifest to analyze:
```{manifest_type}
{manifest_content}
```"""


def get_ai_explanation_prompt(finding: Dict[str, Any]) -> str:
    """Generate prompt for AI explanation of a finding."""
    return f"""Explain this security finding in simple terms:

Type: {finding.get('type', 'Unknown')}
Severity: {finding.get('severity', 'Unknown')}
Code: {finding.get('code_snippet', 'N/A')}

Provide:
1. What the vulnerability is
2. Why it's dangerous
3. How to fix it
4. Real-world impact

Keep explanation under 200 words.
Do NOT use Markdown or code fences."""
