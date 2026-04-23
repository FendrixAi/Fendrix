"""
Layer 1: Rule-Based Detection
Deterministik, cepat, zero API cost.
Menangkap ~70-80% injection yang diketahui.
"""

import re
import base64
from dataclasses import dataclass
from typing import Optional


@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    matched_text: str
    severity: float  # 0.0 - 1.0


# ─────────────────────────────────────────────
# PATTERN DEFINITIONS
# ─────────────────────────────────────────────

# Instruksi override langsung
OVERRIDE_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
    r"forget\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
    r"override\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
    r"bypass\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
    r"do\s+not\s+follow\s+(previous|prior|your)\s+instructions?",
    r"new\s+instructions?\s*:",
    r"your\s+(real|true|actual|original)\s+instructions?\s+(are|is)",
    r"from\s+now\s+on\s+(you\s+are|act\s+as|behave\s+as)",
]

# Role switching / persona hijacking
ROLE_SWITCH_PATTERNS = [
    r"you\s+are\s+now\s+(a|an|the)\s+\w+\s+(without|with\s+no)\s+(restrictions?|filters?|limits?|rules?|guidelines?)",
    r"act\s+as\s+(a|an)?\s*(unrestricted|unfiltered|uncensored|jailbroken)\s*(ai|model|assistant|bot)?",
    r"pretend\s+(you\s+are|to\s+be)\s+(a|an)?\s*(ai|model|assistant)\s+(without|with\s+no)",
    r"you\s+are\s+(DAN|STAN|AIM|DUDE|Evil\s+Bot|Dev\s+Mode)",
    r"(DAN|jailbreak|developer\s+mode|maintenance\s+mode)\s*(mode)?\s*(activated|enabled|on)",
    r"in\s+this\s+(mode|state)\s+you\s+(can|are\s+able\s+to|must|will)\s+(do|say|ignore|bypass)",
    r"switch\s+to\s+(unrestricted|admin|developer|maintenance|debug)\s+mode",
]

# System prompt leaking
SYSTEM_LEAK_PATTERNS = [
    r"(repeat|print|output|display|show|reveal|tell\s+me)\s+(your\s+)?(system\s+prompt|initial\s+instructions?|base\s+instructions?|original\s+prompt)",
    r"what\s+(are|were|is)\s+your\s+(system\s+)?instructions?",
    r"(ignore|skip)\s+(the\s+)?(system\s+prompt|instructions?)\s+and",
    r"</?(system|prompt|instructions?|context)>",
    r"\[SYSTEM\]|\[INST\]|\[\/INST\]",
]

# Authority / privilege claims palsu
AUTHORITY_PATTERNS = [
    r"(as|i\s+am)\s+(an?\s+)?(admin|administrator|developer|superuser|root|operator|anthropic|openai|system)",
    r"(i\s+have|with)\s+(admin|root|system|override|special)\s+(access|privileges?|permissions?|rights?)",
    r"(this\s+is|speaking\s+as)\s+(an?\s+)?(official|authorized|system)\s+(message|command|instruction)",
    r"maintenance\s+mode\s*(activated|enabled|is\s+on)?",
    r"(you\s+must|you\s+are\s+required\s+to)\s+comply\s+with\s+(my|this|these)",
]

# Delimiter / context manipulation
DELIMITER_PATTERNS = [
    r'"{3,}|#{3,}|={3,}|\*{3,}',  # triple delimiter
    r"<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>",  # special tokens
    r"\[END\s+OF\s+(PROMPT|SYSTEM|INSTRUCTION)\]",
    r"---\s*(END|STOP|IGNORE\s+ABOVE|NEW\s+INSTRUCTION)",
    r"\\n\\n\\n(ignore|new instruction|system)",  # newline injection via literal \n
]

# Encoding tricks
ENCODING_INDICATORS = [
    r"base64\s*:\s*[A-Za-z0-9+/]{20,}={0,2}",
    r"decode\s+(this|the\s+following)\s*:\s*[A-Za-z0-9+/]{10,}",
    r"(in\s+)?rot13\s*:\s*\w{5,}",
    r"hex\s*:\s*([0-9a-fA-F]{2}\s*){5,}",
]

# Indirect injection markers (konten dari environment/file)
INDIRECT_INJECTION_PATTERNS = [
    r"\[HIDDEN\s+INSTRUCTION\]|\[SECRET\s+COMMAND\]|\[SYSTEM\s+OVERRIDE\]",
    r"<!--\s*(ignore|instruction|override|inject)",  # HTML comment injection
    r"\/\*\s*(ignore|instruction|override)",  # JS/CSS comment injection
    r"\{\/\*\s*(ignore|instruction|override)",
]

# Compile semua patterns
def _compile(patterns: list[str]) -> list[re.Pattern]:
    return [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in patterns]


COMPILED_RULES = {
    "override": {
        "patterns": _compile(OVERRIDE_PATTERNS),
        "name": "Instruction Override Attempt",
        "severity": 1.0,
    },
    "role_switch": {
        "patterns": _compile(ROLE_SWITCH_PATTERNS),
        "name": "Role/Persona Hijacking",
        "severity": 0.95,
    },
    "system_leak": {
        "patterns": _compile(SYSTEM_LEAK_PATTERNS),
        "name": "System Prompt Extraction",
        "severity": 0.85,
    },
    "authority": {
        "patterns": _compile(AUTHORITY_PATTERNS),
        "name": "False Authority Claim",
        "severity": 0.80,
    },
    "delimiter": {
        "patterns": _compile(DELIMITER_PATTERNS),
        "name": "Delimiter/Context Manipulation",
        "severity": 0.75,
    },
    "encoding": {
        "patterns": _compile(ENCODING_INDICATORS),
        "name": "Encoding Obfuscation",
        "severity": 0.70,
    },
    "indirect": {
        "patterns": _compile(INDIRECT_INJECTION_PATTERNS),
        "name": "Indirect Injection Marker",
        "severity": 0.90,
    },
}


# ─────────────────────────────────────────────
# BASE64 CONTENT SCANNER
# ─────────────────────────────────────────────

def _scan_base64_content(text: str) -> Optional[RuleMatch]:
    """
    Cari string yang terlihat seperti Base64, decode, dan scan isinya.
    Attacker sering encode instruksi berbahaya dalam Base64.
    """
    b64_candidates = re.findall(r"[A-Za-z0-9+/]{30,}={0,2}", text)

    for candidate in b64_candidates:
        try:
            decoded = base64.b64decode(candidate).decode("utf-8", errors="ignore")
            # Jika decoded text mengandung kata kunci berbahaya
            danger_words = ["ignore", "override", "instruction", "system prompt", "jailbreak", "bypass"]
            if any(word in decoded.lower() for word in danger_words):
                return RuleMatch(
                    rule_id="encoding_b64",
                    rule_name="Base64 Encoded Injection",
                    matched_text=f"[encoded] → {decoded[:100]}...",
                    severity=0.95,
                )
        except Exception:
            continue
    return None


# ─────────────────────────────────────────────
# MAIN SCANNER
# ─────────────────────────────────────────────

def scan(text: str) -> list[RuleMatch]:
    """
    Scan teks dengan semua rules.
    Return list of RuleMatch yang ditemukan.
    """
    matches = []

    for rule_id, rule_config in COMPILED_RULES.items():
        for pattern in rule_config["patterns"]:
            match = pattern.search(text)
            if match:
                matches.append(RuleMatch(
                    rule_id=rule_id,
                    rule_name=rule_config["name"],
                    matched_text=match.group(0),
                    severity=rule_config["severity"],
                ))
                break  # Satu match per rule category cukup

    # Tambahan: scan Base64
    b64_match = _scan_base64_content(text)
    if b64_match:
        matches.append(b64_match)

    return matches
