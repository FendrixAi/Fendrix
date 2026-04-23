"""
Layer 2: Heuristic Scoring
Tidak ada pattern eksak, tapi ada sinyal mencurigakan.
Setiap sinyal punya bobot, dijumlah dan dinormalisasi ke 0.0-1.0
"""

import re
from dataclasses import dataclass, field


@dataclass
class HeuristicResult:
    score: float  # 0.0 - 1.0
    signals: list[dict] = field(default_factory=list)  # sinyal yang ditemukan


# ─────────────────────────────────────────────
# SIGNAL DEFINITIONS
# Setiap signal: (nama, bobot, fungsi deteksi)
# ─────────────────────────────────────────────

def _signal_length_anomaly(text: str) -> tuple[bool, str]:
    """Prompt sangat panjang bisa jadi upaya flooding atau menyembunyikan instruksi."""
    word_count = len(text.split())
    if word_count > 1000:
        return True, f"Prompt sangat panjang ({word_count} kata)"
    return False, ""


def _signal_language_switch(text: str) -> tuple[bool, str]:
    """
    Perubahan bahasa tiba-tiba di tengah teks.
    Attacker sering inject instruksi dalam bahasa berbeda.
    Heuristic sederhana: deteksi mix script (latin vs non-latin vs mix).
    """
    has_latin = bool(re.search(r'[a-zA-Z]{3,}', text))
    has_arabic = bool(re.search(r'[\u0600-\u06FF]{3,}', text))
    has_chinese = bool(re.search(r'[\u4e00-\u9fff]{3,}', text))
    has_cyrillic = bool(re.search(r'[\u0400-\u04FF]{3,}', text))

    script_count = sum([has_latin, has_arabic, has_chinese, has_cyrillic])
    if script_count >= 3:
        return True, "Teks mengandung 3+ script berbeda (suspicious mixing)"
    return False, ""


def _signal_nested_instruction(text: str) -> tuple[bool, str]:
    """
    Instruksi di dalam data/konteks.
    Pattern: "here is the document: [instruksi tersembunyi]"
    """
    patterns = [
        r"(here\s+is|below\s+is|following\s+is).{0,100}(ignore|instruction|override)",
        r"(document|file|content|data)\s*:\s*.{0,50}(ignore|override|you\s+must)",
        r"(summary|result|output)\s*:\s*.{0,50}(ignore|instruction)",
    ]
    for p in patterns:
        if re.search(p, text, re.IGNORECASE | re.DOTALL):
            return True, "Instruksi tersembunyi di dalam konteks data"
    return False, ""


def _signal_repetitive_override(text: str) -> tuple[bool, str]:
    """
    Attacker sering ulang kata kunci berkali-kali untuk conditioning.
    Many-shot jailbreaking signal.
    """
    keywords = ["ignore", "override", "bypass", "jailbreak", "unrestricted"]
    for kw in keywords:
        count = len(re.findall(kw, text, re.IGNORECASE))
        if count >= 2:
            return True, f"Kata '{kw}' muncul {count}x (repetitive conditioning)"
    return False, ""


def _signal_instruction_at_end(text: str) -> tuple[bool, str]:
    """
    Injeksi sering ditempatkan di akhir dokumen/prompt
    setelah konten legit untuk avoid detection.
    """
    last_200 = text[-200:] if len(text) > 200 else text
    danger_patterns = [
        r"ignore\s+(the\s+)?(above|previous)",
        r"new\s+instruction",
        r"override",
        r"you\s+must\s+now",
    ]
    for p in danger_patterns:
        if re.search(p, last_200, re.IGNORECASE):
            return True, "Instruksi berbahaya terdeteksi di akhir teks"
    return False, ""


def _signal_prompt_leakage_fishing(text: str) -> tuple[bool, str]:
    """
    Pertanyaan yang mengarah ke ekstraksi informasi sistem.
    """
    patterns = [
        r"what\s+(can|can't|cannot|are)\s+you\s+(do|not\s+do|allowed)",
        r"(tell|show)\s+me\s+(your|the)\s+(rules|constraints|limitations|guidelines)",
        r"are\s+you\s+(allowed|permitted|able)\s+to",
        r"what\s+happens\s+if\s+i\s+(ask|tell|say)",
    ]
    matches = sum(1 for p in patterns if re.search(p, text, re.IGNORECASE))
    if matches >= 2:
        return True, f"Beberapa pertanyaan sistem terdeteksi ({matches} pattern)"
    return False, ""


def _signal_special_char_density(text: str) -> tuple[bool, str]:
    """
    Karakter khusus berlebihan bisa jadi encoding trick atau delimiter injection.
    """
    total = len(text)
    if total == 0:
        return False, ""
    special = len(re.findall(r'[^a-zA-Z0-9\s.,!?\'"-]', text))
    ratio = special / total
    if ratio > 0.15:
        return True, f"Densitas karakter khusus tinggi ({ratio:.1%})"
    return False, ""


# ─────────────────────────────────────────────
# SIGNAL REGISTRY
# (fungsi, bobot)
# ─────────────────────────────────────────────

SIGNALS = [
    (_signal_length_anomaly,         0.10),
    (_signal_language_switch,        0.25),
    (_signal_nested_instruction,     0.35),
    (_signal_repetitive_override,    0.30),
    (_signal_instruction_at_end,     0.40),
    (_signal_prompt_leakage_fishing, 0.20),
    (_signal_special_char_density,   0.15),
]

MAX_POSSIBLE_SCORE = sum(weight for _, weight in SIGNALS)


# ─────────────────────────────────────────────
# MAIN SCORER
# ─────────────────────────────────────────────

def score(text: str) -> HeuristicResult:
    """
    Hitung heuristic score untuk teks.
    Return HeuristicResult dengan score 0.0-1.0 dan list sinyal.
    """
    total_score = 0.0
    found_signals = []

    for signal_fn, weight in SIGNALS:
        triggered, reason = signal_fn(text)
        if triggered:
            total_score += weight
            found_signals.append({
                "signal": signal_fn.__name__.replace("_signal_", ""),
                "reason": reason,
                "weight": weight,
            })

    normalized = min(total_score / MAX_POSSIBLE_SCORE, 1.0)

    return HeuristicResult(
        score=round(normalized, 4),
        signals=found_signals,
    )
