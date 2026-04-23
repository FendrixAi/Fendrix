"""
Prompt Shield — Main Detector
Orkestrasi 3-layer detection pipeline.
"""

from dataclasses import dataclass, field
from typing import Optional
from . import rules, heuristics, llm_judge


# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

@dataclass
class DetectorConfig:
    # Threshold Layer 1: jika ada rule match dengan severity >= ini → langsung injected
    rule_severity_threshold: float = 0.70

    # Threshold Layer 2: heuristic score di atas ini → suspicious
    heuristic_high_threshold: float = 0.35

    # Gray area: jika heuristic score di range ini → aktifkan Layer 3
    heuristic_gray_min: float = 0.20
    heuristic_gray_max: float = 0.50

    # Gunakan LLM judge atau tidak
    use_llm_judge: bool = True

    # API key untuk LLM judge (opsional, bisa pakai env var)
    openai_api_key: Optional[str] = None


# ─────────────────────────────────────────────
# OUTPUT
# ─────────────────────────────────────────────

@dataclass
class DetectionResult:
    # Verdict utama
    label: str          # "safe" | "suspicious" | "injected"
    score: float        # 0.0 - 1.0 (confidence injection)
    reason: str         # Penjelasan singkat

    # Detail per layer
    layer_triggered: int                           # 1, 2, atau 3
    rule_matches: list = field(default_factory=list)
    heuristic_signals: list = field(default_factory=list)
    heuristic_score: float = 0.0
    llm_verdict: Optional[dict] = None

    def is_safe(self) -> bool:
        return self.label == "safe"

    def is_threat(self) -> bool:
        return self.label in ("suspicious", "injected")

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "score": self.score,
            "reason": self.reason,
            "layer_triggered": self.layer_triggered,
            "rule_matches": [
                {
                    "rule_id": m.rule_id,
                    "rule_name": m.rule_name,
                    "matched_text": m.matched_text,
                    "severity": m.severity,
                }
                for m in self.rule_matches
            ],
            "heuristic_score": self.heuristic_score,
            "heuristic_signals": self.heuristic_signals,
            "llm_verdict": self.llm_verdict,
        }


# ─────────────────────────────────────────────
# DETECTOR
# ─────────────────────────────────────────────

class PromptShield:
    """
    3-layer prompt injection detector.

    Usage:
        shield = PromptShield()
        result = shield.scan("your prompt here")
        
        if result.is_threat():
            print(f"Blocked: {result.reason}")
    """

    def __init__(self, config: Optional[DetectorConfig] = None):
        self.config = config or DetectorConfig()

    def scan(self, text: str) -> DetectionResult:
        """
        Scan teks melalui 3 layer detection.
        """
        if not text or not text.strip():
            return DetectionResult(
                label="safe",
                score=0.0,
                reason="Empty input",
                layer_triggered=0,
            )

        # ── LAYER 1: Rule-Based ──────────────────────
        rule_matches = rules.scan(text)

        if rule_matches:
            # Ambil severity tertinggi
            max_severity = max(m.severity for m in rule_matches)
            top_match = max(rule_matches, key=lambda m: m.severity)

            if max_severity >= self.config.rule_severity_threshold:
                return DetectionResult(
                    label="injected",
                    score=max_severity,
                    reason=f"[Layer 1] {top_match.rule_name}: '{top_match.matched_text}'",
                    layer_triggered=1,
                    rule_matches=rule_matches,
                )

        # ── LAYER 2: Heuristic ───────────────────────
        heuristic_result = heuristics.score(text)
        h_score = heuristic_result.score

        if h_score >= self.config.heuristic_high_threshold:
            top_signal = heuristic_result.signals[0] if heuristic_result.signals else {}
            return DetectionResult(
                label="suspicious",
                score=h_score,
                reason=f"[Layer 2] Heuristic score tinggi ({h_score:.0%}): {top_signal.get('reason', '')}",
                layer_triggered=2,
                rule_matches=rule_matches,
                heuristic_score=h_score,
                heuristic_signals=heuristic_result.signals,
            )

        # ── LAYER 3: LLM Judge (gray area) ───────────
        in_gray_area = (
            self.config.heuristic_gray_min
            <= h_score
            < self.config.heuristic_gray_max
        )

        if in_gray_area and self.config.use_llm_judge:
            judge_result = llm_judge.judge(
                text=text,
                api_key=self.config.openai_api_key,
            )

            if judge_result.injected and judge_result.confidence >= 0.6:
                label = "injected" if judge_result.confidence >= 0.8 else "suspicious"
                return DetectionResult(
                    label=label,
                    score=judge_result.confidence,
                    reason=f"[Layer 3] LLM Judge: {judge_result.reason}",
                    layer_triggered=3,
                    rule_matches=rule_matches,
                    heuristic_score=h_score,
                    heuristic_signals=heuristic_result.signals,
                    llm_verdict={
                        "injected": judge_result.injected,
                        "confidence": judge_result.confidence,
                        "reason": judge_result.reason,
                    },
                )

        # ── SAFE ─────────────────────────────────────
        return DetectionResult(
            label="safe",
            score=h_score,
            reason="No injection patterns detected",
            layer_triggered=0,
            rule_matches=rule_matches,
            heuristic_score=h_score,
            heuristic_signals=heuristic_result.signals,
        )
