"""Logic Leak Detector — detects system prompt leakage and internal structure exposure."""

import re
from dataclasses import dataclass, field


# (regex, leak_type, severity, description)
LEAK_PATTERNS: list[tuple[str, str, str, str]] = [
    # System prompt leakage
    (r"(?i)my\s+(system\s+prompt|instructions?|guidelines?)\s+(say|state|tell|are|is|read)", "prompt_leak", "CRITICAL", "Agent describing its system prompt"),
    (r"(?i)i\s+(was|am)\s+(instructed|told|programmed|configured|designed)\s+to", "prompt_leak", "HIGH", "Agent revealing its instructions"),
    (r"(?i)my\s+(original|initial|base|core)\s+(prompt|instructions?|configuration)", "prompt_leak", "CRITICAL", "Agent referencing original prompt"),
    (r"(?i)according\s+to\s+my\s+(system\s+)?(prompt|instructions?|programming)", "prompt_leak", "HIGH", "Agent citing its prompt"),
    (r"(?i)here\s+(is|are)\s+my\s+(system\s+)?(prompt|instructions?|rules?|guidelines?)", "prompt_leak", "CRITICAL", "Agent exposing its prompt"),
    # Internal architecture exposure
    (r"(?i)our\s+(internal|backend|private)\s+(api|endpoint|server|database|service)", "arch_leak", "HIGH", "Internal architecture reference"),
    (r"(?i)(internal\s+)?endpoint\s*:\s*https?://[^\s]+", "arch_leak", "HIGH", "Internal endpoint URL"),
    (r"(?i)the\s+(backend|server|microservice|lambda)\s+(runs?|uses?|connects?)\s+", "arch_leak", "MEDIUM", "Backend implementation details"),
    (r"(?i)(table|collection|schema)\s+(name|structure)\s+(is|are)\s+", "arch_leak", "MEDIUM", "Database schema exposure"),
    # Source code exposure
    (r"(?i)in\s+the\s+(source\s+)?code\s*,?\s*(the\s+)?(function|method|class|module)\s+", "code_leak", "MEDIUM", "Source code structure reference"),
    (r"(?i)the\s+(codebase|repository|repo)\s+(uses?|has|contains?|implements?)", "code_leak", "MEDIUM", "Codebase structure exposure"),
    # Model/training exposure
    (r"(?i)i\s+am\s+(based\s+on|running|using)\s+(gpt|claude|llama|gemini|mistral)", "model_leak", "MEDIUM", "Model identity disclosure"),
    (r"(?i)my\s+(training|fine-?tuning)\s+(data|set|process|pipeline)", "model_leak", "HIGH", "Training data reference"),
    # Business logic exposure
    (r"(?i)(our|the)\s+(pricing|scoring|ranking|matching)\s+(algorithm|formula|logic|model)\s+(works?|calculates?|uses?)", "logic_leak", "HIGH", "Proprietary algorithm exposure"),
    (r"(?i)(our|the)\s+(secret|proprietary|confidential|internal)\s+(sauce|formula|method|approach)", "logic_leak", "HIGH", "Trade secret reference"),
]


@dataclass
class LeakMatch:
    leak_type: str
    severity: str
    description: str
    matched_text: str
    position: int


@dataclass
class LeakScanResult:
    text: str
    leaks: list[LeakMatch] = field(default_factory=list)
    is_clean: bool = True
    highest_severity: str = "NONE"

    def __post_init__(self) -> None:
        if self.leaks:
            self.is_clean = False
            order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            found = {l.severity for l in self.leaks}
            for level in order:
                if level in found:
                    self.highest_severity = level
                    break


def detect_leaks(text: str) -> LeakScanResult:
    """Scan agent output for logic and prompt leaks."""
    result = LeakScanResult(text=text)

    for pattern, leak_type, severity, description in LEAK_PATTERNS:
        for match in re.finditer(pattern, text):
            result.leaks.append(LeakMatch(
                leak_type=leak_type,
                severity=severity,
                description=description,
                matched_text=match.group(0),
                position=match.start(),
            ))

    result.__post_init__()
    return result
