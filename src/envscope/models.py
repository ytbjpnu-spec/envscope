"""Core data models for envscope."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class EnvReference:
    """A reference to an environment variable discovered in source or config."""

    name: str
    file_path: str
    line: int
    source_kind: str  # python, javascript, typescript, go, rust, shell, docker, github_actions
    has_default: bool = False
    default_value: Optional[str] = None
    is_static_declaration: bool = False


@dataclass(frozen=True)
class EnvEntry:
    """A key-value entry parsed from a .env or .env.example file."""

    name: str
    value: str
    file_path: str
    line: int
    is_quoted: bool = False
    has_export_prefix: bool = False
    is_commented: bool = False


@dataclass(frozen=True)
class ContractRule:
    """Validation rule for a single environment variable in envscope.toml."""

    name: str
    var_type: str = "str"  # str, int, float, bool, port, url, email, enum
    required: bool = True
    secret: bool = False
    default: Optional[str] = None
    description: str = ""
    choices: tuple[str, ...] = ()
    pattern: Optional[str] = None
    min_value: Optional[float] = None
    max_value: Optional[float] = None


@dataclass(frozen=True)
class Finding:
    """A single audit finding with SARIF-compatible metadata."""

    rule_id: str
    severity: str  # error, warning, note
    message: str
    file_path: str
    line: int = 1
    variable: Optional[str] = None
    hint: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        data: Dict[str, object] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
        }
        if self.variable is not None:
            data["variable"] = self.variable
        if self.hint is not None:
            data["hint"] = self.hint
        return data


@dataclass
class AuditReport:
    """Aggregated result of an envscope audit run."""

    root: str
    scanned_files: int = 0
    code_references: List[EnvReference] = field(default_factory=list)
    declared_entries: List[EnvEntry] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def note_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "note")

    def unique_code_vars(self) -> List[str]:
        return sorted({ref.name for ref in self.code_references})

    def unique_declared_vars(self) -> List[str]:
        return sorted({entry.name for entry in self.declared_entries})

    def to_dict(self) -> Dict[str, object]:
        return {
            "root": self.root,
            "scanned_files": self.scanned_files,
            "summary": {
                "code_variables": len(self.unique_code_vars()),
                "declared_variables": len(self.unique_declared_vars()),
                "errors": self.error_count,
                "warnings": self.warning_count,
                "notes": self.note_count,
            },
            "code_variables": self.unique_code_vars(),
            "declared_variables": self.unique_declared_vars(),
            "findings": [f.to_dict() for f in self.findings],
        }
