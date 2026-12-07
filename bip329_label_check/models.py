from __future__ import annotations
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional


class InputError(Exception):
    pass


@dataclass
class Finding:
    line: int
    severity: str
    code: str
    field: Optional[str]
    message: str


@dataclass
class ValidationReport:
    valid: bool
    strict: bool
    lines: int
    records: int
    errors: int
    warnings: int
    by_type: Dict[str, int]
    findings: List[Finding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            'valid': self.valid,
            'strict': self.strict,
            'summary': {
                'lines': self.lines,
                'records': self.records,
                'errors': self.errors,
                'warnings': self.warnings,
                'by_type': dict(sorted(self.by_type.items())),
            },
            'findings': [asdict(f) for f in self.findings],
        }
