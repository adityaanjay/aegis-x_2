"""Detector registry: auto-discovers detector modules, validates them, loads plugins.

A detector module lives in a category package (e.g. aegis/detectors/xss/) and
exports either a `DETECTORS` list of BaseDetector subclasses or simply defines
such subclasses at module level. External plugins (plain .py files in the
plugins/ directory) follow the same contract.
"""
from __future__ import annotations

import importlib
import importlib.util
import pkgutil
from pathlib import Path
from typing import Any, Optional, Type

from . import models as m


class DetectionContext:
    """Everything a detector may use. Created fresh per detector run group."""

    def __init__(
        self,
        config: m.ScanConfig,
        http: Any,
        pages: list[m.CrawlPage],
        endpoints: list[m.Endpoint],
        parameters: list[m.Parameter],
        js_intel: list[m.JSIntel],
        technologies: list[m.Technology],
        findings: list[m.Finding],
        evidence_store: Any,
        scan_id: str,
        response_headers: Optional[dict[str, dict[str, str]]] = None,
    ):
        self.config = config
        self.http = http
        self.pages = pages
        self.endpoints = endpoints
        self.parameters = parameters
        self.js_intel = js_intel
        self.technologies = technologies
        self.findings = findings
        self.evidence = evidence_store
        self.scan_id = scan_id
        self.response_headers = response_headers or {}

    def add_evidence(self, finding_id: str, **kwargs) -> m.Evidence:
        return self.evidence.add(finding_id=finding_id, **kwargs)


class BaseDetector:
    """Contract for every detector. Subclasses must define real logic in detect()."""

    id: str = ""
    name: str = ""
    category: str = "general"
    description: str = ""
    default_severity: m.Severity = m.Severity.LOW
    default_status: m.FindingStatus = m.FindingStatus.POTENTIAL
    requires_test_mode: bool = False
    input_requirements: list[str] = []
    references: list[str] = []
    tags: list[str] = []
    fp_possibilities: list[str] = []

    def describe(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "severity": self.default_severity.value,
            "active": self.requires_test_mode,
            "input_requirements": self.input_requirements,
            "tags": self.tags,
        }

    def validate_contract(self) -> list[str]:
        problems = []
        if not self.id or " " in self.id:
            problems.append(f"detector {self.__class__.__name__} has invalid id '{self.id}'")
        if not self.name:
            problems.append(f"detector {self.id} missing name")
        if not self.description:
            problems.append(f"detector {self.id} missing description")
        if not self.input_requirements:
            problems.append(f"detector {self.id} missing input_requirements")
        if not self.fp_possibilities:
            problems.append(f"detector {self.id} missing fp_possibilities")
        return problems

    async def detect(self, ctx: DetectionContext) -> list[m.Finding]:
        raise NotImplementedError

    async def run(self, ctx: DetectionContext) -> tuple[list[m.Finding], list[str]]:
        if self.requires_test_mode and not ctx.config.test_mode:
            return [], []
        errors: list[str] = []
        try:
            findings = await self.detect(ctx)
        except Exception as exc:  # a broken detector must never kill the scan
            errors.append(f"{self.id}: {exc.__class__.__name__}: {exc}")
            findings = []
        for f in findings:
            f.detector_id = f.detector_id or self.id
            f.category = f.category or self.category
            f.scan_id = ctx.scan_id
            f.references = f.references or list(self.references)
            f.fp_possibilities = f.fp_possibilities or list(self.fp_possibilities)
            f.severity = f.severity or self.default_severity
        return findings, errors


class DetectorRegistry:
    def __init__(self) -> None:
        self._detectors: dict[str, BaseDetector] = {}

    def register(self, cls: Type[BaseDetector]) -> BaseDetector:
        instance = cls()
        problems = instance.validate_contract()
        if problems:
            raise ValueError("; ".join(problems))
        if instance.id in self._detectors:
            raise ValueError(f"duplicate detector id '{instance.id}'")
        self._detectors[instance.id] = instance
        return instance

    def register_module(self, module) -> int:
        count = 0
        classes = getattr(module, "DETECTORS", None)
        if classes is None:
            classes = [
                obj
                for name, obj in vars(module).items()
                if isinstance(obj, type)
                and issubclass(obj, BaseDetector)
                and obj is not BaseDetector
                and obj.__module__ == module.__name__
            ]
        for cls in classes:
            self.register(cls)
            count += 1
        return count

    def load_builtin(self) -> int:
        import aegis.detectors as detectors_pkg

        count = 0
        for info in pkgutil.walk_packages(detectors_pkg.__path__, prefix=detectors_pkg.__name__ + "."):
            if info.ispkg:
                continue
            try:
                module = importlib.import_module(info.name)
            except Exception as exc:
                raise RuntimeError(f"failed to import detector module {info.name}: {exc}") from exc
            count += self.register_module(module)
        return count

    def load_plugins(self, plugins_dir: Optional[str]) -> int:
        if not plugins_dir:
            return 0
        directory = Path(plugins_dir)
        if not directory.exists():
            return 0
        count = 0
        for path in sorted(directory.glob("*.py")):
            spec = importlib.util.spec_from_file_location(f"aegis_plugin_{path.stem}", path)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            count += self.register_module(module)
        return count

    def get(self, detector_id: str) -> Optional[BaseDetector]:
        return self._detectors.get(detector_id)

    def all(self) -> list[BaseDetector]:
        return list(self._detectors.values())

    def by_category(self) -> dict[str, list[BaseDetector]]:
        grouped: dict[str, list[BaseDetector]] = {}
        for det in self._detectors.values():
            grouped.setdefault(det.category, []).append(det)
        return grouped

    def __len__(self) -> int:
        return len(self._detectors)
