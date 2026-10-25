"""Base Analyzer abstract interface for Stegsolve plugins."""

from abc import ABC, abstractmethod
import time
from typing import Optional
from .models import AnalysisContext


class BaseAnalyzer(ABC):
    """Abstract base class for all Stegsolve analyzers."""

    name: str = "BaseAnalyzer"
    description: str = ""
    category: str = "general"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        """Determines if this analyzer can run on the target file type."""
        return True

    @abstractmethod
    def run(self, ctx: AnalysisContext) -> None:
        """Executes the analysis routine."""
        pass

    def execute(self, ctx: AnalysisContext) -> float:
        """Wrapper to measure execution time, handle errors, and emit progress."""
        if not self.can_analyze(ctx):
            return 0.0

        ctx.emit(
            stage=self.name,
            message=f"[{self.name}] Analiz başlatılıyor...",
            level="info"
        )
        t0 = time.time()
        try:
            self.run(ctx)
            elapsed = time.time() - t0
            ctx.emit(
                stage=self.name,
                message=f"[✓] [{self.name}] Tamamlandı ({elapsed:.2f}s)",
                level="info"
            )
            return elapsed
        except Exception as e:
            elapsed = time.time() - t0
            ctx.emit(
                stage=self.name,
                message=f"[!] [{self.name}] Hata ({elapsed:.2f}s): {str(e)}",
                level="error"
            )
            return elapsed
