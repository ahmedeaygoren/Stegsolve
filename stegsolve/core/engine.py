"""Stegsolve Core Engine and Orchestrator."""

import os
import hashlib
import time
from typing import List, Optional, Dict, Any, Callable

from .models import AnalysisContext, AnalysisEvent
from .base import BaseAnalyzer
from ..analyzers.external import (
    ExifToolAnalyzer,
    StringsAnalyzer,
    BinwalkAnalyzer,
    ZstegAnalyzer,
    SteghideAnalyzer
)
from ..analyzers.jpeg import JPEGDimensionAnalyzer, JPEGAnomalyAnalyzer
from ..analyzers.png import PNGChunkAnalyzer
from ..analyzers.lsb import SteppedLSBAnalyzer
from ..analyzers.visual import VisualAnalyzer
from ..analyzers.heatmap import EntropyHeatmapAnalyzer
from ..analyzers.decoder import DecodeWizardAnalyzer
from ..analyzers.audio import AudioAnalyzer
from ..analyzers.wav_lsb import WavLsbAnalyzer
from ..report.builder import ReportBuilder


class StegoEngine:
    """Orchestrates forensic & steganography analysis pipeline."""

    def __init__(self):
        self.analyzers: List[BaseAnalyzer] = []
        self._register_default_analyzers()

    def _register_default_analyzers(self):
        # 1. Metadata & Basic Strings
        self.analyzers.append(ExifToolAnalyzer())
        self.analyzers.append(StringsAnalyzer())

        # 2. Geometry & Header Integrity (JPEG & PNG)
        self.analyzers.append(PNGChunkAnalyzer())
        self.analyzers.append(JPEGDimensionAnalyzer())
        self.analyzers.append(JPEGAnomalyAnalyzer())

        # 3. Visual & Spatial Analysis
        self.analyzers.append(VisualAnalyzer())
        self.analyzers.append(EntropyHeatmapAnalyzer())

        # 4. Steganography Bit Extractors & Carvers
        self.analyzers.append(SteppedLSBAnalyzer())
        self.analyzers.append(ZstegAnalyzer())
        self.analyzers.append(BinwalkAnalyzer())
        self.analyzers.append(SteghideAnalyzer())

        # 5. Audio / Frequency Domain & PCM LSB
        self.analyzers.append(AudioAnalyzer())
        self.analyzers.append(WavLsbAnalyzer())

        # 6. Multi-Pass Decoder Wizard
        self.analyzers.append(DecodeWizardAnalyzer())

    def register_analyzer(self, analyzer: BaseAnalyzer):
        self.analyzers.append(analyzer)

    def analyze(
        self,
        file_path: str,
        output_dir: Optional[str] = None,
        passphrase: Optional[str] = None,
        zsteg_all: bool = False,
        save_separate: bool = True,
        event_callback: Optional[Callable[[AnalysisEvent], None]] = None,
        **kwargs
    ) -> Dict[str, Any]:
        """Runs the complete analysis pipeline on the given target file."""
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"Hedef dosya bulunamadı: {file_path}")

        # Setup output dir
        if not output_dir:
            base_name = os.path.splitext(os.path.basename(file_path))[0]
            ts = time.strftime("%Y%m%d_%H%M%S")
            output_dir = os.path.abspath(f"{base_name}_{ts}_reports")

        os.makedirs(output_dir, exist_ok=True)

        # File metadata
        file_size = os.path.getsize(file_path)
        sha256 = self._calculate_sha256(file_path)
        ext = os.path.splitext(file_path)[1].lower()

        ctx = AnalysisContext(
            file_path=file_path,
            output_dir=output_dir,
            file_type=ext.replace(".", ""),
            file_sha256=sha256,
            file_size=file_size,
            passphrase=passphrase,
            zsteg_all=zsteg_all,
            save_separate=save_separate
        )

        if event_callback:
            ctx.event_listeners.append(event_callback)

        ctx.emit(
            stage="start",
            message=f"🚀 Stegsolve Analizi Başlatıldı: {os.path.basename(file_path)} ({file_size:,} bayt)",
            level="info",
            progress=5
        )

        total_analyzers = len(self.analyzers)
        for idx, analyzer in enumerate(self.analyzers):
            pct = 10 + int((idx / total_analyzers) * 80)
            ctx.emit(
                stage="progress",
                message=f"Aşama {idx+1}/{total_analyzers}: {analyzer.description or analyzer.name}",
                level="info",
                progress=pct
            )
            analyzer.execute(ctx)

        # Build reports
        ctx.emit(
            stage="report",
            message="📊 Raporlar ve CTF Writeup dokümanı derleniyor...",
            level="info",
            progress=95
        )
        summary = ReportBuilder.generate_all(ctx)

        ctx.emit(
            stage="engine_done",
            message=f"✅ Motor Analizi Tamamlandı! Bulunan Bayraklar: {len(ctx.flags)}, Çıkarılan Dosyalar: {len(ctx.extracted_files)}",
            level="success",
            progress=98
        )

        return summary

    @staticmethod
    def _calculate_sha256(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
