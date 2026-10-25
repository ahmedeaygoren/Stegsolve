#!/usr/bin/env python3
"""
Stegsolve v2.0 - Siber Güvenlik, CTF & Adli Bilişim (DFIR) Steganografi Platformu
Modüler mimari (stegsolve paketi) için geriye dönük uyumlu CLI ve sarmalayıcı arayüz.
"""

import os
import sys
import argparse
import webbrowser
from typing import Optional, List, Dict, Any

from stegsolve.core.engine import StegoEngine
from stegsolve.core.models import AnalysisContext
from stegsolve.report.builder import ReportBuilder


class StegoAnalyzer:
    """Geriye dönük uyumluluk sarmalayıcısı (StegoEngine entegreli)."""

    def __init__(
        self,
        file_path: str,
        output_dir: Optional[str] = None,
        save_separate: bool = True,
        passphrase: Optional[str] = None,
        wordlist: Optional[str] = None,
        zsteg_all: bool = False,
        open_browser: bool = True
    ) -> None:
        self.file_path = os.path.abspath(file_path)
        self.save_separate = save_separate
        self.passphrase = passphrase
        self.wordlist = wordlist
        self.zsteg_all = zsteg_all
        self.open_browser = open_browser

        if output_dir is None:
            base_name = os.path.splitext(os.path.basename(file_path))[0]
            ts = os.popen('date +"%Y%m%d_%H%M%S" 2>/dev/null').read().strip()
            if not ts:
                import datetime
                ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            self.output_dir = os.path.abspath(f"{base_name}_{ts}_reports")
        else:
            self.output_dir = os.path.abspath(output_dir)

        os.makedirs(self.output_dir, exist_ok=True)

        self.engine = StegoEngine()
        self.file_hash = self.engine._calculate_sha256(self.file_path)
        self.file_type = os.path.splitext(self.file_path)[1].replace(".", "").lower()

        # Sonuç alanları
        self.flags: List[Dict[str, Any]] = []
        self.extracted_files_meta: List[Dict[str, Any]] = []
        self.decoded_findings: List[Dict[str, Any]] = []
        self.qr_findings: List[Dict[str, Any]] = []
        self.summary: Dict[str, Any] = {}

    def start_analysis(self) -> Dict[str, Any]:
        """Tüm analiz zincirini StegoEngine üzerinden koşturur."""
        print(f"=== SİBER İSTİHBARAT & ADLİ BİLİŞİM STEGANOGRAFİ MOTORU v2.0 ===")
        print(f"Hedef Dosya: {self.file_path}")
        print(f"Çıktı Klasörü: {self.output_dir}\n")

        def console_logger(ev):
            icon = "ℹ️"
            if ev.level == "success":
                icon = "🎉"
            elif ev.level == "warning":
                icon = "⚠️"
            elif ev.level == "error":
                icon = "❌"
            print(f"[{ev.progress}%] {icon} {ev.message}")

        self.summary = self.engine.analyze(
            file_path=self.file_path,
            output_dir=self.output_dir,
            passphrase=self.passphrase,
            zsteg_all=self.zsteg_all,
            save_separate=self.save_separate,
            event_callback=console_logger
        )

        self.flags = self.summary.get("flags", [])
        self.extracted_files_meta = self.summary.get("extracted_files", [])
        self.decoded_findings = self.summary.get("decoded_findings", [])
        self.qr_findings = self.summary.get("qr_findings", [])

        if self.open_browser:
            self.open_report_in_browser()

        return self.summary

    def open_report_in_browser(self) -> None:
        """Oluşturulan index.html raporunu tarayıcıda açar."""
        html_report_path = os.path.join(self.output_dir, "index.html")
        if os.path.exists(html_report_path):
            try:
                webbrowser.open(f"file://{html_report_path}")
            except Exception:
                pass

    # Geriye dönük uyumluluk tekil fonksiyonları
    def check_and_fix_png_ihdr(self):
        from stegsolve.analyzers.png import PNGChunkAnalyzer
        ctx = self._create_ctx()
        PNGChunkAnalyzer().execute(ctx)

    def check_and_fix_jpeg_dimensions(self):
        from stegsolve.analyzers.jpeg import JPEGDimensionAnalyzer
        ctx = self._create_ctx()
        JPEGDimensionAnalyzer().execute(ctx)

    def run_exiftool(self):
        from stegsolve.analyzers.external import ExifToolAnalyzer
        ctx = self._create_ctx()
        ExifToolAnalyzer().execute(ctx)

    def run_strings(self):
        from stegsolve.analyzers.external import StringsAnalyzer
        ctx = self._create_ctx()
        StringsAnalyzer().execute(ctx)

    def run_binwalk(self):
        from stegsolve.analyzers.external import BinwalkAnalyzer
        ctx = self._create_ctx()
        BinwalkAnalyzer().execute(ctx)

    def run_zsteg(self):
        from stegsolve.analyzers.external import ZstegAnalyzer
        ctx = self._create_ctx()
        ZstegAnalyzer().execute(ctx)

    def run_steghide(self):
        from stegsolve.analyzers.external import SteghideAnalyzer
        ctx = self._create_ctx()
        SteghideAnalyzer().execute(ctx)

    def analyze_bit_planes(self, path=None):
        from stegsolve.analyzers.visual import VisualAnalyzer
        ctx = self._create_ctx()
        if path:
            ctx.file_path = path
        VisualAnalyzer().execute(ctx)

    def _create_ctx(self) -> AnalysisContext:
        return AnalysisContext(
            file_path=self.file_path,
            output_dir=self.output_dir,
            file_type=self.file_type,
            file_sha256=self.file_hash,
            file_size=os.path.getsize(self.file_path),
            passphrase=self.passphrase,
            zsteg_all=self.zsteg_all
        )


def main():
    parser = argparse.ArgumentParser(
        description="Stegsolve v2.0 - Siber İstihbarat & DFIR Steganografi Platformu"
    )
    parser.add_argument("hedef", nargs="?", help="Analiz edilecek dosya yolu (örn: resim.png, ses.wav)")
    parser.add_argument("-o", "--output", help="Raporların kaydedileceği özel dizin yolu")
    parser.add_argument("-p", "--passphrase", help="Steghide veya şifreli payload için parola")
    parser.add_argument("-a", "--all", action="store_true", help="zsteg'i çok detaylı modda koştur (-a)")
    parser.add_argument("--no-browser", action="store_true", help="Analiz sonrası tarayıcıyı otomatik açma")

    args = parser.parse_args()

    hedef = args.hedef
    if not hedef:
        hedef = input("Analiz edilecek dosyanın yolunu girin: ").strip()

    if not hedef or not os.path.exists(hedef):
        print(f"[-] Hata: Dosya bulunamadı -> '{hedef}'")
        sys.exit(1)

    analyzer = StegoAnalyzer(
        file_path=hedef,
        output_dir=args.output,
        passphrase=args.passphrase,
        zsteg_all=args.all,
        open_browser=not args.no_browser
    )
    analyzer.start_analysis()


if __name__ == "__main__":
    main()
