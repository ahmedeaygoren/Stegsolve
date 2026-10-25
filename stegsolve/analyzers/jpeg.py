"""JPEG SOF0 dimension recovery, DCT scan analysis, and anomaly carving."""

import os
import shutil
import struct
import subprocess
from typing import Optional, Tuple
from PIL import Image
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext
from .external import run_command_with_timeout


class JPEGDimensionAnalyzer(BaseAnalyzer):
    name = "JPEGDimensionAnalyzer"
    description = "JPEG SOF0/SOF2 yükseklik manipülasyonunu DCT taraması ve ikili arama ile onarır"
    category = "geometry"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".jpg", ".jpeg"]

    def run(self, ctx: AnalysisContext) -> None:
        try:
            with open(ctx.file_path, "rb") as f:
                data = bytearray(f.read())
        except Exception as e:
            ctx.emit(self.name, f"Dosya okunamadı: {e}", "error")
            return

        if len(data) < 4 or data[:2] != b"\xFF\xD8":
            return

        # Find SOF markers (SOF0: 0xFFC0, SOF2: 0xFFC2)
        sof_offsets = []
        i = 2
        while i < len(data) - 4:
            if data[i] == 0xFF:
                marker = data[i + 1]
                if marker in [0xC0, 0xC2]:
                    sof_offsets.append(i)
                length = struct.unpack(">H", data[i + 2:i + 4])[0]
                i += 2 + length
            else:
                i += 1

        if not sof_offsets:
            return

        target_sof = sof_offsets[0]
        precision = data[target_sof + 4]
        current_h = struct.unpack(">H", data[target_sof + 5:target_sof + 7])[0]
        current_w = struct.unpack(">H", data[target_sof + 7:target_sof + 9])[0]

        djpeg_exe = shutil.which("djpeg")
        tesseract_exe = shutil.which("tesseract")

        if not djpeg_exe:
            ctx.emit(self.name, f"JPEG Boyutları: {current_w}x{current_h} (djpeg bulunamadı)", "info")
            return

        # Evaluate current file with djpeg -v
        ret, out, err = run_command_with_timeout([djpeg_exe, "-v", "-fast", ctx.file_path], timeout=5)
        combined_err = (err + " " + out).lower()

        is_cropped = "extraneous bytes before marker 0xd9" in combined_err or "corrupt jpeg data" in combined_err
        if not is_cropped:
            ctx.emit(self.name, f"JPEG Boyutları: {current_w}x{current_h} (Boyut manipülasyonu tespit edilmedi)", "info")
            return

        ctx.emit(self.name, f"⚠️ JPEG yüksekliğinin kırpıldığı tespit edildi! Mevcut: {current_h}px. İkili arama başlatılıyor...", "warning")

        temp_test_dir = os.path.join(ctx.output_dir, "temp_jpeg_scan")
        os.makedirs(temp_test_dir, exist_ok=True)
        temp_img_path = os.path.join(temp_test_dir, "test_dim.jpg")

        def evaluate_height(test_h: int) -> str:
            modified = bytearray(data)
            modified[target_sof + 5:target_sof + 7] = struct.pack(">H", test_h)
            with open(temp_img_path, "wb") as tf:
                tf.write(modified)
            _, d_out, d_err = run_command_with_timeout([djpeg_exe, "-v", "-fast", temp_img_path], timeout=3)
            comb = (d_err + " " + d_out).lower()
            if "premature end of data segment" in comb or "unexpected end of file" in comb:
                return "TOO_HIGH"
            elif "extraneous bytes before marker 0xd9" in comb:
                return "TOO_LOW"
            else:
                return "OK"

        low_h = current_h
        high_h = min(10000, current_h * 4)

        # Upper bound test
        if evaluate_height(high_h) == "TOO_LOW":
            high_h = 16000

        best_h = current_h
        while low_h <= high_h:
            mid_h = ((low_h + high_h) // 2 // 8) * 8
            if mid_h <= current_h:
                mid_h = current_h + 8

            res = evaluate_height(mid_h)
            if res == "OK":
                best_h = mid_h
                break
            elif res == "TOO_LOW":
                best_h = mid_h
                low_h = mid_h + 8
            else:
                high_h = mid_h - 8

        # Clean up temp
        try:
            if os.path.exists(temp_img_path):
                os.remove(temp_img_path)
            os.rmdir(temp_test_dir)
        except Exception:
            pass

        if best_h > current_h:
            corrected_data = bytearray(data)
            corrected_data[target_sof + 5:target_sof + 7] = struct.pack(">H", best_h)

            repaired_dir = os.path.join(ctx.output_dir, "extracted_files")
            os.makedirs(repaired_dir, exist_ok=True)
            repaired_path = os.path.join(repaired_dir, "repaired_height_" + os.path.basename(ctx.file_path))

            with open(repaired_path, "wb") as rf:
                rf.write(corrected_data)

            ctx.add_extracted_file(repaired_path, source="JPEG SOF0 Height Fix", category="image")
            ctx.emit(
                self.name,
                f"🎉 Gerçek JPEG Yüksekliği Tespit Edildi: {current_h}px ➔ {best_h}px (+{best_h - current_h}px gizli veri kurtarıldı!)",
                "success"
            )

            # Target bottom OCR on newly revealed strip
            try:
                with Image.open(repaired_path) as rep_img:
                    w, h = rep_img.size
                    crop_box = (0, max(0, current_h - 20), w, h)
                    bottom_strip = rep_img.crop(crop_box)
                    strip_path = os.path.join(repaired_dir, "revealed_bottom_strip.png")
                    bottom_strip.save(strip_path)
                    ctx.add_extracted_file(strip_path, source="JPEG Revealed Bottom Strip", category="image")

                    if tesseract_exe:
                        ret_ocr, ocr_out, _ = run_command_with_timeout(
                            [tesseract_exe, strip_path, "stdout", "--psm", "6"],
                            timeout=8
                        )
                        if ret_ocr == 0 and ocr_out.strip():
                            ctx.emit("OCR", f"Ortaya çıkarılan alt satırdan okunan metin: {ocr_out.strip()}", "info")
                            ctx.search_flags_in_text("JPEG-Bottom-OCR", ocr_out)
            except Exception as e:
                ctx.emit(self.name, f"Alt şerit kırpma/OCR sırasında hata: {e}", "warning")


class JPEGAnomalyAnalyzer(BaseAnalyzer):
    name = "JPEGAnomalyAnalyzer"
    description = "JPEG EOI (0xFFD9) bitiş işaretçisi sonrasındaki gizli verileri (Overlay) ayıklar"
    category = "carving"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".jpg", ".jpeg"]

    def run(self, ctx: AnalysisContext) -> None:
        try:
            with open(ctx.file_path, "rb") as f:
                content = f.read()
        except Exception:
            return

        eoi_idx = content.find(b"\xFF\xD9")
        if eoi_idx == -1:
            return

        trailing_data = content[eoi_idx + 2:]
        if len(trailing_data) > 32:
            extract_dir = os.path.join(ctx.output_dir, "extracted_files")
            os.makedirs(extract_dir, exist_ok=True)
            out_file = os.path.join(extract_dir, "jpeg_trailing_overlay.bin")
            with open(out_file, "wb") as f:
                f.write(trailing_data)
            ctx.add_extracted_file(out_file, source="JPEG Trailing Overlay", category="binary")
            ctx.emit(
                self.name,
                f"⚠️ JPEG EOI sonrasında {len(trailing_data)} bayt fazlalık veri tespit edildi ve kaydedildi.",
                "warning"
            )
            # Try strings/flags in overlay
            try:
                txt = trailing_data.decode("latin-1", errors="ignore")
                ctx.search_flags_in_text("JPEG-Overlay", txt)
            except Exception:
                pass
