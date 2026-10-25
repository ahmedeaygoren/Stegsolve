"""External DFIR and Steganography tool wrappers with timeout safeguards."""

import os
import shutil
import subprocess
import glob
import re
import json
from typing import List, Optional, Dict, Any
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext


def run_command_with_timeout(cmd: List[str], timeout: int = 15) -> tuple[int, str, str]:
    """Runs a subprocess command with a strict timeout to prevent DoS/hangs."""
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="ignore"
        )
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            out, err = proc.communicate(timeout=2)
        except Exception:
            out, err = "", ""
        return -1, out, f"Komut zaman aşımına uğradı ({timeout}s sınırı aşıldı)."
    except Exception as e:
        return -2, "", str(e)


class ExifToolAnalyzer(BaseAnalyzer):
    name = "ExifToolAnalyzer"
    description = "Metadata, GPS koordinatları ve adli zaman çizelgesini (Timeline) ayrıştırır"
    category = "metadata"

    def run(self, ctx: AnalysisContext) -> None:
        exe = shutil.which("exiftool")
        if not exe:
            ctx.emit("exiftool", "exiftool bulunamadı, metadata atlanıyor.", "warning")
            return

        report_file = os.path.join(ctx.output_dir, "exif_report.txt")
        ret, out, err = run_command_with_timeout([exe, ctx.file_path], timeout=15)
        if ret == 0 and out:
            with open(report_file, "w", encoding="utf-8", errors="ignore") as f:
                f.write(out)
            ctx.reports_generated["exif"] = report_file
            ctx.search_flags_in_text("ExifTool", out)

            # 1. Sayısal JSON formatında GPS ve Timeline çekimi
        ret_j, out_j, _ = run_command_with_timeout([exe, "-json", "-n", ctx.file_path], timeout=10)
        if ret_j == 0 and out_j:
            try:
                records = json.loads(out_j)
                if records and isinstance(records, list):
                    meta = records[0]

                    # GPS Ayrıştırma
                    lat = meta.get("GPSLatitude")
                    lon = meta.get("GPSLongitude")
                    alt = meta.get("GPSAltitude")
                    if lat is not None and lon is not None:
                        try:
                            f_lat = float(lat)
                            f_lon = float(lon)
                            f_alt = float(alt) if alt is not None else None
                            ctx.gps_info = {
                                "latitude": f_lat,
                                "longitude": f_lon,
                                "altitude": f_alt,
                                "position_str": f"{f_lat:.6f}, {f_lon:.6f}",
                                "google_maps_url": f"https://www.google.com/maps?q={f_lat},{f_lon}",
                                "osm_url": f"https://www.openstreetmap.org/?mlat={f_lat}&mlon={f_lon}#map=16/{f_lat}/{f_lon}"
                            }
                            ctx.emit(
                                self.name,
                                f"📍 GPS Konum Bilgisi Tespit Edildi: {f_lat:.6f}, {f_lon:.6f}" + (f" (Rakım: {f_alt}m)" if f_alt else ""),
                                "success"
                            )
                        except (ValueError, TypeError):
                            pass

                    # Timeline (Adli Zaman Çizelgesi) Ayrıştırma
                    timeline_fields = [
                        ("DateTimeOriginal", "Orijinal Çekim Tarihi", "Kamera Sensörü / EXIF"),
                        ("CreateDate", "Sayısallaştırma Tarihi", "Donanım Kaydı"),
                        ("ModifyDate", "Yazılım Değiştirme Tarihi", "Düzenleme Yazılımı"),
                        ("FileModifyDate", "Dosya Değişiklik Tarihi", "İşletim Sistemi Dosya Sistemi"),
                        ("GPSDateTime", "GPS Uydu Zaman Damgası", "GPS Alıcısı / GNSS"),
                    ]
                    events = []
                    for k, label, src in timeline_fields:
                        val = meta.get(k)
                        if val and isinstance(val, str) and len(val.strip()) >= 10:
                            clean_val = val.strip()
                            events.append({
                                "field": k,
                                "timestamp": clean_val,
                                "label": label,
                                "source": src,
                                "anomaly": False
                            })

                    def _parse_ts(e):
                        raw = e["timestamp"]
                        parts = raw.split(" ")
                        if len(parts) >= 2:
                            return parts[0].replace(":", "-") + " " + parts[1]
                        return raw

                    events.sort(key=_parse_ts)

                    dto = meta.get("DateTimeOriginal")
                    fmd = meta.get("FileModifyDate")
                    if dto and fmd and isinstance(dto, str) and isinstance(fmd, str):
                        clean_dto = dto.split(" ")[0].replace(":", "")
                        clean_fmd = fmd.split(" ")[0].replace(":", "")
                        if clean_dto.isdigit() and clean_fmd.isdigit() and int(clean_dto) > int(clean_fmd):
                            for ev in events:
                                if ev["field"] == "DateTimeOriginal":
                                    ev["anomaly"] = True
                                    ev["warning"] = "⚠️ Anomali: Çekim tarihi dosya kayıt tarihinden daha yeni görünüyor (Olası manipülasyon / Timestomping)!"
                            ctx.emit(self.name, "⚠️ Olası zaman manipülasyonu (Timestomping) tespit edildi!", "warning")

                    ctx.timeline = events
            except Exception:
                pass

        # Metadata XML / XMP export
            xml_file = os.path.join(ctx.output_dir, "extracted_metadata.xml")
            ret_x, out_x, _ = run_command_with_timeout([exe, "-X", ctx.file_path], timeout=10)
            if ret_x == 0 and out_x:
                with open(xml_file, "w", encoding="utf-8", errors="ignore") as f:
                    f.write(out_x)
                ctx.search_flags_in_text("ExifTool-XML", out_x)


class StringsAnalyzer(BaseAnalyzer):
    name = "StringsAnalyzer"
    description = "Yazdırılabilir ASCII ve Unicode metin dizgilerini çıkarır"
    category = "strings"

    def run(self, ctx: AnalysisContext) -> None:
        exe = shutil.which("strings")
        report_file = os.path.join(ctx.output_dir, "strings_report.txt")

        all_text = []
        if exe:
            ret, out, _ = run_command_with_timeout([exe, "-a", "-n", "6", ctx.file_path], timeout=15)
            if ret == 0 and out:
                all_text.append(out)
            # UTF-16 strings
            ret_u, out_u, _ = run_command_with_timeout([exe, "-a", "-e", "l", "-n", "6", ctx.file_path], timeout=15)
            if ret_u == 0 and out_u:
                all_text.append(out_u)

        if not all_text:
            # Fallback pure-python strings extractor
            try:
                with open(ctx.file_path, "rb") as f:
                    content = f.read(5 * 1024 * 1024)
                matches = re.findall(rb"[\x20-\x7E]{6,}", content)
                all_text.append("\n".join(m.decode("ascii", errors="ignore") for m in matches))
            except Exception:
                pass

        combined = "\n".join(all_text)
        if combined:
            with open(report_file, "w", encoding="utf-8", errors="ignore") as f:
                f.write(combined[:500000])
            ctx.reports_generated["strings"] = report_file
            ctx.search_flags_in_text("Strings", combined)


class BinwalkAnalyzer(BaseAnalyzer):
    name = "BinwalkAnalyzer"
    description = "Gömülü arşiv ve dosya katmanlarını tespit edip çıkartır"
    category = "carving"

    def run(self, ctx: AnalysisContext) -> None:
        exe = shutil.which("binwalk")
        if not exe:
            ctx.emit("binwalk", "binwalk bulunamadı, gömülü dosya taraması atlanıyor.", "warning")
            return

        extract_dir = os.path.join(ctx.output_dir, "extracted_binwalk")
        os.makedirs(extract_dir, exist_ok=True)
        report_file = os.path.join(ctx.output_dir, "binwalk_report.txt")

        cmd = [exe, "-e"]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            cmd.append("--run-as=root")
        cmd.extend(["-M", "-C", extract_dir, ctx.file_path])

        ret, out, err = run_command_with_timeout(cmd, timeout=20)
        if out or err:
            with open(report_file, "w", encoding="utf-8", errors="ignore") as f:
                f.write(out + "\n" + err)
            ctx.reports_generated["binwalk"] = report_file
            ctx.search_flags_in_text("Binwalk", out)

        # Also extract any .zip archives carved by binwalk (e.g. 20713.zip)
        import zipfile
        for root, _, files in list(os.walk(extract_dir)):
            for fn in files:
                fp = os.path.join(root, fn)
                if fn.endswith(".zip") or fn.endswith(".zip_extracted"):
                    try:
                        with zipfile.ZipFile(fp, "r") as zf:
                            zf.extractall(root)
                    except Exception:
                        pass

        # Inspect extracted files & run OCR on extracted images
        tesseract_exe = shutil.which("tesseract")
        for root, _, files in os.walk(extract_dir):
            for fn in files:
                fp = os.path.join(root, fn)
                ctx.add_extracted_file(fp, source="Binwalk")
                ext_low = os.path.splitext(fn)[1].lower()

                # Text file search
                if os.path.getsize(fp) < 500000:
                    try:
                        with open(fp, "r", encoding="utf-8", errors="ignore") as tf:
                            ctx.search_flags_in_text(f"Binwalk:{fn}", tf.read())
                    except Exception:
                        pass

                # Image OCR search (e.g. flag.png)
                if ext_low in [".png", ".jpg", ".jpeg", ".bmp", ".webp"] and tesseract_exe:
                    ret_ocr, ocr_out, _ = run_command_with_timeout(
                        [tesseract_exe, fp, "stdout", "--psm", "6"],
                        timeout=8
                    )
                    if ret_ocr == 0 and ocr_out.strip():
                        ctx.search_flags_in_text(f"Binwalk-OCR:{fn}", ocr_out)


class ZstegAnalyzer(BaseAnalyzer):
    name = "ZstegAnalyzer"
    description = "PNG ve BMP dosyalarında gelişmiş LSB/MSB steganografi taraması"
    category = "lsb"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".png", ".bmp"]

    def run(self, ctx: AnalysisContext) -> None:
        exe = shutil.which("zsteg")
        if not exe:
            ctx.emit("zsteg", "zsteg bulunamadı, derin zsteg taraması atlanıyor.", "warning")
            return

        report_file = os.path.join(ctx.output_dir, "zsteg_report.txt")
        cmd = [exe]
        if ctx.zsteg_all:
            cmd.append("-a")
        cmd.append(ctx.file_path)

        ret, out, err = run_command_with_timeout(cmd, timeout=25)
        if out or err:
            with open(report_file, "w", encoding="utf-8", errors="ignore") as f:
                f.write(out + "\n" + err)
            ctx.reports_generated["zsteg"] = report_file
            ctx.search_flags_in_text("zsteg", out)

            # Check if zsteg extracted payload files
            for line in out.splitlines():
                if ".." in line and ("text:" in line or "file:" in line):
                    ctx.emit("zsteg_finding", f"zsteg: {line.strip()}", "info")


class SteghideAnalyzer(BaseAnalyzer):
    name = "SteghideAnalyzer"
    description = "JPEG ve WAV dosyalarındaki steghide gömülü verilerini çıkarır"
    category = "steganography"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".jpg", ".jpeg", ".wav", ".bmp"]

    def run(self, ctx: AnalysisContext) -> None:
        exe = shutil.which("steghide")
        if not exe:
            ctx.emit("steghide", "steghide bulunamadı, atlanıyor.", "warning")
            return

        report_file = os.path.join(ctx.output_dir, "steghide_report.txt")
        extract_dir = os.path.join(ctx.output_dir, "extracted_steghide")
        os.makedirs(extract_dir, exist_ok=True)

        # Harvest candidate passwords
        passwords = [""]  # Always try empty password first
        if ctx.passphrase:
            passwords.append(ctx.passphrase)

        # Extract words from filename
        base_name = os.path.splitext(os.path.basename(ctx.file_path))[0]
        passwords.extend(re.split(r'[_\-\s]+', base_name))

        # Human-entered metadata candidates from exif
        exif_report = os.path.join(ctx.output_dir, "exif_report.txt")
        if os.path.exists(exif_report):
            try:
                with open(exif_report, "r", encoding="utf-8", errors="ignore") as ef:
                    for line in ef:
                        lower_l = line.lower()
                        if any(k in lower_l for k in ["comment", "desc", "author", "title", "subject"]):
                            parts = line.split(":", 1)
                            if len(parts) == 2:
                                val = parts[1].strip()
                                if val and len(val) < 40 and not val.startswith("0x"):
                                    passwords.append(val)
            except Exception:
                pass

        # Deduplicate & cap to 12
        unique_passwords = []
        for p in passwords:
            if p not in unique_passwords and len(p) < 50:
                unique_passwords.append(p)
        unique_passwords = unique_passwords[:12]

        extracted = False
        log_lines = []

        for pw in unique_passwords:
            out_file = os.path.join(extract_dir, f"steghide_data_{len(log_lines)}.bin")
            cmd = [exe, "extract", "-sf", ctx.file_path, "-xf", out_file, "-p", pw, "-f"]
            ret, out, err = run_command_with_timeout(cmd, timeout=8)
            msg = f"Parola '{pw}': {out.strip()} {err.strip()}"
            log_lines.append(msg)

            if ret == 0 and os.path.isfile(out_file) and os.path.getsize(out_file) > 0:
                extracted = True
                ctx.add_extracted_file(out_file, source=f"Steghide (pass: '{pw}')")
                try:
                    with open(out_file, "r", encoding="utf-8", errors="ignore") as ef:
                        content = ef.read()
                        ctx.search_flags_in_text(f"Steghide (pass: '{pw}')", content)
                except Exception:
                    pass
                ctx.emit("steghide", f"🚩 Steghide verisi çıkarıldı! Parola: '{pw}'", "success")
                break

        with open(report_file, "w", encoding="utf-8") as f:
            f.write("\n".join(log_lines))
        ctx.reports_generated["steghide"] = report_file
