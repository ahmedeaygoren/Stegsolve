import os
import re
import io
import sys
import uuid
import json
import html
import shutil
import asyncio
import datetime
import contextlib
import wave
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Query, BackgroundTasks
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse, StreamingResponse, Response
from fastapi.staticfiles import StaticFiles

from stegsolve.core.engine import StegoEngine
from stegsolve.core.models import AnalysisContext
from stegsolve.analyzers.wav_lsb import WavLsbAnalyzer
from stegsolve.lab.extractor import extract_custom_data
from stegsolve.lab.combiner import combine_images
from Stegsolve import StegoAnalyzer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
REPORTS_ROOT = os.path.join(BASE_DIR, "reports")
TESTIMAGES_DIR = os.path.join(BASE_DIR, "testimages")
STATIC_DIR = os.path.join(BASE_DIR, "static")

os.makedirs(UPLOADS_DIR, exist_ok=True)
os.makedirs(REPORTS_ROOT, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

MAX_UPLOAD_SIZE = 100 * 1024 * 1024  # 100 MB

app = FastAPI(
    title="Stegsolve Web Platform",
    description="Siber İstihbarat, Adli Bilişim (DFIR) ve CTF Otomatik Steganografi Analiz Platformu",
    version="2.0.0"
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
if os.path.exists(TESTIMAGES_DIR):
    app.mount("/testimages", StaticFiles(directory=TESTIMAGES_DIR), name="testimages")
if os.path.exists(UPLOADS_DIR):
    app.mount("/uploads", StaticFiles(directory=UPLOADS_DIR), name="uploads")


# Memory caches
active_tasks: Dict[str, dict] = {}
lab_data_cache: Dict[str, bytes] = {}


def _sanitize_filename(filename: str) -> str:
    """Dosya adını güvenli hale getirir (Path Traversal önlemi)."""
    base = os.path.basename(filename or "uploaded_file")
    cleaned = re.sub(r'[^a-zA-Z0-9._-]', '_', base)
    return cleaned or "uploaded_file"


def _resolve_report_dir(report_id: str) -> str:
    """Rapor klasörünü güvenli şekilde bulur (hem reports/ altında hem de kök dizinde)."""
    if not re.match(r'^[a-zA-Z0-9._-]+$', report_id) or ".." in report_id:
        raise HTTPException(status_code=400, detail="Geçersiz rapor kimliği.")

    cand_in_reports = os.path.abspath(os.path.join(REPORTS_ROOT, report_id))
    if cand_in_reports.startswith(os.path.abspath(REPORTS_ROOT)) and os.path.isdir(cand_in_reports):
        return cand_in_reports

    cand_in_root = os.path.abspath(os.path.join(BASE_DIR, report_id))
    if cand_in_root.startswith(os.path.abspath(BASE_DIR)) and report_id.endswith("_reports") and os.path.isdir(cand_in_root):
        return cand_in_root

    raise HTTPException(status_code=404, detail="Rapor klasörü bulunamadı.")


def _scan_magic_landmarks(data: bytes) -> List[Dict[str, Any]]:
    """Hex Viewer için dosya formatına duyarlı (format-aware) yapısal işaretçileri
    ve gerçek gömülü dosya (magic bytes) konumlarını tespit eder.
    Sıkıştırılmış veri (PNG IDAT, JPEG DCT) içindeki tesadüfi 2 baytlık sahte pozitifleri filtreler.
    """
    landmarks: List[Dict[str, Any]] = []

    def _scan_embedded(d: bytes, base: int, lms: List[Dict[str, Any]]):
        sigs = [
            (b'PK\x03\x04', "ZIP Arşivi (PK\\x03\\x04 Gömülü Dosya)"),
            (b'PK\x05\x06', "ZIP EOCD (Merkezi Dizin Bitişi)"),
            (b'Rar!\x1a\x07', "RAR Arşivi İmzası"),
            (b'7z\xbc\xaf\x27\x1c', "7-Zip Arşivi İmzası"),
            (b'%PDF-', "PDF Dokümanı İmzası"),
            (b'\x7fELF', "ELF Çalıştırılabilir İmzası"),
            (b'\xff\xd8\xff', "Gömülü JPEG Görseli (SOI)"),
            (b'\x89PNG\r\n\x1a\n', "Gömülü PNG Görseli"),
            (b'RIFF', "RIFF / WAV / AVI Başlığı"),
        ]
        seen = {(x["offset"], x["label"]) for x in lms}
        for sig, lbl in sigs:
            st = 0
            cnt = 0
            while cnt < 6:
                idx = d.find(sig, st)
                if idx == -1:
                    break
                abs_off = base + idx
                if (abs_off, lbl) not in seen:
                    seen.add((abs_off, lbl))
                    lms.append({
                        "offset": abs_off,
                        "hex_offset": f"0x{abs_off:08X}",
                        "label": lbl
                    })
                    cnt += 1
                st = idx + len(sig)

    # 1. DOSYA BİR PNG İSE:
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        landmarks.append({"offset": 0, "hex_offset": "0x00000000", "label": "PNG İmzası"})
        offset = 8
        iend_end = None
        while offset + 8 <= len(data):
            try:
                length = int.from_bytes(data[offset:offset+4], "big")
                ctype = data[offset+4:offset+8].decode("latin-1", errors="replace")
            except Exception:
                break
            chunk_crc_end = offset + 8 + length + 4

            if ctype == "IHDR":
                landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": "PNG IHDR Chunk (Görsel Başlığı)"})
            elif ctype == "PLTE":
                landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": "PNG PLTE Chunk (Renk Tablosu)"})
            elif ctype == "IDAT":
                if not any("IDAT" in lm["label"] for lm in landmarks):
                    landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": "PNG IDAT (Piksel Verisi Başlangıcı)"})
            elif ctype in ("tEXt", "zTXt", "iTXt"):
                landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": f"PNG {ctype} (Metin Metadata)"})
            elif ctype == "IEND":
                landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": "PNG IEND Chunk (Görsel Bitişi)"})
                iend_end = chunk_crc_end
                break

            if chunk_crc_end <= offset:
                break
            offset = chunk_crc_end

        if iend_end and iend_end < len(data):
            trailing_len = len(data) - iend_end
            landmarks.append({
                "offset": iend_end,
                "hex_offset": f"0x{iend_end:08X}",
                "label": f"⚠️ PNG Overlay / Trailing Data ({trailing_len} bayt)"
            })
            _scan_embedded(data[iend_end:], iend_end, landmarks)

        landmarks.sort(key=lambda x: x["offset"])
        return landmarks[:25]

    # 2. DOSYA BİR JPEG İSE:
    if data.startswith(b'\xff\xd8'):
        landmarks.append({"offset": 0, "hex_offset": "0x00000000", "label": "JPEG SOI (Görsel Başlangıcı)"})
        offset = 2
        eoi_found = None
        while offset < len(data) - 1:
            if data[offset] == 0xFF:
                marker = data[offset + 1]
                if marker in (0x00, 0xFF):
                    offset += 1
                    continue
                if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xDB, 0xDD, 0xFE) or (0xE0 <= marker <= 0xEF):
                    seg_len = int.from_bytes(data[offset+2:offset+4], "big") if offset + 4 <= len(data) else 0
                    lbl_map = {
                        0xC0: "JPEG SOF0 (Baseline Frame)",
                        0xC2: "JPEG SOF2 (Progressive Frame)",
                        0xFE: "JPEG COM (Yorum Segmenti)",
                        0xE0: "JPEG APP0 (JFIF Başlığı)",
                        0xE1: "JPEG APP1 (EXIF/XMP Başlığı)",
                        0xDB: "JPEG DQT (Kuantalama Tablosu)",
                        0xC4: "JPEG DHT (Huffman Tablosu)"
                    }
                    lbl = lbl_map.get(marker)
                    if lbl:
                        landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": lbl})
                    offset += 2 + seg_len
                    continue
                elif marker == 0xDA:
                    landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": "JPEG SOS (Piksel Verisi Başlangıcı)"})
                    eoi_idx = data.find(b'\xff\xd9', offset + 2)
                    if eoi_idx != -1:
                        landmarks.append({"offset": eoi_idx, "hex_offset": f"0x{eoi_idx:08X}", "label": "JPEG EOI (Görsel Bitişi)"})
                        eoi_found = eoi_idx + 2
                    break
                elif marker == 0xD9:
                    landmarks.append({"offset": offset, "hex_offset": f"0x{offset:08X}", "label": "JPEG EOI (Görsel Bitişi)"})
                    eoi_found = offset + 2
                    break
            offset += 1

        if eoi_found and eoi_found < len(data):
            trailing_len = len(data) - eoi_found
            landmarks.append({
                "offset": eoi_found,
                "hex_offset": f"0x{eoi_found:08X}",
                "label": f"⚠️ JPEG Overlay ({trailing_len} bayt)"
            })
            _scan_embedded(data[eoi_found:], eoi_found, landmarks)

        landmarks.sort(key=lambda x: x["offset"])
        return landmarks[:25]

    # 3. GENEL İKİLİ DOSYALAR İÇİN:
    _scan_embedded(data, 0, landmarks)
    landmarks.sort(key=lambda x: x["offset"])
    return landmarks[:25]


def _load_or_build_report_summary(report_dir: str) -> Dict[str, Any]:
    """Tüm rapor klasörünü inceler ve frontend'in ihtiyaç duyduğu tüm alanları eksiksiz üretir."""
    report_id = os.path.basename(report_dir)
    data: Dict[str, Any] = {}

    # 1. report_summary.json veya report_data.json varsa temel veriyi oku
    for cand in ["report_summary.json", "report_data.json"]:
        json_path = os.path.join(report_dir, cand)
        if os.path.exists(json_path):
            try:
                with open(json_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    break
            except Exception:
                pass

    base_match = re.match(r'^(.+)_\d{8}_\d{6}_reports$', report_id)
    base_name = base_match.group(1) if base_match else report_id.replace("_reports", "")

    # 2. Dosya adı, yolu ve boyutları
    file_name = data.get("file_name") or f"{base_name}.jpg"
    data["report_id"] = report_id
    data["file_name"] = file_name

    file_path = data.get("file_path") or ""
    if not file_path or not os.path.isfile(file_path):
        cand_test = os.path.join(TESTIMAGES_DIR, file_name)
        if os.path.isfile(cand_test):
            file_path = cand_test
    data["file_path"] = file_path

    sz = data.get("file_size") or (os.path.getsize(file_path) if file_path and os.path.isfile(file_path) else 0)
    data["file_size"] = sz
    data["size_bytes"] = sz
    data["size_fmt"] = f"{sz / (1024*1024):.2f} MB ({sz:,} B)" if sz > 1024*1024 else (f"{sz / 1024:.1f} KB ({sz:,} B)" if sz > 0 else "Bilinmiyor")

    ext = os.path.splitext(file_name)[1].lower() if file_name else ".jpg"
    data["extension"] = ext
    data["file_type"] = data.get("file_type") or ext.replace(".", "")

    sha = data.get("file_sha256") or data.get("sha256") or "Hesaplandı"
    data["sha256"] = sha
    data["file_sha256"] = sha

    if not data.get("created_at"):
        data["created_at"] = datetime.datetime.fromtimestamp(os.path.getmtime(report_dir)).strftime("%Y-%m-%d %H:%M:%S")

    # 3. Bit Düzlemleri (bit_planes/ klasörü)
    bit_planes_dir = os.path.join(report_dir, "bit_planes")
    bit_planes = []
    if os.path.exists(bit_planes_dir):
        for f in sorted(os.listdir(bit_planes_dir)):
            if f.endswith(".png"):
                lbl = f.replace(f"{base_name}_", "").replace(".png", "").replace("_", " ")
                bit_planes.append({"label": lbl, "src": f"bit_planes/{f}"})
    data["bit_planes"] = bit_planes

    # 4. Izgara Görseli (bit_planes_overview.png)
    grid_img = None
    if os.path.isfile(os.path.join(report_dir, "bit_planes_overview.png")):
        grid_img = "bit_planes_overview.png"
    data["grid_img"] = grid_img

    # 5. Onarılmış Görsel (fixed_img)
    fixed_img = None
    extracted_dir = os.path.join(report_dir, "extracted_files")
    if os.path.exists(extracted_dir):
        for fn_fix in os.listdir(extracted_dir):
            if fn_fix.startswith("repaired_height_") or fn_fix.startswith("repaired_ihdr_"):
                fixed_img = {
                    "src": f"extracted_files/{fn_fix}",
                    "reason": "Boyut manipülasyonu tespit edildi ve otomatik onarıldı."
                }
                break
    data["fixed_img"] = fixed_img

    # 6. Galeri Listesi (Modal ve Zoom Gezgini İçin)
    gallery_images = []
    if grid_img:
        gallery_images.append({"title": "Bit Düzlemleri Izgarası (Grid)", "src": grid_img})
    if os.path.isfile(os.path.join(report_dir, "stego_heatmap.png")):
        gallery_images.append({"title": "LSB Entropi Isı Haritası (Heatmap)", "src": "stego_heatmap.png"})
    for bp in bit_planes:
        gallery_images.append({"title": bp["label"], "src": bp["src"]})
    data["gallery_images"] = gallery_images

    # 7. FOUND_FLAGS.txt & Flags Listesi
    flags_file = os.path.join(report_dir, "FOUND_FLAGS.txt")
    raw_flags_text = ""
    if os.path.exists(flags_file):
        with open(flags_file, "r", encoding="utf-8", errors="ignore") as ff:
            raw_flags_text = ff.read().replace('\x00', '')
    data["raw_flags_text"] = raw_flags_text

    # Bayraklar listesini normalize et
    raw_flags = data.get("flags", [])
    clean_flags = []
    for fl in raw_flags:
        if isinstance(fl, dict):
            clean_flags.append(fl)
        elif isinstance(fl, str):
            clean_flags.append({"flag": fl, "source": "Tespit", "context": fl})
    if not clean_flags and raw_flags_text:
        flag_pattern = re.compile(r'(?:FLAG|CTF|SECRET|PASS|KEY|SV|SiberVatan|hiCTF)\{[A-Za-z0-9_\-\+\=\!\?\.@#\$%^&*~]{3,100}\}', re.IGNORECASE)
        for fl_m in flag_pattern.findall(raw_flags_text):
            clean_flags.append({"flag": fl_m, "source": "FOUND_FLAGS.txt", "context": fl_m})
    data["flags"] = clean_flags

    # 8. Exif Metadata
    exif_entries = []
    exif_path = os.path.join(report_dir, "exif_report.txt")
    if os.path.exists(exif_path):
        with open(exif_path, "r", encoding="utf-8", errors="ignore") as ef:
            for line in ef:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip():
                        exif_entries.append({"key": k.strip(), "value": v.strip()})
    data["exif_entries"] = exif_entries

    # 9. Binwalk İmzaları
    binwalk_signatures = []
    bw_path = os.path.join(report_dir, "binwalk_report.txt")
    if os.path.exists(bw_path):
        with open(bw_path, "r", encoding="utf-8", errors="ignore") as bf:
            for line in bf:
                m = re.match(r'^(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.+)$', line.strip())
                if m:
                    binwalk_signatures.append({
                        "decimal": int(m.group(1)),
                        "hex": m.group(2),
                        "description": m.group(3).strip()
                    })
    data["binwalk_signatures"] = binwalk_signatures

    # 10. Çıkarılan Dosyalar
    extracted_files = data.get("extracted_files", [])
    if not extracted_files:
        for sdir in ["extracted_files", "extracted_binwalk", "extracted_steghide", "steghide_extracted", "zsteg_extracted", "decoded_files"]:
            full_sdir = os.path.join(report_dir, sdir)
            if os.path.exists(full_sdir):
                for root, _, files in os.walk(full_sdir):
                    for fn in files:
                        fp = os.path.join(root, fn)
                        rel = os.path.relpath(fp, report_dir).replace('\\', '/')
                        ext_low = os.path.splitext(fn)[1].lower()
                        extracted_files.append({
                            "filename": fn,
                            "name": fn,
                            "relpath": rel,
                            "path": rel,
                            "size": os.path.getsize(fp),
                            "size_bytes": os.path.getsize(fp),
                            "source": sdir,
                            "category": "image" if ext_low in ['.png', '.jpg', '.jpeg', '.bmp', '.webp'] else "file",
                            "is_image": ext_low in ['.png', '.jpg', '.jpeg', '.bmp', '.webp']
                        })
    else:
        for ef in extracted_files:
            rel = ef.get("path") or ef.get("relpath") or ef.get("name") or ""
            fn = ef.get("name") or ef.get("filename") or os.path.basename(rel)
            ef["relpath"] = rel
            ef["path"] = rel
            ef["filename"] = fn
            ef["name"] = fn
            sz = ef.get("size_bytes") or ef.get("size") or 0
            ef["size"] = sz
            ef["size_bytes"] = sz
            ext_low = os.path.splitext(fn)[1].lower()
            ef["is_image"] = ext_low in ['.png', '.jpg', '.jpeg', '.bmp', '.webp']
    data["extracted_files"] = extracted_files

    # 11. Mevcut Araç Raporları
    report_files = [
        ("cyberchef_report.txt", "🧠 Decode Sihirbazı"),
        ("zsteg_report.txt", "🔍 zsteg Analizi"),
        ("steghide_report.txt", "🔒 Steghide Analizi"),
        ("binwalk_report.txt", "📦 Binwalk Gömülü Veri"),
        ("exif_report.txt", "🏷️ ExifTool Metadata"),
        ("strings_report.txt", "📜 Strings Raporu"),
        ("FOUND_FLAGS.txt", "🚩 Bulunan Bayraklar"),
        ("writeup.md", "📝 CTF Writeup")
    ]
    available_reports = []
    for rf, title in report_files:
        if os.path.exists(os.path.join(report_dir, rf)):
            available_reports.append({"filename": rf, "title": title})
    data["reports"] = available_reports

    data.setdefault("decoded_findings", [])
    data.setdefault("qr_findings", [])
    data.setdefault("strings_findings", {})
    data.setdefault("gps_info", None)
    data.setdefault("timeline", [])

    return data


def _execute_analysis(
    target_path: str,
    passphrase: Optional[str] = None,
    zsteg_all: bool = False,
    event_callback=None
) -> Dict[str, Any]:
    """StegoEngine çalıştırır, konsol ve yapılandırılmış özet döndürür."""
    base_name = os.path.splitext(os.path.basename(target_path))[0]
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    report_id = f"{base_name}_{timestamp}_reports"
    output_dir = os.path.join(REPORTS_ROOT, report_id)

    engine = StegoEngine()
    log_buffer = io.StringIO()

    with contextlib.redirect_stdout(log_buffer):
        summary = engine.analyze(
            file_path=target_path,
            output_dir=output_dir,
            passphrase=passphrase if passphrase else None,
            zsteg_all=zsteg_all,
            save_separate=True,
            event_callback=event_callback
        )

    console_log = log_buffer.getvalue()
    console_log_path = os.path.join(output_dir, "console_log.txt")
    with open(console_log_path, "w", encoding="utf-8") as lf:
        lf.write(console_log)

    enriched = _load_or_build_report_summary(output_dir)
    enriched["console_log"] = console_log
    return enriched


@app.get("/", response_class=HTMLResponse)
async def index():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        return HTMLResponse("<h1>Stegsolve Web Platform</h1><p>static/index.html bulunamadı.</p>")
    with open(index_path, "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())


@app.get("/api/system-status")
async def system_status():
    tools = ["exiftool", "binwalk", "steghide", "zsteg", "ffmpeg", "strings", "tesseract", "djpeg"]
    status = {}
    for t in tools:
        path = shutil.which(t)
        if not path:
            for extra in ["/usr/local/bin", "/usr/bin", "/bin"]:
                cand = os.path.join(extra, t)
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    path = cand
                    break
        status[t] = {"installed": bool(path), "path": path}

    dict_ready = os.path.exists("words.txt") or os.path.exists("/usr/share/dict/words")
    return {
        "platform": sys.platform,
        "version": "2.0.0",
        "dictionary_ready": dict_ready,
        "tools": status
    }


@app.get("/api/demos")
async def list_demos():
    demos = []
    descriptions = {
        "sandik.jpg": {
            "title": "Sandık (Gömülü Arşiv & Steghide CTF)",
            "badge": "Binwalk + Steghide + Gömülü PNG",
            "description": "JPEG EOI sonrasına gizlenmiş ZIP arşivi (0x20713 offsetinde flag.png) ve gömülü CTF katmanları içeren örnek."
        },
        "bul_beni_kaybolmusum.jpg": {
            "title": "Bul Beni Kaybolmuşum (OSINT & Stego CTF)",
            "badge": "Exif + Bit-Planes + Strings",
            "description": "Yüksek çözünürlüklü görsel üzerinde Metadata, Strings/XMP ayrıştırma ve R/G/B 0-7 Bit Düzlemi analizi senaryosu."
        },
        "eiffel_height_tampered.jpg": {
            "title": "Eyfel Kulesi (JPEG SOF0 Yükseklik Manipülasyonu CTF)",
            "badge": "SOF0 Kırpma + DCT Scan + Otomatik OCR",
            "description": "JPEG SOF0 başlığında yüksekliği (HH HH) yapay olarak düşürülüp alt sıradaki hiCTF{u_got_me} bayrağı gizlenmiş klasik CTF steganografi örneği."
        },
        "scrooge_stepped_lsb.png": {
            "title": "Varyemez Amca (Root-Me Stepped LSB CTF)",
            "badge": "Aralıklı LSB (Step=2) + Base64 Payload",
            "description": "Root-Me 'PNG - Least Significant Bit' sorusu: zsteg'in atladığı 2 piksel aralıklı (step=2) LSB piksel gizleme ve Base64 çözümü."
        }
    }
    if os.path.exists(TESTIMAGES_DIR):
        for fn in sorted(os.listdir(TESTIMAGES_DIR)):
            fp = os.path.join(TESTIMAGES_DIR, fn)
            if os.path.isfile(fp) and not fn.startswith("."):
                sz = os.path.getsize(fp)
                meta = descriptions.get(fn, {
                    "title": fn,
                    "badge": "CTF Test Görseli",
                    "description": "testimages/ klasöründeki hazır analiz dosyası."
                })
                demos.append({
                    "filename": fn,
                    "title": meta["title"],
                    "badge": meta["badge"],
                    "description": meta["description"],
                    "size_bytes": sz,
                    "size_fmt": f"{sz / (1024*1024):.2f} MB" if sz > 1024 * 1024 else f"{sz / 1024:.1f} KB",
                    "preview_url": f"/testimages/{fn}"
                })
    return {"demos": demos}


@app.get("/api/history")
async def list_history():
    items = []
    if os.path.exists(REPORTS_ROOT):
        for d in os.listdir(REPORTS_ROOT):
            dp = os.path.join(REPORTS_ROOT, d)
            if os.path.isdir(dp) and d.endswith("_reports"):
                summary = _load_or_build_report_summary(dp)
                items.append({
                    "report_id": d,
                    "file_name": summary.get("file_name", d),
                    "created_at": summary.get("created_at", ""),
                    "flags_count": len(summary.get("flags", [])),
                    "decoded_count": len(summary.get("decoded_findings", [])),
                    "extracted_count": len(summary.get("extracted_files", [])),
                    "mtime": os.path.getmtime(dp)
                })
    for d in os.listdir(BASE_DIR):
        dp = os.path.join(BASE_DIR, d)
        if os.path.isdir(dp) and d.endswith("_reports"):
            summary = _load_or_build_report_summary(dp)
            items.append({
                "report_id": d,
                "file_name": summary.get("file_name", d),
                "created_at": summary.get("created_at", ""),
                "flags_count": len(summary.get("flags", [])),
                "decoded_count": len(summary.get("decoded_findings", [])),
                "extracted_count": len(summary.get("extracted_files", [])),
                "mtime": os.path.getmtime(dp)
            })

    items.sort(key=lambda x: x["mtime"], reverse=True)
    return {"history": items[:30]}


# -------------------------------------------------------------
# SSE Live Streaming & Background Tasks
# -------------------------------------------------------------
@app.post("/api/analyze-task")
async def start_analyze_task(
    file: Optional[UploadFile] = File(None),
    demo_filename: Optional[str] = Form(None),
    passphrase: Optional[str] = Form(None),
    zsteg_all: bool = Form(False)
):
    """Analizi başlatır, canlı terminal ve ilerleme akışı için task_id döner."""
    if file:
        safe_name = _sanitize_filename(file.filename or "sample.png")
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        target_path = os.path.join(UPLOADS_DIR, f"{timestamp}_{safe_name}")
        content = await file.read()
        if len(content) > MAX_UPLOAD_SIZE:
            raise HTTPException(status_code=413, detail="Dosya boyutu 100 MB sınırını aşıyor.")
        if len(content) == 0:
            raise HTTPException(status_code=400, detail="Boş dosya yüklendi.")
        with open(target_path, "wb") as f:
            f.write(content)
    elif demo_filename:
        safe_name = _sanitize_filename(demo_filename)
        target_path = os.path.join(TESTIMAGES_DIR, safe_name)
        if not os.path.isfile(target_path):
            raise HTTPException(status_code=404, detail="Demo dosyası bulunamadı.")
    else:
        raise HTTPException(status_code=400, detail="Analiz edilecek dosya sağlanmadı.")

    task_id = uuid.uuid4().hex[:12]
    subscribers = set()
    active_tasks[task_id] = {
        "subscribers": subscribers,
        "history": [],
        "completed": False
    }

    # Run analysis in background thread
    loop = asyncio.get_running_loop()

    def event_emitter(ev):
        ev_dict = ev.to_dict() if hasattr(ev, "to_dict") else ev
        def push():
            active_tasks[task_id]["history"].append(ev_dict)
            for sub in list(active_tasks[task_id]["subscribers"]):
                sub.put_nowait(ev_dict)
        loop.call_soon_threadsafe(push)

    def run_worker():
        try:
            summary = _execute_analysis(
                target_path=target_path,
                passphrase=passphrase,
                zsteg_all=zsteg_all,
                event_callback=event_emitter
            )
            done_ev = {
                "stage": "complete",
                "progress": 100,
                "message": "Analiz tamamlandı!",
                "report_id": summary.get("report_id"),
                "summary": summary
            }
            def push_done():
                active_tasks[task_id]["history"].append(done_ev)
                active_tasks[task_id]["completed"] = True
                for sub in list(active_tasks[task_id]["subscribers"]):
                    sub.put_nowait(done_ev)
            loop.call_soon_threadsafe(push_done)
        except Exception as e:
            err_ev = {"stage": "error", "progress": 100, "message": f"Hata: {str(e)}"}
            def push_err():
                active_tasks[task_id]["history"].append(err_ev)
                active_tasks[task_id]["completed"] = True
                for sub in list(active_tasks[task_id]["subscribers"]):
                    sub.put_nowait(err_ev)
            loop.call_soon_threadsafe(push_err)

    asyncio.create_task(asyncio.to_thread(run_worker))

    return {"task_id": task_id}


@app.get("/api/stream/{task_id}")
async def stream_analysis_progress(task_id: str):
    """Server-Sent Events (SSE) ile canlı ilerleme ve terminal loglarını aktarır."""
    if task_id not in active_tasks:
        raise HTTPException(status_code=404, detail="Aktif görev bulunamadı.")

    task_data = active_tasks[task_id]
    sub_queue: asyncio.Queue = asyncio.Queue()

    async def event_generator():
        # 1. Geçmiş olayların anlık görüntüsünü al ve dinleyiciyi kaydet
        history_snapshot = list(task_data["history"])
        task_data["subscribers"].add(sub_queue)

        try:
            # Önce geçmiş olayları sırayla gönder
            for ev in history_snapshot:
                yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
                if ev.get("stage") in ("complete", "error"):
                    return

            # Canlı olayları kuyruktan bekle
            while True:
                msg = await sub_queue.get()
                yield f"data: {json.dumps(msg, ensure_ascii=False)}\n\n"
                if msg.get("stage") in ("complete", "error"):
                    break
        finally:
            task_data["subscribers"].discard(sub_queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/analyze")
async def analyze_uploaded_file(
    file: UploadFile = File(...),
    passphrase: Optional[str] = Form(default=None),
    zsteg_all: bool = Form(default=False)
):
    safe_name = _sanitize_filename(file.filename or "sample.png")
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    saved_path = os.path.join(UPLOADS_DIR, f"{timestamp}_{safe_name}")

    content = await file.read()
    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(status_code=413, detail="Dosya boyutu 100 MB sınırını aşıyor.")
    if len(content) == 0:
        raise HTTPException(status_code=400, detail="Boş dosya yüklendi.")

    with open(saved_path, "wb") as f:
        f.write(content)

    try:
        summary = await asyncio.to_thread(
            _execute_analysis,
            saved_path,
            passphrase,
            zsteg_all
        )
        return summary
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analiz sırasında hata oluştu: {str(e)}")


@app.post("/api/analyze-demo/{filename}")
async def analyze_demo_file(
    filename: str,
    passphrase: Optional[str] = Query(default=None),
    zsteg_all: bool = Query(default=False)
):
    safe_name = _sanitize_filename(filename)
    target_path = os.path.join(TESTIMAGES_DIR, safe_name)
    if not os.path.isfile(target_path):
        raise HTTPException(status_code=404, detail="Demo dosyası bulunamadı.")

    try:
        summary = await asyncio.to_thread(
            _execute_analysis,
            target_path,
            passphrase,
            zsteg_all
        )
        return summary
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Demo analizi hatası: {str(e)}")


@app.post("/api/reanalyze/{report_id}")
async def reanalyze_extracted_file(
    report_id: str,
    relpath: str = Query(..., description="Rapor içindeki çıkarılan dosyanın göreli yolu"),
    passphrase: Optional[str] = Query(default=None),
    zsteg_all: bool = Query(default=False)
):
    report_dir = _resolve_report_dir(report_id)
    target_path = os.path.abspath(os.path.join(report_dir, relpath))
    if not target_path.startswith(os.path.abspath(report_dir)) or not os.path.isfile(target_path):
        raise HTTPException(status_code=404, detail="İncelenecek alt dosya bulunamadı.")

    try:
        summary = await asyncio.to_thread(
            _execute_analysis,
            target_path,
            passphrase,
            zsteg_all
        )
        return summary
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Alt dosya analizi hatası: {str(e)}")


@app.get("/api/report/{report_id}")
async def get_report(report_id: str):
    report_dir = _resolve_report_dir(report_id)
    summary = _load_or_build_report_summary(report_dir)
    console_log_path = os.path.join(report_dir, "console_log.txt")
    if os.path.exists(console_log_path):
        with open(console_log_path, "r", encoding="utf-8", errors="ignore") as lf:
            summary["console_log"] = lf.read()
    else:
        summary["console_log"] = ""
    return summary


@app.get("/api/report/{report_id}/raw/{report_file}")
async def get_raw_report_text(report_id: str, report_file: str):
    report_dir = _resolve_report_dir(report_id)
    allowed_files = {
        "cyberchef_report.txt",
        "zsteg_report.txt",
        "steghide_report.txt",
        "binwalk_report.txt",
        "exif_report.txt",
        "strings_report.txt",
        "FOUND_FLAGS.txt",
        "extracted_metadata.xml",
        "console_log.txt",
        "writeup.md"
    }
    if report_file not in allowed_files:
        raise HTTPException(status_code=400, detail="Geçersiz rapor dosyası adı.")

    fp = os.path.join(report_dir, report_file)
    if not os.path.isfile(fp):
        return {"filename": report_file, "content": "Bu analiz için ilgili rapor dosyası üretilmedi."}

    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read(250000).replace('\x00', '')
    return {"filename": report_file, "content": content}


@app.get("/api/report/{report_id}/writeup")
async def download_writeup_markdown(report_id: str):
    """Analiz edilen CTF sorusunun hazır Markdown Writeup dokümanını indirir."""
    report_dir = _resolve_report_dir(report_id)
    writeup_path = os.path.join(report_dir, "writeup.md")
    if not os.path.isfile(writeup_path):
        raise HTTPException(status_code=404, detail="Writeup dokümanı bulunamadı.")
    return FileResponse(
        writeup_path,
        media_type="text/markdown",
        filename=f"{report_id}_writeup.md"
    )


# -------------------------------------------------------------
# İnteraktif Laboratuvar (Custom Data Extractor & Image Combiner)
# -------------------------------------------------------------
@app.post("/api/lab/extract")
async def lab_custom_extract(payload: Dict[str, Any]):
    """İnteraktif özel kanal, bit ve sıralama seçimiyle görselden veri çeker."""
    report_id = payload.get("report_id", "")
    filename = payload.get("filename", "")
    demo = payload.get("demo", "")

    # Resolve target image
    target_img = None
    if demo:
        cand = os.path.join(TESTIMAGES_DIR, _sanitize_filename(demo))
        if os.path.isfile(cand):
            target_img = cand
    elif report_id:
        report_dir = _resolve_report_dir(report_id)
        if filename:
            cand = os.path.abspath(os.path.join(report_dir, filename))
            if cand.startswith(os.path.abspath(report_dir)) and os.path.isfile(cand):
                target_img = cand
        if not target_img:
            # Fallback to source image in report summary
            summ = _load_or_build_report_summary(report_dir)
            if summ.get("file_path") and os.path.isfile(summ["file_path"]):
                target_img = summ["file_path"]

    if not target_img:
        raise HTTPException(status_code=400, detail="Hedef görsel bulunamadı.")

    channels = payload.get("channels", ["R", "G", "B"])
    bits = payload.get("bits", [0])
    order = payload.get("order", "row_first")
    bit_order = payload.get("bit_order", "msb_first")
    step = int(payload.get("step", 1))
    offset = int(payload.get("offset", 0))

    try:
        res = extract_custom_data(
            image_path=target_img,
            channels=channels,
            bits=bits,
            order=order,
            bit_order=bit_order,
            step=step,
            offset=offset,
            max_bytes=16384
        )
        token = uuid.uuid4().hex[:16]
        lab_data_cache[token] = res["raw_bytes"]
        return {
            "ascii_preview": res["ascii_preview"],
            "hex_preview": res["hex_preview"],
            "base64_preview": res["base64_preview"],
            "total_bytes": res["total_bytes"],
            "download_token": token
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Özel çıkarma hatası: {str(e)}")


@app.get("/api/lab/download-raw")
async def lab_download_raw_bytes(token: str = Query(...)):
    """Çıkarılan ham binary veriyi .bin dosyası olarak indirir."""
    if token not in lab_data_cache:
        raise HTTPException(status_code=404, detail="İndirme bağlantısı geçersiz veya süresi doldu.")
    data = lab_data_cache[token]
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="stegsolve_extracted_data.bin"'}
    )


@app.post("/api/lab/audio-lsb")
async def lab_audio_lsb(payload: Dict[str, Any]):
    """İnteraktif parametrelerle WAV ses dosyasından LSB verisi ayıklar."""
    report_id = payload.get("report_id", "")
    filename = payload.get("filename", "")
    demo = payload.get("demo", "")

    target_audio = None
    if demo:
        cand = os.path.join(TESTIMAGES_DIR, _sanitize_filename(demo))
        if os.path.isfile(cand):
            target_audio = cand
        else:
            cand_up = os.path.join(UPLOADS_DIR, _sanitize_filename(demo))
            if os.path.isfile(cand_up):
                target_audio = cand_up
    elif report_id:
        report_dir = _resolve_report_dir(report_id)
        if filename:
            cand = os.path.abspath(os.path.join(report_dir, filename))
            if cand.startswith(os.path.abspath(report_dir)) and os.path.isfile(cand):
                target_audio = cand
        if not target_audio:
            summ = _load_or_build_report_summary(report_dir)
            if summ.get("file_path") and os.path.isfile(summ["file_path"]):
                target_audio = summ["file_path"]

    if not target_audio or not os.path.isfile(target_audio):
        raise HTTPException(status_code=400, detail="Hedef ses dosyası bulunamadı.")

    channel = payload.get("channel", "left")
    bit = int(payload.get("bit", 0))
    bit_order = payload.get("bit_order", "msb_first")
    step = max(1, int(payload.get("step", 1)))
    offset = max(0, int(payload.get("offset", 0)))

    try:
        with wave.open(target_audio, "rb") as wf:
            n_channels = wf.getnchannels()
            sampwidth = wf.getsampwidth()
            n_frames = wf.getnframes()
            raw_frames = wf.readframes(min(n_frames, 2000000))

        samples = WavLsbAnalyzer._parse_pcm_samples(raw_frames, sampwidth)
        if samples is None or len(samples) == 0:
            raise ValueError("Desteklenmeyen PCM formatı veya boş ses.")

        if n_channels >= 2:
            usable = (len(samples) // n_channels) * n_channels
            multi = samples[:usable].reshape(-1, n_channels)
            if channel == "left":
                stream = multi[:, 0]
            elif channel == "right":
                stream = multi[:, 1]
            else:
                stream = samples
        else:
            stream = samples

        sub_stream = stream[offset::step]
        bits = (sub_stream >> bit) & 1
        raw_bytes = WavLsbAnalyzer._bits_to_bytes(bits, bit_order=bit_order)[:32768]

        ascii_chars = []
        for b in raw_bytes[:1024]:
            ascii_chars.append(chr(b) if 32 <= b <= 126 or b in (10, 13, 9) else ".")
        ascii_prev = "".join(ascii_chars)
        hex_prev = " ".join(f"{b:02X}" for b in raw_bytes[:256])

        token = uuid.uuid4().hex[:16]
        lab_data_cache[token] = raw_bytes

        return {
            "ascii_preview": ascii_prev,
            "hex_preview": hex_prev,
            "total_bytes": len(raw_bytes),
            "download_token": token
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"WAV LSB ayıklama hatası: {str(e)}")


@app.post("/api/lab/combine")
async def lab_combine_images(
    file_a: UploadFile = File(...),
    file_b: UploadFile = File(...),
    operation: str = Form("XOR")
):
    """İki görseli bitwise veya aritmetik işlemle (XOR, OR, AND, ADD, SUB, DIFF) birleştirir."""
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path_a = os.path.join(UPLOADS_DIR, f"{ts}_combine_a_{_sanitize_filename(file_a.filename)}")
    path_b = os.path.join(UPLOADS_DIR, f"{ts}_combine_b_{_sanitize_filename(file_b.filename)}")
    out_path = os.path.join(UPLOADS_DIR, f"{ts}_combined_{operation.lower()}.png")

    with open(path_a, "wb") as fa:
        fa.write(await file_a.read())
    with open(path_b, "wb") as fb:
        fb.write(await file_b.read())

    try:
        combine_images(path_a, path_b, operation, out_path)
        return {
            "operation": operation,
            "result_url": f"/uploads/{os.path.basename(out_path)}"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Görsel birleştirme hatası: {str(e)}")


# -------------------------------------------------------------
# Hex Viewer & Dosya Sunumu
# -------------------------------------------------------------
@app.get("/api/report/{report_id}/hex")
async def get_file_hex_view(
    report_id: str,
    offset: int = Query(default=0, ge=0),
    length: int = Query(default=512, ge=64, le=4096),
    subpath: Optional[str] = Query(default=None)
):
    report_dir = _resolve_report_dir(report_id)
    summary = _load_or_build_report_summary(report_dir)

    if subpath:
        target_file = os.path.abspath(os.path.join(report_dir, subpath))
        if not target_file.startswith(os.path.abspath(report_dir)) or not os.path.isfile(target_file):
            raise HTTPException(status_code=404, detail="Alt dosya bulunamadı.")
    else:
        target_file = summary.get("file_path", "")
        if not target_file or not os.path.isfile(target_file):
            fn = summary.get("file_name", "")
            cand_test = os.path.join(TESTIMAGES_DIR, fn)
            if os.path.isfile(cand_test):
                target_file = cand_test
            else:
                raise HTTPException(status_code=404, detail="Kaynak binary dosyası bulunamadı.")

    total_size = os.path.getsize(target_file)
    safe_offset = min(offset, max(0, total_size - 1)) if total_size > 0 else 0
    aligned_offset = (safe_offset // 16) * 16

    with open(target_file, "rb") as f:
        full_head = f.read(min(total_size, 5 * 1024 * 1024))
        f.seek(aligned_offset)
        chunk = f.read(length)

    landmarks = _scan_magic_landmarks(full_head)

    rows = []
    for i in range(0, len(chunk), 16):
        slice_bytes = chunk[i:i + 16]
        row_offset = aligned_offset + i
        hex_part = " ".join(f"{b:02X}" for b in slice_bytes)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in slice_bytes)
        rows.append({
            "offset_dec": row_offset,
            "offset_hex": f"{row_offset:08X}",
            "hex": hex_part.ljust(47),
            "ascii": ascii_part
        })

    return {
        "file_name": os.path.basename(target_file),
        "total_size": total_size,
        "offset": aligned_offset,
        "length": len(chunk),
        "landmarks": landmarks,
        "rows": rows
    }


@app.get("/reports/{report_id}/{file_path:path}")
async def serve_report_asset(report_id: str, file_path: str):
    report_dir = _resolve_report_dir(report_id)
    target = os.path.abspath(os.path.join(report_dir, file_path))
    if not target.startswith(os.path.abspath(report_dir)) or not os.path.isfile(target):
        raise HTTPException(status_code=404, detail="Rapor dosyası bulunamadı.")
    return FileResponse(target)
