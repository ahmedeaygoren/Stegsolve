import os
import re
import io
import sys
import json
import html
import shutil
import asyncio
import datetime
import contextlib
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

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
    """Hex Viewer için dosya içindeki önemli Magic Bytes ve yapısal marker noktalarını tespit eder."""
    landmarks: List[Dict[str, Any]] = []

    magic_patterns = [
        (b'\xff\xd8\xff', "JPEG SOI (Başlangıç)"),
        (b'\xff\xc0', "JPEG SOF0 (Baseline Frame Boyut Başlığı)"),
        (b'\xff\xc2', "JPEG SOF2 (Progressive Frame Boyut Başlığı)"),
        (b'\xff\xfe', "JPEG COM (Yorum Segmenti)"),
        (b'\xff\xd9', "JPEG EOI (Görsel Bitişi)"),
        (b'\x89PNG\r\n\x1a\n', "PNG İmzası"),
        (b'IHDR', "PNG IHDR Chunk (Boyut & CRC)"),
        (b'IEND', "PNG IEND Chunk (Görsel Bitişi)"),
        (b'PK\x03\x04', "ZIP Arşivi (PK\\x03\\x04 Gömülü Dosya)"),
        (b'Rar!\x1a\x07', "RAR Arşivi İmzası"),
        (b'7z\xbc\xaf\x27\x1c', "7-Zip Arşivi İmzası"),
        (b'%PDF-', "PDF Dokümanı İmzası"),
        (b'\x7fELF', "ELF Çalıştırılabilir İmzası"),
        (b'RIFF', "RIFF / WAV / AVI Başlığı"),
    ]

    seen_offsets = set()
    for sig, label in magic_patterns:
        start = 0
        count = 0
        while count < 8:
            idx = data.find(sig, start)
            if idx == -1:
                break
            # JPEG marker'larının gerçek segment olup olmadığını doğrula
            if sig in (b'\xff\xc0', b'\xff\xc2', b'\xff\xfe') and idx > 65536:
                start = idx + 1
                continue
            if idx not in seen_offsets:
                seen_offsets.add(idx)
                landmarks.append({
                    "offset": idx,
                    "hex": f"0x{idx:X}",
                    "label": label
                })
                count += 1
            start = idx + len(sig)

    landmarks.sort(key=lambda x: x["offset"])
    return landmarks[:25]


def _load_or_build_report_summary(report_dir: str) -> Dict[str, Any]:
    """report_data.json varsa okur, yoksa mevcut rapor dosyalarından geriye dönük oluşturur."""
    report_id = os.path.basename(report_dir)
    json_path = os.path.join(report_dir, "report_data.json")
    if os.path.exists(json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                data["report_id"] = report_id
                return data
        except Exception:
            pass

    # Eski rapor klasörleri için geriye dönük otomatik özet oluşturma
    base_match = re.match(r'^(.+)_\d{8}_\d{6}_reports$', report_id)
    base_name = base_match.group(1) if base_match else report_id.replace("_reports", "")

    flag_pattern = re.compile(r'[a-zA-Z0-9_]{3,30}{[a-zA-Z0-9_!@#$%^&*()-=+\\]{4,}}')
    raw_flags_text = ""
    flags = []
    flags_file = os.path.join(report_dir, "FOUND_FLAGS.txt")
    if os.path.exists(flags_file):
        with open(flags_file, "r", encoding="utf-8", errors="ignore") as ff:
            raw_flags_text = ff.read().replace('\x00', '')
            for fl in flag_pattern.findall(raw_flags_text):
                if fl not in flags:
                    flags.append(fl)
            for line in raw_flags_text.splitlines():
                if "Parola/Bayrak:" in line or "Bayrak/Metin:" in line:
                    val = line.split(":", 1)[1].strip()
                    if val and val not in flags:
                        flags.append(val)

    bit_planes_dir = os.path.join(report_dir, "bit_planes")
    grid_img = None
    bit_planes = []
    if os.path.exists(bit_planes_dir):
        for f in sorted(os.listdir(bit_planes_dir)):
            if f.endswith(".png"):
                rel = f"bit_planes/{f}"
                if "BitPlanes_Grid" in f:
                    grid_img = rel
                else:
                    lbl = f.replace(f"{base_name}_", "").replace(".png", "").replace("_", " ")
                    bit_planes.append({"label": lbl, "src": rel})

    exif_entries = []
    exif_path = os.path.join(report_dir, "exif_report.txt")
    if os.path.exists(exif_path):
        with open(exif_path, "r", encoding="utf-8", errors="ignore") as ef:
            for line in ef:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip():
                        exif_entries.append({"key": k.strip(), "value": v.strip()})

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

    extracted_files = []
    for sdir in ["steghide_extracted", "zsteg_extracted", "extracted", "decoded_files"]:
        full_sdir = os.path.join(report_dir, sdir)
        if os.path.exists(full_sdir):
            for root, _, files in os.walk(full_sdir):
                for fn in files:
                    fp = os.path.join(root, fn)
                    rel = os.path.relpath(fp, report_dir).replace('\\', '/')
                    ext_low = os.path.splitext(fn)[1].lower()
                    extracted_files.append({
                        "filename": fn,
                        "relpath": rel,
                        "size": os.path.getsize(fp),
                        "source": sdir,
                        "is_image": ext_low in ['.png', '.jpg', '.jpeg', '.bmp', '.gif', '.webp'],
                        "is_text": ext_low in ['.txt', '.xml', '.json', '.md', '.csv'],
                        "content": None,
                        "preview": None,
                        "decoded_info": None
                    })

    report_files = [
        ("cyberchef_report.txt", "🧠 Decode Sihirbazı"),
        ("zsteg_report.txt", "🔍 zsteg Analizi"),
        ("steghide_report.txt", "🔒 Steghide Analizi"),
        ("binwalk_report.txt", "📦 Binwalk Gömülü Veri"),
        ("exif_report.txt", "🏷️ ExifTool Metadata"),
        ("strings_report.txt", "📜 Strings Raporu"),
    ]
    available_reports = []
    for rf, title in report_files:
        if os.path.exists(os.path.join(report_dir, rf)):
            available_reports.append({"filename": rf, "title": title})

    gallery_images = []
    if grid_img:
        gallery_images.append({"title": "Bit Düzlemleri Izgarası (Grid)", "src": grid_img})
    for bp in bit_planes:
        gallery_images.append({"title": bp["label"], "src": bp["src"]})

    cand_test = os.path.join(TESTIMAGES_DIR, f"{base_name}.jpg")
    file_path = cand_test if os.path.exists(cand_test) else ""

    return {
        "report_id": report_id,
        "file_name": os.path.basename(file_path) if file_path else base_name,
        "file_path": file_path,
        "size_fmt": "Mevcut Rapor",
        "size_bytes": os.path.getsize(file_path) if file_path and os.path.exists(file_path) else 0,
        "file_type": "image",
        "extension": ".jpg",
        "sha256": "Mevcut Rapor Klasöründen Yüklendi",
        "created_at": datetime.datetime.fromtimestamp(os.path.getmtime(report_dir)).strftime("%Y-%m-%d %H:%M:%S"),
        "flags": flags,
        "raw_flags_text": raw_flags_text,
        "decoded_findings": [],
        "extracted_files": extracted_files,
        "binwalk_signatures": binwalk_signatures,
        "exif_entries": exif_entries,
        "strings_findings": {},
        "grid_img": grid_img,
        "bit_planes": bit_planes,
        "spec_img": None,
        "fixed_img": None,
        "gallery_images": gallery_images,
        "reports": available_reports
    }


def _execute_analysis(
    target_path: str,
    passphrase: Optional[str] = None,
    zsteg_all: bool = False
) -> Dict[str, Any]:
    """StegoAnalyzer'ı çalıştırır, konsol çıktılarını yakalar ve yapılandırılmış JSON sonucunu döndürür."""
    base_name = os.path.splitext(os.path.basename(target_path))[0]
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    report_id = f"{base_name}_{timestamp}_reports"
    output_dir = os.path.join(REPORTS_ROOT, report_id)

    log_buffer = io.StringIO()
    with contextlib.redirect_stdout(log_buffer):
        analyzer = StegoAnalyzer(
            file_path=target_path,
            output_dir=output_dir,
            save_separate=True,
            passphrase=passphrase if passphrase else None,
            zsteg_all=zsteg_all,
            open_browser=False
        )
        analyzer.start_analysis()

    console_log = log_buffer.getvalue()
    with open(os.path.join(output_dir, "console_log.txt"), "w", encoding="utf-8") as lf:
        lf.write(console_log)

    summary = _load_or_build_report_summary(output_dir)
    summary["console_log"] = console_log
    return summary


@app.get("/", response_class=HTMLResponse)
async def index():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        return HTMLResponse("<h1>Stegsolve Web Platform</h1><p>static/index.html bulunamadı.</p>")
    with open(index_path, "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())


@app.get("/api/system-status")
async def system_status():
    tools = ["exiftool", "binwalk", "steghide", "zsteg", "ffmpeg", "strings", "tesseract", "djpeg", "stegseek"]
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
    # 1. reports/ dizinindeki raporlar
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
    # 2. Kök dizindeki mevcut *_reports klasörleri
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
        "console_log.txt"
    }
    if report_file not in allowed_files:
        raise HTTPException(status_code=400, detail="Geçersiz rapor dosyası adı.")

    fp = os.path.join(report_dir, report_file)
    if not os.path.isfile(fp):
        return {"filename": report_file, "content": "Bu analiz için ilgili rapor dosyası üretilmedi."}

    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read(250000).replace('\x00', '')
    return {"filename": report_file, "content": content}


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
            # Yedek olarak testimages veya uploads içinde dosya adını ara
            fn = summary.get("file_name", "")
            cand_test = os.path.join(TESTIMAGES_DIR, fn)
            if os.path.isfile(cand_test):
                target_file = cand_test
            else:
                raise HTTPException(status_code=404, detail="Kaynak binary dosyası bulunamadı.")

    total_size = os.path.getsize(target_file)
    safe_offset = min(offset, max(0, total_size - 1)) if total_size > 0 else 0
    # 16-byte hizalaması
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
