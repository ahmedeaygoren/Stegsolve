<div align="center">

# 🕵️ STEGSOLVE
### Advanced Digital Forensics (DFIR) & Steganography Workbench

[![CI Pipeline](https://img.shields.io/badge/CI-Passing-brightgreen?style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docker-compose.yml)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Async%20Engine-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/License-MIT-blueviolet?style=for-the-badge)](LICENSE)

<p align="center">
  <b>Production-grade automated steganography investigation suite and CTF forensic engine.</b><br>
  Built with asynchronous non-blocking architecture, real-time SSE streaming, spatial entropy heatmaps, and modular forensic plugins.
</p>

[🇹🇷 Türkçe Dokümantasyon](#-türkçe-dokümantasyon) • [🇬🇧 English Documentation](#-english-documentation)

---

</div>

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph Frontend["🌐 Modern Dark Cyber Web UI"]
        UI["Vue/JS Cyber Interface"]
        SSE["Server-Sent Events (Live Terminal & Progress)"]
        Lab["Interactive Lab (XOR Combiner & Custom Bit Extractor)"]
        Viewer["Full-Screen 0-7 Bit Plane Modal (15x Zoom, Pan, Invert)"]
    end

    subgraph API["⚡ High-Performance Asynchronous Layer"]
        FastAPI["FastAPI Web Server (port 8080)"]
        AsyncWorker["asyncio Background Worker Thread"]
        TaskQueue["Event Stream Queue (Buffered Replay)"]
    end

    subgraph Engine["🔬 Stegsolve Modular Core Engine"]
        Orchestrator["StegoEngine (Plugin Dispatcher & Safe Timeouts)"]
        Models["Data Models (FlagFinding, ExtractedFile, DecodedFinding)"]
    end

    subgraph Plugins["🧩 Pluggable Forensic Analyzers"]
        P_JPEG["JPEG SOF0 Recovery (DCT Scan & Binary Search)"]
        P_PNG["PNG IHDR CRC32 Brute-Force & IEND Overlay Carving"]
        P_LSB["Stepped LSB Analyzer (Step 1..4 & Length Prefixes)"]
        P_Heatmap["Spatial Shannon Entropy & LSB Heatmap (16x16 Blocks)"]
        P_QR["Automated Bit-Plane QR & Barcode Scanner"]
        P_Decoder["CyberChef De-obfuscation Pipeline (B64, Hex, ROT13)"]
        P_Audio["FFmpeg Frequency Spectrogram & DTMF Decoder"]
        P_Ext["Subprocess Wrappers (zsteg, steghide, binwalk, exiftool)"]
    end

    subgraph Reports["📊 Automated Deliverables"]
        R_JSON["report_summary.json"]
        R_HTML["Standalone Offline index.html"]
        R_Writeup["Auto-Generated CTF Writeup (Markdown)"]
    end

    UI <--> FastAPI
    Lab <--> FastAPI
    FastAPI <--> SSE
    SSE <--> TaskQueue
    FastAPI --> AsyncWorker
    AsyncWorker --> Orchestrator
    Orchestrator --> Plugins
    Orchestrator --> Reports
```

---

## 🥊 Feature Comparison Matrix

| Capability | Legacy Stegsolve (Java) | `zsteg` | `binwalk` | **Stegsolve v2.0 (This Engine)** |
| :--- | :---: | :---: | :---: | :---: |
| **Interface** | Legacy Java Swing | CLI only | CLI only | **Interactive Cyber Web UI + Modular CLI** |
| **Aralıklı / Stepped LSB (`step=2..4`)** | ❌ Manual | ❌ Blind | ❌ Not supported | **✅ Automated Multi-Channel Regex & Decoder** |
| **JPEG SOF0 Boyut Manipülasyonu** | ❌ Blind | ❌ Not supported | ❌ Not supported | **✅ DCT Scan Anomaly Detection + Binary Search** |
| **Kurtarılan Alt Şerit Otomatik OCR** | ❌ No | ❌ No | ❌ No | **✅ Tesseract OCR & Otsu Binarization** |
| **PNG IHDR CRC32 Boyut Onarımı** | ❌ No | ❌ No | ❌ No | **✅ Milisaniyeler İçinde Brute-Force Repair** |
| **Uzamsal LSB Entropi Isı Haritası** | ❌ No | ❌ No | ❌ No | **✅ 16x16 Blok Shannon Entropisi (JET Colormap)** |
| **Bit Düzlemlerinde Otomatik QR Tarama** | ❌ No | ❌ No | ❌ No | **✅ 33 Düzlemde OpenCV QRCodeDetector** |
| **CyberChef Otomatik De-obfuscation** | ❌ No | ❌ No | ❌ No | **✅ Base64, Base32, Hex, ROT13, Binary, Reverse** |
| **Canlı Terminal & İlerleme Akışı** | ❌ No | ❌ No | ❌ No | **✅ Server-Sent Events (SSE) Streamer** |
| **Tek Tıkla CTF Writeup (Markdown)** | ❌ No | ❌ No | ❌ No | **✅ Otomatik Yeniden Üretim Adımları ve Rapor** |
| **İnteraktif Görsel Birleştirici** | Sınırlı | ❌ No | ❌ No | **✅ Tarayıcı İçi XOR, DIFF, SUB, ADD, AND, OR** |
| **Güvenlik Sertleştirmesi (Hardening)** | ❌ Root/Java | ❌ Native | ⚠️ Root risk | **✅ Ayrıcalıksız `appuser` + 15s Subprocess Timeouts** |

---

## 🐳 Hızlı Kurulum & Başlatma (Docker - Önerilen)

Tüm işletim sistemlerinde (Windows, macOS, Linux) hiçbir bağımlılıkla uğraşmadan **tek komutla** başlatın:

```bash
# 1. Depoyu klonlayın
git clone https://github.com/vatan/stegsolve.git
cd stegsolve

# 2. Docker konteynerini derleyip ayağa kaldırın
docker compose up -d --build
```

Konteyner başladıktan sonra tarayıcınızdan erişin:  
👉 **`http://localhost:8080`**

---

## 🧪 Otomatik Test Paketi (`pytest`)

Proje, gerçek CTF soruları üzerinde regresyon testleri içeren kapsamlı bir test süitine sahiptir:

```bash
# Docker konteyneri içinde 9 birim ve entegrasyon testini koşturun
docker exec stegsolve-web pytest -v tests/
```

Test Senaryoları:
* `tests/test_jpeg_sof.py`: Eyfel Kulesi SOF0 yükseklik manipülasyonunu ve `hiCTF{u_got_me}` bayrağını doğrular.
* `tests/test_stepped_lsb.py`: Root-Me Uncle Scrooge aralıklı LSB (`step=2`) Base64 payload'ını (`LWf07rsMbiA6`) doğrular.
* `tests/test_carving.py`: Gömülü arşiv katmanlarını ve `SiberVatan{define_avcisi}` bayrağını doğrular.
* `tests/test_qr.py`: 33 bit düzleminde otomatik QR kod dedektörünü doğrular.
* `tests/test_api.py`: FastAPI SSE akışı, custom data extractor ve image combiner endpoint'lerini doğrular.

---

## 🇹🇷 Türkçe Dokümantasyon

### Temel Özellikler

1. **JPEG SOF0 Kırpma & DCT Taraması:**
   * JPEG Start of Frame segmentindeki boyut bilgilerini (`0xFFC0`) `djpeg -v` DCT taraması anomalileriyle çapraz sorgular.
   * Kırpılmış alt şeritleri ikili arama (`binary search`) ile piksel seviyesinde hesaplar ve onarılmış görseli üretir.
   * Yeni ortaya çıkarılan alt satırları otomatik OCR ile tarayarak bayrakları doğrudan yakalar.
2. **Aralıklı & Adımlı LSB Analizi (Stepped LSB):**
   * Standart `zsteg` aracının atladığı `step=2, 3, 4` piksel atlamalı LSB katmanlarını inceler.
   * Uzunluk önekli (`16:TFdm...`) payload yapılarını ayrıştırır ve Base64 çözümü uygular.
3. **LSB Entropi Isı Haritası (Spatial Stego Heatmap):**
   * Görsel üzerinde 16x16 piksellik bloklarda Shannon Entropisini ($H = -\sum p \log_2 p$) hesaplar.
   * OpenCV JET renk skalasıyla görselin neresine şifreli veri enjekte edildiğini haritalandırır (`stego_heatmap.png`).
4. **İnteraktif Laboratuvar (Web Lab):**
   * **Özel Veri Çıkarıcı:** Kanal (R, G, B, A), bit seviyesi (Bit 0..7), sıralama (Yatay/Dikey, MSB/LSB), adım ve offset seçimiyle anlık ASCII/Hex önizlemesi ve `.bin` indirme.
   * **Görsel Birleştirici:** İki görsel arasında `XOR`, `DIFF (Abs Diff)`, `SUB`, `ADD` işlemleri yaparak gizli pikselleri görselleştirme.
5. **Tek Tıkla CTF Writeup Üretici:**
   * Analiz tamamlandığında dosya özetini, bulunan bayrakları, decode edilen metinleri ve yeniden üretim adımlarını içeren Markdown Writeup (`writeup.md`) oluşturur.

---

## 🇬🇧 English Documentation

### Key Features

1. **Automated JPEG SOF0 Height Tampering Recovery:**
   * Pinpoints truncated JPEG headers via libjpeg DCT scan warnings (`extraneous bytes before marker 0xd9`).
   * Executes a binary search on MCU 8-pixel boundaries to recover hidden rows.
   * Crops the newly revealed bottom strip and runs automated Tesseract OCR to extract flags instantly.
2. **Stepped & Interleaved LSB Extraction:**
   * Recovers payloads hidden at arbitrary pixel intervals (`step=2, 3, 4`), solving CTF challenges that evade `zsteg`.
   * Automatically parses length prefixes and decodes Base64/Hex buffers.
3. **Spatial LSB Entropy Heatmap:**
   * Evaluates local Shannon Entropy across 16x16 pixel blocks to detect localized steganographic anomalies.
   * Generates a blended JET color overlay highlighting encrypted or compressed payloads.
4. **Interactive CTF Lab:**
   * **Custom Data Extractor:** Fine-tune channels, bit planes, pixel order (Row/Col), bit packing (MSB/LSB), step, and offset with live ASCII/Hex previews and `.bin` downloads.
   * **Image Combiner:** Perform bitwise `XOR`, `DIFF`, `AND`, `OR`, `ADD`, `SUB` between two uploaded images.
5. **Automated Markdown Writeup Generation:**
   * Produces a comprehensive CTF Forensic Writeup detailing target metadata, attack surface, discovered flags, and reproduction steps.

---

## 📄 Lisans

Bu proje **MIT Lisansı** ile lisanslanmıştır. Detaylar için [LICENSE](LICENSE) dosyasına bakabilirsiniz.
