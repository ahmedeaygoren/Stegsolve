"""Automated CTF Writeup (Markdown) generator."""

import os
import datetime
from ..core.models import AnalysisContext


class WriteupBuilder:
    """Builds a formatted CTF Writeup in Markdown format from an AnalysisContext."""

    @staticmethod
    def build_markdown(ctx: AnalysisContext) -> str:
        target_name = os.path.basename(ctx.file_path)
        date_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        md = []
        md.append(f"# 🚩 CTF Forensic & Steganography Writeup: `{target_name}`")
        md.append(f"\n> **Oluşturulma Tarihi:** {date_str}  ")
        md.append(f"> **Platform:** Stegsolve Advanced Forensic Engine v2.0\n")

        md.append("## 📌 1. Dosya Kimlik ve Özet Bilgileri\n")
        md.append(f"| Özellik | Değer |")
        md.append(f"| :--- | :--- |")
        md.append(f"| **Dosya Adı** | `{target_name}` |")
        md.append(f"| **Dosya Boyutu** | {ctx.file_size:,} bayt ({ctx.file_size / (1024*1024):.2f} MB) |")
        md.append(f"| **SHA-256 Özeti** | `{ctx.file_sha256}` |")
        md.append(f"| **Dosya Türü** | `{ctx.file_type}` |")
        md.append(f"| **Bulunan Bayrak Sayısı** | **{len(ctx.flags)}** |")
        md.append(f"| **Çıkarılan Dosya Sayısı** | {len(ctx.extracted_files)} |")
        md.append(f"| **Decode Edilen Veri** | {len(ctx.decoded_findings)} |\n")

        md.append("## 🏆 2. Ele Geçirilen Bayraklar (Flags)\n")
        if ctx.flags:
            md.append("| # | Bayrak (Flag) | Kaynak Katman | Bağlam / Ek Bilgi |")
            md.append("| :-: | :--- | :--- | :--- |")
            for idx, f in enumerate(ctx.flags, 1):
                ctx_snippet = f.context.replace("|", "\\|").replace("\n", " ") if f.context else "Doğrudan eşleşme"
                md.append(f"| {idx} | `🏁 {f.flag}` | **{f.source}** | {ctx_snippet} |")
        else:
            md.append("> ℹ️ Otomatik bayrak formatıyla (örn: `FLAG{...}`) doğrudan eşleşen bayrak bulunamadı. Aşağıdaki decode ve gömülü dosya analizlerini inceleyin.\n")

        if ctx.qr_findings:
            md.append("\n## 📱 3. Çözümlenen QR Kodları & Barkodlar\n")
            md.append("| Düzlem / Katman | Okunan İçerik |")
            md.append("| :--- | :--- |")
            for qf in ctx.qr_findings:
                md.append(f"| `{qf.source_plane}` | `{qf.data}` |")

        if ctx.decoded_findings:
            md.append("\n## 🔍 4. Decode Edilen Gizli Mesajlar & Payloads\n")
            md.append("| Yöntem | Kaynak | Orijinal Girdi | Çözülen Metin |")
            md.append("| :--- | :--- | :--- | :--- |")
            for df in ctx.decoded_findings:
                orig = df.original.replace("|", "\\|")[:40]
                dec = df.decoded_text.replace("|", "\\|")[:60]
                md.append(f"| **{df.method}** | `{df.source}` | `{orig}` | `{dec}` |")

        if ctx.extracted_files:
            md.append("\n## 📦 5. Çıkartılan Dosyalar & Gömülü Katmanlar\n")
            md.append("| Dosya Adı | Kategori | Boyut | Kaynak Analizör |")
            md.append("| :--- | :--- | :--- | :--- |")
            for ef in ctx.extracted_files:
                md.append(f"| `{ef.name}` | `{ef.category}` | {ef.size_bytes:,} B | **{ef.source}** |")

        md.append("\n## 🔬 6. Yeniden Üretim Adımları (Reproduction Steps)\n")
        md.append("Bu soruyu yerel ortamınızda veya terminalde yeniden çözmek için aşağıdaki adımları takip edebilirsiniz:\n")

        if any("JPEG" in f.source for f in ctx.flags) or "jpeg" in ctx.file_type.lower():
            md.append("### Adım A: JPEG SOF0 Boyut Manipülasyonu Analizi")
            md.append("1. `djpeg -v -fast dosya.jpg` komutuyla JPEG DCT tarama uyarısını kontrol edin.")
            md.append("2. `0xFFC0` (SOF0) işaretçisindeki yükseklik baytlarını ikili arama veya hexedit ile artırarak gizlenmiş alt şeridi açığa çıkarın.\n")

        if any("LSB" in f.source for f in ctx.flags) or any("Stepped" in df.method for df in ctx.decoded_findings):
            md.append("### Adım B: LSB (Least Significant Bit) ve Aralıklı Tarama")
            md.append("1. Piksel kanallarının LSB bitlerini `step=1, 2` aralıklarıyla okuyun.")
            md.append("2. Elde edilen bitleri byte dizisine dönüştürün ve Base64 çözümü uygulayın.\n")

        if any("Steghide" in f.source for f in ctx.flags):
            md.append("### Adım C: Steghide Gömülü Veri Çıkarma")
            md.append("1. `steghide extract -sf hedef_dosya -p \"\"` komutunu boş veya dosya adı parolasını deneyerek koşturun.\n")

        if any("Binwalk" in ef.source for ef in ctx.extracted_files):
            md.append("### Adım D: Binwalk ile Gömülü Arşiv Çıkarma")
            md.append("1. `binwalk -e -M hedef_dosya` komutuyla EOI veya EOF sonrası gizlenmiş ZIP/tar arşivini çıkartın.\n")

        md.append("---\n*Rapor Stegsolve Automated Forensic & Intelligence Suite tarafından otomatik üretilmiştir.*")

        return "\n".join(md)

    @classmethod
    def save_markdown(cls, ctx: AnalysisContext) -> str:
        content = cls.build_markdown(ctx)
        out_path = os.path.join(ctx.output_dir, "writeup.md")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(content)
        return out_path
