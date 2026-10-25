"""HTML & JSON Report Builder for Stegsolve."""

import os
import json
import datetime
from typing import Dict, Any
from ..core.models import AnalysisContext
from .writeup import WriteupBuilder


class ReportBuilder:
    """Generates report_summary.json, FOUND_FLAGS.txt, writeup.md, and index.html."""

    @classmethod
    def generate_all(cls, ctx: AnalysisContext) -> Dict[str, Any]:
        os.makedirs(ctx.output_dir, exist_ok=True)

        # 1. FOUND_FLAGS.txt
        found_flags_file = os.path.join(ctx.output_dir, "FOUND_FLAGS.txt")
        if ctx.flags:
            lines = ["==================================================",
                     "🚩 STEGSOLVE BULUNAN BAYRAKLAR (FLAGS)",
                     "=================================================="]
            for f in ctx.flags:
                lines.append(f"[{f.source}] {f.flag}")
                if f.context:
                    lines.append(f"  Bağlam: {f.context}")
                lines.append("-" * 40)
            with open(found_flags_file, "w", encoding="utf-8") as ff:
                ff.write("\n".join(lines))
            ctx.reports_generated["found_flags"] = found_flags_file

        # 2. writeup.md
        writeup_path = WriteupBuilder.save_markdown(ctx)
        ctx.reports_generated["writeup"] = writeup_path

        # 3. report_summary.json
        summary = {
            "report_id": os.path.basename(ctx.output_dir),
            "file_name": os.path.basename(ctx.file_path),
            "file_path": ctx.file_path,
            "file_size": ctx.file_size,
            "file_sha256": ctx.file_sha256,
            "file_type": ctx.file_type,
            "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "flags": [f.to_dict() for f in ctx.flags],
            "extracted_files": [ef.to_dict() for ef in ctx.extracted_files],
            "decoded_findings": [df.to_dict() for df in ctx.decoded_findings],
            "qr_findings": [qf.to_dict() for qf in ctx.qr_findings],
            "stats": ctx.stats,
            "reports_generated": ctx.reports_generated,
            "gps_info": ctx.gps_info,
            "timeline": ctx.timeline
        }
        json_path = os.path.join(ctx.output_dir, "report_summary.json")
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(summary, jf, indent=2, ensure_ascii=False)
        ctx.reports_generated["summary_json"] = json_path

        # 4. Standalone HTML Report index.html
        html_path = cls._generate_html(ctx, summary)
        ctx.reports_generated["html"] = html_path

        return summary

    @classmethod
    def _generate_html(cls, ctx: AnalysisContext, summary: Dict[str, Any]) -> str:
        base_name = os.path.basename(ctx.file_path)
        flags_html = ""
        if ctx.flags:
            flags_html = "<div class='flags-box'><h3>🚩 Ele Geçirilen Bayraklar</h3><ul>"
            for f in ctx.flags:
                flags_html += f"<li><strong>{f.flag}</strong> <span class='badge'>{f.source}</span></li>"
            flags_html += "</ul></div>"
        else:
            flags_html = "<div class='info-box'><p>Otomatik regex ile doğrudan bayrak bulunamadı.</p></div>"

        # Check for overview grid or heatmap
        grid_rel = ""
        heatmap_rel = ""
        if os.path.isfile(os.path.join(ctx.output_dir, "bit_planes_overview.png")):
            grid_rel = "bit_planes_overview.png"
        if os.path.isfile(os.path.join(ctx.output_dir, "stego_heatmap.png")):
            heatmap_rel = "stego_heatmap.png"

        html_content = f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <title>Stegsolve Raporu - {base_name}</title>
    <style>
        :root {{
            --bg: #0b0f19;
            --card: #111827;
            --border: #1f2937;
            --accent: #00ffcc;
            --text: #f3f4f6;
            --muted: #9ca3af;
        }}
        body {{
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            background: var(--bg);
            color: var(--text);
            margin: 0;
            padding: 24px;
        }}
        .header {{
            border-bottom: 1px solid var(--border);
            padding-bottom: 16px;
            margin-bottom: 24px;
        }}
        h1 {{ margin: 0 0 8px 0; color: var(--accent); }}
        .meta-bar {{ display: flex; gap: 16px; font-size: 14px; color: var(--muted); }}
        .badge {{ background: #1e3a8a; color: #60a5fa; padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 12px; }}
        .flags-box {{ background: rgba(0, 255, 204, 0.08); border: 1px solid var(--accent); padding: 16px; border-radius: 8px; margin-bottom: 24px; }}
        .flags-box h3 {{ margin: 0 0 12px 0; color: var(--accent); }}
        .flags-box ul {{ margin: 0; padding-left: 20px; }}
        .flags-box li {{ font-family: monospace; font-size: 16px; margin-bottom: 6px; }}
        .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 24px; }}
        .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }}
        .card h2 {{ margin-top: 0; font-size: 16px; border-bottom: 1px solid var(--border); padding-bottom: 8px; color: #38bdf8; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
        th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid var(--border); }}
        th {{ color: var(--muted); }}
        img {{ max-width: 100%; border-radius: 6px; border: 1px solid var(--border); }}
    </style>
</head>
<body>
    <div class="header">
        <h1>⚡ Stegsolve DFIR Raporu: {base_name}</h1>
        <div class="meta-bar">
            <span>SHA-256: <code>{ctx.file_sha256[:16]}...</code></span>
            <span>Boyut: {ctx.file_size:,} Bayt</span>
            <span>Tarih: {summary['created_at']}</span>
        </div>
    </div>

    {flags_html}

    <div class="grid-2">
        <div class="card">
            <h2>Görsel Bit Düzlemleri</h2>
            {f'<img src="{grid_rel}" alt="Bit Planes Overview" />' if grid_rel else '<p>Bit düzlemi ızgarası üretilmedi.</p>'}
        </div>
        <div class="card">
            <h2>LSB Entropi Isı Haritası</h2>
            {f'<img src="{heatmap_rel}" alt="Stego Heatmap" />' if heatmap_rel else '<p>Isı haritası üretilmedi.</p>'}
        </div>
    </div>

    <div class="card" style="margin-bottom: 24px;">
        <h2>Çıkarılan Dosyalar ({len(ctx.extracted_files)})</h2>
        <table>
            <thead>
                <tr>
                    <th>Dosya Adı</th>
                    <th>Boyut</th>
                    <th>Kategori</th>
                    <th>Kaynak</th>
                </tr>
            </thead>
            <tbody>
                {''.join(f'<tr><td><code>{ef.name}</code></td><td>{ef.size_bytes:,} B</td><td>{ef.category}</td><td>{ef.source}</td></tr>' for ef in ctx.extracted_files) if ctx.extracted_files else '<tr><td colspan="4">Çıkarılan dosya yok.</td></tr>'}
            </tbody>
        </table>
    </div>

    <div class="card">
        <h2>Decode Edilen Bulgular ({len(ctx.decoded_findings)})</h2>
        <table>
            <thead>
                <tr>
                    <th>Yöntem</th>
                    <th>Kaynak</th>
                    <th>Çözümlenen Metin</th>
                </tr>
            </thead>
            <tbody>
                {''.join(f'<tr><td><span class="badge">{df.method}</span></td><td>{df.source}</td><td><code>{df.decoded_text[:100]}</code></td></tr>' for df in ctx.decoded_findings) if ctx.decoded_findings else '<tr><td colspan="3">Decode bulgusu yok.</td></tr>'}
            </tbody>
        </table>
    </div>
</body>
</html>
"""
        html_path = os.path.join(ctx.output_dir, "index.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        return html_path
