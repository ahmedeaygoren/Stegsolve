let currentReport = null;
let selectedFile = null;
let currentHexOffset = 0;
let galleryImages = [];
let currentModalIndex = 0;
let currentScale = 1.0;
let currentTranslateX = 0;
let currentTranslateY = 0;
let isDragging = false;
let dragStartX = 0;
let dragStartY = 0;
let isPixelated = true;

document.addEventListener("DOMContentLoaded", () => {
  initDropzone();
  loadSystemStatus();
  loadDemos();
  loadHistory();
  initModalEvents();
});

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function initDropzone() {
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("fileInput");
  const dropzoneTitle = document.getElementById("dropzoneTitle");
  const form = document.getElementById("uploadForm");

  dropzone.addEventListener("click", () => fileInput.click());

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });

  dropzone.addEventListener("dragleave", () => {
    dropzone.classList.remove("dragover");
  });

  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      selectedFile = e.dataTransfer.files[0];
      dropzoneTitle.innerText = `Seçildi: ${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} KB)`;
    }
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files.length > 0) {
      selectedFile = fileInput.files[0];
      dropzoneTitle.innerText = `Seçildi: ${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} KB)`;
    }
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!selectedFile) {
      alert("Lütfen önce analiz edilecek bir dosya seçin veya sol listeden bir CTF Demo senaryosuna tıklayın.");
      return;
    }
    await uploadAndAnalyze(selectedFile);
  });
}

async function loadSystemStatus() {
  try {
    const res = await fetch("/api/system-status");
    const data = await res.json();
    const container = document.getElementById("toolPills");
    const labels = [
      ["exiftool", "ExifTool"],
      ["binwalk", "Binwalk"],
      ["steghide", "Steghide"],
      ["zsteg", "zsteg"],
      ["ffmpeg", "FFmpeg"],
      ["strings", "Strings"],
      ["tesseract", "OCR"]
    ];
    container.innerHTML = labels
      .map(([key, label]) => {
        const ready = data.tools && data.tools[key] && data.tools[key].installed;
        return `<span class="tool-pill ${ready ? "ready" : ""}" title="${ready ? data.tools[key].path : "Kurulu değil"}">
          <span class="dot"></span>${label}
        </span>`;
      })
      .join("");
  } catch (err) {
    console.error("System status error:", err);
  }
}

async function loadDemos() {
  const container = document.getElementById("demoList");
  try {
    const res = await fetch("/api/demos");
    const data = await res.json();
    if (!data.demos || data.demos.length === 0) {
      container.innerHTML = `<div style="font-size:12px;color:var(--text-muted);">testimages/ klasöründe demo bulunamadı.</div>`;
      return;
    }
    container.innerHTML = data.demos
      .map(
        (d) => `
      <div class="demo-card">
        <img src="${escapeHtml(d.preview_url)}" class="demo-thumb" alt="${escapeHtml(d.filename)}" />
        <div class="demo-info">
          <div class="demo-name" title="${escapeHtml(d.title)}">${escapeHtml(d.title)}</div>
          <div class="demo-desc">${escapeHtml(d.description)}</div>
          <span class="demo-badge">${escapeHtml(d.badge)} • ${escapeHtml(d.size_fmt)}</span>
        </div>
        <button class="btn-secondary" onclick="analyzeDemo('${escapeHtml(d.filename)}')">⚡ Analiz</button>
      </div>`
      )
      .join("");
  } catch (err) {
    container.innerHTML = `<div style="font-size:12px;color:var(--accent-red);">Demo listesi alınamadı.</div>`;
  }
}

async function loadHistory() {
  const container = document.getElementById("historyList");
  try {
    const res = await fetch("/api/history");
    const data = await res.json();
    if (!data.history || data.history.length === 0) {
      container.innerHTML = `<div style="font-size:12px;color:var(--text-muted);">Henüz analiz raporu yok.</div>`;
      return;
    }
    container.innerHTML = data.history
      .map((h) => {
        const isActive = currentReport && currentReport.report_id === h.report_id;
        const flagBadge =
          h.flags_count > 0
            ? `<span class="demo-badge" style="color:var(--accent-green);">🚩 ${h.flags_count} Flag</span>`
            : `<span class="demo-badge" style="color:var(--text-muted);">📁 ${h.extracted_count} Dosya</span>`;
        return `
        <div class="history-item ${isActive ? "active" : ""}" onclick="openReportById('${escapeHtml(h.report_id)}')">
          <div>
            <div class="history-name">${escapeHtml(h.file_name)}</div>
            <div class="history-date">${escapeHtml(h.created_at)}</div>
          </div>
          ${flagBadge}
        </div>`;
      })
      .join("");
  } catch (err) {
    container.innerHTML = `<div style="font-size:12px;color:var(--accent-red);">Geçmiş yüklenemedi.</div>`;
  }
}

function setLoading(isLoading, titleText) {
  const loadingBox = document.getElementById("loadingBox");
  const welcomeHero = document.getElementById("welcomeHero");
  const reportContainer = document.getElementById("reportContainer");
  const analyzeBtn = document.getElementById("analyzeBtn");

  if (titleText) {
    document.getElementById("loadingTitle").innerText = titleText;
  }

  analyzeBtn.disabled = isLoading;
  if (isLoading) {
    loadingBox.style.display = "block";
    welcomeHero.style.display = "none";
    reportContainer.style.display = "none";
  } else {
    loadingBox.style.display = "none";
  }
}

async function uploadAndAnalyze(file) {
  setLoading(true, `"${file.name}" üzerinde Steganografi ve Adli Bilişim Analizi Yürütülüyor...`);
  try {
    const formData = new FormData();
    formData.append("file", file);
    const pass = document.getElementById("passphraseInput").value.trim();
    if (pass) formData.append("passphrase", pass);
    formData.append("zsteg_all", document.getElementById("zstegAllCheck").checked ? "true" : "false");

    const res = await fetch("/api/analyze", {
      method: "POST",
      body: formData
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.detail || `Sunucu hatası (${res.status})`);
    }
    const report = await res.json();
    renderReport(report);
    await loadHistory();
  } catch (err) {
    alert("Analiz Hatası: " + err.message);
    document.getElementById("welcomeHero").style.display = currentReport ? "none" : "block";
    if (currentReport) document.getElementById("reportContainer").style.display = "flex";
  } finally {
    setLoading(false);
  }
}

async function analyzeDemo(filename) {
  setLoading(true, `Demo Senaryosu ("${filename}") Analiz Ediliyor...`);
  try {
    const pass = document.getElementById("passphraseInput").value.trim();
    const zstegAll = document.getElementById("zstegAllCheck").checked;
    const params = new URLSearchParams();
    if (pass) params.set("passphrase", pass);
    if (zstegAll) params.set("zsteg_all", "true");

    const res = await fetch(`/api/analyze-demo/${encodeURIComponent(filename)}?${params.toString()}`, {
      method: "POST"
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.detail || `Sunucu hatası (${res.status})`);
    }
    const report = await res.json();
    renderReport(report);
    await loadHistory();
  } catch (err) {
    alert("Demo Analiz Hatası: " + err.message);
  } finally {
    setLoading(false);
  }
}

async function reanalyzeExtracted(relpath, filename) {
  if (!currentReport) return;
  setLoading(true, `Çıkarılan Alt Dosya ("${filename}") Yeniden Analiz Ediliyor...`);
  try {
    const params = new URLSearchParams({ relpath });
    const res = await fetch(`/api/reanalyze/${encodeURIComponent(currentReport.report_id)}?${params.toString()}`, {
      method: "POST"
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.detail || `Hata (${res.status})`);
    }
    const report = await res.json();
    renderReport(report);
    await loadHistory();
  } catch (err) {
    alert("Alt Dosya Analiz Hatası: " + err.message);
  } finally {
    setLoading(false);
  }
}

async function openReportById(reportId) {
  setLoading(true, `Rapor ("${reportId}") Yükleniyor...`);
  try {
    const res = await fetch(`/api/report/${encodeURIComponent(reportId)}`);
    if (!res.ok) throw new Error("Rapor bulunamadı");
    const report = await res.json();
    renderReport(report);
    await loadHistory();
  } catch (err) {
    alert("Rapor Yükleme Hatası: " + err.message);
  } finally {
    setLoading(false);
  }
}

function assetUrl(relPath) {
  if (!currentReport || !relPath) return "";
  return `/reports/${encodeURIComponent(currentReport.report_id)}/${relPath}`;
}

function renderReport(report) {
  currentReport = report;
  document.getElementById("welcomeHero").style.display = "none";
  const container = document.getElementById("reportContainer");
  container.style.display = "flex";

  // 1. Header & Meta
  document.getElementById("repFileName").innerText = `🕵️ ${report.file_name}`;
  document.getElementById("repSubInfo").innerText = `Rapor ID: ${report.report_id}`;
  document.getElementById("standaloneReportLink").href = `/reports/${encodeURIComponent(report.report_id)}/index.html`;

  document.getElementById("repMetaStrip").innerHTML = `
    <div class="meta-chip"><span>Dosya Boyutu</span><strong>${escapeHtml(report.size_fmt)}</strong></div>
    <div class="meta-chip"><span>Format</span><strong>${escapeHtml((report.file_type || "").toUpperCase())} (${escapeHtml(report.extension || "")})</strong></div>
    <div class="meta-chip"><span>Analiz Tarihi</span><strong>${escapeHtml(report.created_at)}</strong></div>
    <div class="meta-chip" style="grid-column: span 2;"><span>SHA-256 Özeti</span><strong>${escapeHtml(report.sha256)}</strong></div>
  `;

  // 2. Gallery Images Setup (For Modal Viewer)
  galleryImages = (report.gallery_images || []).map((img) => ({
    title: img.title,
    src: assetUrl(img.src)
  }));

  // 3. Flags Banner
  const flagBanner = document.getElementById("flagBanner");
  const flagList = document.getElementById("flagList");
  if (report.flags && report.flags.length > 0) {
    flagBanner.style.display = "block";
    document.getElementById("flagBannerTitle").innerText = `🚩 MUHTEMEL BAYRAKLAR TESPİT EDİLDİ! (${report.flags.length} Adet)`;
    flagList.innerHTML = report.flags
      .map(
        (fl) => `
      <div class="flag-row">
        <span>${escapeHtml(fl)}</span>
        <button class="btn-secondary" onclick="copyText('${escapeHtml(fl)}')">📋 Kopyala</button>
      </div>`
      )
      .join("");
  } else {
    flagBanner.style.display = "none";
  }

  // 4. CyberChef Decoded Findings Banner (Yalnızca Bayrak, URL veya Çıkarılan Dosya)
  const intelBanner = document.getElementById("intelBanner");
  const intelList = document.getElementById("intelList");
  const highValIntel = (report.decoded_findings || []).filter(
    (df) => (df.flags && df.flags.length > 0) || (df.urls && df.urls.length > 0) || df.finding_type === "Dosya"
  );
  if (highValIntel.length > 0) {
    intelBanner.style.display = "block";
    document.getElementById("intelBannerTitle").innerText = `💡 ÇÖZÜMLENEN KRİTİK İSTİHBARAT & BAYRAKLAR (${highValIntel.length} Bulgu)`;
    intelList.innerHTML = highValIntel
      .map((df) => {
        const openUrlBtn =
          df.urls && df.urls.length > 0
            ? `<a href="${escapeHtml(df.urls[0])}" target="_blank" class="btn-secondary">🔗 Bağlantıyı Aç</a>`
            : "";
        return `
        <div class="intel-item">
          <div style="flex:1;min-width:240px;">
            <div style="display:flex;gap:6px;margin-bottom:4px;flex-wrap:wrap;">
              <span class="demo-badge">${escapeHtml(df.source)}</span>
              <span class="demo-badge" style="color:var(--accent-amber);">${escapeHtml(df.method)}</span>
              <span class="demo-badge" style="color:var(--accent-cyan);">${escapeHtml(df.finding_type)}</span>
            </div>
            <div style="font-size:11px;color:var(--text-muted);font-family:var(--font-mono);">Orijinal: ${escapeHtml((df.original || "").slice(0, 110))}</div>
            <div style="font-size:14px;font-weight:700;color:var(--accent-green);font-family:var(--font-mono);word-break:break-all;margin-top:3px;">
              Çözümlenen: ${escapeHtml(df.decoded)}
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <button class="btn-secondary" onclick="copyText('${escapeHtml(df.decoded)}')">📋 Kopyala</button>
            ${openUrlBtn}
          </div>
        </div>`;
      })
      .join("");
  } else {
    intelBanner.style.display = "none";
  }

  // 5. Fixed Dimensions Image (PNG IHDR CRC / JPEG SOF)
  const fixedCard = document.getElementById("fixedImgCard");
  if (report.fixed_img && report.fixed_img.src) {
    fixedCard.style.display = "block";
    document.getElementById("fixedImgTitle").innerText = `🔧 Otomatik Boyut Onarımı Başarılı: ${report.fixed_img.reason}`;
    const fixedUrl = assetUrl(report.fixed_img.src);
    const fixedEl = document.getElementById("fixedImgPreview");
    fixedEl.src = fixedUrl;
    fixedEl.onclick = () => openModalBySrc(fixedUrl);
  } else {
    fixedCard.style.display = "none";
  }

  // 6. Overview Tab (FOUND_FLAGS.txt + IOCs + Spectrogram)
  const hasFlags = report.flags && report.flags.length > 0;
  document.getElementById("foundFlagsPre").innerText =
    hasFlags && report.raw_flags_text && report.raw_flags_text.trim()
      ? report.raw_flags_text.trim()
      : "Bu analizde herhangi bir CTF bayrağı (flag) tespit edilmedi.";

  renderIocCards(report.strings_findings || {});

  const specCard = document.getElementById("spectrogramCard");
  if (report.spec_img) {
    specCard.style.display = "block";
    const sUrl = assetUrl(report.spec_img);
    const sImg = document.getElementById("spectrogramImg");
    sImg.src = sUrl;
    sImg.onclick = () => openModalBySrc(sUrl);
  } else {
    specCard.style.display = "none";
  }

  // 7. Bit Planes Tab
  renderBitPlanes("ALL");
  const gridCard = document.getElementById("gridImgCard");
  if (report.grid_img) {
    gridCard.style.display = "block";
    const gUrl = assetUrl(report.grid_img);
    const gImg = document.getElementById("gridImgPreview");
    gImg.src = gUrl;
    gImg.onclick = () => openModalBySrc(gUrl);
  } else {
    gridCard.style.display = "none";
  }

  // 8. Extracted Files Tab
  renderExtractedFiles(report.extracted_files || []);

  // 9. Hex Viewer Setup
  setupHexTargets(report);
  loadHexView(0);

  // 10. Exif Metadata Table
  renderExifTable(report.exif_entries || []);

  // 11. Raw Reports & Console Log
  setupRawReports(report);
}

function renderIocCards(stringsFindings) {
  const card = document.getElementById("iocCard");
  const container = document.getElementById("iocContainer");
  const keys = Object.keys(stringsFindings);
  if (keys.length === 0) {
    card.style.display = "none";
    return;
  }
  card.style.display = "block";
  container.innerHTML = keys
    .map((k) => {
      const items = stringsFindings[k] || [];
      return `
      <div style="background:#05080f;border:1px solid var(--border-color);border-radius:8px;padding:12px;">
        <div style="font-size:12px;font-weight:700;color:var(--accent-cyan);margin-bottom:8px;">
          📌 ${escapeHtml(k)} (${items.length})
        </div>
        <pre class="code-box" style="max-height:180px;padding:8px;">${escapeHtml(items.slice(0, 50).join("\n"))}</pre>
      </div>`;
    })
    .join("");
}

function filterBitPlanes(filterKey, btnEl) {
  if (btnEl) {
    document.querySelectorAll(".filter-pill").forEach((el) => el.classList.remove("active"));
    btnEl.classList.add("active");
  }
  renderBitPlanes(filterKey);
}

function renderBitPlanes(filterKey) {
  const container = document.getElementById("bitPlanesGallery");
  if (!currentReport || !currentReport.bit_planes || currentReport.bit_planes.length === 0) {
    container.innerHTML = `<div style="font-size:13px;color:var(--text-muted);">Bu dosya için bit düzlemi görseli üretilmedi.</div>`;
    return;
  }

  const filtered = currentReport.bit_planes.filter((bp) => {
    if (!filterKey || filterKey === "ALL") return true;
    return bp.label.toLowerCase().includes(filterKey.toLowerCase());
  });

  container.innerHTML = filtered
    .map((bp) => {
      const fullUrl = assetUrl(bp.src);
      return `
      <div class="gallery-card" onclick="openModalBySrc('${escapeHtml(fullUrl)}')">
        <img src="${escapeHtml(fullUrl)}" loading="lazy" alt="${escapeHtml(bp.label)}" />
        <div class="g-label">${escapeHtml(bp.label)}</div>
      </div>`;
    })
    .join("");
}

function renderExtractedFiles(files) {
  const container = document.getElementById("extractedFilesContainer");
  if (!files || files.length === 0) {
    container.innerHTML = `<div style="font-size:13px;color:var(--text-muted);">Bu analizde gömülü bir alt dosya çıkartılmadı.</div>`;
    return;
  }

  container.innerHTML = files
    .map((f) => {
      const fileUrl = assetUrl(f.relpath);
      const sizeStr = f.size > 1024 ? `${(f.size / 1024).toFixed(2)} KB` : `${f.size} B`;
      const imgPreview = f.is_image
        ? `<div style="margin-top:10px;text-align:center;background:#000;padding:12px;border-radius:8px;border:1px solid var(--border-color);">
            <img src="${escapeHtml(fileUrl)}" onclick="openModalBySrc('${escapeHtml(fileUrl)}')" style="max-width:100%;max-height:260px;cursor:zoom-in;border-radius:4px;" />
            <div style="font-size:11px;color:var(--accent-green);margin-top:6px;">🖼️ Çıkarılan Görsel Önizlemesi (Büyütmek için tıklayın)</div>
          </div>`
        : "";
      const contentBox = f.content
        ? `<div style="margin-top:10px;">
            <div style="font-size:11px;color:var(--accent-cyan);margin-bottom:4px;">İçerik / OCR Önizlemesi:</div>
            <pre class="code-box" style="max-height:150px;">${escapeHtml(f.content)}</pre>
          </div>`
        : "";
      const decodedBox = f.decoded_info
        ? `<div style="margin-top:8px;padding:8px 12px;background:rgba(0,255,136,0.08);border:1px solid var(--accent-green);border-radius:6px;font-family:var(--font-mono);font-size:12px;color:var(--accent-green);">
            🧠 CyberChef Otomatik Çözüm: ${escapeHtml(f.decoded_info)}
          </div>`
        : "";

      return `
      <div style="background:#060a12;border:1px solid var(--border-color);border-radius:10px;padding:14px;margin-bottom:12px;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
          <div>
            <strong style="font-size:14px;color:#fff;">📄 ${escapeHtml(f.filename)}</strong>
            <span class="demo-badge" style="margin-left:8px;">${escapeHtml(f.source)}</span>
            <span style="font-size:12px;color:var(--text-muted);margin-left:8px;">(${sizeStr})</span>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn-secondary" onclick="inspectExtractedInHex('${escapeHtml(f.relpath)}')">🔬 Hex İncele</button>
            <button class="btn-secondary" style="border-color:var(--accent-green);color:var(--accent-green);" onclick="reanalyzeExtracted('${escapeHtml(f.relpath)}', '${escapeHtml(f.filename)}')">🔍 Bu Dosyayı Analiz Et</button>
            <a href="${escapeHtml(fileUrl)}" download class="btn-secondary">💾 İndir</a>
          </div>
        </div>
        ${imgPreview}
        ${contentBox}
        ${decodedBox}
      </div>`;
    })
    .join("");
}

function setupHexTargets(report) {
  const select = document.getElementById("hexTargetSelect");
  let htmlOpts = `<option value="">Ana Dosya: ${escapeHtml(report.file_name)}</option>`;
  (report.extracted_files || []).forEach((ef) => {
    htmlOpts += `<option value="${escapeHtml(ef.relpath)}">Çıkarılan: ${escapeHtml(ef.filename)} (${escapeHtml(ef.source)})</option>`;
  });
  select.innerHTML = htmlOpts;
}

function inspectExtractedInHex(relpath) {
  const select = document.getElementById("hexTargetSelect");
  select.value = relpath;
  const hexBtn = document.querySelectorAll(".tab-btn")[3];
  switchTab("pane-hex", hexBtn);
  loadHexView(0);
}

async function loadHexView(offset) {
  if (!currentReport) return;
  currentHexOffset = Math.max(0, offset);
  const subpath = document.getElementById("hexTargetSelect").value;
  const params = new URLSearchParams({
    offset: String(currentHexOffset),
    length: "512"
  });
  if (subpath) params.set("subpath", subpath);

  try {
    const res = await fetch(`/api/report/${encodeURIComponent(currentReport.report_id)}/hex?${params.toString()}`);
    if (!res.ok) throw new Error("Hex verisi okunamadı");
    const data = await res.json();
    currentHexOffset = data.offset;
    document.getElementById("hexOffsetInput").value = `0x${data.offset.toString(16).toUpperCase()}`;

    // Landmarks + Binwalk Signatures
    const landmarksEl = document.getElementById("hexLandmarks");
    const chips = [];
    (data.landmarks || []).forEach((lm) => {
      chips.push(
        `<span class="landmark-chip" onclick="loadHexView(${lm.offset})">📍 ${escapeHtml(lm.hex)} — ${escapeHtml(lm.label)}</span>`
      );
    });
    if (!subpath && currentReport.binwalk_signatures) {
      currentReport.binwalk_signatures.forEach((sig) => {
        chips.push(
          `<span class="landmark-chip" style="border-color:var(--accent-cyan);color:var(--accent-cyan);" onclick="loadHexView(${sig.decimal})">📦 Binwalk ${escapeHtml(sig.hex)} — ${escapeHtml(sig.description.slice(0, 45))}</span>`
        );
      });
    }
    landmarksEl.innerHTML = chips.length > 0 ? chips.join("") : `<span style="font-size:11px;color:var(--text-muted);">Özel imza bulunamadı.</span>`;

    // Hex Table Rows
    const tbody = document.getElementById("hexTableBody");
    tbody.innerHTML = (data.rows || [])
      .map(
        (r) => `
      <tr>
        <td class="hex-offset">0x${escapeHtml(r.offset_hex)}</td>
        <td style="color:var(--text-muted);">${r.offset_dec}</td>
        <td class="hex-bytes">${escapeHtml(r.hex)}</td>
        <td class="hex-ascii">${escapeHtml(r.ascii)}</td>
      </tr>`
      )
      .join("");
  } catch (err) {
    document.getElementById("hexTableBody").innerHTML = `<tr><td colspan="4" style="color:var(--accent-red);">${escapeHtml(err.message)}</td></tr>`;
  }
}

function stepHexOffset(delta) {
  loadHexView(Math.max(0, currentHexOffset + delta));
}

function jumpToInputOffset() {
  const raw = document.getElementById("hexOffsetInput").value.trim();
  if (!raw) return;
  const val = raw.toLowerCase().startsWith("0x") ? parseInt(raw, 16) : parseInt(raw, 10);
  if (!isNaN(val) && val >= 0) {
    loadHexView(val);
  }
}

function renderExifTable(entries) {
  const tbody = document.getElementById("exifTableBody");
  if (!entries || entries.length === 0) {
    tbody.innerHTML = `<tr><td colspan="2" style="color:var(--text-muted);">Metadata bulunamadı.</td></tr>`;
    return;
  }
  tbody.innerHTML = entries
    .map(
      (e) => `
    <tr class="exif-row">
      <td style="font-weight:600;color:#e2e8f0;">${escapeHtml(e.key)}</td>
      <td style="font-family:var(--font-mono);color:#bae6fd;">${escapeHtml(e.value)}</td>
    </tr>`
    )
    .join("");
}

function filterExifTable() {
  const q = document.getElementById("exifSearchInput").value.toLowerCase();
  document.querySelectorAll(".exif-row").forEach((row) => {
    row.style.display = row.innerText.toLowerCase().includes(q) ? "" : "none";
  });
}

function setupRawReports(report) {
  const btnContainer = document.getElementById("rawReportButtons");
  const contentPre = document.getElementById("rawReportContent");
  const reports = report.reports || [];

  let buttonsHtml = `<button class="btn-secondary" onclick="showConsoleLog()">🖥️ Motor Konsol Logu</button>`;
  reports.forEach((r) => {
    buttonsHtml += `<button class="btn-secondary" onclick="loadRawReportFile('${escapeHtml(r.filename)}')">${escapeHtml(r.title)}</button>`;
  });
  btnContainer.innerHTML = buttonsHtml;

  if (report.console_log) {
    contentPre.innerText = report.console_log;
  } else if (reports.length > 0) {
    loadRawReportFile(reports[0].filename);
  } else {
    contentPre.innerText = "Rapor metni bulunamadı.";
  }
}

function showConsoleLog() {
  if (!currentReport) return;
  document.getElementById("rawReportContent").innerText =
    currentReport.console_log || "Konsol çıktısı kaydedilmemiş.";
}

async function loadRawReportFile(filename) {
  if (!currentReport) return;
  const contentPre = document.getElementById("rawReportContent");
  contentPre.innerText = `${filename} yükleniyor...`;
  try {
    const res = await fetch(`/api/report/${encodeURIComponent(currentReport.report_id)}/raw/${encodeURIComponent(filename)}`);
    const data = await res.json();
    contentPre.innerText = data.content || "(Boş rapor)";
  } catch (err) {
    contentPre.innerText = "Rapor okunamadı: " + err.message;
  }
}

function switchTab(paneId, btnEl) {
  document.querySelectorAll(".tab-pane").forEach((el) => el.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach((el) => el.classList.remove("active"));
  document.getElementById(paneId).classList.add("active");
  if (btnEl) btnEl.classList.add("active");
}

function copyText(txt) {
  navigator.clipboard.writeText(txt).then(() => {
    alert("Panoya kopyalandı:\n" + txt);
  });
}

function copyElementText(elId) {
  const txt = document.getElementById(elId).innerText;
  copyText(txt);
}

/* === FULL-SCREEN STEGOSOLVE MODAL VIEWER === */
function initModalEvents() {
  const viewport = document.getElementById("modalViewport");
  const modal = document.getElementById("imageModal");

  viewport.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      const delta = e.deltaY < 0 ? 0.25 : -0.25;
      zoomStep(delta, e.clientX, e.clientY);
    },
    { passive: false }
  );

  viewport.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    isDragging = true;
    dragStartX = e.clientX - currentTranslateX;
    dragStartY = e.clientY - currentTranslateY;
  });

  window.addEventListener("mousemove", (e) => {
    if (!isDragging) return;
    currentTranslateX = e.clientX - dragStartX;
    currentTranslateY = e.clientY - dragStartY;
    updateModalTransform();
  });

  window.addEventListener("mouseup", () => {
    isDragging = false;
  });

  viewport.addEventListener("dblclick", (e) => {
    if (currentScale > 1.2) {
      resetZoom();
    } else {
      zoomStep(2.0, e.clientX, e.clientY);
    }
  });

  window.addEventListener("keydown", (e) => {
    if (modal.style.display !== "flex") return;
    if (e.key === "ArrowRight" || e.key === "d" || e.key === "D") {
      nextImage();
    } else if (e.key === "ArrowLeft" || e.key === "a" || e.key === "A") {
      prevImage();
    } else if (e.key === "ArrowUp" || e.key === "+" || e.key === "=") {
      e.preventDefault();
      zoomStep(0.25);
    } else if (e.key === "ArrowDown" || e.key === "-") {
      e.preventDefault();
      zoomStep(-0.25);
    } else if (e.key === "0" || e.key === "r" || e.key === "R") {
      resetZoom();
    } else if (e.key === "p" || e.key === "P") {
      togglePixelated();
    } else if (e.key === "Escape") {
      closeModal();
    }
  });
}

function updateModalTransform() {
  const img = document.getElementById("modalImg");
  img.style.transform = `translate(${currentTranslateX}px, ${currentTranslateY}px) scale(${currentScale})`;
  document.getElementById("zoomLevel").innerText = `${Math.round(currentScale * 100)}%`;
}

function resetZoom() {
  currentScale = 1.0;
  currentTranslateX = 0;
  currentTranslateY = 0;
  updateModalTransform();
}

function zoomStep(delta, mouseX, mouseY) {
  const viewport = document.getElementById("modalViewport");
  const newScale = Math.min(Math.max(currentScale + delta, 0.25), 15.0);
  if (mouseX !== undefined && mouseY !== undefined) {
    const rect = viewport.getBoundingClientRect();
    const offsetX = mouseX - rect.left - rect.width / 2;
    const offsetY = mouseY - rect.top - rect.height / 2;
    const ratio = newScale / currentScale;
    currentTranslateX = offsetX - (offsetX - currentTranslateX) * ratio;
    currentTranslateY = offsetY - (offsetY - currentTranslateY) * ratio;
  }
  currentScale = newScale;
  updateModalTransform();
}

function togglePixelated() {
  isPixelated = !isPixelated;
  const img = document.getElementById("modalImg");
  const btn = document.getElementById("btnPixelated");
  if (isPixelated) {
    img.classList.remove("smooth-mode");
    btn.innerText = "👾 Piksel Modu: AÇIK";
  } else {
    img.classList.add("smooth-mode");
    btn.innerText = "👾 Piksel Modu: KAPALI";
  }
}

function showModalImage(idx) {
  if (!galleryImages || galleryImages.length === 0) return;
  if (idx < 0) idx = galleryImages.length - 1;
  if (idx >= galleryImages.length) idx = 0;
  currentModalIndex = idx;
  const item = galleryImages[currentModalIndex];
  document.getElementById("modalImg").src = item.src;
  document.getElementById("modalTitle").innerText = item.title;
  document.getElementById("modalCounter").innerText = `${currentModalIndex + 1} / ${galleryImages.length}`;
  updateModalTransform();
}

function openModalIndex(idx) {
  if (!galleryImages || galleryImages.length === 0) return;
  resetZoom();
  showModalImage(idx);
  document.getElementById("imageModal").style.display = "flex";
}

function openModalBySrc(src) {
  if (!galleryImages || galleryImages.length === 0) return;
  let idx = galleryImages.findIndex((g) => g.src === src || src.endsWith(g.src));
  if (idx === -1) {
    galleryImages.push({ title: "Görsel İnceleyici", src });
    idx = galleryImages.length - 1;
  }
  openModalIndex(idx);
}

function nextImage(e) {
  if (e) e.stopPropagation();
  showModalImage(currentModalIndex + 1);
}

function prevImage(e) {
  if (e) e.stopPropagation();
  showModalImage(currentModalIndex - 1);
}

function closeModal() {
  document.getElementById("imageModal").style.display = "none";
}
