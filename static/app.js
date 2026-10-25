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
let currentLabToken = null;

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
      ["tesseract", "OCR"],
      ["djpeg", "djpeg"]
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

// -------------------------------------------------------------
// SSE Canlı İlerleme Akışı ile Analiz Yürütme
// -------------------------------------------------------------
async function executeAnalysisWithSSE(formData, fallbackUrl) {
  setLoading(true, "Steganografi ve Adli Bilişim Motoru Başlatılıyor...");
  const terminal = document.getElementById("sseTerminalBox");
  const progressFill = document.getElementById("sseProgressFill");
  const liveMsg = document.getElementById("sseLiveMsg");

  if (terminal) terminal.innerHTML = "";
  if (progressFill) progressFill.style.width = "5%";
  if (liveMsg) liveMsg.innerText = "Analiz kuyruğu başlatılıyor...";

  try {
    const taskRes = await fetch("/api/analyze-task", {
      method: "POST",
      body: formData
    });

    if (!taskRes.ok) {
      throw new Error("Task başlatılamadı");
    }

    const { task_id } = await taskRes.json();
    const evtSource = new EventSource(`/api/stream/${task_id}`);

    evtSource.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        if (data.progress !== undefined && progressFill) {
          progressFill.style.width = `${Math.min(100, Math.max(5, data.progress))}%`;
        }
        if (data.message && liveMsg) {
          liveMsg.innerText = data.message;
        }
        if (terminal && data.message) {
          const row = document.createElement("div");
          const icon = data.level === "success" ? "🎉" : (data.level === "warning" ? "⚠️" : (data.level === "error" ? "❌" : "ℹ️"));
          row.innerText = `[${data.stage || 'bilgi'}] ${icon} ${data.message}`;
          terminal.appendChild(row);
          terminal.scrollTop = terminal.scrollHeight;
        }

        if (data.stage === "complete") {
          evtSource.close();
          setLoading(false);
          const rep = data.summary || data.report;
          if (rep && (rep.file_name || rep.report_id)) {
            renderReport(rep);
          } else if (data.report_id || (rep && rep.report_id)) {
            const rId = data.report_id || rep.report_id;
            openReportById(rId);
          } else {
            console.warn("SSE complete received without report summary, reloading history...");
          }
          loadHistory();
        } else if (data.stage === "error") {
          evtSource.close();
          setLoading(false);
          alert(data.message || "Analiz hatası");
        }
      } catch (err) {
        console.error("SSE parse error:", err);
      }
    };

    evtSource.onerror = (err) => {
      evtSource.close();
    };

  } catch (err) {
    // Fallback: synchronous request
    console.warn("SSE başlatılamadı, senkron moda geçiliyor:", err);
    try {
      const res = await fetch(fallbackUrl, {
        method: "POST",
        body: formData
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || `Sunucu hatası (${res.status})`);
      }
      const report = await res.json();
      setLoading(false);
      renderReport(report);
      loadHistory();
    } catch (sErr) {
      setLoading(false);
      alert(sErr.message);
    }
  }
}

async function uploadAndAnalyze(file) {
  const formData = new FormData();
  formData.append("file", file);
  const pass = document.getElementById("passphraseInput").value.trim();
  if (pass) formData.append("passphrase", pass);
  formData.append("zsteg_all", document.getElementById("zstegAllCheck").checked ? "true" : "false");

  await executeAnalysisWithSSE(formData, "/api/analyze");
}

async function analyzeDemo(filename) {
  const formData = new FormData();
  formData.append("demo_filename", filename);
  const pass = document.getElementById("passphraseInput").value.trim();
  if (pass) formData.append("passphrase", pass);
  formData.append("zsteg_all", document.getElementById("zstegAllCheck").checked ? "true" : "false");

  await executeAnalysisWithSSE(formData, `/api/analyze-demo/${encodeURIComponent(filename)}`);
}

async function reanalyzeExtracted(relpath, filename) {
  if (!currentReport) return;
  setLoading(true, `Çıkarılan "${filename}" alt dosyası derinlemesine analiz ediliyor...`);
  try {
    const res = await fetch(
      `/api/reanalyze/${encodeURIComponent(currentReport.report_id)}?relpath=${encodeURIComponent(relpath)}`,
      { method: "POST" }
    );
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.detail || "Alt analiz başarısız oldu.");
    }
    const report = await res.json();
    setLoading(false);
    renderReport(report);
    await loadHistory();
  } catch (err) {
    setLoading(false);
    alert(err.message);
  }
}

async function openReportById(reportId) {
  setLoading(true, `Rapor Yükleniyor (${reportId})...`);
  try {
    const res = await fetch(`/api/report/${encodeURIComponent(reportId)}`);
    if (!res.ok) throw new Error("Rapor bulunamadı.");
    const report = await res.json();
    setLoading(false);
    renderReport(report);
    loadHistory();
  } catch (err) {
    setLoading(false);
    alert(err.message);
  }
}

function assetUrl(relPath) {
  if (!currentReport || !relPath) return "";
  if (relPath.startsWith("http://") || relPath.startsWith("https://") || relPath.startsWith("/uploads/")) {
    return relPath;
  }
  return `/reports/${encodeURIComponent(currentReport.report_id)}/${relPath.replace(/^\/+/, '')}`;
}

function downloadWriteupMarkdown() {
  if (!currentReport || !currentReport.report_id) {
    alert("Önce bir analiz raporu seçmelisiniz.");
    return;
  }
  window.location.href = `/api/report/${encodeURIComponent(currentReport.report_id)}/writeup`;
}

function renderReport(report) {
  if (!report || typeof report !== "object") {
    console.error("renderReport geçerli bir rapor nesnesi olmadan çağrıldı:", report);
    return;
  }
  currentReport = report;
  const welcomeHero = document.getElementById("welcomeHero");
  if (welcomeHero) welcomeHero.style.display = "none";
  const container = document.getElementById("reportContainer");
  if (container) container.style.display = "flex";

  // 1. Header & Meta
  const fileName = report.file_name || "Bilinmeyen Dosya";
  const reportId = report.report_id || "";
  const repFileNameEl = document.getElementById("repFileName");
  if (repFileNameEl) repFileNameEl.innerText = `⚡ ${fileName}`;
  const repSubInfoEl = document.getElementById("repSubInfo");
  if (repSubInfoEl) repSubInfoEl.innerText = reportId ? `Rapor ID: ${reportId}` : "";
  const standLinkEl = document.getElementById("standaloneReportLink");
  if (standLinkEl) {
    standLinkEl.href = reportId ? `/reports/${encodeURIComponent(reportId)}/index.html` : "#";
  }

  const sz = report.size_fmt || (report.file_size ? `${(report.file_size / 1024).toFixed(1)} KB` : "Bilinmiyor");
  const ext = report.extension || (report.file_type ? `.${report.file_type}` : "");
  const fType = (report.file_type || (ext ? ext.replace('.', '') : '')).toUpperCase();
  const sha = report.sha256 || report.file_sha256 || "Hesaplandı";
  const date = report.created_at || "Bilinmiyor";

  const repMetaStripEl = document.getElementById("repMetaStrip");
  if (repMetaStripEl) {
    repMetaStripEl.innerHTML = `
      <div class="meta-chip"><span>Dosya Boyutu</span><strong>${escapeHtml(sz)}</strong></div>
      <div class="meta-chip"><span>Format</span><strong>${escapeHtml(fType)} (${escapeHtml(ext)})</strong></div>
      <div class="meta-chip"><span>Analiz Tarihi</span><strong>${escapeHtml(date)}</strong></div>
      <div class="meta-chip" style="grid-column: span 2;"><span>SHA-256 Özeti</span><strong>${escapeHtml(sha)}</strong></div>
    `;
  }

  // 2. Gallery Images Setup
  galleryImages = (report.gallery_images || []).map((img) => ({
    title: img.title,
    src: assetUrl(img.src)
  }));

  // 3. Flags Banner
  const flagBanner = document.getElementById("flagBanner");
  const flagList = document.getElementById("flagList");
  const rawFlags = report.flags || [];
  if (rawFlags.length > 0) {
    flagBanner.style.display = "block";
    document.getElementById("flagBannerTitle").innerText = `🚩 MUHTEMEL BAYRAKLAR TESPİT EDİLDİ! (${rawFlags.length} Adet)`;
    flagList.innerHTML = rawFlags
      .map((fl) => {
        let flagText = "";
        let flagSource = "";
        if (typeof fl === "object" && fl !== null) {
          flagText = fl.flag || fl.context || JSON.stringify(fl);
          flagSource = fl.source || "";
        } else {
          flagText = String(fl || "");
        }
        const safeFlagAttr = escapeHtml(flagText).replace(/'/g, "\\'");
        return `
        <div class="flag-row">
          <div>
            <strong style="color:#fff;font-family:var(--font-mono);font-size:15px;">🏁 ${escapeHtml(flagText)}</strong>
            ${flagSource ? `<span class="demo-badge" style="margin-left:8px;">${escapeHtml(flagSource)}</span>` : ""}
          </div>
          <button class="btn-secondary" onclick="copyText('${safeFlagAttr}')">📋 Kopyala</button>
        </div>`;
      })
      .join("");
  } else {
    flagBanner.style.display = "none";
  }

  // 4. Decoded Findings Banner
  const intelBanner = document.getElementById("intelBanner");
  const intelList = document.getElementById("intelList");
  const decFindings = report.decoded_findings || [];
  if (decFindings.length > 0) {
    intelBanner.style.display = "block";
    document.getElementById("intelBannerTitle").innerText = `💡 ÇÖZÜMLENEN GİZLİ VERİLER & İSTİHBARAT (${decFindings.length} Bulgu)`;
    intelList.innerHTML = decFindings
      .map((df) => {
        const decodedText = df.decoded || df.decoded_text || "";
        const originalText = df.original || "";
        return `
        <div class="intel-item">
          <div style="flex:1;min-width:240px;">
            <div style="display:flex;gap:6px;margin-bottom:4px;flex-wrap:wrap;">
              <span class="demo-badge">${escapeHtml(df.source || "Decode")}</span>
              <span class="demo-badge" style="color:var(--accent-amber);">${escapeHtml(df.method || "CyberChef")}</span>
            </div>
            <div style="font-size:11px;color:var(--text-muted);font-family:var(--font-mono);">Orijinal: ${escapeHtml(originalText.slice(0, 100))}</div>
            <div style="font-size:14px;font-weight:700;color:var(--accent-green);font-family:var(--font-mono);word-break:break-all;margin-top:3px;">
              Çözümlenen: ${escapeHtml(decodedText)}
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <button class="btn-secondary" onclick="copyText('${escapeHtml(decodedText)}')">📋 Kopyala</button>
          </div>
        </div>`;
      })
      .join("");
  } else {
    intelBanner.style.display = "none";
  }

  // 5. QR Codes Card
  const qrCard = document.getElementById("qrCard");
  const qrList = document.getElementById("qrList");
  const qrFindings = report.qr_findings || [];
  if (qrFindings.length > 0) {
    qrCard.style.display = "block";
    qrList.innerHTML = qrFindings
      .map(
        (q) => `
      <div class="intel-item">
        <div>
          <span class="demo-badge">${escapeHtml(q.source_plane)}</span>
          <span style="font-family:var(--font-mono);font-size:14px;color:var(--accent-green);font-weight:700;margin-left:8px;">${escapeHtml(q.data)}</span>
        </div>
        <button class="btn-secondary" onclick="copyText('${escapeHtml(q.data)}')">📋 Kopyala</button>
      </div>`
      )
      .join("");
  } else {
    qrCard.style.display = "none";
  }

  // 6. Heatmap Card
  const heatmapCard = document.getElementById("heatmapCard");
  const heatmapImg = document.getElementById("heatmapImg");
  const candHeatmap = (report.gallery_images || []).find((g) => g.src && g.src.includes("heatmap"));
  if (candHeatmap) {
    heatmapCard.style.display = "block";
    const hUrl = assetUrl(candHeatmap.src);
    heatmapImg.src = hUrl;
    heatmapImg.onclick = () => openModalBySrc(hUrl);
  } else {
    heatmapCard.style.display = "none";
  }

  // 7. Fixed Image Card
  const fixedCard = document.getElementById("fixedImgCard");
  if (report.fixed_img && report.fixed_img.src) {
    fixedCard.style.display = "block";
    document.getElementById("fixedImgTitle").innerText = `🔧 Otomatik Boyut Onarımı: ${report.fixed_img.reason || 'Kurtarıldı'}`;
    const fixedUrl = assetUrl(report.fixed_img.src);
    const fixedEl = document.getElementById("fixedImgPreview");
    fixedEl.src = fixedUrl;
    fixedEl.onclick = () => openModalBySrc(fixedUrl);
  } else {
    fixedCard.style.display = "none";
  }

  // 8. Overview FOUND_FLAGS.txt
  document.getElementById("foundFlagsPre").innerText =
    rawFlags.length > 0 && report.raw_flags_text && report.raw_flags_text.trim()
      ? report.raw_flags_text.trim()
      : (rawFlags.length > 0 ? JSON.stringify(rawFlags, null, 2) : "Bu analizde otomatik regex ile bayrak yakalanamadı.");

  // OSINT GPS Haritası ve Adli Zaman Çizelgesi
  renderGpsMap(report.gps_info);
  renderTimeline(report.timeline || []);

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

  // 9. Bit Planes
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

  // 10. Extracted Files
  renderExtractedFiles(report.extracted_files || []);

  // 11. Hex Viewer Setup
  setupHexTargets(report);
  loadHexView(0);

  // 12. Exif Metadata Table
  renderExifTable(report.exif_entries || []);

  // 13. Raw Reports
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
  let planes = (currentReport && currentReport.bit_planes && currentReport.bit_planes.length > 0)
    ? currentReport.bit_planes
    : [];

  if (!planes || planes.length === 0) {
    planes = (galleryImages || [])
      .filter((g) => g.src && (g.src.includes("bit_planes/") || g.title.toLowerCase().includes("bit") || g.title.toLowerCase().includes("invert")))
      .map((g) => ({ label: g.title, src: g.src }));
  }

  if (!planes || planes.length === 0) {
    container.innerHTML = `<div style="font-size:13px;color:var(--text-muted);">Bu dosya için bit düzlemi görseli üretilmedi.</div>`;
    return;
  }

  const filtered = planes.filter((bp) => {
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
      const rel = f.relpath || f.path || f.name;
      const fn = f.filename || f.name || rel;
      const fileUrl = assetUrl(rel);
      const sz = f.size || f.size_bytes || 0;
      const sizeStr = sz > 1024 ? `${(sz / 1024).toFixed(2)} KB` : `${sz} B`;
      const isImg = f.is_image || f.category === "image" || /\.(png|jpe?g|bmp|webp)$/i.test(fn);

      const imgPreview = isImg
        ? `<div style="margin-top:10px;text-align:center;background:#000;padding:12px;border-radius:8px;border:1px solid var(--border-color);overflow-x:auto;">
            <img src="${escapeHtml(fileUrl)}" onclick="openModalBySrc('${escapeHtml(fileUrl)}')" style="max-width:100%;max-height:320px;cursor:zoom-in;border-radius:4px;display:inline-block;" title="Tam boyutta incelemek ve yakınlaştırmak için tıklayın" />
            <div style="font-size:11px;color:var(--accent-green);margin-top:8px;display:flex;align-items:center;justify-content:center;gap:10px;flex-wrap:wrap;">
              <span>🖼️ Çıkarılan Görsel Önizlemesi</span>
              <button class="btn-secondary" style="font-size:11px;padding:2px 10px;border-color:var(--accent-cyan);color:var(--accent-cyan);" onclick="openModalBySrc('${escapeHtml(fileUrl)}')">🔍 Tam Ekranda Büyüt / Yakınlaştır</button>
            </div>
          </div>`
        : "";

      return `
      <div style="background:#060a12;border:1px solid var(--border-color);border-radius:10px;padding:14px;margin-bottom:12px;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
          <div>
            <strong style="font-size:14px;color:#fff;">📄 ${escapeHtml(fn)}</strong>
            <span class="demo-badge" style="margin-left:8px;">${escapeHtml(f.source || "Carver")}</span>
            <span style="font-size:12px;color:var(--text-muted);margin-left:8px;">(${sizeStr})</span>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn-secondary" onclick="inspectExtractedInHex('${escapeHtml(rel)}')">🔬 Hex İncele</button>
            <button class="btn-secondary" style="border-color:var(--accent-green);color:var(--accent-green);" onclick="reanalyzeExtracted('${escapeHtml(rel)}', '${escapeHtml(fn)}')">🔍 Bu Dosyayı Analiz Et</button>
            <a href="${escapeHtml(fileUrl)}" download class="btn-secondary">💾 İndir</a>
          </div>
        </div>
        ${imgPreview}
      </div>`;
    })
    .join("");
}

function setupHexTargets(report) {
  const select = document.getElementById("hexTargetSelect");
  let htmlOpts = `<option value="">Ana Dosya: ${escapeHtml(report.file_name)}</option>`;
  (report.extracted_files || []).forEach((ef) => {
    const rel = ef.relpath || ef.path || ef.name;
    const fn = ef.filename || ef.name || rel;
    htmlOpts += `<option value="${escapeHtml(rel)}">Çıkarılan: ${escapeHtml(fn)}</option>`;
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

    const landmarksEl = document.getElementById("hexLandmarks");
    const chips = [];
    (data.landmarks || []).forEach((lm) => {
      chips.push(
        `<span class="landmark-chip" onclick="loadHexView(${lm.offset})">📍 ${escapeHtml(lm.hex_offset || '')} — ${escapeHtml(lm.label)}</span>`
      );
    });
    landmarksEl.innerHTML = chips.length > 0 ? chips.join("") : `<span style="font-size:11px;color:var(--text-muted);">Özel imza bulunamadı.</span>`;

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

// -------------------------------------------------------------
// İnteraktif Laboratuvar Fonksiyonları
// -------------------------------------------------------------
async function runLabCustomExtract() {
  if (!currentReport || !currentReport.report_id) {
    alert("Önce bir görsel analizi seçmelisiniz.");
    return;
  }

  const channels = [];
  if (document.getElementById("labChR").checked) channels.push("R");
  if (document.getElementById("labChG").checked) channels.push("G");
  if (document.getElementById("labChB").checked) channels.push("B");
  if (document.getElementById("labChA").checked) channels.push("A");

  const bits = [];
  for (let b = 0; b <= 7; b++) {
    const el = document.getElementById(`labBit${b}`);
    if (el && el.checked) bits.push(b);
  }

  const order = document.getElementById("labOrder").value;
  const bitOrder = document.getElementById("labBitOrder").value;
  const step = parseInt(document.getElementById("labStep").value, 10);
  const offset = parseInt(document.getElementById("labOffset").value, 10);

  const payload = {
    report_id: currentReport.report_id,
    channels: channels,
    bits: bits,
    order: order,
    bit_order: bitOrder,
    step: step,
    offset: offset
  };

  try {
    const res = await fetch("/api/lab/extract", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Çıkarma başarısız.");
    }
    const data = await res.json();
    document.getElementById("labResultBox").style.display = "block";
    document.getElementById("labBytesCount").innerText = `${data.total_bytes.toLocaleString()} Bayt Çıkarıldı`;
    document.getElementById("labAsciiPreview").innerText = data.ascii_preview || "Okunabilir ASCII karakter yok.";
    currentLabToken = data.download_token;
    document.getElementById("btnLabDownload").onclick = () => {
      window.location.href = `/api/lab/download-raw?token=${encodeURIComponent(currentLabToken)}`;
    };
  } catch (err) {
    alert(err.message);
  }
}

async function runLabImageCombiner() {
  const fileA = document.getElementById("combinerFileA").files[0];
  const fileB = document.getElementById("combinerFileB").files[0];
  const op = document.getElementById("combinerOp").value;

  if (!fileA || !fileB) {
    alert("Lütfen birleştirmek için iki görsel dosyası seçin.");
    return;
  }

  const formData = new FormData();
  formData.append("file_a", fileA);
  formData.append("file_b", fileB);
  formData.append("operation", op);

  try {
    const res = await fetch("/api/lab/combine", {
      method: "POST",
      body: formData
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Görsel birleştirme başarısız.");
    }
    const data = await res.json();
    document.getElementById("combinerResultBox").style.display = "block";
    document.getElementById("combinerResultTitle").innerText = `Birleşim Sonucu (${data.operation}):`;
    const resImg = document.getElementById("combinerResultImg");
    resImg.src = data.result_url;
    resImg.onclick = () => openModalBySrc(data.result_url);
  } catch (err) {
    alert(err.message);
  }
}

// -------------------------------------------------------------
// Tam Ekran Stegsolve Modal Viewer
// -------------------------------------------------------------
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

// -------------------------------------------------------------
// OSINT GPS Haritası & Adli Zaman Çizelgesi (Leaflet & Timeline)
// -------------------------------------------------------------
let leafletMapInstance = null;

function renderGpsMap(gps) {
  const card = document.getElementById("gpsCard");
  if (!card) return;

  if (!gps || gps.latitude === undefined || gps.longitude === undefined) {
    card.style.display = "none";
    if (leafletMapInstance) {
      try { leafletMapInstance.remove(); } catch (e) {}
      leafletMapInstance = null;
    }
    return;
  }

  card.style.display = "block";
  const badge = document.getElementById("gpsCoordBadge");
  if (badge) {
    badge.innerText = `Enlem: ${gps.latitude.toFixed(6)}, Boylam: ${gps.longitude.toFixed(6)}${gps.altitude ? ` • Rakım: ${gps.altitude}m` : ''}`;
  }

  const actionsEl = document.getElementById("gpsActionLinks");
  if (actionsEl) {
    const lat = gps.latitude;
    const lon = gps.longitude;
    actionsEl.innerHTML = `
      <a href="https://www.google.com/maps?q=${lat},${lon}" target="_blank" class="btn-secondary">🗺️ Google Maps'te Aç</a>
      <a href="https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=16/${lat}/${lon}" target="_blank" class="btn-secondary">🌍 OpenStreetMap'te Aç</a>
      <button class="btn-secondary" onclick="copyText('${lat}, ${lon}')">📋 Koordinatları Kopyala</button>
    `;
  }

  if (typeof L !== "undefined") {
    setTimeout(() => {
      const mapContainer = document.getElementById("leafletMap");
      if (!mapContainer) return;
      if (leafletMapInstance) {
        try { leafletMapInstance.remove(); } catch (e) {}
        leafletMapInstance = null;
      }

      try {
        leafletMapInstance = L.map("leafletMap").setView([gps.latitude, gps.longitude], 15);
        L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
          maxZoom: 19,
          attribution: "© OpenStreetMap Katkıda Bulunanlar"
        }).addTo(leafletMapInstance);

        const marker = L.marker([gps.latitude, gps.longitude]).addTo(leafletMapInstance);
        marker.bindPopup(`<b>📍 EXIF GPS Konumu</b><br>Enlem: ${gps.latitude}<br>Boylam: ${gps.longitude}${gps.altitude ? `<br>Rakım: ${gps.altitude}m` : ''}`).openPopup();
        leafletMapInstance.invalidateSize();
      } catch (err) {
        console.warn("Leaflet map hatası:", err);
      }
    }, 150);
  }
}

function renderTimeline(events) {
  const card = document.getElementById("timelineCard");
  const container = document.getElementById("timelineContainer");
  if (!card || !container) return;

  if (!events || events.length === 0) {
    card.style.display = "none";
    return;
  }

  card.style.display = "block";
  container.innerHTML = events.map((ev) => {
    const isAnomaly = ev.anomaly;
    const borderColor = isAnomaly ? "var(--accent-red)" : "var(--border-color)";
    const icon = isAnomaly ? "⚠️" : "🕒";
    const warnHtml = ev.warning ? `<div style="font-size:12px;color:var(--accent-red);font-weight:700;margin-top:4px;">${escapeHtml(ev.warning)}</div>` : "";

    return `
    <div style="background:#060a12;border:1px solid ${borderColor};border-radius:8px;padding:12px;display:flex;align-items:center;gap:12px;">
      <div style="font-size:20px;">${icon}</div>
      <div style="flex:1;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;">
          <strong style="color:#fff;font-size:14px;">${escapeHtml(ev.label)}</strong>
          <span class="demo-badge">${escapeHtml(ev.source)}</span>
        </div>
        <div style="font-family:var(--font-mono);font-size:13px;color:var(--accent-cyan);margin-top:2px;">
          ${escapeHtml(ev.timestamp)}
        </div>
        ${warnHtml}
      </div>
    </div>`;
  }).join("");
}

// -------------------------------------------------------------
// WAV Ses LSB Steganografi Laboratuvarı Fonksiyonu
// -------------------------------------------------------------
async function runLabAudioLsbExtract() {
  if (!currentReport || !currentReport.report_id) {
    alert("Önce bir analiz raporu seçmelisiniz.");
    return;
  }

  const channel = document.getElementById("labAudioChannel").value;
  const bit = parseInt(document.getElementById("labAudioBit").value, 10);
  const bit_order = document.getElementById("labAudioBitOrder").value;
  const step = parseInt(document.getElementById("labAudioStep").value, 10);

  const resBox = document.getElementById("labAudioResultBox");
  resBox.style.display = "block";
  document.getElementById("labAudioAsciiPreview").innerText = "Ses LSB verisi ayıklanıyor...";

  try {
    const res = await fetch("/api/lab/audio-lsb", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        report_id: currentReport.report_id,
        channel,
        bit,
        bit_order,
        step,
        offset: 0
      })
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Ses LSB çıkarma hatası.");
    }

    const data = await res.json();
    document.getElementById("labAudioBytesCount").innerText = `${data.total_bytes} Bayt Çıkarıldı`;
    document.getElementById("labAudioAsciiPreview").innerText = data.ascii_preview || "(Boş veya ASCII olmayan veri)";

    const btnDownload = document.getElementById("btnLabAudioDownload");
    if (btnDownload && data.download_token) {
      btnDownload.onclick = () => {
        window.location.href = `/api/lab/download-raw?token=${encodeURIComponent(data.download_token)}`;
      };
    }
  } catch (err) {
    document.getElementById("labAudioAsciiPreview").innerText = "Hata: " + err.message;
  }
}
