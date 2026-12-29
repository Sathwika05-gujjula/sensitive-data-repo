(() => {
  "use strict";

    // Backend URL: empty for local Flask development.
  const API_BASE = (window.SHIELDMASK_API_URL || "").replace(/\/+$/, "");

  function apiUrl(path) {
    return `${API_BASE}${path}`;
  }

  const CATEGORY_TAGS = {
    pan: "PAN MASKED",
    name: "NAME MASKED",
    father_name: "FATHER NAME",
    dob: "DOB MASKED",
    photo: "PHOTO HIDDEN",
    qr: "QR HIDDEN",
    signature: "SIGN HIDDEN",
    aadhaar: "AADHAAR MASKED",
    phone: "PHONE MASKED",
    email: "EMAIL MASKED",
    number: "NUM MASKED",
    custom: "REDACTED",
  };

  const CATEGORY_SHORT = {
    pan: "PAN",
    name: "NAME",
    father_name: "FATHER",
    dob: "DOB",
    photo: "PHOTO",
    qr: "QR CODE",
    signature: "SIGN",
    aadhaar: "AADHAAR",
    phone: "PHONE",
    email: "EMAIL",
    number: "NUMBER",
    custom: "CUSTOM",
  };

  const CATEGORY_COLORS = {
    pan: "#f43f5e",
    name: "#38bdf8",
    father_name: "#0ea5e9",
    dob: "#a78bfa",
    photo: "#10b981",
    qr: "#f59e0b",
    signature: "#cbd5e1",
    aadhaar: "#e879f9",
    phone: "#e879f9",
    email: "#e879f9",
    number: "#fbbf24",
    custom: "#fb923c",
  };

  const state = {
    filename: "",
    uploadedFile: null,
    isPdf: false,
    page: 0,
    pageCount: 1,
    imageDataUrl: "",
    imageObj: null,
    regions: [],
    selectedId: null,
    revealedIds: new Set(),
    style: "blackout",
    showLabels: true,
    partialPan: false,
    forceQrBlackout: true,
    paddingPx: 4,
    viewMode: "masked", // "masked" | "edit" | "compare"
    toolMode: "select", // "select" | "draw"
    compareRatio: 0.5,
    history: [],
    future: [],
    drag: null, // { mode: "draw"|"move"|"resize"|"compare", ... }
  };

  const el = {
    btnUndo: document.getElementById("btnUndo"),
    btnRedo: document.getElementById("btnRedo"),
    btnUploadNew: document.getElementById("btnUploadNew"),
    btnCopySafe: document.getElementById("btnCopySafe"),
    btnDirectUploadOpen: document.getElementById("btnDirectUploadOpen"),
    btnRotateCCW: document.getElementById("btnRotateCCW"),
    btnRotateCW: document.getElementById("btnRotateCW"),
    optOcrLang: document.getElementById("optOcrLang"),
    langHint: document.getElementById("langHint"),
    faceEngineBadge: document.getElementById("faceEngineBadge"),
    uploadModal: document.getElementById("uploadModal"),
    btnCloseModal: document.getElementById("btnCloseModal"),
    duUrl: document.getElementById("duUrl"),
    duMethod: document.getElementById("duMethod"),
    duField: document.getElementById("duField"),
    duFormat: document.getElementById("duFormat"),
    duAuth: document.getElementById("duAuth"),
    duResult: document.getElementById("duResult"),
    btnCopySafeModal: document.getElementById("btnCopySafeModal"),
    btnDirectUploadSend: document.getElementById("btnDirectUploadSend"),
    btnDirectUploadForce: document.getElementById("btnDirectUploadForce"),
    btnDropSelect: document.getElementById("btnDropSelect"),
    fileInput: document.getElementById("fileInput"),
    exportFormat: document.getElementById("exportFormat"),
    btnExport: document.getElementById("btnExport"),
    styleSelector: document.getElementById("styleSelector"),
    styleWarn: document.getElementById("styleWarn"),
    optShowLabels: document.getElementById("optShowLabels"),
    optPartialPan: document.getElementById("optPartialPan"),
    optMaskNumbers: document.getElementById("optMaskNumbers"),
    optForceQr: document.getElementById("optForceQr"),
    optPadding: document.getElementById("optPadding"),
    paddingValue: document.getElementById("paddingValue"),
    customKeywords: document.getElementById("customKeywords"),
    customRegex: document.getElementById("customRegex"),
    btnRescan: document.getElementById("btnRescan"),
    metaExifBadge: document.getElementById("metaExifBadge"),
    ocrEngineBadge: document.getElementById("ocrEngineBadge"),
    canvasViewport: document.getElementById("canvasViewport"),
    dropzone: document.getElementById("dropzone"),
    canvasWrap: document.getElementById("canvasWrap"),
    mainCanvas: document.getElementById("mainCanvas"),
    compareSlider: document.getElementById("compareSlider"),
    loadingOverlay: document.getElementById("loadingOverlay"),
    loadingText: document.getElementById("loadingText"),
    pdfNav: document.getElementById("pdfNav"),
    btnPrevPage: document.getElementById("btnPrevPage"),
    btnNextPage: document.getElementById("btnNextPage"),
    pageIndicator: document.getElementById("pageIndicator"),
    fileStatusText: document.getElementById("fileStatusText"),
    hintStatusText: document.getElementById("hintStatusText"),
    regionCount: document.getElementById("regionCount"),
    regionSummary: document.getElementById("regionSummary"),
    regionsList: document.getElementById("regionsList"),
    btnAllOn: document.getElementById("btnAllOn"),
    btnAllOff: document.getElementById("btnAllOff"),
    btnVerify: document.getElementById("btnVerify"),
    auditResult: document.getElementById("auditResult"),
    toast: document.getElementById("toast"),
  };

  const ctx = el.mainCanvas.getContext("2d");
  const offscreenCanvas = document.createElement("canvas");
  const offCtx = offscreenCanvas.getContext("2d");

  let toastTimer = null;
  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove("show"), 2600);
  }

  function setLoading(show, text = "Scanning document locally…") {
    el.loadingText.textContent = text;
    el.loadingOverlay.classList.toggle("hidden", !show);
  }

  function cloneRegions(regions) {
    return regions.map((r) => ({ ...r }));
  }

  function pushHistory() {
    state.history.push(cloneRegions(state.regions));
    if (state.history.length > 40) state.history.shift();
    state.future = [];
    updateHistoryButtons();
  }

  function updateHistoryButtons() {
    el.btnUndo.disabled = state.history.length === 0;
    el.btnRedo.disabled = state.future.length === 0;
  }

  function undo() {
    if (!state.history.length) return;
    state.future.push(cloneRegions(state.regions));
    state.regions = state.history.pop();
    updateHistoryButtons();
    renderAll();
  }

  function redo() {
    if (!state.future.length) return;
    state.history.push(cloneRegions(state.regions));
    state.regions = state.future.pop();
    updateHistoryButtons();
    renderAll();
  }

  function clearAudit() {
    el.auditResult.classList.add("hidden");
    el.auditResult.innerHTML = "";
  }

  // ---- API Helpers ----
  async function checkHealth() {
    try {
      const res = await fetch(apiUrl("/api/health"));
      const data = await res.json();
      if (data.ocr_available) {
        const langs = data.ocr_languages || [];
        const engine = data.ocr_engine || "OCR";
        el.ocrEngineBadge.textContent = langs.length > 1 ? `${engine} (${langs.length} langs)` : engine;
        el.ocrEngineBadge.className = "badge badge-ok";
        // Populate installed languages cleanly
        el.optOcrLang.innerHTML = `<option value="auto">Auto (Available Languages)</option>`;
        for (const tag of langs) {
          const opt = document.createElement("option");
          opt.value = tag;
          opt.textContent = tag;
          el.optOcrLang.appendChild(opt);
        }
        el.langHint.textContent =
          `Installed OCR: ${langs.join(", ") || "default"}. Unicode digits & bilingual regional name masking are always active.`;
      } else {
        el.ocrEngineBadge.textContent = "Fallback Mode";
        el.ocrEngineBadge.className = "badge badge-warn";
      }
      if (data.yunet_face_detector) {
        el.faceEngineBadge.textContent = "YuNet AI ON";
        el.faceEngineBadge.className = "badge badge-ok";
      } else {
        el.faceEngineBadge.textContent = "Contour Mode";
        el.faceEngineBadge.className = "badge badge-warn";
      }
    } catch {
      el.ocrEngineBadge.textContent = "Offline Error";
      el.ocrEngineBadge.className = "badge badge-warn";
    }
  }

  async function loadSample(kind) {
    setLoading(true, "Generating synthetic sample & running local detection…");
    try {
      const res = await fetch(apiUrl(`/api/sample/${kind}`));
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to load sample");
      state.uploadedFile = null;
      await applyDetectionResponse(data);
      showToast(`Loaded synthetic ${kind.toUpperCase()} sample (${data.regions.length} items detected)`);
    } catch (err) {
      showToast(err.message || "Could not load sample.");
    } finally {
      setLoading(false);
    }
  }

  async function uploadAndDetect(file, page = 0) {
    setLoading(true, "Detecting PAN, Name, Photo, QR & sensitive fields locally…");
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("page", String(page));
      fd.append("custom_keywords", el.customKeywords.value.trim());
      fd.append("custom_regex", el.customRegex.value.trim());
      fd.append("mask_all_numbers", String(el.optMaskNumbers.checked));
      fd.append("ocr_lang", el.optOcrLang.value || "auto");

     const res = await fetch(apiUrl("/api/detect"), { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Detection failed");

      state.uploadedFile = file;
      await applyDetectionResponse(data);
      showToast(`Detected ${data.regions.length} sensitive region(s)`);
    } catch (err) {
      showToast(err.message || "Failed to process file.");
    } finally {
      setLoading(false);
    }
  }

  function applyDetectionResponse(data) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        state.filename = data.filename || "document.png";
        state.isPdf = Boolean(data.is_pdf);
        state.page = data.page || 0;
        state.pageCount = data.page_count || 1;
        state.imageDataUrl = data.image_data_url;
        state.imageObj = img;
        state.regions = data.regions || [];
        state.selectedId = null;
        state.revealedIds = new Set();
        state.history = [];
        state.future = [];
        updateHistoryButtons();
        clearAudit();

        // Update metadata badge
        const meta = data.metadata || {};
        if (meta.has_exif) {
          el.metaExifBadge.textContent = `${meta.exif_tags} EXIF tags → wiped`;
          el.metaExifBadge.className = "badge badge-warn";
        } else {
          el.metaExifBadge.textContent = "Clean / stripped on export";
          el.metaExifBadge.className = "badge badge-ok";
        }

        // Toggle visibility
        el.dropzone.classList.add("hidden");
        el.canvasWrap.classList.remove("hidden");
        el.btnExport.disabled = false;
        el.btnCopySafe.disabled = false;
        el.btnDirectUploadOpen.disabled = false;
        el.btnRotateCCW.disabled = false;
        el.btnRotateCW.disabled = false;
        el.btnVerify.disabled = false;
        el.btnAllOn.disabled = false;
        el.btnAllOff.disabled = false;
        el.btnRescan.disabled = !state.uploadedFile;

        // PDF navigation
        el.pdfNav.classList.toggle("hidden", !state.isPdf || state.pageCount <= 1);
        el.pageIndicator.textContent = `${state.page + 1} / ${state.pageCount}`;
        el.btnPrevPage.disabled = state.page <= 0;
        el.btnNextPage.disabled = state.page >= state.pageCount - 1;

        el.mainCanvas.width = img.naturalWidth;
        el.mainCanvas.height = img.naturalHeight;
        offscreenCanvas.width = img.naturalWidth;
        offscreenCanvas.height = img.naturalHeight;

        el.fileStatusText.textContent = `${state.filename} · ${img.naturalWidth}×${img.naturalHeight} px · OCR: ${data.ocr_engine || "n/a"} (${data.ocr_line_count ?? 0} lines)`;

        renderAll();
        resolve();
      };
      img.onerror = () => reject(new Error("Could not render image preview."));
      img.src = data.image_data_url;
    });
  }

  async function runSecurityAudit() {
    if (!state.imageDataUrl) return;
    setLoading(true, "Auditing masked image (re-scanning OCR & QR decoder)…");
    try {
      const res = await fetch(apiUrl("/api/verify"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          image_data_url: state.imageDataUrl,
          regions: state.regions,
          style: state.style,
          show_labels: state.showLabels,
          partial_pan: state.partialPan,
          force_qr_blackout: state.forceQrBlackout,
          padding_px: state.paddingPx,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Audit failed");

      el.auditResult.classList.remove("hidden", "pass", "warn");
      el.auditResult.classList.add(data.passed ? "pass" : "warn");

      let extra = "";
      if (data.qr_readable) {
        extra += "<li>A QR code is still decodable — enable solid blackout on QR codes!</li>";
      }
      if (data.leaked_text_items && data.leaked_text_items.length) {
        for (const item of data.leaked_text_items) {
          extra += `<li>${escapeHtml(item.label)} (${escapeHtml(item.value_preview)}) still partially readable</li>`;
        }
      }

      el.auditResult.innerHTML = `
        <div class="audit-title">${data.passed ? "PASS — Safe to Upload" : "WARNING — Data May Leak"}</div>
        <div>${escapeHtml(data.summary)}</div>
        ${extra ? `<ul class="audit-list">${extra}</ul>` : ""}
      `;
    } catch (err) {
      showToast(err.message || "Security audit failed.");
    } finally {
      setLoading(false);
    }
  }

  async function exportSafeFile() {
    if (!state.imageDataUrl) return;
    const fmt = el.exportFormat.value;
    setLoading(true, `Rendering clean metadata-free ${fmt.toUpperCase()}…`);
    try {
      const res = await fetch(apiUrl("/api/export"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          image_data_url: state.imageDataUrl,
          filename: state.filename,
          format: fmt,
          regions: state.regions,
          style: state.style,
          show_labels: state.showLabels,
          partial_pan: state.partialPan,
          force_qr_blackout: state.forceQrBlackout,
          padding_px: state.paddingPx,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || "Export failed");
      }
      const blob = await res.blob();
      const cd = res.headers.get("Content-Disposition") || "";
      const match = cd.match(/filename="([^"]+)"/);
      const dlName = match ? match[1] : `masked_document.${fmt}`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = dlName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      showToast(`Saved ${dlName} (metadata stripped)`);
    } catch (err) {
      showToast(err.message || "Export failed.");
    } finally {
      setLoading(false);
    }
  }

  // ---- Canvas Rendering ----
  function renderMaskedToOffscreen() {
    const img = state.imageObj;
    const iw = img.naturalWidth;
    const ih = img.naturalHeight;
    offCtx.clearRect(0, 0, iw, ih);
    offCtx.drawImage(img, 0, 0);

    const pad = state.paddingPx;

    for (const r of state.regions) {
      if (!r.enabled) continue;
      const extraX = ["pan", "aadhaar", "number", "dob", "phone"].includes(r.category) ? 4 : 0;
      let x = Math.max(0, Math.round(r.x - pad - extraX));
      let y = Math.max(0, Math.round(r.y - pad));
      let w = Math.min(iw - x, Math.round(r.w + (pad + extraX) * 2));
      let h = Math.min(ih - y, Math.round(r.h + pad * 2));
      if (w < 2 || h < 2) continue;

      let tag = r.tag || CATEGORY_TAGS[r.category] || "REDACTED";
      if (state.partialPan && r.category === "pan" && !r.manual) {
        w = Math.max(10, Math.round(w * 0.58));
        tag = "XXXXXX";
      }

      let regionStyle = state.style;
      if (state.forceQrBlackout && r.category === "qr") regionStyle = "blackout";

      if (regionStyle === "pixelate") {
        const bw = Math.max(3, Math.min(10, Math.round(w / 14)));
        const bh = Math.max(2, Math.min(10, Math.round(h / 14)));
        const tiny = document.createElement("canvas");
        tiny.width = bw;
        tiny.height = bh;
        const tctx = tiny.getContext("2d");
        tctx.imageSmoothingEnabled = true;
        tctx.drawImage(img, x, y, w, h, 0, 0, bw, bh);
        offCtx.save();
        offCtx.imageSmoothingEnabled = false;
        offCtx.drawImage(tiny, 0, 0, bw, bh, x, y, w, h);
        offCtx.restore();
      } else if (regionStyle === "blur") {
        offCtx.save();
        offCtx.beginPath();
        offCtx.rect(x, y, w, h);
        offCtx.clip();
        const blurPx = Math.max(12, Math.min(34, Math.round(Math.min(w, h) * 0.25)));
        offCtx.filter = `blur(${blurPx}px)`;
        offCtx.drawImage(img, 0, 0);
        offCtx.restore();
      } else {
        offCtx.fillStyle = r.category === "qr" ? "#080c14" : "#0f172a";
        offCtx.fillRect(x, y, w, h);
      }

      if (state.showLabels && w >= 38 && h >= 16) {
        if (regionStyle === "blackout") {
          offCtx.strokeStyle = r.category === "qr" ? "#ef4444" : r.category === "photo" ? "#38bdf8" : "#94a3b8";
          offCtx.lineWidth = 2;
          offCtx.strokeRect(x + 1, y + 1, w - 2, h - 2);
        }

        const fontSize = Math.max(10, Math.min(22, Math.floor(h * 0.38), Math.floor((w * 0.85) / Math.max(1, tag.length) * 1.45)));
        offCtx.font = `700 ${fontSize}px "Segoe UI", Arial, sans-serif`;
        const textW = offCtx.measureText(tag).width;
        if (textW + 12 <= w) {
          offCtx.textAlign = "center";
          offCtx.textBaseline = "middle";
          if (regionStyle !== "blackout") {
            const pillW = textW + 16;
            const pillH = fontSize + 8;
            offCtx.fillStyle = "rgba(15, 23, 42, 0.9)";
            offCtx.fillRect(x + w / 2 - pillW / 2, y + h / 2 - pillH / 2, pillW, pillH);
          }
          offCtx.fillStyle = "#f1f5f9";
          offCtx.fillText(tag, x + w / 2, y + h / 2 + 1);
        }
      }
    }
  }

  function renderCanvas() {
    if (!state.imageObj) return;
    const iw = state.imageObj.naturalWidth;
    const ih = state.imageObj.naturalHeight;
    ctx.clearRect(0, 0, iw, ih);

    if (state.viewMode === "compare") {
      renderMaskedToOffscreen();
      const splitX = Math.round(iw * state.compareRatio);
      // Left: original
      ctx.save();
      ctx.beginPath();
      ctx.rect(0, 0, splitX, ih);
      ctx.clip();
      ctx.drawImage(state.imageObj, 0, 0);
      ctx.restore();
      // Right: masked
      ctx.save();
      ctx.beginPath();
      ctx.rect(splitX, 0, iw - splitX, ih);
      ctx.clip();
      ctx.drawImage(offscreenCanvas, 0, 0);
      ctx.restore();

      el.compareSlider.classList.remove("hidden");
      const pct = `${state.compareRatio * 100}%`;
      el.compareSlider.querySelector(".compare-line").style.left = pct;
      el.compareSlider.querySelector(".compare-handle").style.left = pct;
    } else if (state.viewMode === "edit") {
      el.compareSlider.classList.add("hidden");
      ctx.drawImage(state.imageObj, 0, 0);
      drawOverlayBoxes();
    } else {
      el.compareSlider.classList.add("hidden");
      renderMaskedToOffscreen();
      ctx.drawImage(offscreenCanvas, 0, 0);
      // Show subtle selection outline when a box is selected
      const sel = state.regions.find((r) => r.id === state.selectedId);
      if (sel) drawSelectionOutline(sel);
    }

    // Active drag preview while drawing a new box
    if (state.drag && state.drag.mode === "draw") {
      const { x, y, w, h } = normalizeRect(state.drag.startX, state.drag.startY, state.drag.currX, state.drag.currY);
      ctx.save();
      ctx.fillStyle = "rgba(56, 189, 248, 0.25)";
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 2.5;
      ctx.setLineDash([6, 4]);
      ctx.fillRect(x, y, w, h);
      ctx.strokeRect(x, y, w, h);
      ctx.restore();
    }
  }

  function drawOverlayBoxes() {
    for (const r of state.regions) {
      const color = CATEGORY_COLORS[r.category] || "#38bdf8";
      const isSel = r.id === state.selectedId;
      ctx.save();
      ctx.fillStyle = r.enabled ? hexToRgba(color, isSel ? 0.30 : 0.20) : "rgba(100,116,139,0.12)";
      ctx.strokeStyle = r.enabled ? color : "#64748b";
      ctx.lineWidth = isSel ? 3 : 2;
      if (!r.enabled) ctx.setLineDash([5, 4]);
      ctx.fillRect(r.x, r.y, r.w, r.h);
      ctx.strokeRect(r.x, r.y, r.w, r.h);
      ctx.restore();

      // Label chip above box
      const chipText = `${CATEGORY_SHORT[r.category] || "MASK"}${r.enabled ? "" : " (OFF)"}`;
      ctx.save();
      ctx.font = '700 11px "Segoe UI", Arial, sans-serif';
      const cw = ctx.measureText(chipText).width + 10;
      const cy = Math.max(0, r.y - 18);
      ctx.fillStyle = r.enabled ? color : "#475569";
      ctx.fillRect(r.x, cy, cw, 17);
      ctx.fillStyle = "#06101b";
      ctx.textBaseline = "middle";
      ctx.textAlign = "left";
      ctx.fillText(chipText, r.x + 5, cy + 9);
      ctx.restore();

      if (isSel) drawHandles(r);
    }
  }

  function drawSelectionOutline(r) {
    ctx.save();
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2.5;
    ctx.setLineDash([6, 4]);
    ctx.strokeRect(r.x - 2, r.y - 2, r.w + 4, r.h + 4);
    ctx.restore();
    drawHandles(r);
  }

  function drawHandles(r) {
    const hs = handleSize();
    const pts = getHandlePoints(r);
    ctx.save();
    ctx.fillStyle = "#f8fafc";
    ctx.strokeStyle = "#0ea5e9";
    ctx.lineWidth = 2;
    for (const p of Object.values(pts)) {
      ctx.fillRect(p.x - hs / 2, p.y - hs / 2, hs, hs);
      ctx.strokeRect(p.x - hs / 2, p.y - hs / 2, hs, hs);
    }
    ctx.restore();
  }

  function handleSize() {
    if (!state.imageObj) return 10;
    const rect = el.mainCanvas.getBoundingClientRect();
    const scale = state.imageObj.naturalWidth / Math.max(1, rect.width);
    return Math.max(8, Math.round(9 * scale));
  }

  function getHandlePoints(r) {
    return {
      nw: { x: r.x, y: r.y },
      ne: { x: r.x + r.w, y: r.y },
      sw: { x: r.x, y: r.y + r.h },
      se: { x: r.x + r.w, y: r.y + r.h },
    };
  }

  function normalizeRect(x1, y1, x2, y2) {
    return {
      x: Math.min(x1, x2),
      y: Math.min(y1, y2),
      w: Math.abs(x2 - x1),
      h: Math.abs(y2 - y1),
    };
  }

  function hexToRgba(hex, alpha) {
    const clean = hex.replace("#", "");
    const num = parseInt(clean, 16);
    const r = (num >> 16) & 255;
    const g = (num >> 8) & 255;
    const b = num & 255;
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function escapeHtml(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function maskPreviewText(text) {
    const t = String(text || "");
    if (!t || t.startsWith("[")) return t || "Custom area";
    if (t.length <= 4) return "•".repeat(t.length);
    return "•".repeat(Math.min(8, t.length - 3)) + t.slice(-3);
  }

  // ---- Region Sidebar Rendering ----
  function renderRegionsList() {
    const enabled = state.regions.filter((r) => r.enabled);
    const numCount = enabled.filter((r) => ["aadhaar", "pan", "dob", "phone", "number"].includes(r.category)).length;
    el.regionCount.textContent = String(state.regions.length);
    el.regionSummary.textContent = state.regions.length
      ? `${enabled.length}/${state.regions.length} active · ${numCount} numeric/ID mask(s)`
      : "No regions yet — use + Draw Mask to add manually.";

    if (!state.regions.length) {
      el.regionsList.innerHTML = `<div class="empty-list">No sensitive regions detected yet. You can draw custom boxes directly on the image.</div>`;
      return;
    }

    el.regionsList.innerHTML = "";
    for (const r of state.regions) {
      const card = document.createElement("div");
      card.className = `region-card${r.id === state.selectedId ? " selected" : ""}${r.enabled ? "" : " disabled"}`;
      card.dataset.id = r.id;

      const revealed = state.revealedIds.has(r.id);
      const isTextVal = r.text && !String(r.text).startsWith("[");
      const shownVal = revealed ? r.text : maskPreviewText(r.text);
      const confPct = r.manual ? "Manual" : `${Math.round((r.confidence || 0.85) * 100)}%`;

      card.innerHTML = `
        <div class="region-top">
          <div class="region-left">
            <input type="checkbox" ${r.enabled ? "checked" : ""} data-action="toggle" />
            <span class="cat-badge cat-${escapeHtml(r.category)}">${escapeHtml(CATEGORY_SHORT[r.category] || "MASK")}</span>
            <span class="region-label" title="${escapeHtml(r.label)}">${escapeHtml(r.label)}</span>
          </div>
          <div>
            ${isTextVal ? `<button class="icon-btn" data-action="reveal" title="${revealed ? "Hide value" : "Peek detected value"}">${revealed ? "Hide" : "Peek"}</button>` : ""}
            <button class="icon-btn delete" data-action="delete" title="Remove mask">✕</button>
          </div>
        </div>
        <div class="region-meta">
          <span class="region-value">${escapeHtml(shownVal)}</span>
          <span>${confPct}</span>
        </div>
      `;

      card.addEventListener("click", (e) => {
        const action = e.target.dataset && e.target.dataset.action;
        if (action === "toggle") {
          pushHistory();
          r.enabled = e.target.checked;
          clearAudit();
          renderAll();
          e.stopPropagation();
          return;
        }
        if (action === "reveal") {
          if (state.revealedIds.has(r.id)) state.revealedIds.delete(r.id);
          else state.revealedIds.add(r.id);
          renderRegionsList();
          e.stopPropagation();
          return;
        }
        if (action === "delete") {
          pushHistory();
          state.regions = state.regions.filter((item) => item.id !== r.id);
          if (state.selectedId === r.id) state.selectedId = null;
          clearAudit();
          renderAll();
          e.stopPropagation();
          return;
        }
        state.selectedId = r.id;
        renderAll();
      });

      el.regionsList.appendChild(card);
    }
  }

  function renderAll() {
    renderRegionsList();
    renderCanvas();
    el.mainCanvas.style.cursor = state.toolMode === "draw" ? "crosshair" : "default";
  }

  // ---- Canvas Pointer Interactions ----
  function canvasPoint(e) {
    const rect = el.mainCanvas.getBoundingClientRect();
    const scaleX = el.mainCanvas.width / Math.max(1, rect.width);
    const scaleY = el.mainCanvas.height / Math.max(1, rect.height);
    return {
      x: Math.max(0, Math.min(el.mainCanvas.width, (e.clientX - rect.left) * scaleX)),
      y: Math.max(0, Math.min(el.mainCanvas.height, (e.clientY - rect.top) * scaleY)),
    };
  }

  function hitHandle(r, px, py) {
    const tol = handleSize() * 1.35;
    const pts = getHandlePoints(r);
    for (const [corner, p] of Object.entries(pts)) {
      if (Math.abs(px - p.x) <= tol && Math.abs(py - p.y) <= tol) return corner;
    }
    return null;
  }

  function hitRegion(px, py) {
    // Check top-most first (reverse order)
    for (let i = state.regions.length - 1; i >= 0; i--) {
      const r = state.regions[i];
      if (px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h) return r;
    }
    return null;
  }

  el.mainCanvas.addEventListener("pointerdown", (e) => {
    if (!state.imageObj || state.viewMode === "compare") return;
    const pt = canvasPoint(e);
    el.mainCanvas.setPointerCapture(e.pointerId);

    if (state.toolMode === "draw") {
      state.drag = { mode: "draw", startX: pt.x, startY: pt.y, currX: pt.x, currY: pt.y };
      return;
    }

    const selected = state.regions.find((r) => r.id === state.selectedId);
    if (selected) {
      const corner = hitHandle(selected, pt.x, pt.y);
      if (corner) {
        pushHistory();
        state.drag = { mode: "resize", id: selected.id, corner, orig: { ...selected } };
        return;
      }
    }

    const hit = hitRegion(pt.x, pt.y);
    if (hit) {
      state.selectedId = hit.id;
      pushHistory();
      state.drag = {
        mode: "move",
        id: hit.id,
        offsetX: pt.x - hit.x,
        offsetY: pt.y - hit.y,
        moved: false,
      };
      renderAll();
    } else {
      state.selectedId = null;
      renderAll();
    }
  });

  el.mainCanvas.addEventListener("pointermove", (e) => {
    if (!state.drag || !state.imageObj) return;
    const pt = canvasPoint(e);

    if (state.drag.mode === "draw") {
      state.drag.currX = pt.x;
      state.drag.currY = pt.y;
      renderCanvas();
      return;
    }

    const target = state.regions.find((r) => r.id === state.drag.id);
    if (!target) return;

    if (state.drag.mode === "move") {
      target.x = Math.max(0, Math.min(el.mainCanvas.width - target.w, Math.round(pt.x - state.drag.offsetX)));
      target.y = Math.max(0, Math.min(el.mainCanvas.height - target.h, Math.round(pt.y - state.drag.offsetY)));
      state.drag.moved = true;
      renderCanvas();
      return;
    }

    if (state.drag.mode === "resize") {
      const o = state.drag.orig;
      let x1 = o.x, y1 = o.y, x2 = o.x + o.w, y2 = o.y + o.h;
      if (state.drag.corner.includes("w")) x1 = pt.x;
      if (state.drag.corner.includes("e")) x2 = pt.x;
      if (state.drag.corner.includes("n")) y1 = pt.y;
      if (state.drag.corner.includes("s")) y2 = pt.y;
      const nr = normalizeRect(x1, y1, x2, y2);
      target.x = Math.round(nr.x);
      target.y = Math.round(nr.y);
      target.w = Math.max(12, Math.round(nr.w));
      target.h = Math.max(12, Math.round(nr.h));
      renderCanvas();
    }
  });

  el.mainCanvas.addEventListener("pointerup", () => {
    if (!state.drag) return;
    if (state.drag.mode === "draw") {
      const nr = normalizeRect(state.drag.startX, state.drag.startY, state.drag.currX, state.drag.currY);
      if (nr.w >= 12 && nr.h >= 10) {
        pushHistory();
        const id = `manual_${Date.now().toString(36)}`;
        state.regions.push({
          id,
          category: "custom",
          label: "Manual Mask",
          text: "[Custom hidden area]",
          x: Math.round(nr.x),
          y: Math.round(nr.y),
          w: Math.round(nr.w),
          h: Math.round(nr.h),
          confidence: 1.0,
          enabled: true,
          manual: true,
          tag: "REDACTED",
        });
        state.selectedId = id;
        clearAudit();
        showToast("Added custom redaction box");
      }
    } else if (state.drag.mode === "move" && !state.drag.moved) {
      // Nothing moved; pop unused undo snapshot
      state.history.pop();
      updateHistoryButtons();
    } else {
      clearAudit();
    }
    state.drag = null;
    renderAll();
  });

  // Before / After compare handle dragging
  const compareHandle = el.compareSlider.querySelector(".compare-handle");
  let comparing = false;
  compareHandle.addEventListener("pointerdown", (e) => {
    comparing = true;
    compareHandle.setPointerCapture(e.pointerId);
    e.stopPropagation();
  });
  compareHandle.addEventListener("pointermove", (e) => {
    if (!comparing) return;
    const rect = el.mainCanvas.getBoundingClientRect();
    const ratio = (e.clientX - rect.left) / Math.max(1, rect.width);
    state.compareRatio = Math.max(0.05, Math.min(0.95, ratio));
    renderCanvas();
  });
  compareHandle.addEventListener("pointerup", () => {
    comparing = false;
  });

  // ---- Wire UI Controls ----
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => loadSample(btn.dataset.sample));
  });

  el.btnUploadNew.addEventListener("click", () => el.fileInput.click());
  el.btnDropSelect.addEventListener("click", () => el.fileInput.click());
  el.fileInput.addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) uploadAndDetect(file, 0);
    el.fileInput.value = "";
  });

  // Drag & Drop on viewport
  ["dragenter", "dragover"].forEach((evt) => {
    el.canvasViewport.addEventListener(evt, (e) => {
      e.preventDefault();
      el.canvasViewport.classList.add("drag-over");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    el.canvasViewport.addEventListener(evt, (e) => {
      e.preventDefault();
      el.canvasViewport.classList.remove("drag-over");
    });
  });
  el.canvasViewport.addEventListener("drop", (e) => {
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) uploadAndDetect(file, 0);
  });

  // Style selector
  el.styleSelector.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      el.styleSelector.querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.style = btn.dataset.style;
      el.styleWarn.classList.toggle("hidden", state.style === "blackout");
      clearAudit();
      renderCanvas();
    });
  });

  el.optShowLabels.addEventListener("change", (e) => {
    state.showLabels = e.target.checked;
    renderCanvas();
  });
  el.optPartialPan.addEventListener("change", (e) => {
    state.partialPan = e.target.checked;
    clearAudit();
    renderCanvas();
  });
  el.optMaskNumbers.addEventListener("change", (e) => {
    const on = e.target.checked;
    pushHistory();
    state.regions.forEach((r) => {
      if (r.category === "number") r.enabled = on;
    });
    clearAudit();
    renderAll();
  });
  el.optForceQr.addEventListener("change", (e) => {
    state.forceQrBlackout = e.target.checked;
    clearAudit();
    renderCanvas();
  });
  el.optPadding.addEventListener("input", (e) => {
    state.paddingPx = Number(e.target.value);
    el.paddingValue.textContent = `${state.paddingPx} px`;
    clearAudit();
    renderCanvas();
  });

  el.btnRescan.addEventListener("click", () => {
    if (state.uploadedFile) uploadAndDetect(state.uploadedFile, state.page);
  });

  // View mode buttons
  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-view]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.viewMode = btn.dataset.view;
      renderCanvas();
    });
  });

  // Tool mode buttons
  document.querySelectorAll("[data-tool]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-tool]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.toolMode = btn.dataset.tool;
      if (state.toolMode === "draw" && state.viewMode === "compare") {
        document.getElementById("viewMasked").click();
      }
      el.hintStatusText.textContent =
        state.toolMode === "draw"
          ? "Draw mode active: Click and drag over any area to add a custom mask."
          : "Select mode: Click any box to highlight, drag to move, or pull corners to resize.";
      renderCanvas();
    });
  });

  el.btnPrevPage.addEventListener("click", () => {
    if (state.uploadedFile && state.page > 0) uploadAndDetect(state.uploadedFile, state.page - 1);
  });
  el.btnNextPage.addEventListener("click", () => {
    if (state.uploadedFile && state.page < state.pageCount - 1) uploadAndDetect(state.uploadedFile, state.page + 1);
  });

  el.btnAllOn.addEventListener("click", () => {
    pushHistory();
    state.regions.forEach((r) => (r.enabled = true));
    clearAudit();
    renderAll();
  });
  el.btnAllOff.addEventListener("click", () => {
    pushHistory();
    state.regions.forEach((r) => (r.enabled = false));
    clearAudit();
    renderAll();
  });

  async function rotateCurrent(direction) {
    if (!state.imageDataUrl) return;
    setLoading(true, `Rotating image ${direction === "cw" ? "90° right" : "90° left"} & re-scanning…`);
    try {
      const res = await fetch(apiUrl("/api/rotate"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          image_data_url: state.imageDataUrl,
          filename: state.filename,
          direction,
          custom_keywords: el.customKeywords.value.trim(),
          custom_regex: el.customRegex.value.trim(),
          mask_all_numbers: el.optMaskNumbers.checked,
          ocr_lang: el.optOcrLang.value || "auto",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Rotate failed");
      await applyDetectionResponse(data);
      showToast(`Rotated & detected ${data.regions.length} sensitive item(s)`);
    } catch (err) {
      showToast(err.message || "Could not rotate image.");
    } finally {
      setLoading(false);
    }
  }

  async function copyMaskedToClipboard() {
    if (!state.imageObj) return;
    renderMaskedToOffscreen();
    try {
      const blob = await new Promise((resolve, reject) =>
        offscreenCanvas.toBlob((b) => (b ? resolve(b) : reject(new Error("Could not encode image"))), "image/png")
      );
      if (navigator.clipboard && window.ClipboardItem) {
        await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
        showToast("Copied safe masked image! Press Ctrl+V on any website.");
      } else {
        throw new Error("Clipboard image API unavailable in this browser.");
      }
    } catch (err) {
      showToast(err.message || "Copy failed — use Download Safe Copy instead.");
    }
  }

  async function sendDirectUpload(force = false) {
    const targetUrl = el.duUrl.value.trim();
    if (!targetUrl) {
      el.duResult.className = "audit-result warn";
      el.duResult.innerHTML = `<div class="audit-title">Enter an Upload URL</div><div>Example: https://example.com/api/upload</div>`;
      return;
    }
    el.btnDirectUploadSend.disabled = true;
    el.btnDirectUploadForce.classList.add("hidden");
    el.duResult.className = "audit-result";
    el.duResult.textContent = "Verifying security & uploading masked copy…";
    try {
      const res = await fetch(apiUrl("/api/direct-upload"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_url: targetUrl,
          method: el.duMethod.value,
          field_name: el.duField.value.trim() || "file",
          format: el.duFormat.value,
          auth_header: el.duAuth.value.trim(),
          force,
          image_data_url: state.imageDataUrl,
          filename: state.filename,
          regions: state.regions,
          style: state.style,
          show_labels: state.showLabels,
          partial_pan: state.partialPan,
          force_qr_blackout: state.forceQrBlackout,
          padding_px: state.paddingPx,
        }),
      });
      const data = await res.json();
      if (res.status === 409 && data.blocked_by_audit) {
        el.duResult.className = "audit-result warn";
        el.duResult.innerHTML = `<div class="audit-title">Paused by Security Audit</div><div>${escapeHtml(data.error)}</div>`;
        el.btnDirectUploadForce.classList.remove("hidden");
        return;
      }
      if (!res.ok || !data.ok) {
        el.duResult.className = "audit-result warn";
        el.duResult.innerHTML = `<div class="audit-title">Upload Error${data.status_code ? ` (HTTP ${data.status_code})` : ""}</div><div>${escapeHtml(data.error || data.response_preview || "Request rejected.")}</div>`;
        return;
      }
      el.duResult.className = "audit-result pass";
      el.duResult.innerHTML = `<div class="audit-title">Uploaded Safe Copy (HTTP ${data.status_code})</div><div>Sent ${escapeHtml(data.filename)} (${data.bytes_sent} bytes, metadata stripped).</div>`;
      showToast(`Uploaded ${data.filename} successfully!`);
    } catch (err) {
      el.duResult.className = "audit-result warn";
      el.duResult.innerHTML = `<div class="audit-title">Upload Failed</div><div>${escapeHtml(err.message || "Network error.")}</div>`;
    } finally {
      el.btnDirectUploadSend.disabled = false;
    }
  }

  el.btnUndo.addEventListener("click", undo);
  el.btnRedo.addEventListener("click", redo);
  el.btnVerify.addEventListener("click", runSecurityAudit);
  el.btnExport.addEventListener("click", exportSafeFile);
  el.btnCopySafe.addEventListener("click", copyMaskedToClipboard);
  el.btnCopySafeModal.addEventListener("click", copyMaskedToClipboard);
  el.btnRotateCCW.addEventListener("click", () => rotateCurrent("ccw"));
  el.btnRotateCW.addEventListener("click", () => rotateCurrent("cw"));
  el.btnDirectUploadOpen.addEventListener("click", () => {
    el.duFormat.value = el.exportFormat.value;
    el.duResult.className = "audit-result hidden";
    el.btnDirectUploadForce.classList.add("hidden");
    el.uploadModal.classList.remove("hidden");
  });
  el.btnCloseModal.addEventListener("click", () => el.uploadModal.classList.add("hidden"));
  el.uploadModal.addEventListener("click", (e) => {
    if (e.target === el.uploadModal) el.uploadModal.classList.add("hidden");
  });
  el.btnDirectUploadSend.addEventListener("click", () => sendDirectUpload(false));
  el.btnDirectUploadForce.addEventListener("click", () => sendDirectUpload(true));

  // Keyboard shortcuts
  window.addEventListener("keydown", (e) => {
    if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA") return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") {
      e.preventDefault();
      if (e.shiftKey) redo();
      else undo();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "y") {
      e.preventDefault();
      redo();
    } else if (e.key === "Delete" && state.selectedId) {
      pushHistory();
      state.regions = state.regions.filter((r) => r.id !== state.selectedId);
      state.selectedId = null;
      clearAudit();
      renderAll();
    }
  });

  checkHealth();
})();
