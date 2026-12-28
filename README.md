# ShieldMask — Pre-Upload Sensitive Data Masker

**ShieldMask** is a web studio that detects and irreversibly masks sensitive information on documents (such as Indian PAN cards, e-PANs, IDs, and KYC forms) before you share them.

Local runs process uploads in memory on your machine. A Vercel deployment processes uploads in a temporary serverless function; it does not persist uploaded files, but documents are transmitted to Vercel to be processed.

---

## What It Detects & Hides

- **PAN Card Number** — strict `[A-Z]{5}[0-9]{4}[A-Z]` pattern + OCR typo normalization (`O`/`0`, `I`/`1`, `S`/`5`, etc.) + split-token matching. Supports **full blackout** or **partial masking** (keeping last 4–5 characters visible).
- **Cardholder Name & Father's Name** — label-aware OCR detection (`Name`, `Father's Name`, `Full Name`, `S/O`, `D/O`) plus fallback uppercase name-line detection for classic PAN cards.
- **Date of Birth (DOB)** — `DD/MM/YYYY`, `DD-MM-YYYY`, `DD.MM.YYYY`.
- **Photo / Face / Portrait Image** — combines OpenCV Haar-cascade face detection with a bordered ID-portrait frame detector so both real photos and stylized portraits are fully hidden.
- **QR Codes** — multi-pass OpenCV `QRCodeDetector` + adaptive/Otsu thresholds + geometric finder-pattern fallback. **Force solid blackout on QR codes** is enabled by default so blurred QR codes can never be reconstructed.
- **Signature** — locates handwritten ink strokes above `Signature` / `Sign` labels.
- **Extra PII** — Aadhaar numbers, Indian phone numbers, emails, custom keywords, and custom regex patterns.
- **Manual Redaction Studio** — drag to draw new mask rectangles, select/move/resize any box, toggle individual items, Undo/Redo, and compare **Before / After** with an interactive slider.
- **Metadata Stripping** — re-encodes exported `PNG`, `JPG`, `WEBP`, and **flattened raster PDF** outputs from raw pixels so zero EXIF, GPS, camera tags, or hidden PDF text layers leak.
- **Pre-Upload Security Audit** — re-runs OCR and QR decoding on the *masked* output image to verify that sensitive text and QR payloads are unreadable before you download.

---

## Quick Start (Windows)

Use Python 3.12 for the same RapidOCR dependencies used on Vercel. Double-click **`run.bat`**, or run in PowerShell:

```powershell
.\.venv\Scripts\python.exe app.py
```

Your browser will open automatically at `http://127.0.0.1:5000`.

### First-Time Setup on Another Machine

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

---

## Try It Safely

You don't need a real PAN card to test ShieldMask. Click any of the **Quick Demo Samples** inside the app:
- **Classic PAN** (synthetic card with fake details, portrait avatar, signature, and real scannable QR code)
- **e-PAN Card** (modern layout with larger QR code)
- **KYC Form** (PAN, Aadhaar, phone, email, portrait, and QR code)

---

## Project Structure

```text
project/
├── app.py                   # Flask application, local server & REST API
├── run.bat                  # One-click Windows launcher
├── requirements.txt
├── .python-version          # Python runtime used by Vercel
├── vercel.json              # Function asset and duration configuration
├── redactor/
│   ├── detector.py          # WinOCR/RapidOCR, PII regex, QR, face/portrait & signature detection
│   ├── masker.py            # Blackout / pixelate / blur redaction + EXIF stripping
│   ├── pdf_utils.py         # PyMuPDF page rendering & flattened PDF export
│   └── sample_gen.py        # Synthetic PAN / e-PAN / KYC sample generators
├── static/
│   ├── index.html           # Interactive redaction studio UI
│   ├── styles.css
│   └── app.js               # Real-time canvas editor, before/after compare & API wiring
└── tests/
    └── test_pipeline.py     # Automated end-to-end verification tests
```

---

## Run Tests

```powershell
.\.venv\Scripts\python.exe tests\test_pipeline.py
```

---

## Privacy Note

- The local server binds strictly to `127.0.0.1` (localhost only).
- ShieldMask does not persist uploads; multipart buffers are closed after reading. Hosting frameworks may use short-lived temporary buffers.
- Windows uses the isolated `winocr` worker. Linux/Vercel uses RapidOCR with ONNX Runtime; Tesseract is an optional fallback when installed.
- Always click **Run Security Audit** and visually inspect your document before uploading anywhere.

## Deploy to Vercel

The existing root-level `app.py` exports the Flask `app` entry point. Vercel uses the Python 3.12 runtime from `.python-version`; `winocr` is installed only on Windows and is excluded from Linux dependency resolution.

1. Push this repository to GitHub and import it in Vercel, keeping the project root at the repository root.
2. Leave the build and install commands at their defaults; Vercel detects Flask from `requirements.txt`.
3. Deploy, then check `/api/health` and upload a small synthetic sample.
4. Configure `SHIELDMASK_MAX_CONTENT_LENGTH` and `SHIELDMASK_MAX_IMAGE_PIXELS` only if you need lower limits. Defaults are 4,000,000 request bytes and 10,000,000 image pixels on Vercel; local defaults remain 25 MiB and 50 million pixels.

Vercel Functions accept request bodies up to 4.5 MB by default and responses up to 4.5 MB. ShieldMask applies a lower request cap to leave room for multipart framing. OCR, rendering, and full-image data URLs can still exceed function duration, memory, or response limits for complex documents. Large scans or multi-page bulk processing should use direct-to-object-storage uploads (for example, Vercel Blob) and a separate worker/queue; do not treat serverless temporary disk as durable storage. `vercel.json` sets a 60-second function duration, subject to the plan's limits.
