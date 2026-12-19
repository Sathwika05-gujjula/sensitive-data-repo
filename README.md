# ShieldMask — Pre-Upload Sensitive Data Masker

**ShieldMask** is a **100% local, offline** web studio that automatically detects and irreversibly masks sensitive information on documents (such as Indian PAN cards, e-PANs, IDs, and KYC forms) **before you upload them anywhere**.

No images, PDFs, or text ever leave your machine or get saved to disk.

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

Double-click **`run.bat`**, or run in PowerShell:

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
├── app.py                   # Local Flask server & in-memory REST API
├── run.bat                  # One-click Windows launcher
├── requirements.txt
├── redactor/
│   ├── detector.py          # WinRT offline OCR, PII regex, QR, face/portrait & signature detection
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

- Server binds strictly to `127.0.0.1` (localhost only).
- Uploaded files are processed in RAM (`io.BytesIO`) and never written to disk.
- OCR uses Windows' built-in offline `Windows.Media.Ocr` engine via `winocr`.
- Always click **Run Security Audit** and visually inspect your document before uploading anywhere.
