"""ShieldMask Flask application.

Uploads are decoded and processed in memory without persistent file storage.
When deployed, request data is sent to the configured hosting provider.
"""

from __future__ import annotations

import base64
import io
import os
import webbrowser
from threading import Timer
from typing import Any, Dict, List

from urllib.parse import urlparse

import cv2
import requests as http_requests
from flask import Flask, Response, jsonify, request, send_from_directory
from PIL import Image, ImageOps
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from redactor.detector import (
    HAS_OCR,
    HAS_RAPIDOCR,
    HAS_TESSERACT,
    HAS_WINOCR,
    HAS_YUNET,
    detect_sensitive_regions,
    get_installed_ocr_languages,
    verify_redacted_image,
)
from redactor.masker import apply_redactions, encode_clean_image, extract_metadata_summary
from redactor.pdf_utils import get_pdf_page_count, images_to_pdf_bytes, is_pdf_bytes, render_pdf_page
from redactor.sample_gen import generate_sample_image

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")
IS_VERCEL = os.environ.get("VERCEL") == "1"
IS_HOSTED = (
    IS_VERCEL
    or os.environ.get("RENDER", "").lower() == "true"
    or os.environ.get("SHIELDMASK_HOSTED") == "1"
)
MAX_UPLOAD_BYTES = int(os.environ.get("SHIELDMASK_MAX_CONTENT_LENGTH", "4000000" if IS_VERCEL else "26214400"))
MAX_IMAGE_PIXELS = int(os.environ.get("SHIELDMASK_MAX_IMAGE_PIXELS", "10000000" if IS_VERCEL else "50000000"))
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
# Approved destinations for direct uploads.
ALLOWED_UPLOAD_HOSTS = {
    host.strip().lower()
    for host in os.environ.get(
        "SHIELDMASK_ALLOWED_UPLOAD_HOSTS", ""
    ).split(",")
    if host.strip()
}
# Allow requests from the deployed Vercel frontend.
FRONTEND_ORIGIN = os.environ.get(
    "SHIELDMASK_FRONTEND_ORIGIN", ""
).rstrip("/")


@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")

    if FRONTEND_ORIGIN and origin == FRONTEND_ORIGIN:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Vary"] = "Origin"

    return response


def _check_image_dimensions(image: Image.Image) -> None:
    if image.width < 1 or image.height < 1 or image.width * image.height > MAX_IMAGE_PIXELS:
        raise ValueError("Image dimensions exceed the processing limit.")


def _validate_uploaded_document(raw_bytes: bytes) -> None:
    if is_pdf_bytes(raw_bytes):
        try:
            if get_pdf_page_count(raw_bytes) < 1:
                raise ValueError("PDF contains no pages.")
        except Exception as exc:
            raise ValueError("Invalid PDF.") from exc
        return
    try:
        with Image.open(io.BytesIO(raw_bytes)) as image:
            if image.format not in {"BMP", "GIF", "JPEG", "PNG", "TIFF", "WEBP"}:
                raise ValueError("Unsupported image format.")
            _check_image_dimensions(image)
            image.verify()
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        raise ValueError("Unsupported or invalid document. Upload a PDF or supported image.") from exc


def _pil_to_data_url(img: Image.Image, fmt: str = "PNG") -> str:
    raw, mime = encode_clean_image(img, fmt=fmt, quality=94)
    encoded = base64.b64encode(raw).decode("ascii")
    return f"data:{mime};base64,{encoded}"


def _data_url_to_pil(data_url: str) -> Image.Image:
    if "," in data_url:
        _, b64 = data_url.split(",", 1)
    else:
        b64 = data_url
    raw = base64.b64decode(b64, validate=True)
    with Image.open(io.BytesIO(raw)) as opened:
        _check_image_dimensions(opened)
        img = ImageOps.exif_transpose(opened)
        return img.convert("RGB")


def _load_image_from_bytes(raw_bytes: bytes, page: int = 0) -> tuple[Image.Image, int, bool]:
    if is_pdf_bytes(raw_bytes):
        img, total = render_pdf_page(raw_bytes, page_index=page, dpi=200, max_pixels=MAX_IMAGE_PIXELS)
        return img, total, True
    with Image.open(io.BytesIO(raw_bytes)) as opened:
        _check_image_dimensions(opened)
        img = ImageOps.exif_transpose(opened)
        return img.convert("RGB"), 1, False


@app.errorhandler(RequestEntityTooLarge)
def handle_upload_too_large(_error: RequestEntityTooLarge):
    return jsonify({"error": "The request exceeds the configured size limit."}), 413


def _resize_if_huge(img: Image.Image, max_side: int = 2000) -> Image.Image:
    w, h = img.size
    if max(w, h) <= max_side:
        return img
    scale = max_side / float(max(w, h))
    return img.resize((int(round(w * scale)), int(round(h * scale))), Image.Resampling.LANCZOS)


def _parse_keywords(raw: str) -> List[str]:
    if not raw:
        return []
    return [k.strip() for k in raw.replace("\n", ",").split(",") if k.strip()]


@app.route("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/favicon.ico")
def favicon():
    return ("", 204)


@app.route("/api/health")
def health():
    langs = get_installed_ocr_languages()
    ocr_engine = (
        "Windows Offline OCR (WinRT)"
        if HAS_WINOCR
        else "RapidOCR (ONNX Runtime)"
        if HAS_RAPIDOCR
        else "Tesseract"
        if HAS_TESSERACT
        else "unavailable"
    )
    return jsonify(
        {
            "status": "ok",
            "local_only": not IS_HOSTED,
"processing_location": "server" if IS_HOSTED else "local",
            "ocr_available": HAS_OCR,
            "ocr_engine": ocr_engine,
            "ocr_languages": langs,
            "tesseract_available": HAS_TESSERACT,
            "yunet_face_detector": HAS_YUNET,
            "multilang_digits": True,
            "bilingual_companion": True,
            "opencv_version": cv2.__version__,
            "pdf_support": True,
        }
    )


@app.route("/api/sample/<kind>")
def sample(kind: str):
    if kind not in ("classic", "epan", "aadhaar", "document"):
        kind = "classic"
    img = generate_sample_image(kind)  # type: ignore[arg-type]
    detection = detect_sensitive_regions(img)
    fname_map = {
        "classic": "sample_classic_pan.png",
        "epan": "sample_epan.png",
        "aadhaar": "sample_aadhaar.png",
        "document": "sample_kyc_form.png",
    }
    return jsonify(
        {
            "filename": fname_map[kind],
            "is_pdf": False,
            "page": 0,
            "page_count": 1,
            "image_data_url": _pil_to_data_url(img, "PNG"),
            "metadata": {"has_exif": False, "exif_tags": 0, "info_keys": [], "format": "PNG", "mode": "RGB"},
            **detection,
        }
    )


@app.route("/api/detect", methods=["POST"])
def detect():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400
    f = request.files["file"]
    if not f or not f.filename:
        return jsonify({"error": "Empty filename."}), 400

    safe_filename = secure_filename(f.filename) or "document"
    try:
        raw_bytes = f.stream.read(MAX_UPLOAD_BYTES + 1)
    finally:
        f.close()
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        return jsonify({"error": "The uploaded file exceeds the configured size limit."}), 413
    if not raw_bytes:
        return jsonify({"error": "Uploaded file is empty."}), 400

    try:
        page = int(request.form.get("page", "0"))
    except ValueError:
        page = 0

    custom_keywords = _parse_keywords(request.form.get("custom_keywords", ""))
    custom_regex = request.form.get("custom_regex", "").strip()
    mask_all_numbers = request.form.get("mask_all_numbers", "true").lower() not in ("false", "0", "no")
    ocr_lang = request.form.get("ocr_lang", "auto").strip() or "auto"

    try:
        _validate_uploaded_document(raw_bytes)
        meta = {"has_exif": False, "exif_tags": 0, "info_keys": [], "format": "PDF", "mode": "RGB"}
        if not is_pdf_bytes(raw_bytes):
            meta = extract_metadata_summary(raw_bytes)
        img, page_count, is_pdf = _load_image_from_bytes(raw_bytes, page=page)
        img = _resize_if_huge(img, max_side=2000)
    except (OSError, ValueError, RuntimeError):
        return jsonify({"error": "Could not read this document. Check its format and size."}), 400

    detection = detect_sensitive_regions(
        img,
        custom_keywords=custom_keywords,
        custom_regex=custom_regex,
        mask_all_numbers=mask_all_numbers,
        ocr_lang=ocr_lang,
    )

    return jsonify(
        {
            "filename": safe_filename,
            "is_pdf": is_pdf,
            "page": max(0, min(page, page_count - 1)),
            "page_count": page_count,
            "image_data_url": _pil_to_data_url(img, "PNG"),
            "metadata": meta,
            **detection,
        }
    )


@app.route("/api/verify", methods=["POST"])
def verify():
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    image_b64 = payload.get("image_data_url", "")
    regions = payload.get("regions", [])
    if not image_b64:
        return jsonify({"error": "Missing image data."}), 400

    try:
        img = _data_url_to_pil(image_b64)
    except Exception:
        return jsonify({"error": "Invalid image data."}), 400

    redacted = apply_redactions(
        img,
        regions=regions,
        style=str(payload.get("style", "blackout")),
        show_labels=bool(payload.get("show_labels", True)),
        partial_pan=bool(payload.get("partial_pan", False)),
        force_qr_blackout=bool(payload.get("force_qr_blackout", True)),
        padding_px=int(payload.get("padding_px", 4)),
    )

    audit = verify_redacted_image(redacted, regions)
    audit["redacted_data_url"] = _pil_to_data_url(redacted, "PNG")
    return jsonify(audit)


@app.route("/api/rotate", methods=["POST"])
def rotate_image():
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    image_b64 = payload.get("image_data_url", "")
    direction = str(payload.get("direction", "cw")).lower()
    if not image_b64:
        return jsonify({"error": "Missing image data."}), 400
    try:
        img = _data_url_to_pil(image_b64)
        angle = -90 if direction == "cw" else 90
        rotated = img.rotate(angle, expand=True)
    except Exception:
        return jsonify({"error": "Could not rotate this image."}), 400

    detection = detect_sensitive_regions(
        rotated,
        custom_keywords=_parse_keywords(str(payload.get("custom_keywords", ""))),
        custom_regex=str(payload.get("custom_regex", "")).strip(),
        mask_all_numbers=bool(payload.get("mask_all_numbers", True)),
        ocr_lang=str(payload.get("ocr_lang", "auto")).strip() or "auto",
    )
    return jsonify(
        {
            "filename": payload.get("filename", "document.png"),
            "image_data_url": _pil_to_data_url(rotated, "PNG"),
            **detection,
        }
    )


@app.route("/api/direct-upload", methods=["POST"])
def direct_upload():
    """Upload ONLY the masked, metadata-free copy directly to a user-specified website URL."""
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    target_url = str(payload.get("target_url", "")).strip()
    method = str(payload.get("method", "POST")).upper()
    field_name = str(payload.get("field_name", "file")).strip() or "file"
    auth_header = str(payload.get("auth_header", "")).strip()
    export_fmt = str(payload.get("format", "png")).lower()
    force_upload = bool(payload.get("force", False))
    image_b64 = payload.get("image_data_url", "")
    regions = payload.get("regions", [])
    base_name = os.path.splitext(os.path.basename(str(payload.get("filename", "document"))))[0]
    safe_base = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in base_name) or "document"

    
    parsed = urlparse(target_url)

    try:
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return jsonify({"error": "Invalid destination URL or port."}), 400

    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username
        or parsed.password
        or port not in (None, 443)
    ):
        return jsonify({
            "error": "Please enter a valid HTTPS upload URL."
        }), 400

    if hostname not in ALLOWED_UPLOAD_HOSTS:
        return jsonify({
            "error": "This destination website is not approved for direct uploads."
        }), 403

    if method not in ("POST", "PUT"):
        return jsonify({"error": "Method must be POST or PUT."}), 400

    if not image_b64:
        return jsonify({"error": "Missing image data."}), 400

    try:
        img = _data_url_to_pil(image_b64)
    except Exception:
        return jsonify({"error": "Invalid image data."}), 400

    redacted = apply_redactions(
        img,
        regions=regions,
        style=str(payload.get("style", "blackout")),
        show_labels=bool(payload.get("show_labels", True)),
        partial_pan=bool(payload.get("partial_pan", False)),
        force_qr_blackout=bool(payload.get("force_qr_blackout", True)),
        padding_px=int(payload.get("padding_px", 4)),
    )

    audit = verify_redacted_image(redacted, regions)
    if not audit["passed"] and not force_upload:
        return (
            jsonify(
                {
                    "ok": False,
                    "blocked_by_audit": True,
                    "audit": audit,
                    "error": "Upload paused: security check detected data that may still be readable.",
                }
            ),
            409,
        )

    if export_fmt == "pdf":
        data = images_to_pdf_bytes([redacted], jpeg_quality=93)
        mime = "application/pdf"
        out_name = f"{safe_base}_masked.pdf"
    elif export_fmt in ("jpg", "jpeg"):
        data, mime = encode_clean_image(redacted, fmt="JPEG", quality=92)
        out_name = f"{safe_base}_masked.jpg"
    elif export_fmt == "webp":
        data, mime = encode_clean_image(redacted, fmt="WEBP", quality=92)
        out_name = f"{safe_base}_masked.webp"
    else:
        data, mime = encode_clean_image(redacted, fmt="PNG")
        out_name = f"{safe_base}_masked.png"

    headers: Dict[str, str] = {}
    if auth_header:
        if ":" in auth_header:
            k, v = auth_header.split(":", 1)
            headers[k.strip()] = v.strip()
        else:
            headers["Authorization"] = auth_header

    try:
        resp = http_requests.request(
    method,
    target_url,
    files={field_name: (out_name, data, mime)},
    headers=headers,
    timeout=30,
    allow_redirects=False,
)
        
        preview = (resp.text or "")[:400]
        return jsonify(
            {
                "ok": 200 <= resp.status_code < 300,
                "status_code": resp.status_code,
                "filename": out_name,
                "bytes_sent": len(data),
                "response_preview": preview,
                "audit": audit,
            }
        )
    except Exception:
        return jsonify({"ok": False, "error": "Upload failed. Check the destination and try again.", "audit": audit}), 502


@app.route("/api/export", methods=["POST"])
def export_file():
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    image_b64 = payload.get("image_data_url", "")
    regions = payload.get("regions", [])
    export_fmt = str(payload.get("format", "png")).lower()
    base_name = os.path.splitext(os.path.basename(str(payload.get("filename", "document"))))[0]
    safe_base = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in base_name) or "document"

    if not image_b64:
        return jsonify({"error": "Missing image data."}), 400

    try:
        img = _data_url_to_pil(image_b64)
    except Exception:
        return jsonify({"error": "Invalid image data."}), 400

    redacted = apply_redactions(
        img,
        regions=regions,
        style=str(payload.get("style", "blackout")),
        show_labels=bool(payload.get("show_labels", True)),
        partial_pan=bool(payload.get("partial_pan", False)),
        force_qr_blackout=bool(payload.get("force_qr_blackout", True)),
        padding_px=int(payload.get("padding_px", 4)),
    )

    if export_fmt == "pdf":
        data = images_to_pdf_bytes([redacted], jpeg_quality=93)
        mime = "application/pdf"
        out_name = f"{safe_base}_masked.pdf"
    elif export_fmt in ("jpg", "jpeg"):
        data, mime = encode_clean_image(redacted, fmt="JPEG", quality=92)
        out_name = f"{safe_base}_masked.jpg"
    elif export_fmt == "webp":
        data, mime = encode_clean_image(redacted, fmt="WEBP", quality=92)
        out_name = f"{safe_base}_masked.webp"
    else:
        data, mime = encode_clean_image(redacted, fmt="PNG")
        out_name = f"{safe_base}_masked.png"

    return Response(
        data,
        mimetype=mime,
        headers={
            "Content-Disposition": f'attachment; filename="{out_name}"',
            "X-Metadata-Stripped": "true",
        },
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = "127.0.0.1"
    url = f"http://{host}:{port}"
    print(f"ShieldMask running locally at {url} (100% offline processing)")
    if os.environ.get("NO_BROWSER") != "1":
        Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host=host, port=port, debug=False)
