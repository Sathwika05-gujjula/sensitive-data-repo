"""Masking engine: applies irreversible redactions and strips image metadata."""

from __future__ import annotations

import io
from typing import Any, Dict, List, Optional, Tuple

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

CATEGORY_TAGS: Dict[str, str] = {
    "pan": "PAN MASKED",
    "name": "NAME MASKED",
    "father_name": "FATHER NAME",
    "dob": "DOB MASKED",
    "photo": "PHOTO HIDDEN",
    "qr": "QR HIDDEN",
    "signature": "SIGN HIDDEN",
    "aadhaar": "AADHAAR MASKED",
    "phone": "PHONE MASKED",
    "email": "EMAIL MASKED",
    "number": "NUM MASKED",
    "custom": "REDACTED",
}

CATEGORY_COLORS: Dict[str, Tuple[int, int, int]] = {
    "pan": (15, 23, 42),
    "name": (17, 24, 39),
    "father_name": (17, 24, 39),
    "dob": (17, 24, 39),
    "photo": (12, 16, 26),
    "qr": (8, 12, 20),
    "signature": (17, 24, 39),
    "aadhaar": (15, 23, 42),
    "phone": (17, 24, 39),
    "email": (17, 24, 39),
    "number": (15, 23, 42),
    "custom": (10, 14, 22),
}


def _load_tag_font(size: int) -> ImageFont.ImageFont:
    for path in (
        "C:/Windows/Fonts/arialbd.ttf",
        "C:/Windows/Fonts/segoeuib.ttf",
        "C:/Windows/Fonts/DejaVuSans-Bold.ttf",
    ):
        try:
            return ImageFont.truetype(path, max(9, size))
        except OSError:
            continue
    return ImageFont.load_default()


def _clamp_box(x: float, y: float, w: float, h: float, img_w: int, img_h: int) -> Optional[Tuple[int, int, int, int]]:
    x1 = max(0, min(img_w, int(round(x))))
    y1 = max(0, min(img_h, int(round(y))))
    x2 = max(0, min(img_w, int(round(x + w))))
    y2 = max(0, min(img_h, int(round(y + h))))
    if x2 - x1 < 2 or y2 - y1 < 2:
        return None
    return x1, y1, x2, y2


def _apply_pixelate(region: np.ndarray, block_divisor: int = 7) -> np.ndarray:
    h, w = region.shape[:2]
    # Use very coarse blocks so text/QR cannot be recovered
    small_w = max(2, min(14, w // max(8, block_divisor * 2)))
    small_h = max(2, min(14, h // max(8, block_divisor * 2)))
    if w >= h:
        small_w = max(3, min(10, w // 14))
        small_h = max(2, min(8, h // 14))
    else:
        small_w = max(2, min(8, w // 14))
        small_h = max(3, min(10, h // 14))
    temp = cv2.resize(region, (small_w, small_h), interpolation=cv2.INTER_AREA)
    return cv2.resize(temp, (w, h), interpolation=cv2.INTER_NEAREST)


def _apply_blur(region: np.ndarray) -> np.ndarray:
    h, w = region.shape[:2]
    kx = max(21, (min(w, 160) // 2) | 1)
    ky = max(21, (min(h, 160) // 2) | 1)
    blurred = cv2.GaussianBlur(region, (kx, ky), 0)
    blurred = cv2.GaussianBlur(blurred, (kx, ky), 0)
    return blurred


def apply_redactions(
    pil_image: Image.Image,
    regions: List[Dict[str, Any]],
    style: str = "blackout",
    show_labels: bool = True,
    partial_pan: bool = False,
    force_qr_blackout: bool = True,
    padding_px: int = 4,
    blackout_color: Optional[Tuple[int, int, int]] = None,
) -> Image.Image:
    """Apply enabled masking regions to a copy of pil_image and return a clean RGB image."""
    rgb = pil_image.convert("RGB")
    arr = np.array(rgb)
    img_h, img_w = arr.shape[:2]

    applied_boxes: List[Tuple[int, int, int, int, str, str]] = []

    for r in regions:
        if not r.get("enabled", True):
            continue
        category = str(r.get("category", "custom"))
        extra_x = 5 if category in ("pan", "aadhaar", "number", "dob", "phone") else 1
        # Extra vertical pad protects tall ascenders and regional matras (Hindi, Tamil, Telugu, etc.)
        extra_y = 3 if category in ("name", "father_name", "pan", "aadhaar", "number", "dob", "phone", "email") else 1
        box_raw = _clamp_box(
            float(r.get("x", 0)) - padding_px - extra_x,
            float(r.get("y", 0)) - padding_px - extra_y,
            float(r.get("w", 0)) + (padding_px + extra_x) * 2,
            float(r.get("h", 0)) + (padding_px + extra_y) * 2,
            img_w,
            img_h,
        )
        if not box_raw:
            continue
        x1, y1, x2, y2 = box_raw

        # Optional partial PAN mask: cover first ~58% (first 6 characters of 10-char PAN)
        if partial_pan and category == "pan" and not r.get("manual", False):
            x2 = x1 + max(10, int((x2 - x1) * 0.58))

        region_style = str(r.get("style_override") or style).lower()
        if force_qr_blackout and category == "qr":
            region_style = "blackout"
        if region_style not in ("blackout", "blur", "pixelate"):
            region_style = "blackout"

        roi = arr[y1:y2, x1:x2]
        if region_style == "pixelate":
            arr[y1:y2, x1:x2] = _apply_pixelate(roi)
        elif region_style == "blur":
            arr[y1:y2, x1:x2] = _apply_blur(roi)
        else:
            fill = blackout_color if blackout_color is not None else CATEGORY_COLORS.get(category, (12, 16, 24))
            arr[y1:y2, x1:x2] = fill

        label = str(r.get("tag") or CATEGORY_TAGS.get(category, "REDACTED"))
        if partial_pan and category == "pan" and not r.get("manual", False):
            label = "XXXXXX"
        applied_boxes.append((x1, y1, x2, y2, category, region_style + "|" + label))

    out = Image.fromarray(arr, mode="RGB")

    if show_labels and applied_boxes:
        draw = ImageDraw.Draw(out)
        # Pass 1: crisp borders on blackout boxes so overlapping regions look tidy
        for x1, y1, x2, y2, category, meta in applied_boxes:
            region_style, _ = meta.split("|", 1)
            if region_style == "blackout" and (x2 - x1) >= 24 and (y2 - y1) >= 12:
                accent = (
                    (239, 68, 68)
                    if category == "qr"
                    else (56, 189, 248)
                    if category == "photo"
                    else (251, 191, 36)
                    if category in ("aadhaar", "number")
                    else (148, 163, 184)
                )
                draw.rectangle([x1, y1, x2 - 1, y2 - 1], outline=accent, width=2)

        # Pass 2: labels centered cleanly on top (never clipped by a neighbor mask)
        for x1, y1, x2, y2, category, meta in applied_boxes:
            region_style, tag = meta.split("|", 1)
            bw, bh = x2 - x1, y2 - y1
            if bw < 42 or bh < 18:
                continue

            text_color = (241, 245, 249) if region_style == "blackout" else (255, 255, 255)
            font_size = max(10, min(22, int(bh * 0.36), int((bw * 0.84) / max(1, len(tag)) * 1.42)))
            font = _load_tag_font(font_size)
            bbox = draw.textbbox((0, 0), tag, font=font)
            tw = bbox[2] - bbox[0]
            th = bbox[3] - bbox[1]

            if tw + 12 <= bw and th + 8 <= bh:
                tx = x1 + (bw - tw) // 2
                ty = y1 + (bh - th) // 2 - bbox[1]
                if region_style != "blackout":
                    pad_x, pad_y = 8, 4
                    draw.rounded_rectangle(
                        [tx - pad_x, ty + bbox[1] - pad_y, tx + tw + pad_x, ty + bbox[1] + th + pad_y],
                        radius=6,
                        fill=(15, 23, 42),
                    )
                draw.text((tx, ty), tag, fill=text_color, font=font)

    return out


def encode_clean_image(pil_image: Image.Image, fmt: str = "PNG", quality: int = 92) -> Tuple[bytes, str]:
    """Re-encode image purely from RGB pixels so zero EXIF/GPS/XMP metadata survives."""
    clean = Image.fromarray(np.array(pil_image.convert("RGB")), mode="RGB")
    buf = io.BytesIO()
    fmt_u = fmt.upper()
    if fmt_u in ("JPG", "JPEG"):
        clean.save(buf, format="JPEG", quality=quality, optimize=True)
        return buf.getvalue(), "image/jpeg"
    if fmt_u == "WEBP":
        clean.save(buf, format="WEBP", quality=quality, method=4)
        return buf.getvalue(), "image/webp"
    clean.save(buf, format="PNG", optimize=True)
    return buf.getvalue(), "image/png"


def extract_metadata_summary(raw_bytes: bytes) -> Dict[str, Any]:
    """Inspect whether an uploaded image contains EXIF or embedded metadata."""
    info: Dict[str, Any] = {"has_exif": False, "exif_tags": 0, "info_keys": [], "format": None, "mode": None}
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            info["format"] = img.format
            info["mode"] = img.mode
            exif = img.getexif()
            if exif and len(exif) > 0:
                info["has_exif"] = True
                info["exif_tags"] = len(exif)
            keys = [k for k in img.info.keys() if k.lower() not in ("jfif", "jfif_version", "jfif_unit", "jfif_density", "dpi")]
            info["info_keys"] = sorted(str(k) for k in keys)[:12]
    except Exception:
        pass
    return info
