"""Generate realistic synthetic sample documents for safe local testing."""

from __future__ import annotations

import json
import math
from typing import Literal

import qrcode
from PIL import Image, ImageDraw, ImageFont


def _load_font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    candidates = (
        [
            "C:/Windows/Fonts/arialbd.ttf",
            "C:/Windows/Fonts/segoeuib.ttf",
            "C:/Windows/Fonts/calibrib.ttf",
            "C:/Windows/Fonts/DejaVuSans-Bold.ttf",
        ]
        if bold
        else [
            "C:/Windows/Fonts/arial.ttf",
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/calibri.ttf",
            "C:/Windows/Fonts/DejaVuSans.ttf",
        ]
    )
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _draw_gradient_bg(img: Image.Image, top_color: tuple, bottom_color: tuple) -> None:
    draw = ImageDraw.Draw(img)
    w, h = img.size
    for y in range(h):
        t = y / max(1, h - 1)
        r = int(top_color[0] + (bottom_color[0] - top_color[0]) * t)
        g = int(top_color[1] + (bottom_color[1] - top_color[1]) * t)
        b = int(top_color[2] + (bottom_color[2] - top_color[2]) * t)
        draw.line([(0, y), (w, y)], fill=(r, g, b))


def _draw_portrait(canvas: Image.Image, box: tuple[int, int, int, int]) -> None:
    """Draw a clean passport-style synthetic portrait avatar inside box (x1, y1, x2, y2)."""
    x1, y1, x2, y2 = box
    w, h = x2 - x1, y2 - y1
    portrait = Image.new("RGB", (w, h), (226, 236, 248))
    pd = ImageDraw.Draw(portrait)

    # Subtle studio backdrop gradient
    for y in range(h):
        t = y / max(1, h - 1)
        c = (int(215 + 22 * t), int(230 + 16 * t), int(248 - 5 * t))
        pd.line([(0, y), (w, y)], fill=c)

    cx = w // 2
    # Shoulders / suit jacket
    pd.ellipse([int(cx - w * 0.44), int(h * 0.66), int(cx + w * 0.44), int(h * 1.25)], fill=(36, 62, 102))
    # Shirt collar
    pd.polygon(
        [
            (int(cx - w * 0.14), int(h * 0.69)),
            (int(cx + w * 0.14), int(h * 0.69)),
            (cx, int(h * 0.90)),
        ],
        fill=(248, 250, 252),
    )
    # Tie
    pd.polygon(
        [
            (int(cx - w * 0.04), int(h * 0.72)),
            (int(cx + w * 0.04), int(h * 0.72)),
            (int(cx + w * 0.06), int(h * 0.95)),
            (cx, int(h * 1.0)),
            (int(cx - w * 0.06), int(h * 0.95)),
        ],
        fill=(158, 42, 43),
    )
    # Neck
    pd.rectangle([int(cx - w * 0.095), int(h * 0.56), int(cx + w * 0.095), int(h * 0.74)], fill=(214, 166, 134))
    # Ears
    pd.ellipse([int(cx - w * 0.235), int(h * 0.34), int(cx - w * 0.165), int(h * 0.46)], fill=(214, 166, 134))
    pd.ellipse([int(cx + w * 0.165), int(h * 0.34), int(cx + w * 0.235), int(h * 0.46)], fill=(214, 166, 134))
    # Hair back
    pd.ellipse([int(cx - w * 0.23), int(h * 0.13), int(cx + w * 0.23), int(h * 0.46)], fill=(34, 28, 24))
    # Face
    pd.ellipse([int(cx - w * 0.205), int(h * 0.20), int(cx + w * 0.205), int(h * 0.62)], fill=(229, 184, 150))
    # Hair top wave
    pd.chord([int(cx - w * 0.22), int(h * 0.14), int(cx + w * 0.22), int(h * 0.37)], start=180, end=360, fill=(34, 28, 24))
    # Eyebrows
    pd.line([(int(cx - w * 0.13), int(h * 0.345)), (int(cx - w * 0.04), int(h * 0.335))], fill=(40, 32, 26), width=3)
    pd.line([(int(cx + w * 0.04), int(h * 0.335)), (int(cx + w * 0.13), int(h * 0.345))], fill=(40, 32, 26), width=3)
    # Eyes
    pd.ellipse([int(cx - w * 0.115), int(h * 0.365), int(cx - w * 0.055), int(h * 0.405)], fill=(250, 250, 252))
    pd.ellipse([int(cx + w * 0.055), int(h * 0.365), int(cx + w * 0.115), int(h * 0.405)], fill=(250, 250, 252))
    pd.ellipse([int(cx - w * 0.095), int(h * 0.372), int(cx - w * 0.072), int(h * 0.398)], fill=(34, 26, 20))
    pd.ellipse([int(cx + w * 0.072), int(h * 0.372), int(cx + w * 0.095), int(h * 0.398)], fill=(34, 26, 20))
    # Nose
    pd.line([(cx, int(h * 0.385)), (int(cx - w * 0.02), int(h * 0.47)), (int(cx + w * 0.02), int(h * 0.475))], fill=(182, 134, 102), width=2)
    # Subtle smile
    pd.arc([int(cx - w * 0.085), int(h * 0.47), int(cx + w * 0.085), int(h * 0.54)], start=15, end=165, fill=(138, 72, 62), width=3)
    # Border
    pd.rectangle([0, 0, w - 1, h - 1], outline=(55, 85, 130), width=3)

    canvas.paste(portrait, (x1, y1))


def _draw_signature(draw: ImageDraw.ImageDraw, x: int, y: int, width: int, height: int) -> None:
    pts = []
    steps = 40
    for i in range(steps):
        t = i / (steps - 1)
        px = x + t * width
        py = y + height * 0.55 - math.sin(t * math.pi * 5.2) * (height * 0.28) * (1 - 0.35 * t)
        if 0.28 < t < 0.36:
            py -= height * 0.18
        pts.append((px, py))
    draw.line(pts, fill=(24, 42, 92), width=4, joint="curve")
    draw.line([(x + 6, y + height * 0.78), (x + width * 0.88, y + height * 0.72)], fill=(24, 42, 92), width=3)


def _make_qr(payload: str, size: int) -> Image.Image:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    return img.resize((size, size), Image.Resampling.NEAREST)


def _draw_emblem_placeholder(draw: ImageDraw.ImageDraw, cx: int, cy: int, r: int) -> None:
    draw.ellipse([cx - r, cy - r, cx + r, cy + r], outline=(24, 52, 98), width=3, fill=(224, 240, 255))
    draw.ellipse([cx - r + 8, cy - r + 8, cx + r - 8, cy + r - 8], outline=(24, 52, 98), width=2)
    draw.text((cx - 18, cy - 8), "GOI", fill=(24, 52, 98), font=_load_font(18, bold=True))


def generate_sample_image(kind: Literal["classic", "epan", "aadhaar", "document"] = "classic") -> Image.Image:
    if kind == "epan":
        return _generate_epan_sample()
    if kind == "aadhaar":
        return _generate_aadhaar_sample()
    if kind == "document":
        return _generate_document_sample()
    return _generate_classic_pan_sample()


def _generate_aadhaar_sample() -> Image.Image:
    """Synthetic Aadhaar-style front card (Title Case unlabeled Name, DOB, Gender, Photo, QR, 12-digit number)."""
    w, h = 1100, 690
    img = Image.new("RGB", (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    # Subtle saffron & green header/footer stripes
    draw.rectangle([12, 12, w - 12, 118], fill=(255, 248, 240))
    draw.rectangle([12, 12, w - 12, 34], fill=(244, 134, 52))
    draw.rectangle([12, h - 34, w - 12, h - 12], fill=(28, 138, 72))
    draw.rounded_rectangle([12, 12, w - 12, h - 12], radius=22, outline=(180, 190, 205), width=3)

    f_hdr = _load_font(34, bold=True)
    f_sub = _load_font(20, bold=False)
    f_name = _load_font(34, bold=True)
    f_val = _load_font(26, bold=False)
    f_num = _load_font(48, bold=True)
    f_badge = _load_font(16, bold=True)

    _draw_emblem_placeholder(draw, 84, 74, 32)
    draw.text((140, 50), "Government of India", fill=(15, 23, 42), font=f_hdr)
    draw.text((w - 310, 60), "Unique Identification", fill=(100, 116, 139), font=f_sub)

    # Photo left
    _draw_portrait(img, (54, 170, 274, 444))

    # Unlabeled Title Case Name right above DOB & Gender (matches real Aadhaar!)
    draw.text((316, 192), "Priya Patel", fill=(15, 23, 42), font=f_name)
    draw.text((316, 256), "DOB: 12/04/1995", fill=(30, 41, 59), font=f_val)
    draw.text((316, 306), "FEMALE", fill=(30, 41, 59), font=f_val)

    # QR Code right
    qr_img = _make_qr("SAMPLE_AADHAAR|482190347712|Priya Patel|12/04/1995|FEMALE", 252)
    img.paste(qr_img, (w - 306, 170))
    draw.rectangle([w - 308, 168, w - 52, 424], outline=(148, 163, 184), width=2)

    # Prominent 12-digit Aadhaar number across bottom
    draw.line([(48, 492), (w - 48, 492)], fill=(220, 38, 38), width=3)
    draw.text((w // 2 - 195, 518), "4821 9034 7712", fill=(15, 23, 42), font=f_num)
    draw.text((w // 2 - 140, 594), "Mera Aadhaar, Meri Pehchan", fill=(153, 27, 27), font=_load_font(22, bold=True))

    draw.rounded_rectangle([w - 298, 594, w - 48, 636], radius=8, fill=(254, 240, 215), outline=(196, 128, 36), width=2)
    draw.text((w - 280, 605), "SYNTHETIC AADHAAR", fill=(146, 84, 12), font=f_badge)
    return img


def _generate_classic_pan_sample() -> Image.Image:
    w, h = 1100, 690
    img = Image.new("RGB", (w, h), (195, 224, 247))
    _draw_gradient_bg(img, (158, 206, 242), (218, 236, 250))
    draw = ImageDraw.Draw(img)

    # Outer rounded card border
    draw.rounded_rectangle([12, 12, w - 12, h - 12], radius=24, outline=(30, 68, 120), width=4)
    # Subtle top stripe
    draw.rounded_rectangle([24, 24, w - 24, 126], radius=14, fill=(134, 190, 235))

    # Decorative geometric watermark circles
    for r in (160, 210, 260):
        draw.ellipse([w // 2 - r, h // 2 - r + 40, w // 2 + r, h // 2 + r + 40], outline=(182, 214, 240), width=2)

    f_hdr = _load_font(34, bold=True)
    f_sub = _load_font(22, bold=True)
    f_lbl = _load_font(20, bold=False)
    f_val = _load_font(30, bold=True)
    f_pan = _load_font(44, bold=True)
    f_badge = _load_font(16, bold=True)

    # Header
    draw.text((54, 48), "INCOME TAX DEPARTMENT", fill=(16, 40, 88), font=f_hdr)
    _draw_emblem_placeholder(draw, w // 2 + 20, 74, 38)
    draw.text((w - 318, 48), "GOVT. OF INDIA", fill=(16, 40, 88), font=f_hdr)

    # Photo (left)
    _draw_portrait(img, (54, 178, 264, 434))

    # Center PAN Header & Number
    draw.text((310, 152), "Permanent Account Number Card", fill=(18, 52, 112), font=f_sub)
    draw.text((310, 192), "ABCDE1234F", fill=(12, 20, 38), font=f_pan)

    # QR Code (right)
    qr_payload = json.dumps(
        {
            "type": "SAMPLE_PAN",
            "pan": "ABCDE1234F",
            "name": "RAHUL SHARMA",
            "father": "RAJESH SHARMA",
            "dob": "15/08/1992",
        },
        separators=(",", ":"),
    )
    qr_img = _make_qr(qr_payload, 250)
    img.paste(qr_img, (w - 308, 172))
    draw.rectangle([w - 310, 170, w - 56, 424], outline=(40, 72, 118), width=2)

    # Details
    draw.text((310, 290), "Name", fill=(32, 62, 110), font=f_lbl)
    draw.text((310, 318), "RAHUL SHARMA", fill=(12, 20, 38), font=f_val)

    draw.text((310, 392), "Father's Name", fill=(32, 62, 110), font=f_lbl)
    draw.text((310, 420), "RAJESH SHARMA", fill=(12, 20, 38), font=f_val)

    draw.text((310, 504), "Date of Birth", fill=(32, 62, 110), font=f_lbl)
    draw.text((310, 534), "15/08/1992", fill=(12, 20, 38), font=f_val)

    # Signature bottom-left / right
    _draw_signature(draw, 54, 515, 210, 78)
    draw.text((92, 602), "Signature", fill=(32, 62, 110), font=f_lbl)

    # Discreet synthetic marker
    draw.rounded_rectangle([w - 308, 594, w - 56, 636], radius=8, fill=(254, 240, 215), outline=(196, 128, 36), width=2)
    draw.text((w - 290, 605), "SYNTHETIC DEMO CARD", fill=(146, 84, 12), font=f_badge)

    return img


def _generate_epan_sample() -> Image.Image:
    w, h = 1100, 690
    img = Image.new("RGB", (w, h), (225, 242, 248))
    _draw_gradient_bg(img, (212, 237, 248), (242, 248, 252))
    draw = ImageDraw.Draw(img)

    draw.rounded_rectangle([12, 12, w - 12, h - 12], radius=22, outline=(24, 78, 124), width=4)
    draw.rectangle([16, 16, w - 16, 122], fill=(22, 68, 122))

    f_hdr = _load_font(32, bold=True)
    f_sub = _load_font(20, bold=True)
    f_lbl = _load_font(19, bold=False)
    f_val = _load_font(29, bold=True)
    f_pan = _load_font(42, bold=True)
    f_badge = _load_font(16, bold=True)

    draw.text((48, 46), "INCOME TAX DEPARTMENT", fill=(255, 255, 255), font=f_hdr)
    draw.text((w - 310, 46), "GOVT. OF INDIA", fill=(255, 255, 255), font=f_hdr)

    draw.text((48, 146), "Permanent Account Number Card", fill=(18, 62, 118), font=f_sub)
    draw.text((48, 180), "PQRSK5678M", fill=(12, 18, 34), font=f_pan)

    _draw_portrait(img, (48, 260, 238, 492))

    draw.text((284, 266), "Name", fill=(40, 74, 116), font=f_lbl)
    draw.text((284, 294), "ANANYA VERMA", fill=(15, 23, 42), font=f_val)

    draw.text((284, 366), "Father's Name", fill=(40, 74, 116), font=f_lbl)
    draw.text((284, 394), "SURESH VERMA", fill=(15, 23, 42), font=f_val)

    draw.text((284, 468), "Date of Birth", fill=(40, 74, 116), font=f_lbl)
    draw.text((284, 496), "24/11/1996", fill=(15, 23, 42), font=f_val)

    # Larger QR on right
    qr_payload = json.dumps(
        {
            "type": "SAMPLE_EPAN",
            "pan": "PQRSK5678M",
            "name": "ANANYA VERMA",
            "father": "SURESH VERMA",
            "dob": "24/11/1996",
        },
        separators=(",", ":"),
    )
    qr_img = _make_qr(qr_payload, 310)
    img.paste(qr_img, (w - 362, 198))
    draw.rectangle([w - 364, 196, w - 50, 510], outline=(24, 78, 124), width=2)

    _draw_signature(draw, 48, 536, 200, 72)
    draw.text((90, 614), "Signature", fill=(40, 74, 116), font=f_lbl)

    draw.rounded_rectangle([w - 362, 590, w - 52, 634], radius=8, fill=(254, 240, 215), outline=(196, 128, 36), width=2)
    draw.text((w - 332, 601), "SYNTHETIC DEMO e-PAN", fill=(146, 84, 12), font=f_badge)

    return img


def _generate_document_sample() -> Image.Image:
    """General KYC form sample with PAN, Aadhaar, Email, Phone, Portrait, and QR code."""
    w, h = 1100, 780
    img = Image.new("RGB", (w, h), (250, 251, 253))
    draw = ImageDraw.Draw(img)

    draw.rectangle([28, 28, w - 28, h - 28], outline=(203, 213, 225), width=2)
    draw.rectangle([28, 28, w - 28, 116], fill=(15, 23, 42))

    f_title = _load_font(30, bold=True)
    f_lbl = _load_font(20, bold=True)
    f_val = _load_font(24, bold=False)

    draw.text((64, 54), "KYC VERIFICATION FORM (DEMO)", fill=(255, 255, 255), font=f_title)

    rows = [
        ("Full Name:", "VIKRAM NAIR"),
        ("Father's Name:", "ARUN NAIR"),
        ("Date of Birth:", "09/03/1990"),
        ("PAN Number:", "LMNOP4321Z"),
        ("Aadhaar Number:", "4821 9034 7712"),
        ("Phone Number:", "+91 98765 43210"),
        ("Email Address:", "vikram.nair@example.com"),
    ]
    y = 176
    for lbl, val in rows:
        draw.text((64, y), lbl, fill=(71, 85, 105), font=f_lbl)
        draw.text((290, y - 2), val, fill=(15, 23, 42), font=f_val)
        draw.line([(64, y + 48), (690, y + 48)], fill=(226, 232, 240), width=2)
        y += 76

    _draw_portrait(img, (754, 168, 984, 446))
    qr_img = _make_qr("KYC|LMNOP4321Z|VIKRAM NAIR|482190347712|9876543210", 230)
    img.paste(qr_img, (754, 480))
    draw.rectangle([752, 478, 986, 712], outline=(100, 116, 139), width=2)

    return img
