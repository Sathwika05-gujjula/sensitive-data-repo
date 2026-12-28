"""Multilingual script, regional numeral, and bilingual card companion utilities.

Covers Indian & international scripts commonly found on Aadhaar, PAN, and KYC cards:
Hindi/Marathi (Devanagari), Bengali/Assamese, Punjabi (Gurmukhi), Gujarati,
Odia, Tamil, Telugu, Kannada, Malayalam, Urdu/Arabic, and Fullwidth digits.
"""

from __future__ import annotations

import os
import re
import shutil
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

import cv2
import numpy as np

# Explicit translation table covering all Indian & Arabic-Indic numeral scripts -> ASCII 0-9
_SCRIPT_DIGIT_BASES = [
    (0x0660, 10),  # Arabic-Indic
    (0x06F0, 10),  # Extended Arabic-Indic (Persian / Urdu)
    (0x0966, 10),  # Devanagari (Hindi, Marathi, Sanskrit, Nepali)
    (0x09E6, 10),  # Bengali / Assamese
    (0x0A66, 10),  # Gurmukhi (Punjabi)
    (0x0AE6, 10),  # Gujarati
    (0x0B66, 10),  # Odia
    (0x0BE6, 10),  # Tamil
    (0x0C66, 10),  # Telugu
    (0x0CE6, 10),  # Kannada
    (0x0D66, 10),  # Malayalam
    (0xFF10, 10),  # Fullwidth
]

_DIGIT_TRANS: Dict[int, str] = {}
for _base, _count in _SCRIPT_DIGIT_BASES:
    for _i in range(_count):
        _DIGIT_TRANS[_base + _i] = str(_i)


def normalize_unicode_digits(text: str) -> str:
    """Convert any regional/Unicode numerals (e.g. '४८२१', '৪৮২১', '৪') to ASCII digits."""
    if not text:
        return ""
    out: List[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in _DIGIT_TRANS:
            out.append(_DIGIT_TRANS[cp])
        elif cp > 127 and unicodedata.category(ch) == "Nd":
            try:
                out.append(str(unicodedata.digit(ch)))
            except ValueError:
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def has_non_latin_letters(text: str) -> bool:
    for ch in text:
        if ord(ch) > 127 and ch.isalpha():
            return True
    return False


# ---- Multilingual Label Dictionaries ----
MULTILANG_NAME_LABELS = (
    # Hindi / Marathi (Devanagari)
    "नाम",
    "पूरा नाम",
    "धारक का नाम",
    # Bengali
    "নাম",
    "পুরো নাম",
    # Tamil
    "பெயர்",
    # Telugu
    "పేరు",
    # Kannada
    "ಹೆಸರು",
    # Malayalam
    "പേര്",
    # Gujarati
    "નામ",
    # Punjabi
    "ਨਾਮ",
    # Odia
    "ନାମ",
    # Urdu
    "نام",
)

MULTILANG_FATHER_LABELS = (
    "पिता का नाम",
    "पिता",
    "पति का नाम",
    "वल्द",
    "पता",  # Note: checked separately where needed; keep guardian tokens distinct
    "পিতার নাম",
    "পিতা",
    "স্বামীর নাম",
    "தந்தை பெயர்",
    "தந்தை",
    "తండ్రి పేరు",
    "తండ్రి",
    "ತಂದೆಯ ಹೆಸರು",
    "ತಂದೆ",
    "പിതാവിന്റെ പേര്",
    "പിതാവ്",
    "પિતાનું નામ",
    "પિતા",
    "ਪਿਤਾ ਦਾ ਨਾਮ",
    "ਪਿਤਾ",
    "ପିତାଙ୍କ ନਾਮ",
    "والد کا نام",
    "والد",
)
# Exclude generic address word from father labels
MULTILANG_FATHER_LABELS = tuple(k for k in MULTILANG_FATHER_LABELS if k != "पता")

MULTILANG_DOB_LABELS = (
    "जन्म तिथि",
    "जन्म वर्ष",
    "जन्म",
    "জন্ম তারিখ",
    "জন্ম সাল",
    "பிறந்த தேதி",
    "பிறந்த ஆண்டு",
    "పుట్టిన తేదీ",
    "ಜನ್ಮ ದಿನಾಂಕ",
    "ജനനത്തീയതി",
    "જન્મ તારીખ",
    "ਜਨਮ ਮਿਤੀ",
    "ଜନ୍ମ ତାରିଖ",
    "تاریخ پیدائش",
)

MULTILANG_GENDER_WORDS = (
    "पुरुष",
    "महिला",
    "स्त्री",
    "अन्य",
    "পুরুষ",
    "মহিলা",
    "ஆண்",
    "பெண்",
    "పురుషుడు",
    "మహిళ",
    "ಪುರುಷ",
    "ಮಹಿಳೆ",
    "പുരുഷൻ",
    "സ്ത്രീ",
    "પુરુષ",
    "સ્ત્રી",
    "ਮਰਦ",
    "ਔਰਤ",
    "ପୁରୁଷ",
    "ମହିଳା",
    "مرد",
    "عورت",
)

MULTILANG_AADHAAR_CONTEXT = (
    "आधार",
    "मेरा आधार",
    "मेरी पहचान",
    "भारतीय विशिष्ट पहचान प्राधिकरण",
    "भारत सरकार",
    "আধার",
    "ভারত সরকার",
    "ஆதார்",
    "இந்திய அரசு",
    "ఆధార్",
    "భారత ప్రభుత్వం",
    "ಆಧಾರ್",
    "ಭಾರತ ಸರ್ಕಾರ",
    "ആധാർ",
    "ഭാരത സർക്കാർ",
    "આધાર",
    "ભારત સરકાર",
    "ਆਧਾਰ",
    "ਭਾਰਤ ਸਰਕਾਰ",
    "ଆଧାର",
    "آدھار",
    "حکومت ہند",
)

MULTILANG_PAN_CONTEXT = (
    "आयकर विभाग",
    "स्थायी लेखा संख्या",
    "আয়কর বিভাগ",
    "வருமான வரித்துறை",
    "ఆదాయపు పన్ను శాఖ",
    "ಆದಾಯ ತೆರಿಗೆ ಇಲಾಖೆ",
    "ആദായനികുതി വകുപ്പ്",
    "આવકવેરા વિભાગ",
    "ਆਮਦਨ ਕਰ ਵਿਭਾਗ",
    "ଆୟକର ବିଭାଗ",
    "انکم ٹیکس",
)

MULTILANG_NON_NAME_WORDS = {
    "भारत",
    "सरकार",
    "आधार",
    "मेरा",
    "मेरी",
    "पहचान",
    "आयकर",
    "विभाग",
    "स्थायी",
    "लेखा",
    "संख्या",
    "कार्ड",
    "नाम",
    "पिता",
    "पति",
    "जन्म",
    "तिथि",
    "वर्ष",
    "पता",
    "पुरुष",
    "महिला",
    "हस्ताक्षर",
    "विशिष्ट",
    "प्राधिकरण",
    "भारतीय",
}


def build_label_regex(terms: Tuple[str, ...]) -> re.Pattern[str]:
    escaped = sorted((re.escape(t) for t in terms), key=len, reverse=True)
    return re.compile(r"(?:" + "|".join(escaped) + r")\s*[:\-–—]?", re.I)


ML_NAME_LABEL_RE = build_label_regex(MULTILANG_NAME_LABELS)
ML_FATHER_LABEL_RE = build_label_regex(MULTILANG_FATHER_LABELS)
ML_DOB_LABEL_RE = build_label_regex(MULTILANG_DOB_LABELS)
ML_GENDER_RE = re.compile(r"(?:" + "|".join(re.escape(t) for t in MULTILANG_GENDER_WORDS) + r")", re.I)


def find_tesseract_exe() -> Optional[str]:
    """Locate local/portable Tesseract executable if present (optional multilingual boost)."""
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = [
        os.path.join(base, "models", "tesseract", "tesseract.exe"),
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    return shutil.which("tesseract")


def detect_bilingual_regional_name_above(
    bgr: np.ndarray,
    english_name_boxes: List[Dict[str, Any]],
    existing_regions: List[Dict[str, Any]],
    ocr_lines: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Visually locate regional-language Name line sitting right above a detected English Name.

    On bilingual Indian Aadhaar/PAN cards (Hindi/Tamil/Telugu/Kannada/Malayalam/Bengali/
    Gujarati/Punjabi/Odia/Urdu + English), English-only OCR skips the regional script line
    directly above the English name. This detector finds and masks that ink line cleanly.
    """
    if not english_name_boxes:
        return []

    img_h, img_w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    bin_inv = cv2.adaptiveThreshold(
        cv2.GaussianBlur(gray, (3, 3), 0),
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY_INV,
        29,
        12,
    )

    extra: List[Dict[str, Any]] = []
    # Collect OCR lines already recognized in Latin alphabet (like "Name", "Government of India")
    known_alpha_boxes = [
        l
        for l in ocr_lines
        if any(ch.isascii() and ch.isalpha() for ch in l.get("text", ""))
    ]

    for nb in english_name_boxes:
        nx, ny, nw, nh = int(nb["x"]), int(nb["y"]), int(nb["w"]), int(nb["h"])
        if nh < 10 or nw < 24:
            continue

        # Search band directly above the English name (typical bilingual line spacing is 0.15x - 2.3x line height)
        sx1 = max(0, nx - max(24, int(nh * 1.2)))
        sx2 = min(img_w, nx + max(nw + int(nh * 3.0), int(img_w * 0.35)))
        sy2 = max(0, ny - 3)
        sy1 = max(0, ny - max(28, int(nh * 2.55)))
        if sy2 - sy1 < 10 or sx2 - sx1 < 30:
            continue

        roi = bin_inv[sy1:sy2, sx1:sx2]
        if roi.size == 0:
            continue

        # Ignore pixels inside already-masked boxes (like photo/QR/headers)
        mask_allowed = np.ones(roi.shape, dtype=np.uint8)
        for ex in existing_regions:
            ex1 = max(0, int(ex["x"]) - sx1)
            ey1 = max(0, int(ex["y"]) - sy1)
            ex2 = min(roi.shape[1], int(ex["x"] + ex["w"]) - sx1)
            ey2 = min(roi.shape[0], int(ex["y"] + ex["h"]) - sy1)
            if ex2 > ex1 and ey2 > ey1:
                mask_allowed[ey1:ey2, ex1:ex2] = 0

        # Skip if English OCR already clearly read a label like "Name" / "Father's Name" / "Government" in that band
        band_box = {"x": sx1, "y": sy1, "w": sx2 - sx1, "h": sy2 - sy1}
        has_known_label = False
        for kb in known_alpha_boxes:
            ix1 = max(band_box["x"], kb["x"])
            iy1 = max(band_box["y"], kb["y"])
            ix2 = min(band_box["x"] + band_box["w"], kb["x"] + kb["w"])
            iy2 = min(band_box["y"] + band_box["h"], kb["y"] + kb["h"])
            inter = max(0, ix2 - ix1) * max(0, iy2 - iy1)
            kb_area = max(1, kb["w"] * kb["h"])
            if inter / float(kb_area) > 0.45:
                txt_l = kb.get("text", "").lower()
                if any(
                    lbl in txt_l
                    for lbl in (
                        "name",
                        "father",
                        "govt",
                        "government",
                        "income",
                        "permanent",
                        "india",
                        "unique",
                        "authority",
                        "aadhaar",
                        "pan",
                        "dob",
                        "birth",
                    )
                ):
                    has_known_label = True
                    break
        if has_known_label:
            continue

        roi_clean = roi * mask_allowed
        # Connect characters horizontally into text line blobs
        kw = max(8, int(nh * 0.9))
        kh = max(2, int(nh * 0.16))
        dilated = cv2.dilate(roi_clean, cv2.getStructuringElement(cv2.MORPH_RECT, (kw, kh)), iterations=1)
        contours, _ = cv2.findContours(dilated, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

        line_cands: List[Tuple[float, Dict[str, Any]]] = []
        for cnt in contours:
            cx, cy, cw, ch = cv2.boundingRect(cnt)
            # Must resemble a text line aligned roughly with the English name's left edge
            if ch < max(8, int(nh * 0.48)) or ch > max(int(nh * 2.1), sy2 - sy1):
                continue
            if cw < max(34, int(nw * 0.35)):
                continue
            abs_x = sx1 + cx
            abs_y = sy1 + cy
            if abs(abs_x - nx) > max(65, int(nw * 0.45)):
                continue
            # Ensure ink density is text-like (not a solid bar or faint border)
            ink_ratio = float(np.mean(roi_clean[cy : cy + ch, cx : cx + cw] > 0))
            if not (0.09 <= ink_ratio <= 0.58):
                continue
            # Check vertical spacing (prefer line closest above English name)
            gap = ny - (abs_y + ch)
            if gap < -2 or gap > max(22, int(nh * 1.4)):
                continue
            cand = {"x": abs_x, "y": abs_y, "w": cw, "h": ch}
            if any(
                (max(0, min(cand["x"] + cand["w"], ex["x"] + ex["w"]) - max(cand["x"], ex["x"]))
                 * max(0, min(cand["y"] + cand["h"], ex["y"] + ex["h"]) - max(cand["y"], ex["y"])))
                / float(max(1, cand["w"] * cand["h"])) > 0.25
                for ex in existing_regions
            ):
                continue
            # Reject if this blob is actually already an English OCR line (non-name)
            if any(
                (max(0, min(cand["x"] + cand["w"], kb["x"] + kb["w"]) - max(cand["x"], kb["x"]))
                 * max(0, min(cand["y"] + cand["h"], kb["y"] + kb["h"]) - max(cand["y"], kb["y"])))
                / float(max(1, cand["w"] * cand["h"])) > 0.45
                for kb in known_alpha_boxes
            ):
                continue
            line_cands.append((gap, cand))

        if not line_cands:
            continue
        line_cands.sort(key=lambda c: c[0])
        best = line_cands[0][1]
        extra.append(
            {
                "category": "name",
                "label": "Regional Name",
                "text": "[Regional script name]",
                "x": int(best["x"]),
                "y": int(best["y"]),
                "w": int(best["w"]),
                "h": int(best["h"]),
                "confidence": 0.82,
                "enabled": True,
                "manual": False,
                "tag": "NAME MASKED",
            }
        )
    return extra
