"""Local sensitive data detector: OCR (WinRT), PAN/PII regex, QR codes, faces/portraits, signatures."""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import logging
import os
import re
import subprocess
import sys
import uuid
from contextvars import ContextVar
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

import cv2
import numpy as np
from PIL import Image

from redactor.multilang import (
    ML_DOB_LABEL_RE,
    ML_FATHER_LABEL_RE,
    ML_GENDER_RE,
    ML_NAME_LABEL_RE,
    MULTILANG_AADHAAR_CONTEXT,
    MULTILANG_NON_NAME_WORDS,
    MULTILANG_PAN_CONTEXT,
    detect_bilingual_regional_name_above,
    find_tesseract_exe,
    has_non_latin_letters,
    normalize_unicode_digits,
)

# WinOCR is only discoverable and invoked on Windows. The import itself stays in
# the isolated worker to prevent WinRT native faults from crashing Flask workers.
HAS_WINOCR = sys.platform == "win32" and importlib.util.find_spec("winocr") is not None
HAS_RAPIDOCR = importlib.util.find_spec("rapidocr_onnxruntime") is not None
_WORKER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ocr_worker.py")
_YUNET_MODEL_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "models",
    "face_detection_yunet_2023mar.onnx",
)
HAS_YUNET = os.path.isfile(_YUNET_MODEL_PATH) and hasattr(cv2, "FaceDetectorYN")
HAS_TESSERACT = find_tesseract_exe() is not None
HAS_OCR = HAS_WINOCR or HAS_RAPIDOCR or HAS_TESSERACT
_LOGGER = logging.getLogger(__name__)
_OCR_ENGINE_USED: ContextVar[str] = ContextVar("shieldmask_ocr_engine", default="unavailable")


def get_installed_ocr_languages() -> List[str]:
    """Return available OCR languages without loading a platform engine in Flask."""
    if HAS_WINOCR:
        try:
            proc = subprocess.run(
                [sys.executable, _WORKER_PATH, "--list-langs"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            data = json.loads(proc.stdout.decode("utf-8", errors="ignore").strip() or "{}")
            langs = data.get("languages", [])
            return langs if isinstance(langs, list) else []
        except (OSError, subprocess.SubprocessError, ValueError):
            _LOGGER.warning("Could not query installed WinOCR languages.")
            return []
    if HAS_RAPIDOCR:
        return ["en"]
    if HAS_TESSERACT:
        executable = find_tesseract_exe()
        if not executable:
            return []
        try:
            proc = subprocess.run(
                [executable, "--list-langs"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=10,
                check=False,
            )
            return [
                line.strip()
                for line in proc.stdout.decode("utf-8", errors="replace").splitlines()[1:]
                if line.strip()
            ]
        except (OSError, subprocess.SubprocessError):
            _LOGGER.warning("Could not query installed Tesseract languages.")
    return []

# ---- Regex Patterns ----
PAN_STRICT_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
PAN_CANDIDATE_RE = re.compile(r"\b([A-Z0-9]{10})\b")
DOB_RE = re.compile(r"\b(\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{4})\b")
YOB_RE = re.compile(r"(?:year\s*of\s*birth|yob)\s*[:\-]?\s*(\d{4})\b", re.I)
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
PHONE_RE = re.compile(r"(?:(?:\+91|91|0)[\s\-]?)?([6-9]\d{4}[\s\-]?\d{5}|[6-9]\d{9})\b")
# Matches standard 12-digit Aadhaar (with spaces/dashes/dots), masked Aadhaar, and OCR-spaced digits
AADHAAR_RE = re.compile(r"\b([2-9]\d{3}[\s\-\.]+\d{4}[\s\-\.]+\d{4}|[2-9]\d{11}|[Xx\*]{4}[\s\-\.]+[Xx\*]{4}[\s\-\.]+\d{4})\b")
AADHAAR_CONTEXT_RE = re.compile(r"\b(\d{4}[\s\-\.]+\d{4}[\s\-\.]+\d{4}|\d{12})\b")
VID_RE = re.compile(r"\b(\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4})\b")

NON_NAME_WORDS = {
    "INCOME",
    "TAX",
    "DEPARTMENT",
    "GOVT",
    "GOVERNMENT",
    "INDIA",
    "INDIAN",
    "OF",
    "PERMANENT",
    "ACCOUNT",
    "NUMBER",
    "CARD",
    "NAME",
    "FATHER",
    "FATHERS",
    "FATHER'S",
    "FATHER’S",
    "MOTHER",
    "MOTHERS",
    "MOTHER'S",
    "HUSBAND",
    "HUSBAND'S",
    "WIFE",
    "WIFE'S",
    "DATE",
    "BIRTH",
    "DOB",
    "YEAR",
    "YOB",
    "SIGNATURE",
    "SIGN",
    "HOLDER",
    "FULL",
    "PAN",
    "AADHAAR",
    "AADHAR",
    "UID",
    "UIDAI",
    "UNIQUE",
    "IDENTIFICATION",
    "AUTHORITY",
    "VIRTUAL",
    "VID",
    "MALE",
    "FEMALE",
    "TRANSGENDER",
    "GENDER",
    "MERA",
    "MERI",
    "PEHCHAN",
    "BHARAT",
    "SARKAR",
    "ENROLMENT",
    "ENROLLMENT",
    "PHONE",
    "MOBILE",
    "EMAIL",
    "ADDRESS",
    "DISTRICT",
    "STATE",
    "PIN",
    "PINCODE",
    "HELP",
    "DEMO",
    "SYNTHETIC",
    "SPECIMEN",
    "SAMPLE",
    "VERIFICATION",
    "FORM",
    "KYC",
    "EPAN",
    "E-PAN",
    "GOI",
    "TO",
    "YOUR",
    "MY",
    "ISSUED",
    "DOWNLOAD",
    "PRINT",
    "INFORMATION",
    "PROOF",
    "IDENTITY",
    "CITIZENSHIP",
    "NOT",
}

DIGIT_FIX = {
    "O": "0",
    "o": "0",
    "Q": "0",
    "D": "0",
    "I": "1",
    "i": "1",
    "l": "1",
    "|": "1",
    "!": "1",
    "Z": "2",
    "z": "2",
    "S": "5",
    "s": "5",
    "B": "8",
    "G": "6",
    "g": "9",
    "q": "9",
}
ALPHA_FIX = {"0": "O", "1": "I", "2": "Z", "5": "S", "8": "B", "6": "G"}

# Matches any numeric group with 3+ digits (catches split Aadhaar chunks, VID, PIN, enrolment, phone, IDs)
NUMERIC_TOKEN_RE = re.compile(r"\d[\d\-\/\.\s_]{1,}\d|\d{3,}")
# Also catches masked chunks like XXXX 1234 or OCR-corrupted 4-char numeric groups separated by spaces
FOUR_CHUNK_CHARS_RE = re.compile(r"^[0-9OoQqDIil\|!ZzSsBGg]{4}$")
# Unconditional 12-digit / 4-4-4 Aadhaar (including any leading digit or common separators)
AADHAAR_FLEX_RE = re.compile(r"(?<!\d)(\d{4}[\s\-\._\/]+\d{4}[\s\-\._\/]+\d{4}|\d{12}|[Xx\*]{4}[\s\-\._\/]+[Xx\*]{4}[\s\-\._\/]+\d{4})(?!\d)")


def _make_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _box_iou(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    ax1, ay1, ax2, ay2 = a["x"], a["y"], a["x"] + a["w"], a["y"] + a["h"]
    bx1, by1, bx2, by2 = b["x"], b["y"], b["x"] + b["w"], b["y"] + b["h"]
    ix1, iy1 = max(ax1, bx1), max(ay1, by1)
    ix2, iy2 = min(ax2, bx2), min(ay2, by2)
    inter = max(0, ix2 - ix1) * max(0, iy2 - iy1)
    if inter == 0:
        return 0.0
    area_a = max(1, (ax2 - ax1) * (ay2 - ay1))
    area_b = max(1, (bx2 - bx1) * (by2 - by1))
    return inter / float(area_a + area_b - inter)


def _intersection_ratio(inner: Dict[str, Any], outer: Dict[str, Any]) -> float:
    ax1, ay1, ax2, ay2 = inner["x"], inner["y"], inner["x"] + inner["w"], inner["y"] + inner["h"]
    bx1, by1, bx2, by2 = outer["x"], outer["y"], outer["x"] + outer["w"], outer["y"] + outer["h"]
    ix1, iy1 = max(ax1, bx1), max(ay1, by1)
    ix2, iy2 = min(ax2, bx2), min(ay2, by2)
    inter = max(0, ix2 - ix1) * max(0, iy2 - iy1)
    return inter / float(max(1, (ax2 - ax1) * (ay2 - ay1)))


def _union_box(words: List[Dict[str, Any]]) -> Dict[str, int]:
    x1 = min(w["x"] for w in words)
    y1 = min(w["y"] for w in words)
    x2 = max(w["x"] + w["w"] for w in words)
    y2 = max(w["y"] + w["h"] for w in words)
    return {"x": int(x1), "y": int(y1), "w": int(x2 - x1), "h": int(y2 - y1)}


def _try_normalize_pan(token: str) -> Optional[str]:
    clean = re.sub(r"[^A-Z0-9]", "", token.upper())
    if len(clean) != 10:
        return None
    if PAN_STRICT_RE.fullmatch(clean):
        return clean

    chars = list(clean)
    fixes = 0
    for idx in (0, 1, 2, 3, 4, 9):
        if chars[idx].isdigit():
            if chars[idx] in ALPHA_FIX:
                chars[idx] = ALPHA_FIX[chars[idx]]
                fixes += 1
            else:
                return None
    for idx in (5, 6, 7, 8):
        if chars[idx].isalpha():
            if chars[idx] in DIGIT_FIX:
                chars[idx] = DIGIT_FIX[chars[idx]]
                fixes += 1
            else:
                return None

    candidate = "".join(chars)
    if fixes <= 2 and PAN_STRICT_RE.fullmatch(candidate):
        return candidate
    return None


def _run_winocr_sync(pil_img: Image.Image, lang: str = "auto") -> List[Dict[str, Any]]:
    """Run Windows offline OCR inside an isolated subprocess via stdin/stdout (zero disk writes)."""
    if not HAS_WINOCR:
        return []

    buf = io.BytesIO()
    pil_img.convert("RGB").save(buf, format="PNG")
    img_bytes = buf.getvalue()

    try:
        proc = subprocess.run(
            [sys.executable, _WORKER_PATH, lang or "auto"],
            input=img_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        # Note: parse stdout even if WinRT faults during interpreter teardown after flushing JSON
        out_text = proc.stdout.decode("utf-8", errors="ignore").strip()
        if not out_text:
            return []
        data = json.loads(out_text)
        lines = data.get("lines", [])
        if not isinstance(lines, list):
            return []
        # Normalize any regional/Unicode numerals so all downstream regexes work across scripts
        for line in lines:
            for w in line.get("words", []):
                w["raw_text"] = w["text"]
                w["text"] = normalize_unicode_digits(w["text"])
            line["raw_text"] = line.get("text", "")
            line["text"] = normalize_unicode_digits(line.get("text", ""))
        return lines
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        _LOGGER.warning("WinOCR worker failed; attempting an available OCR fallback.")
        return []


@lru_cache(maxsize=1)
def _get_rapidocr_engine() -> Any:
    from rapidocr_onnxruntime import RapidOCR

    return RapidOCR()


def _rapidocr_lines(pil_img: Image.Image, lang: str) -> List[Dict[str, Any]]:
    """Run RapidOCR and normalize line boxes to the detector's word-oriented schema."""
    if not HAS_RAPIDOCR:
        return []
    try:
        engine = _get_rapidocr_engine()
        image = cv2.cvtColor(np.array(pil_img.convert("RGB")), cv2.COLOR_RGB2BGR)
        output = engine(image)
        if isinstance(output, tuple):
            output = output[0]
        lines: List[Dict[str, Any]] = []
        for item in output or []:
            if not item or len(item) < 3:
                continue
            points, text, score = item[0], str(item[1]).strip(), float(item[2])
            if not text:
                continue
            coords = np.asarray(points, dtype=np.float32).reshape(-1, 2)
            x1, y1 = np.floor(coords.min(axis=0)).astype(int)
            x2, y2 = np.ceil(coords.max(axis=0)).astype(int)
            width, height = max(1, int(x2 - x1)), max(1, int(y2 - y1))
            tokens = text.split()
            char_lengths = [max(1, len(token)) for token in tokens]
            char_total = max(1, sum(char_lengths))
            words: List[Dict[str, Any]] = []
            offset = 0
            for token, char_count in zip(tokens, char_lengths):
                token_width = max(1, int(round(width * char_count / char_total)))
                words.append(
                    {
                        "text": token,
                        "x": int(x1 + offset),
                        "y": int(y1),
                        "w": token_width,
                        "h": height,
                        "confidence": score,
                        "lang": lang if lang and lang.lower() != "auto" else "en",
                    }
                )
                offset += token_width
            if words:
                lines.append(
                    {
                        "text": text,
                        "words": words,
                        "x": int(x1),
                        "y": int(y1),
                        "w": width,
                        "h": height,
                        "cy": y1 + height / 2.0,
                        "confidence": score,
                        "lang": lang if lang and lang.lower() != "auto" else "en",
                    }
                )
        return lines
    except Exception as exc:
        _LOGGER.warning("RapidOCR inference failed (%s); attempting an available OCR fallback.", type(exc).__name__)
        return []


def _normalize_ocr_lines(lines: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    for line in lines:
        line["raw_text"] = line.get("raw_text", line.get("text", ""))
        line["text"] = normalize_unicode_digits(str(line.get("text", "")))
        for word in line.get("words", []):
            word["raw_text"] = word.get("raw_text", word.get("text", ""))
            word["text"] = normalize_unicode_digits(str(word.get("text", "")))
    return lines


def _tesseract_lines(pil_img: Image.Image, lang: str) -> List[Dict[str, Any]]:
    """Run an optional system Tesseract binary using in-memory PNG and TSV output."""
    executable = find_tesseract_exe()
    if not executable:
        return []
    try:
        image_buffer = io.BytesIO()
        pil_img.convert("RGB").save(image_buffer, format="PNG")
        command = [executable, "stdin", "stdout"]
        tesseract_lang = {"en": "eng"}.get(lang.lower(), lang) if lang else ""
        if tesseract_lang and tesseract_lang.lower() != "auto" and re.fullmatch(r"[A-Za-z0-9_+-]+", tesseract_lang):
            command.extend(["-l", tesseract_lang])
        command.extend(["--psm", "6", "tsv"])
        proc = subprocess.run(
            command,
            input=image_buffer.getvalue(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            return []
        rows = csv.DictReader(io.StringIO(proc.stdout.decode("utf-8", errors="replace")), delimiter="\t")
        grouped: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}
        for row in rows:
            if row.get("level") != "5" or not row.get("text", "").strip():
                continue
            word = {
                "text": row["text"].strip(),
                "x": int(row["left"]),
                "y": int(row["top"]),
                "w": max(1, int(row["width"])),
                "h": max(1, int(row["height"])),
                "confidence": max(0.0, float(row["conf"]) / 100.0),
                "lang": lang if lang and lang.lower() != "auto" else "eng",
            }
            key = tuple(row.get(name, "") for name in ("page_num", "block_num", "par_num", "line_num"))
            grouped.setdefault(key, []).append(word)
        lines: List[Dict[str, Any]] = []
        for words in grouped.values():
            words.sort(key=lambda word: word["x"])
            box = _union_box(words)
            lines.append(
                {
                    "text": " ".join(word["text"] for word in words),
                    "words": words,
                    **box,
                    "cy": box["y"] + box["h"] / 2.0,
                    "confidence": sum(word["confidence"] for word in words) / len(words),
                    "lang": words[0]["lang"],
                }
            )
        return sorted(lines, key=lambda line: (line["y"], line["x"]))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        _LOGGER.warning("Tesseract OCR fallback failed.")
        return []


def _run_ocr_sync(pil_img: Image.Image, lang: str = "auto") -> List[Dict[str, Any]]:
    """Select the native platform engine, then fall back to another available backend."""
    if HAS_WINOCR:
        _OCR_ENGINE_USED.set("winocr")
        lines = _run_winocr_sync(pil_img, lang=lang)
        if lines:
            return _normalize_ocr_lines(lines)
    if HAS_RAPIDOCR:
        _OCR_ENGINE_USED.set("rapidocr-onnxruntime")
        lines = _rapidocr_lines(pil_img, lang=lang)
        if lines:
            return _normalize_ocr_lines(lines)
    if HAS_TESSERACT:
        _OCR_ENGINE_USED.set("tesseract")
        return _normalize_ocr_lines(_tesseract_lines(pil_img, lang=lang))
    return []


def _merge_words_into_rows(lines: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Stitch OCR word fragments lying on the same horizontal band into visual rows.

    WinRT OCR often splits large bold Aadhaar numbers like `1234  5678  9012` into
    two or three separate line objects; merging by vertical center fixes this.
    """
    all_words: List[Dict[str, Any]] = []
    for line in lines:
        for w in line.get("words", []):
            all_words.append({**w, "cy": w["y"] + w["h"] / 2.0})
    if not all_words:
        return []

    all_words.sort(key=lambda w: (w["cy"], w["x"]))
    rows: List[List[Dict[str, Any]]] = []
    for w in all_words:
        placed = False
        for row in rows:
            avg_cy = sum(item["cy"] for item in row) / len(row)
            avg_h = sum(item["h"] for item in row) / len(row)
            tol = max(10.0, max(avg_h, w["h"]) * 0.65)
            if abs(w["cy"] - avg_cy) <= tol:
                row.append(w)
                placed = True
                break
        if not placed:
            rows.append([w])

    merged: List[Dict[str, Any]] = []
    for row in rows:
        row.sort(key=lambda w: w["x"])
        box = _union_box(row)
        merged.append(
            {
                "text": " ".join(w["text"] for w in row),
                "words": row,
                **box,
                "cy": box["y"] + box["h"] / 2.0,
                "confidence": sum(float(w.get("confidence", 0.0)) for w in row) / len(row),
                "lang": row[0].get("lang", "unknown"),
            }
        )
    merged.sort(key=lambda r: (r["y"], r["x"]))
    return merged


def _merge_extra_ocr_words(base_lines: List[Dict[str, Any]], extra_lines: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Add non-overlapping words discovered in a second contrast-enhanced OCR pass."""
    if not extra_lines:
        return base_lines
    base_words = [w for line in base_lines for w in line.get("words", [])]
    added_lines: List[Dict[str, Any]] = []
    for line in extra_lines:
        new_words = []
        for w in line.get("words", []):
            if not any(_box_iou(w, bw) > 0.35 for bw in base_words):
                new_words.append(w)
                base_words.append(w)
        if new_words:
            box = _union_box(new_words)
            added_lines.append(
                {
                    "text": " ".join(w["text"] for w in new_words),
                    "words": new_words,
                    **box,
                    "cy": box["y"] + box["h"] / 2.0,
                    "confidence": sum(float(w.get("confidence", 0.0)) for w in new_words) / len(new_words),
                    "lang": new_words[0].get("lang", "unknown"),
                }
            )
    combined = list(base_lines) + added_lines
    combined.sort(key=lambda l: (l["y"], l["x"]))
    return combined


def _offset_ocr_lines(lines: List[Dict[str, Any]], dx: int = 0, dy: int = 0, scale: float = 1.0) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for line in lines:
        words: List[Dict[str, Any]] = []
        for word in line.get("words", []):
            words.append(
                {
                    **word,
                    "text": word["text"],
                    "x": int(round(word["x"] / scale)) + dx,
                    "y": int(round(word["y"] / scale)) + dy,
                    "w": max(1, int(round(word["w"] / scale))),
                    "h": max(1, int(round(word["h"] / scale))),
                }
            )
        if not words:
            continue
        box = _union_box(words)
        out.append(
            {
                **line,
                "text": " ".join(w["text"] for w in words),
                "words": words,
                **box,
                "cy": box["y"] + box["h"] / 2.0,
            }
        )
    return out


def _has_aadhaar_like_digits(lines: List[Dict[str, Any]]) -> bool:
    """Quick check whether OCR lines already contain a 12-digit / 4-4-4 Aadhaar candidate."""
    rows = _merge_words_into_rows(lines)
    for r in rows:
        txt = r.get("text", "")
        if AADHAAR_FLEX_RE.search(txt):
            return True
        if _detect_split_aadhaar_on_row(r):
            return True
    return False


def _run_otsu_ocr(rgb_img: Image.Image) -> List[Dict[str, Any]]:
    gray = cv2.cvtColor(np.array(rgb_img), cv2.COLOR_RGB2GRAY)
    # Mild blur suppresses paper grain/compression noise before binarization
    denoised = cv2.GaussianBlur(gray, (3, 3), 0)
    _, otsu = cv2.threshold(denoised, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    # Ensure dark text on light background (invert if background is dark)
    if float(np.mean(otsu)) < 110:
        otsu = 255 - otsu
    return _run_ocr_sync(Image.fromarray(otsu).convert("RGB"), lang="en")


def _run_adaptive_ocr(rgb_img: Image.Image, lang: str = "auto") -> List[Dict[str, Any]]:
    gray = cv2.cvtColor(np.array(rgb_img), cv2.COLOR_RGB2GRAY)
    denoised = cv2.GaussianBlur(gray, (3, 3), 0)
    adapt = cv2.adaptiveThreshold(
        denoised, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 35, 11
    )
    return _run_ocr_sync(Image.fromarray(adapt).convert("RGB"), lang=lang)


def _run_clahe_ocr(rgb_img: Image.Image, lang: str = "auto") -> List[Dict[str, Any]]:
    gray = cv2.cvtColor(np.array(rgb_img), cv2.COLOR_RGB2GRAY)
    clahe = cv2.createCLAHE(clipLimit=2.6, tileGridSize=(8, 8)).apply(gray)
    return _run_ocr_sync(Image.fromarray(clahe).convert("RGB"), lang=lang)


def extract_ocr_lines(pil_image: Image.Image, thorough: bool = True, lang: str = "auto") -> Tuple[List[Dict[str, Any]], str]:
    """Extract OCR lines with multi-pass & multilingual resilience for real Aadhaar/PAN photos."""
    _OCR_ENGINE_USED.set("unavailable")
    if not HAS_OCR:
        return [], "unavailable"

    rgb = pil_image.convert("RGB")
    w, h = rgb.size
    scale = 1.0
    if max(w, h) < 1200:
        scale = min(2.0, 1400.0 / max(1, max(w, h)))
    ocr_img = (
        rgb.resize((int(round(w * scale)), int(round(h * scale))), Image.Resampling.LANCZOS)
        if scale > 1.05
        else rgb
    )

    # Pass 1: Standard RGB (runs all installed OCR languages when lang='auto')
    raw_lines = _offset_ocr_lines(_run_ocr_sync(ocr_img, lang=lang), scale=scale)

    if thorough:
        need_more = len(raw_lines) < 5 or not _has_aadhaar_like_digits(raw_lines)

        # Pass 2: Contrast-enhanced grayscale (CLAHE) when no Aadhaar-like sequence found
        if need_more:
            alt_lines = _offset_ocr_lines(_run_clahe_ocr(ocr_img, lang=lang), scale=scale)
            raw_lines = _merge_extra_ocr_words(raw_lines, alt_lines)

        # Pass 3: Adaptive threshold (handles uneven lighting, phone flash glare & shadows!)
        if not _has_aadhaar_like_digits(raw_lines):
            adapt_lines = _offset_ocr_lines(_run_adaptive_ocr(ocr_img, lang=lang), scale=scale)
            raw_lines = _merge_extra_ocr_words(raw_lines, adapt_lines)

        # Pass 4: Overlapping horizontal strips (catches isolated Aadhaar numbers on cards & full-page PDFs!)
        if not _has_aadhaar_like_digits(raw_lines) and h >= 220:
            strips = [(0.35, 0.72), (0.58, 1.00)]
            for y0_frac, y1_frac in strips:
                cy0 = int(h * y0_frac)
                cy1 = int(h * y1_frac)
                strip_crop = rgb.crop((0, cy0, w, cy1))
                sw, sh = strip_crop.size
                s_scale = 1.65 if max(sw, sh) < 950 else 1.0
                s_img = (
                    strip_crop.resize((int(round(sw * s_scale)), int(round(sh * s_scale))), Image.Resampling.LANCZOS)
                    if s_scale > 1.05
                    else strip_crop
                )
                s_lines = _offset_ocr_lines(_run_ocr_sync(s_img, lang=lang), dx=0, dy=cy0, scale=s_scale)
                raw_lines = _merge_extra_ocr_words(raw_lines, s_lines)
                if not _has_aadhaar_like_digits(raw_lines):
                    s_otsu = _offset_ocr_lines(_run_otsu_ocr(s_img), dx=0, dy=cy0, scale=s_scale)
                    raw_lines = _merge_extra_ocr_words(raw_lines, s_otsu)
                if _has_aadhaar_like_digits(raw_lines):
                    break

        # Pass 5: Downscaled pass for huge close-up phone photos (WinRT skips oversized bold digits!)
        if not _has_aadhaar_like_digits(raw_lines) and max(w, h) > 1300:
            ds_scale = 0.52
            ds_img = rgb.resize((int(round(w * ds_scale)), int(round(h * ds_scale))), Image.Resampling.AREA)
            ds_lines = _offset_ocr_lines(_run_ocr_sync(ds_img, lang=lang), scale=ds_scale)
            raw_lines = _merge_extra_ocr_words(raw_lines, ds_lines)

        # Pass 6: Full-image Otsu pass if still missing Aadhaar-like digits (colored/laminated cards)
        if not _has_aadhaar_like_digits(raw_lines):
            otsu_lines = _offset_ocr_lines(_run_otsu_ocr(ocr_img), scale=scale)
            raw_lines = _merge_extra_ocr_words(raw_lines, otsu_lines)

    raw_lines.sort(key=lambda l: (l["y"], l["x"]))
    backend = _OCR_ENGINE_USED.get()
    engine_label = f"{backend}:{lang}" if lang and lang != "auto" else f"{backend}:auto"
    return raw_lines, engine_label


def _is_likely_person_name_words(words: List[Dict[str, Any]]) -> bool:
    if not words:
        return False
    tokens = []
    has_regional = False
    for w in words:
        raw_t = w["text"].strip()
        if any(ch.isdigit() for ch in raw_t) or "@" in raw_t:
            return False
        if has_non_latin_letters(raw_t):
            # Support Hindi/Tamil/Telugu/Kannada/Malayalam/Bengali/Gujarati/Punjabi/Odia/Urdu names
            if any(bw in raw_t for bw in MULTILANG_NON_NAME_WORDS):
                return False
            tokens.append(raw_t)
            has_regional = True
            continue
        clean = re.sub(r"[^A-Za-z']", "", raw_t).upper()
        if not clean:
            continue
        if clean in NON_NAME_WORDS:
            return False
        tokens.append(clean)
    if not (1 <= len(tokens) <= 5):
        return False
    total_alpha = sum(len(t) for t in tokens)
    if total_alpha < 3:
        return False
    if not has_regional:
        joined = "".join(t for t in tokens)
        if len(joined) == 10 and PAN_STRICT_RE.fullmatch(joined):
            return False
        if max(len(t) for t in tokens) < 3:
            return False
    return True


def _find_value_below_label(
    label_line: Dict[str, Any],
    all_lines: List[Dict[str, Any]],
    used_line_idxs: set[int],
    img_h: int,
) -> Optional[Tuple[int, List[Dict[str, Any]]]]:
    label_bottom = label_line["y"] + label_line["h"]
    label_h = max(14, label_line["h"])
    candidates: List[Tuple[float, int, Dict[str, Any]]] = []

    for idx, line in enumerate(all_lines):
        if idx in used_line_idxs:
            continue
        dy = line["y"] - label_bottom
        if dy < -4 or dy > max(label_h * 3.8, img_h * 0.14):
            continue
        # Horizontal alignment check: starts near label's left edge or overlaps horizontally
        dx = abs(line["x"] - label_line["x"])
        horiz_overlap = min(line["x"] + line["w"], label_line["x"] + label_line["w"]) - max(line["x"], label_line["x"])
        if dx > max(180, label_line["w"] * 1.4) and horiz_overlap <= 0:
            continue
        if _is_likely_person_name_words(line["words"]):
            score = dy + dx * 0.35
            candidates.append((score, idx, line))

    if not candidates:
        return None
    candidates.sort(key=lambda c: c[0])
    _, best_idx, best_line = candidates[0]
    return best_idx, best_line["words"]


def _detect_qr_regions(bgr: np.ndarray) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Detect QR codes using OpenCV QRCodeDetector + multi-threshold + geometric finder fallback."""
    img_h, img_w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    detector = cv2.QRCodeDetector()

    found_boxes: List[Dict[str, Any]] = []
    decoded_payloads: List[str] = []

    variants = [gray]
    # Otsu binary
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    variants.append(otsu)
    # Adaptive threshold
    adapt = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 9)
    variants.append(adapt)
    # Slightly upscaled grayscale for small QRs
    if max(img_w, img_h) < 1200:
        up = cv2.resize(gray, None, fx=1.5, fy=1.5, interpolation=cv2.INTER_CUBIC)
        variants.append(up)
    else:
        up = None

    def _looks_like_qr_texture(x1_i: int, y1_i: int, w_i: int, h_i: int) -> bool:
        """Verify an undecoded QR candidate actually has dense 2D QR module texture (not sparse text lines)."""
        ar = w_i / float(max(1, h_i))
        if not (0.72 <= ar <= 1.38):
            return False
        roi = gray[y1_i : y1_i + h_i, x1_i : x1_i + w_i]
        if roi.size == 0 or roi.shape[0] < 20 or roi.shape[1] < 20:
            return False
        _, bin_roi = cv2.threshold(roi, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        # Real QR codes have ~30%-70% black modules and dense transitions in BOTH directions
        dark_ratio = float(np.mean(bin_roi == 0))
        if not (0.24 <= dark_ratio <= 0.76):
            return False
        hx = float(np.mean(bin_roi[:, 1:] != bin_roi[:, :-1]))
        vy = float(np.mean(bin_roi[1:, :] != bin_roi[:-1, :]))
        if hx < 0.08 or vy < 0.08:
            return False
        # Every horizontal third must contain dark modules (rules out two spaced lines of text!)
        h3 = max(1, bin_roi.shape[0] // 3)
        for band in (bin_roi[:h3, :], bin_roi[h3 : 2 * h3, :], bin_roi[2 * h3 :, :]):
            if float(np.mean(band == 0)) < 0.16:
                return False
        return True

    def _add_qr_quad(pts: np.ndarray, scale: float = 1.0, decoded_text: str = "", confidence: float = 0.99, method: str = "qr_decoder"):
        pts = np.array(pts, dtype=np.float32).reshape(-1, 2) / scale
        x1 = float(np.min(pts[:, 0]))
        y1 = float(np.min(pts[:, 1]))
        x2 = float(np.max(pts[:, 0]))
        y2 = float(np.max(pts[:, 1]))
        bw, bh = x2 - x1, y2 - y1
        if bw < 28 or bh < 28 or bw > img_w * 0.9 or bh > img_h * 0.9:
            return
        if not decoded_text:
            rx1, ry1 = int(max(0, round(x1))), int(max(0, round(y1)))
            rw = int(min(img_w - rx1, round(bw)))
            rh = int(min(img_h - ry1, round(bh)))
            if not _looks_like_qr_texture(rx1, ry1, rw, rh):
                return
        # Add slight quiet-zone padding (~4%)
        pad = max(4.0, min(bw, bh) * 0.04)
        cand = {
            "x": int(max(0, round(x1 - pad))),
            "y": int(max(0, round(y1 - pad))),
            "w": int(min(img_w - max(0, round(x1 - pad)), round(bw + pad * 2))),
            "h": int(min(img_h - max(0, round(y1 - pad)), round(bh + pad * 2))),
            "confidence": confidence,
            "method": method,
            "decoded": bool(decoded_text),
        }
        if decoded_text and decoded_text not in decoded_payloads:
            decoded_payloads.append(decoded_text)
        for existing in found_boxes:
            if _box_iou(existing, cand) > 0.35:
                if cand["confidence"] > existing["confidence"]:
                    existing.update(cand)
                return
        found_boxes.append(cand)

    for idx, img_var in enumerate(variants):
        scale = 1.5 if (up is not None and idx == len(variants) - 1) else 1.0
        try:
            ok, decoded_info, points, _ = detector.detectAndDecodeMulti(img_var)
            if ok and points is not None:
                for p_i, pts in enumerate(points):
                    txt = decoded_info[p_i] if decoded_info and p_i < len(decoded_info) else ""
                    _add_qr_quad(pts, scale=scale, decoded_text=txt, confidence=0.99 if txt else 0.90)
        except Exception:
            pass
        try:
            data, pts, _ = detector.detectAndDecode(img_var)
            if pts is not None:
                _add_qr_quad(pts, scale=scale, decoded_text=data or "", confidence=0.99 if data else 0.88)
        except Exception:
            pass

    # Fallback: geometric square finder-pattern cluster detector for blurred/low-res QRs
    if not found_boxes:
        _, bin_img = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
        contours, hierarchy = cv2.findContours(bin_img, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE)
        finders: List[Tuple[int, int, int, int]] = []
        if hierarchy is not None:
            hier = hierarchy[0]
            for i, cnt in enumerate(contours):
                area = cv2.contourArea(cnt)
                if area < 120:
                    continue
                child = hier[i][2]
                if child < 0:
                    continue
                grandchild = hier[child][2]
                if grandchild < 0:
                    continue
                x, y, cw, ch = cv2.boundingRect(cnt)
                ar = cw / float(max(1, ch))
                if not (0.75 <= ar <= 1.35 and 16 <= cw <= img_w * 0.25):
                    continue
                # Verify real square concentric finder geometry (rules out digits like 0/8/9 & text!)
                peri = cv2.arcLength(cnt, True)
                approx = cv2.approxPolyDP(cnt, 0.05 * peri, True)
                if len(approx) != 4:
                    continue
                child_area = cv2.contourArea(contours[child])
                grand_area = cv2.contourArea(contours[grandchild])
                if area <= 0 or child_area <= 0 or grand_area <= 0:
                    continue
                # Standard QR finder pattern (7x7 outer, 5x5 inner, 3x3 center)
                if not (0.35 <= (child_area / area) <= 0.72):
                    continue
                if not (0.10 <= (grand_area / area) <= 0.40):
                    continue
                if area / float(cw * ch) < 0.78:
                    continue
                finders.append((x, y, cw, ch))

        if len(finders) >= 3:
            # Group finders within a reasonable square span
            xs = [f[0] for f in finders] + [f[0] + f[2] for f in finders]
            ys = [f[1] for f in finders] + [f[1] + f[3] for f in finders]
            x1, y1, x2, y2 = min(xs), min(ys), max(xs), max(ys)
            bw, bh = x2 - x1, y2 - y1
            if bw > 40 and bh > 40 and 0.65 <= (bw / float(max(1, bh))) <= 1.5:
                pts = np.array([[x1, y1], [x2, y1], [x2, y2], [x1, y2]], dtype=np.float32)
                _add_qr_quad(pts, confidence=0.80, method="qr_finder_cluster")

    regions: List[Dict[str, Any]] = []
    for idx, box in enumerate(found_boxes):
        regions.append(
            {
                "id": _make_id("qr"),
                "category": "qr",
                "label": f"QR Code #{idx + 1}",
                "text": "[QR payload hidden]" if box.get("decoded") else "[QR pattern detected]",
                "x": box["x"],
                "y": box["y"],
                "w": box["w"],
                "h": box["h"],
                "confidence": box["confidence"],
                "enabled": True,
                "manual": False,
                "tag": "QR HIDDEN",
            }
        )
    return regions, decoded_payloads


def _load_face_cascade() -> Optional[cv2.CascadeClassifier]:
    paths = []
    if hasattr(cv2, "data") and hasattr(cv2.data, "haarcascades"):
        paths.append(os.path.join(cv2.data.haarcascades, "haarcascade_frontalface_default.xml"))
    for p in paths:
        if os.path.exists(p):
            cas = cv2.CascadeClassifier(p)
            if not cas.empty():
                return cas
    return None


def _expand_face_to_portrait(
    fx: int, fy: int, fw: int, fh: int, img_w: int, img_h: int, edges: np.ndarray
) -> Dict[str, int]:
    """Expand a detected face bounding box to cover head, hair, and passport-photo frame."""
    x1 = max(0, int(fx - fw * 0.42))
    x2 = min(img_w, int(fx + fw * 1.42))
    y1 = max(0, int(fy - fh * 0.52))
    y2 = min(img_h, int(fy + fh * 1.65))
    return {"x": x1, "y": y1, "w": max(1, x2 - x1), "h": max(1, y2 - y1)}


def _detect_portrait_rectangles(
    bgr: np.ndarray,
    qr_regions: List[Dict[str, Any]],
    ocr_lines: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Fallback detector for bordered portrait photo frames on ID cards (including avatars)."""
    img_h, img_w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    edges = cv2.Canny(gray, 50, 150)
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (3, 3))
    closed = cv2.dilate(edges, kernel, iterations=1)

    contours, _ = cv2.findContours(closed, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
    card_area = float(img_w * img_h)
    candidates: List[Tuple[float, Dict[str, Any]]] = []

    for cnt in contours:
        x, y, cw, ch = cv2.boundingRect(cnt)
        area = float(cw * ch)
        # Typical ID photo is 2% to 22% of card/page area and roughly portrait/square aspect
        if not (0.018 * card_area <= area <= 0.24 * card_area):
            continue
        ar = cw / float(max(1, ch))
        if not (0.58 <= ar <= 1.08):
            continue
        if cw < 65 or ch < 80:
            continue

        # Must resemble a quadrilateral contour closely
        peri = cv2.arcLength(cnt, True)
        approx = cv2.approxPolyDP(cnt, 0.04 * peri, True)
        if len(approx) < 4 or len(approx) > 6:
            continue
        if cv2.contourArea(cnt) / area < 0.78:
            continue

        box = {"x": x, "y": y, "w": cw, "h": ch}

        # Exclude QR code regions
        if any(_box_iou(box, q) > 0.25 or _intersection_ratio(box, q) > 0.45 for q in qr_regions):
            continue

        # Exclude regions heavily covered by OCR text (text boxes, not photos)
        text_overlap_area = 0.0
        for line in ocr_lines:
            lx1, ly1, lx2, ly2 = line["x"], line["y"], line["x"] + line["w"], line["y"] + line["h"]
            ix1, iy1 = max(x, lx1), max(y, ly1)
            ix2, iy2 = min(x + cw, lx2), min(y + ch, ly2)
            text_overlap_area += max(0, ix2 - ix1) * max(0, iy2 - iy1)
        if text_overlap_area / area > 0.12:
            continue

        # Inspect interior color variance / non-binary texture (photos are richer than flat boxes, less binary than QR)
        roi_gray = gray[y + 4 : y + ch - 4, x + 4 : x + cw - 4]
        roi_hsv = hsv[y + 4 : y + ch - 4, x + 4 : x + cw - 4]
        if roi_gray.size == 0:
            continue
        std_luma = float(np.std(roi_gray))
        mean_sat = float(np.mean(roi_hsv[:, :, 1]))
        # High-frequency checkerboard fraction (reject undetected QR codes from being labeled as photo)
        dx = np.abs(np.diff(roi_gray.astype(np.float32), axis=1))
        sharp_transitions = float(np.mean(dx > 90))
        if sharp_transitions > 0.12:
            continue
        if std_luma < 18.0:
            continue

        # Portrait heuristic: usually has a darker lower third (shoulders/clothes) or skin-like hue pixels
        h_pixels = roi_hsv[:, :, 0]
        s_pixels = roi_hsv[:, :, 1]
        v_pixels = roi_hsv[:, :, 2]
        skin_mask = (h_pixels <= 28) & (s_pixels >= 35) & (s_pixels <= 200) & (v_pixels >= 80)
        skin_ratio = float(np.mean(skin_mask))
        # Mid-tone smooth pixels (not just black & white)
        mid_ratio = float(np.mean((roi_gray > 40) & (roi_gray < 215)))

        if skin_ratio < 0.04 and mean_sat < 22.0 and mid_ratio < 0.35:
            continue

        score = (skin_ratio * 3.0) + min(1.0, std_luma / 60.0) + (0.6 if 0.68 <= ar <= 0.92 else 0.2)
        if skin_ratio >= 0.06:
            candidates.append((score, box))
        elif std_luma >= 32.0 and mid_ratio >= 0.35 and 0.65 <= ar <= 0.95:
            candidates.append((score * 0.7, box))

    candidates.sort(key=lambda c: c[0], reverse=True)
    selected: List[Dict[str, Any]] = []
    for score, box in candidates:
        if any(_box_iou(box, s) > 0.35 for s in selected):
            continue
        selected.append(box)
        if len(selected) >= 3:
            break

    return selected


def _detect_faces_yunet(bgr: np.ndarray, qr_regions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Detect real human faces accurately using OpenCV YuNet neural detector (works offline!)."""
    if not HAS_YUNET:
        return []

    img_h, img_w = bgr.shape[:2]
    results: List[Dict[str, Any]] = []

    # Run at native scale + upscaled pass for tiny ID-card photos
    scales = [1.0]
    if max(img_w, img_h) < 1100:
        scales.append(1.6)

    for scale in scales:
        inp = (
            cv2.resize(bgr, (int(round(img_w * scale)), int(round(img_h * scale))), interpolation=cv2.INTER_CUBIC)
            if scale > 1.05
            else bgr
        )
        ih, iw = inp.shape[:2]
        try:
            detector = cv2.FaceDetectorYN.create(
                _YUNET_MODEL_PATH,
                "",
                (iw, ih),
                score_threshold=0.58,
                nms_threshold=0.3,
                top_k=20,
            )
            _, faces = detector.detect(inp)
        except Exception:
            continue
        if faces is None or len(faces) == 0:
            continue

        for face in faces:
            fx, fy, fw, fh = face[0] / scale, face[1] / scale, face[2] / scale, face[3] / scale
            score = float(face[14]) if len(face) > 14 else 0.85
            if fw < max(20, img_w * 0.025) or fh < max(24, img_h * 0.03):
                continue
            # Expand face to cover full head, hair, ears, neck & passport photo shoulders
            x1 = max(0, int(round(fx - fw * 0.36)))
            x2 = min(img_w, int(round(fx + fw * 1.36)))
            y1 = max(0, int(round(fy - fh * 0.42)))
            y2 = min(img_h, int(round(fy + fh * 1.55)))
            box = {"x": x1, "y": y1, "w": max(1, x2 - x1), "h": max(1, y2 - y1)}
            if any(_box_iou(box, q) > 0.3 for q in qr_regions):
                continue
            # Deduplicate across scales
            dup = False
            for ex in results:
                if _box_iou(box, ex) > 0.4:
                    if score > ex["confidence"]:
                        ex.update({**box, "confidence": score})
                    dup = True
                    break
            if not dup:
                results.append({**box, "confidence": min(0.99, max(0.82, score)), "label": "Photo / Face (AI)"})

    return results


def _detect_borderless_portrait_blobs(
    bgr: np.ndarray,
    qr_regions: List[Dict[str, Any]],
    ocr_lines: List[Dict[str, Any]],
    existing_photos: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Fallback for borderless photos on white/light Aadhaar & KYC cards where no rectangle border exists."""
    if existing_photos:
        return []
    img_h, img_w = bgr.shape[:2]
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    ycrcb = cv2.cvtColor(bgr, cv2.COLOR_BGR2YCrCb)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)

    # Combine HSV + YCrCb skin tone mask (works well across South Asian & diverse skin tones)
    cr = ycrcb[:, :, 1]
    cb = ycrcb[:, :, 2]
    skin_ycrcb = (cr >= 133) & (cr <= 178) & (cb >= 77) & (cb <= 128)
    skin_hsv = (hsv[:, :, 0] <= 26) & (hsv[:, :, 1] >= 40) & (hsv[:, :, 1] <= 210) & (hsv[:, :, 2] >= 60)
    skin = (skin_ycrcb & skin_hsv).astype(np.uint8) * 255
    skin = cv2.morphologyEx(skin, cv2.MORPH_OPEN, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5)))
    skin = cv2.morphologyEx(skin, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (11, 11)))

    contours, _ = cv2.findContours(skin, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    card_area = float(img_w * img_h)
    best_boxes: List[Tuple[float, Dict[str, Any]]] = []

    for cnt in contours:
        area = cv2.contourArea(cnt)
        if not (0.004 * card_area <= area <= 0.08 * card_area):
            continue
        x, y, cw, ch = cv2.boundingRect(cnt)
        ar = cw / float(max(1, ch))
        if not (0.55 <= ar <= 1.35):
            continue
        # Expand skin/face cluster to full portrait (hair + shoulders)
        px1 = max(0, int(x - cw * 0.55))
        px2 = min(img_w, int(x + cw * 1.55))
        py1 = max(0, int(y - ch * 0.65))
        py2 = min(img_h, int(y + ch * 1.85))
        cand = {"x": px1, "y": py1, "w": max(1, px2 - px1), "h": max(1, py2 - py1)}
        cand_area = float(cand["w"] * cand["h"])
        if cand_area > 0.25 * card_area:
            continue
        if any(_box_iou(cand, q) > 0.25 or _intersection_ratio(cand, q) > 0.35 for q in qr_regions):
            continue
        # Exclude text-heavy regions
        text_overlap = 0.0
        for line in ocr_lines:
            ix1 = max(cand["x"], line["x"])
            iy1 = max(cand["y"], line["y"])
            ix2 = min(cand["x"] + cand["w"], line["x"] + line["w"])
            iy2 = min(cand["y"] + cand["h"], line["y"] + line["h"])
            text_overlap += max(0, ix2 - ix1) * max(0, iy2 - iy1)
        if text_overlap / cand_area > 0.14:
            continue
        roi_g = gray[cand["y"] : cand["y"] + cand["h"], cand["x"] : cand["x"] + cand["w"]]
        if roi_g.size == 0 or float(np.std(roi_g)) < 22.0:
            continue
        best_boxes.append((area, {**cand, "confidence": 0.76, "label": "Portrait Photo"}))

    best_boxes.sort(key=lambda c: c[0], reverse=True)
    return [b for _, b in best_boxes[:2]]


def _detect_photo_regions(
    bgr: np.ndarray,
    qr_regions: List[Dict[str, Any]],
    ocr_lines: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    img_h, img_w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    edges = cv2.Canny(gray, 50, 150)

    photo_boxes: List[Dict[str, Any]] = []

    # 1) Neural YuNet face detection (primary — works on real photos with or without borders!)
    photo_boxes.extend(_detect_faces_yunet(bgr, qr_regions))

    # 2) Haar cascade fallback (if available on system)
    if not photo_boxes:
        cascade = _load_face_cascade()
        if cascade is not None:
            min_sz = max(32, int(min(img_w, img_h) * 0.06))
            faces = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(min_sz, min_sz))
            for (fx, fy, fw, fh) in faces:
                expanded = _expand_face_to_portrait(int(fx), int(fy), int(fw), int(fh), img_w, img_h, edges)
                if any(_box_iou(expanded, q) > 0.3 for q in qr_regions):
                    continue
                photo_boxes.append({**expanded, "confidence": 0.90, "label": "Photo / Face"})

    # 3) Bordered portrait frame detector (catches stylized/drawn avatars & snaps YuNet face box to exact frame!)
    rect_candidates = _detect_portrait_rectangles(bgr, qr_regions, ocr_lines)
    for box in rect_candidates:
        snapped = False
        for existing in photo_boxes:
            if _intersection_ratio(existing, box) > 0.35 or _box_iou(existing, box) > 0.25:
                existing["x"] = box["x"]
                existing["y"] = box["y"]
                existing["w"] = box["w"]
                existing["h"] = box["h"]
                existing["confidence"] = max(existing["confidence"], 0.97)
                snapped = True
                break
        if not snapped:
            photo_boxes.append({**box, "confidence": 0.85, "label": "Portrait Photo"})

    # 4) Borderless skin/portrait fallback (catches low-res/blurry photos with no frame border!)
    photo_boxes.extend(_detect_borderless_portrait_blobs(bgr, qr_regions, ocr_lines, photo_boxes))

    # Clean deduplication
    photo_boxes.sort(key=lambda p: p["confidence"], reverse=True)
    dedup_photos: List[Dict[str, Any]] = []
    for pb in photo_boxes:
        if any(_box_iou(pb, ex) > 0.35 for ex in dedup_photos):
            continue
        dedup_photos.append(pb)

    regions: List[Dict[str, Any]] = []
    for idx, pb in enumerate(dedup_photos):
        regions.append(
            {
                "id": _make_id("photo"),
                "category": "photo",
                "label": pb["label"] if idx == 0 else f"{pb['label']} #{idx + 1}",
                "text": "[Face / portrait image]",
                "x": int(pb["x"]),
                "y": int(pb["y"]),
                "w": int(pb["w"]),
                "h": int(pb["h"]),
                "confidence": round(float(pb["confidence"]), 2),
                "enabled": True,
                "manual": False,
                "tag": "PHOTO HIDDEN",
            }
        )
    return regions


def _detect_signature_region(
    bgr: np.ndarray,
    ocr_lines: List[Dict[str, Any]],
    existing_regions: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Locate handwritten signature directly above a 'Signature' label."""
    img_h, img_w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)

    for line in ocr_lines:
        txt = line["text"].strip().lower()
        if "signature" in txt or txt == "sign":
            # Search generously above the label so wide signatures aren't clipped
            pad_x = max(105, int(line["w"] * 1.15))
            sx1 = max(0, int(line["x"] - pad_x))
            sx2 = min(img_w, int(line["x"] + line["w"] + pad_x))
            sy2 = max(10, int(line["y"] - 4))
            sy1 = max(0, int(sy2 - max(75, img_h * 0.14)))
            if sx2 - sx1 < 40 or sy2 - sy1 < 25:
                continue

            roi = gray[sy1:sy2, sx1:sx2]
            roi_h, roi_w = roi.shape[:2]
            # Detect ink strokes (darker pixels relative to local background)
            bg_val = float(np.percentile(roi, 80))
            ink = ((bg_val - roi) > 45).astype(np.uint8) * 255
            # Remove thin vertical/horizontal card border lines spanning >= 75% of the ROI
            num_labels, labels, stats, _ = cv2.connectedComponentsWithStats(ink, connectivity=8)
            cleaned = np.zeros_like(ink)
            for lbl_id in range(1, num_labels):
                cw = stats[lbl_id, cv2.CC_STAT_WIDTH]
                ch = stats[lbl_id, cv2.CC_STAT_HEIGHT]
                area = stats[lbl_id, cv2.CC_STAT_AREA]
                if area < 6:
                    continue
                if ch >= roi_h * 0.78 and cw <= max(14, roi_w * 0.08):
                    continue  # vertical card border
                if cw >= roi_w * 0.92 and ch <= max(10, roi_h * 0.10):
                    continue  # horizontal card border
                if stats[lbl_id, cv2.CC_STAT_LEFT] <= 1 and ch >= roi_h * 0.6:
                    continue  # left edge border
                cleaned[labels == lbl_id] = 255

            ink_mask = cleaned > 0
            ink_ratio = float(np.mean(ink_mask))
            if ink_ratio < 0.008 or ink_ratio > 0.45:
                continue

            ys, xs = np.where(ink_mask)
            rx1 = sx1 + int(np.min(xs)) - 8
            ry1 = sy1 + int(np.min(ys)) - 8
            rx2 = sx1 + int(np.max(xs)) + 8
            ry2 = sy1 + int(np.max(ys)) + 8
            box = {
                "x": max(0, rx1),
                "y": max(0, ry1),
                "w": min(img_w, rx2) - max(0, rx1),
                "h": min(img_h, ry2) - max(0, ry1),
            }
            if box["w"] < 30 or box["h"] < 14:
                continue
            if any(_box_iou(box, r) > 0.25 for r in existing_regions):
                continue

            return {
                "id": _make_id("sign"),
                "category": "signature",
                "label": "Signature",
                "text": "[Handwritten signature]",
                **box,
                "confidence": 0.78,
                "enabled": True,
                "manual": False,
                "tag": "SIGN HIDDEN",
            }
    return None


def _match_regex_in_line(
    line: Dict[str, Any],
    pattern: re.Pattern[str],
    category: str,
    label: str,
    tag: str,
    confidence: float,
    transform=None,
) -> List[Dict[str, Any]]:
    """Map regex matches over line['text'] back onto tight word-level bounding boxes."""
    words = line["words"]
    spans: List[Tuple[int, int, Dict[str, Any]]] = []
    pos = 0
    for w in words:
        start = pos
        end = pos + len(w["text"])
        spans.append((start, end, w))
        pos = end + 1

    results: List[Dict[str, Any]] = []
    full_text = line["text"]
    for m in pattern.finditer(full_text):
        m_start, m_end = m.start(0), m.end(0)
        matched_words = [w for s, e, w in spans if not (e <= m_start or s >= m_end)]
        if not matched_words:
            continue
        raw_val = m.group(0).strip()
        if transform is not None:
            val = transform(raw_val)
            if not val:
                continue
        else:
            val = raw_val
        box = _union_box(matched_words)
        results.append(
            {
                "id": _make_id(category),
                "category": category,
                "label": label,
                "text": val,
                **box,
                "confidence": confidence,
                "enabled": True,
                "manual": False,
                "tag": tag,
            }
        )
    return results


def _words_after_colon_or_label(line: Dict[str, Any], label_regex: re.Pattern[str]) -> Optional[List[Dict[str, Any]]]:
    m = label_regex.search(line["text"])
    if not m:
        return None
    cut = m.end()
    pos = 0
    after: List[Dict[str, Any]] = []
    for w in line["words"]:
        end = pos + len(w["text"])
        if pos >= cut - 1 and w["text"].strip(":-–—") != "":
            after.append(w)
        pos = end + 1
    return after if after else None


def _normalize_digit_chunk(token: str) -> Optional[str]:
    stripped = re.sub(r"[\s\-\._\/]", "", token)
    if not stripped:
        return None
    out = []
    for ch in stripped:
        if ch.isdigit():
            out.append(ch)
        elif ch in DIGIT_FIX:
            out.append(DIGIT_FIX[ch])
        else:
            return None
    return "".join(out)


def _detect_split_aadhaar_on_row(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Find 3 consecutive 4-char digit/OCR-noise groups even across wide spacing."""
    hits: List[Dict[str, Any]] = []
    words = row["words"]
    if len(words) < 3:
        return hits
    i = 0
    while i <= len(words) - 3:
        grp = words[i : i + 3]
        chunks = [_normalize_digit_chunk(w["text"]) for w in grp]
        if all(c is not None and len(c) == 4 for c in chunks) and sum(
            len(re.sub(r"\D", "", w["text"])) for w in grp
        ) >= 6:
            # Ensure they are reasonably spaced on the same card (not across entire page margins)
            gap1 = grp[1]["x"] - (grp[0]["x"] + grp[0]["w"])
            gap2 = grp[2]["x"] - (grp[1]["x"] + grp[1]["w"])
            max_gap = max(grp[0]["h"], grp[1]["h"], grp[2]["h"]) * 3.8
            if gap1 <= max_gap and gap2 <= max_gap:
                box = _union_box(grp)
                hits.append(
                    {
                        "id": _make_id("aadhaar"),
                        "category": "aadhaar",
                        "label": "Aadhaar Number",
                        "text": " ".join(c for c in chunks if c),
                        **box,
                        "confidence": 0.94,
                        "enabled": True,
                        "manual": False,
                        "tag": "AADHAAR MASKED",
                    }
                )
                i += 3
                continue
        i += 1
    return hits


def _detect_numeric_regions_in_row(
    row: Dict[str, Any],
    existing_regions: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Aggressively mask ALL numeric ID tokens (2+ digits, digit neighbors, XXXX chunks, OCR-noisy numbers)."""
    words = row["words"]
    is_num = []
    for w in words:
        txt = w["text"].strip()
        if not txt:
            is_num.append(False)
            continue
        digits = re.sub(r"\D", "", txt)
        norm = _normalize_digit_chunk(txt) if digits else None
        flag = (
            len(digits) >= 2
            or (norm is not None and len(norm) >= 3)
            or bool(re.fullmatch(r"[Xx\*]{3,}", txt))
        )
        is_num.append(flag)

    # Also mask a single digit sitting directly next to another numeric token (e.g. "4" "821" or "4" "8" "2" "1")
    for idx, w in enumerate(words):
        if is_num[idx]:
            continue
        txt = w["text"].strip()
        digits = re.sub(r"\D", "", txt)
        if len(digits) == 1 and len(txt) <= 2:
            left_num = idx > 0 and is_num[idx - 1]
            right_num = idx + 1 < len(words) and is_num[idx + 1]
            if left_num or right_num:
                is_num[idx] = True

    selected_words: List[Dict[str, Any]] = []
    for idx, flag in enumerate(is_num):
        if not flag:
            continue
        w = words[idx]
        box = {"x": int(w["x"]), "y": int(w["y"]), "w": int(w["w"]), "h": int(w["h"])}
        if any(_box_iou(box, r) > 0.35 or _intersection_ratio(box, r) > 0.55 for r in existing_regions):
            continue
        selected_words.append(w)

    if not selected_words:
        return []

    # Merge closely spaced adjacent numeric words on the same row into one clean blackout bar
    selected_words.sort(key=lambda w: w["x"])
    groups: List[List[Dict[str, Any]]] = [[selected_words[0]]]
    for w in selected_words[1:]:
        prev = groups[-1][-1]
        gap = w["x"] - (prev["x"] + prev["w"])
        max_gap = max(prev["h"], w["h"]) * 1.65
        if gap <= max_gap:
            groups[-1].append(w)
        else:
            groups.append([w])

    hits: List[Dict[str, Any]] = []
    for grp in groups:
        box = _union_box(grp)
        joined = " ".join(w["text"].strip() for w in grp)
        digit_count = len(re.sub(r"\D", "", joined))
        is_aadhaar_like = digit_count in (12, 16)
        hits.append(
            {
                "id": _make_id("aadhaar" if is_aadhaar_like else "number"),
                "category": "aadhaar" if is_aadhaar_like else "number",
                "label": "Aadhaar / ID Number" if is_aadhaar_like else "Numeric ID / Number",
                "text": joined,
                **box,
                "confidence": 0.94 if is_aadhaar_like else 0.90,
                "enabled": True,
                "manual": False,
                "tag": "AADHAAR MASKED" if is_aadhaar_like else "NUM MASKED",
            }
        )
    return hits


def _bridge_glared_numeric_gaps(regions: List[Dict[str, Any]], ocr_lines: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """If glare/noise hides the middle 4 digits between two detected numeric boxes on the same row,
    bridge them into one continuous Aadhaar mask bar."""
    num_regions = [
        r
        for r in regions
        if r.get("enabled", True) and r.get("category") in ("number", "aadhaar")
    ]
    if len(num_regions) < 2:
        return []

    alpha_words = [
        w
        for line in ocr_lines
        for w in line.get("words", [])
        if sum(c.isalpha() for c in w["text"]) >= 3 and not any(c.isdigit() for c in w["text"])
    ]

    num_regions.sort(key=lambda r: (r["y"] + r["h"] / 2.0, r["x"]))
    bridges: List[Dict[str, Any]] = []
    for i in range(len(num_regions)):
        a = num_regions[i]
        acy = a["y"] + a["h"] / 2.0
        for j in range(i + 1, len(num_regions)):
            b = num_regions[j]
            bcy = b["y"] + b["h"] / 2.0
            max_h = max(a["h"], b["h"])
            min_h = min(a["h"], b["h"])
            if abs(acy - bcy) > max_h * 0.6 or min_h < max_h * 0.55:
                continue
            left, right = (a, b) if a["x"] <= b["x"] else (b, a)
            gap = right["x"] - (left["x"] + left["w"])
            # Gap big enough to hide 4 digits (~1 to 5.5× char height)
            if not (max_h * 0.25 <= gap <= max_h * 5.8):
                continue
            # Ensure gap does NOT contain pure alphabetic words (e.g. "REF", "CODE", "PIN")
            gap_box = {
                "x": left["x"] + left["w"],
                "y": min(left["y"], right["y"]),
                "w": gap,
                "h": max(left["y"] + left["h"], right["y"] + right["h"]) - min(left["y"], right["y"]),
            }
            if any(_intersection_ratio(w, gap_box) > 0.25 for w in alpha_words):
                continue
            x1 = left["x"]
            y1 = min(left["y"], right["y"])
            x2 = right["x"] + right["w"]
            y2 = max(left["y"] + left["h"], right["y"] + right["h"])
            bridges.append(
                {
                    "id": _make_id("aadhaar"),
                    "category": "aadhaar",
                    "label": "Bridged Number Sequence",
                    "text": f"{left.get('text', '')} ... {right.get('text', '')}".strip(),
                    "x": x1,
                    "y": y1,
                    "w": x2 - x1,
                    "h": y2 - y1,
                    "confidence": 0.89,
                    "enabled": True,
                    "manual": False,
                    "tag": "AADHAAR MASKED",
                }
            )
    return bridges


def _detect_aadhaar_visual_bands(
    bgr: np.ndarray,
    ocr_lines: List[Dict[str, Any]],
    existing_regions: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Non-OCR visual fallback: detects 3 horizontally aligned 4-digit-like dark ink clusters
    (typical Aadhaar `XXXX XXXX XXXX` layout) when glare/font/noise defeats OCR."""
    img_h, img_w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    # Local adaptive binary captures dark printed digits even under shadows/tints
    bin_inv = cv2.adaptiveThreshold(
        cv2.GaussianBlur(gray, (3, 3), 0),
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY_INV,
        31,
        14,
    )
    # Connect characters inside each 4-digit block horizontally (small kernel keeps the 3 groups separate)
    kw = max(5, int(img_w * 0.011))
    kh = max(2, int(img_h * 0.004))
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (kw, kh))
    dilated = cv2.dilate(bin_inv, kernel, iterations=1)
    contours, _ = cv2.findContours(dilated, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    # Pure alphabetic OCR words to avoid blacking out normal English headings
    alpha_words = [
        w
        for line in ocr_lines
        for w in line.get("words", [])
        if sum(c.isalpha() for c in w["text"]) >= 2 and not any(c.isdigit() for c in w["text"])
    ]

    blocks: List[Dict[str, Any]] = []
    for cnt in contours:
        x, y, cw, ch = cv2.boundingRect(cnt)
        # Skip edges/headers/very small noise
        if ch < max(16, img_h * 0.022) or ch > img_h * 0.14:
            continue
        ar = cw / float(max(1, ch))
        if not (1.15 <= ar <= 4.1):
            continue
        box = {"x": x, "y": y, "w": cw, "h": ch}
        if any(_box_iou(box, r) > 0.2 or _intersection_ratio(box, r) > 0.35 for r in existing_regions):
            continue
        # Reject blocks mostly covered by pure English words
        if any(_intersection_ratio(box, aw) > 0.3 or _intersection_ratio(aw, box) > 0.45 for aw in alpha_words):
            continue
        roi_ink = bin_inv[y : y + ch, x : x + cw]
        ink_density = float(np.mean(roi_ink > 0))
        if not (0.14 <= ink_density <= 0.68):
            continue
        blocks.append({**box, "cy": y + ch / 2.0})

    if len(blocks) < 3:
        return []

    blocks.sort(key=lambda b: (b["cy"], b["x"]))
    # Group blocks into horizontal rows
    rows: List[List[Dict[str, Any]]] = []
    for b in blocks:
        placed = False
        for row in rows:
            avg_cy = sum(i["cy"] for i in row) / len(row)
            avg_h = sum(i["h"] for i in row) / len(row)
            if abs(b["cy"] - avg_cy) <= max(8.0, avg_h * 0.45):
                row.append(b)
                placed = True
                break
        if not placed:
            rows.append([b])

    found: List[Dict[str, Any]] = []
    for row in rows:
        if len(row) < 3:
            continue
        row.sort(key=lambda b: b["x"])
        for i in range(len(row) - 2):
            trio = row[i : i + 3]
            hs = [t["h"] for t in trio]
            ws = [t["w"] for t in trio]
            avg_h = sum(hs) / 3.0
            # Nearly equal heights & widths (3 groups of 4 digits!)
            if max(hs) > min(hs) * 1.38:
                continue
            if max(ws) > min(ws) * 1.55:
                continue
            g1 = trio[1]["x"] - (trio[0]["x"] + trio[0]["w"])
            g2 = trio[2]["x"] - (trio[1]["x"] + trio[1]["w"])
            if not (avg_h * 0.12 <= g1 <= avg_h * 1.9 and avg_h * 0.12 <= g2 <= avg_h * 1.9):
                continue
            # Even gap spacing
            if max(g1, g2) > max(8.0, min(g1, g2) * 2.1):
                continue
            x1 = min(t["x"] for t in trio)
            y1 = min(t["y"] for t in trio)
            x2 = max(t["x"] + t["w"] for t in trio)
            y2 = max(t["y"] + t["h"] for t in trio)
            cand = {
                "id": _make_id("aadhaar"),
                "category": "aadhaar",
                "label": "Aadhaar Number (Visual)",
                "text": "[Visual 12-digit band]",
                "x": x1,
                "y": y1,
                "w": x2 - x1,
                "h": y2 - y1,
                "confidence": 0.78,
                "enabled": True,
                "manual": False,
                "tag": "AADHAAR MASKED",
            }
            if not any(_box_iou(cand, f) > 0.35 for f in found):
                found.append(cand)
    return found


def detect_sensitive_regions(
    pil_image: Image.Image,
    custom_keywords: Optional[List[str]] = None,
    custom_regex: str = "",
    mask_all_numbers: bool = True,
    ocr_lang: str = "auto",
) -> Dict[str, Any]:
    """Run full local multilingual detection pipeline and return structured regions + diagnostics."""
    rgb = pil_image.convert("RGB")
    bgr = cv2.cvtColor(np.array(rgb), cv2.COLOR_RGB2BGR)
    img_h, img_w = bgr.shape[:2]

    ocr_lines, ocr_engine = extract_ocr_lines(rgb, thorough=True, lang=ocr_lang)
    qr_regions, qr_payloads = _detect_qr_regions(bgr)
    photo_regions = _detect_photo_regions(bgr, qr_regions, ocr_lines)

    regions: List[Dict[str, Any]] = []
    regions.extend(qr_regions)
    regions.extend(photo_regions)

    used_name_line_idxs: set[int] = set()

    # 1) Label-aware Name / Father's / Husband's / S/O / D/O / W/O / C/O detection (English + regional scripts)
    father_label_re = re.compile(
        r"(?:father['’`]?s?\s*name|father\s*name|husband['’`]?s?\s*name|guardian\s*name|s\s*/\s*o|d\s*/\s*o|w\s*/\s*o|c\s*/\s*o|care\s*of|"
        + ML_FATHER_LABEL_RE.pattern
        + r")\s*[:\-–—]?",
        re.I,
    )
    name_label_re = re.compile(
        r"(?:full\s*name|holder['’`]?s?\s*name|applicant\s*name|\bname|"
        + ML_NAME_LABEL_RE.pattern
        + r")\s*[:\-–—]?",
        re.I,
    )

    for idx, line in enumerate(ocr_lines):
        # Skip lines overlapping QR codes
        if any(_intersection_ratio(line, q) > 0.5 for q in qr_regions):
            continue

        txt = line["text"]
        if father_label_re.search(txt):
            inline_words = _words_after_colon_or_label(line, father_label_re)
            if inline_words and _is_likely_person_name_words(inline_words):
                box = _union_box(inline_words)
                regions.append(
                    {
                        "id": _make_id("father_name"),
                        "category": "father_name",
                        "label": "Father / Guardian Name",
                        "text": " ".join(w["text"] for w in inline_words),
                        **box,
                        "confidence": 0.94,
                        "enabled": True,
                        "manual": False,
                        "tag": "NAME MASKED",
                    }
                )
                used_name_line_idxs.add(idx)
            else:
                found = _find_value_below_label(line, ocr_lines, used_name_line_idxs | {idx}, img_h)
                if found:
                    b_idx, words = found
                    box = _union_box(words)
                    regions.append(
                        {
                            "id": _make_id("father_name"),
                            "category": "father_name",
                            "label": "Father's Name",
                            "text": " ".join(w["text"] for w in words),
                            **box,
                            "confidence": 0.92,
                            "enabled": True,
                            "manual": False,
                            "tag": "FATHER NAME",
                        }
                    )
                    used_name_line_idxs.add(b_idx)
            continue

        if name_label_re.search(txt) and "father" not in txt.lower() and "mother" not in txt.lower():
            inline_words = _words_after_colon_or_label(line, name_label_re)
            if inline_words and _is_likely_person_name_words(inline_words):
                box = _union_box(inline_words)
                regions.append(
                    {
                        "id": _make_id("name"),
                        "category": "name",
                        "label": "Full Name",
                        "text": " ".join(w["text"] for w in inline_words),
                        **box,
                        "confidence": 0.95,
                        "enabled": True,
                        "manual": False,
                        "tag": "NAME MASKED",
                    }
                )
                used_name_line_idxs.add(idx)
            else:
                found = _find_value_below_label(line, ocr_lines, used_name_line_idxs | {idx}, img_h)
                if found:
                    b_idx, words = found
                    box = _union_box(words)
                    regions.append(
                        {
                            "id": _make_id("name"),
                            "category": "name",
                            "label": "Cardholder Name",
                            "text": " ".join(w["text"] for w in words),
                            **box,
                            "confidence": 0.93,
                            "enabled": True,
                            "manual": False,
                            "tag": "NAME MASKED",
                        }
                    )
                    used_name_line_idxs.add(b_idx)

    # 2) Text pattern detection (PAN, DOB, Aadhaar, VID, Email, Phone)
    all_ocr_raw = " ".join(l["text"] for l in ocr_lines)
    all_ocr_upper = all_ocr_raw.upper()
    has_pan_card_context = any(
        k in all_ocr_upper for k in ("INCOME TAX", "PERMANENT ACCOUNT", "GOVT. OF INDIA", "PAN")
    ) or any(k in all_ocr_raw for k in MULTILANG_PAN_CONTEXT)
    has_aadhaar_context = any(
        k in all_ocr_upper
        for k in ("AADHAAR", "AADHAR", "UIDAI", "UNIQUE IDENTIFICATION", "MERA AADHAAR", "VIRTUAL ID", "VID", "GOVERNMENT OF INDIA")
    ) or any(k in all_ocr_raw for k in MULTILANG_AADHAAR_CONTEXT)

    for idx, line in enumerate(ocr_lines):
        if any(_intersection_ratio(line, q) > 0.5 for q in qr_regions):
            continue

        # PAN (strict)
        pan_hits = _match_regex_in_line(line, PAN_STRICT_RE, "pan", "PAN Number", "PAN MASKED", 0.99)
        if not pan_hits:
            # Fuzzy PAN OCR fix (only if 10-char token transforms cleanly)
            pan_hits = _match_regex_in_line(
                line,
                PAN_CANDIDATE_RE,
                "pan",
                "PAN Number",
                "PAN MASKED",
                0.88 if has_pan_card_context else 0.72,
                transform=_try_normalize_pan,
            )
        regions.extend(pan_hits)

        # Also catch PAN split into 2 adjacent words e.g. "ABCDE" "1234F"
        if not pan_hits and len(line["words"]) >= 2:
            for wi in range(len(line["words"]) - 1):
                combined = line["words"][wi]["text"] + line["words"][wi + 1]["text"]
                norm = _try_normalize_pan(combined)
                if norm:
                    box = _union_box([line["words"][wi], line["words"][wi + 1]])
                    regions.append(
                        {
                            "id": _make_id("pan"),
                            "category": "pan",
                            "label": "PAN Number",
                            "text": norm,
                            **box,
                            "confidence": 0.89,
                            "enabled": True,
                            "manual": False,
                            "tag": "PAN MASKED",
                        }
                    )

        # Date of Birth / Year of Birth
        regions.extend(_match_regex_in_line(line, DOB_RE, "dob", "Date of Birth", "DOB MASKED", 0.95))
        regions.extend(_match_regex_in_line(line, YOB_RE, "dob", "Year of Birth", "DOB MASKED", 0.92))

        # 16-digit Virtual ID (VID) FIRST so it isn't truncated to a 12-digit Aadhaar prefix
        vid_hits = _match_regex_in_line(line, VID_RE, "aadhaar", "Aadhaar VID", "AADHAAR MASKED", 0.985)
        regions.extend(vid_hits)

        # Aadhaar number (strict + flexible 4-4-4 / 12-digit)
        aadhaar_hits = _match_regex_in_line(line, AADHAAR_RE, "aadhaar", "Aadhaar Number", "AADHAAR MASKED", 0.97)
        if not aadhaar_hits:
            aadhaar_hits = _match_regex_in_line(
                line, AADHAAR_FLEX_RE, "aadhaar", "Aadhaar Number", "AADHAAR MASKED", 0.94
            )
        if not aadhaar_hits and has_aadhaar_context:
            aadhaar_hits = _match_regex_in_line(
                line, AADHAAR_CONTEXT_RE, "aadhaar", "Aadhaar Number", "AADHAAR MASKED", 0.92
            )
        regions.extend(aadhaar_hits)

        # Split 3-group Aadhaar on the same line (works even with OCR digit noise like O/0, I/1, S/5)
        if not aadhaar_hits and not vid_hits:
            regions.extend(_detect_split_aadhaar_on_row(line))

        # Email
        regions.extend(_match_regex_in_line(line, EMAIL_RE, "email", "Email Address", "EMAIL MASKED", 0.97))

        # Phone number
        regions.extend(_match_regex_in_line(line, PHONE_RE, "phone", "Phone Number", "PHONE MASKED", 0.90))

    # 2b) Cross-line visual row scan: catches Aadhaar/PAN/VID split into separate OCR lines on the same row!
    visual_rows = _merge_words_into_rows(ocr_lines)
    for row in visual_rows:
        if any(_intersection_ratio(row, q) > 0.65 for q in qr_regions):
            continue
        row_vid = _match_regex_in_line(row, VID_RE, "aadhaar", "Aadhaar VID", "AADHAAR MASKED", 0.985)
        for h in row_vid:
            if not any(_box_iou(h, r) > 0.35 for r in regions):
                regions.append(h)
        row_aadhaar = _match_regex_in_line(row, AADHAAR_FLEX_RE, "aadhaar", "Aadhaar Number", "AADHAAR MASKED", 0.95)
        for h in row_aadhaar:
            if not any(_box_iou(h, r) > 0.35 for r in regions):
                regions.append(h)
        for h in _detect_split_aadhaar_on_row(row):
            if not any(_box_iou(h, r) > 0.35 for r in regions):
                regions.append(h)
        # Also catch PAN split across separate OCR lines on the same horizontal band
        row_pan = _match_regex_in_line(row, PAN_STRICT_RE, "pan", "PAN Number", "PAN MASKED", 0.98)
        for h in row_pan:
            if not any(_box_iou(h, r) > 0.35 for r in regions):
                regions.append(h)

    # 2c) Mask all remaining numeric tokens (2+ digits, digit neighbors, XXXX/OCR-noisy chunks)
    if mask_all_numbers:
        for row in visual_rows:
            if any(_intersection_ratio(row, q) > 0.65 for q in qr_regions):
                continue
            num_hits = _detect_numeric_regions_in_row(row, regions)
            regions.extend(num_hits)

        # Bridge glared gaps between two detected numeric blocks on the same row
        regions.extend(_bridge_glared_numeric_gaps(regions, ocr_lines))

    # 2d) Visual non-OCR fallback: catch 3 aligned 4-digit Aadhaar blocks if OCR still missed them
    if not any(r["category"] == "aadhaar" for r in regions):
        regions.extend(_detect_aadhaar_visual_bands(bgr, ocr_lines, regions))

    # 3) No-label Name fallback (real Aadhaar cards & classic PAN cards — multilingual anchors!)
    # 3a) Anchor directly ABOVE "DOB" / "Year of Birth" / "Male" / "Female" / regional equivalents
    if not any(r["category"] == "name" for r in regions):
        anchor_re = re.compile(
            r"(?:\b(?:dob|date\s*of\s*birth|year\s*of\s*birth|yob|male|female|transgender)\b|"
            + ML_DOB_LABEL_RE.pattern
            + r"|"
            + ML_GENDER_RE.pattern
            + r")",
            re.I,
        )
        anchor_lines = [
            l
            for l in ocr_lines
            if (anchor_re.search(l["text"]) or DOB_RE.search(l["text"]))
            and not any(_intersection_ratio(l, q) > 0.5 for q in qr_regions)
        ]
        for anchor in anchor_lines:
            candidates_above = []
            for idx, line in enumerate(ocr_lines):
                if idx in used_name_line_idxs:
                    continue
                if any(_intersection_ratio(line, q) > 0.5 for q in qr_regions):
                    continue
                if any(_box_iou(line, r) > 0.25 for r in regions):
                    continue
                dy = anchor["y"] - (line["y"] + line["h"])
                if dy < -4 or dy > max(120, img_h * 0.22):
                    continue
                # Must sit in a similar horizontal band as the anchor
                dx = abs(line["x"] - anchor["x"])
                if dx > max(220, img_w * 0.28):
                    continue
                if _is_likely_person_name_words(line["words"]):
                    # Skip lines that look like a single short label or header
                    candidates_above.append((dy, idx, line))
            if candidates_above:
                candidates_above.sort(key=lambda c: c[0])
                # Closest valid name line above DOB/Gender is the cardholder name (or father's name if 2 exist)
                take = candidates_above[:2] if has_pan_card_context else candidates_above[:1]
                # Order top-to-bottom so Name comes before Father's Name on PAN
                take.sort(key=lambda c: c[2]["y"])
                for order, (_, idx, line) in enumerate(take):
                    cat = "name" if order == 0 else "father_name"
                    lbl = "Cardholder Name" if order == 0 else "Father's Name"
                    tag = "NAME MASKED" if order == 0 else "FATHER NAME"
                    regions.append(
                        {
                            "id": _make_id(cat),
                            "category": cat,
                            "label": lbl,
                            "text": line["text"],
                            "x": line["x"],
                            "y": line["y"],
                            "w": line["w"],
                            "h": line["h"],
                            "confidence": 0.87,
                            "enabled": True,
                            "manual": False,
                            "tag": tag,
                        }
                    )
                    used_name_line_idxs.add(idx)
                break

    # 3b) Uppercase-line fallback for classic PAN / Aadhaar without clear DOB anchor
    if (has_pan_card_context or has_aadhaar_context) and not any(r["category"] == "name" for r in regions):
        name_candidates = []
        for idx, line in enumerate(ocr_lines):
            if idx in used_name_line_idxs:
                continue
            if line["y"] < img_h * 0.18 or line["y"] > img_h * 0.78:
                continue
            if any(_box_iou(line, r) > 0.25 for r in regions):
                continue
            if _is_likely_person_name_words(line["words"]):
                name_candidates.append((idx, line))
        max_take = 2 if has_pan_card_context else 1
        for order, (idx, line) in enumerate(name_candidates[:max_take]):
            cat = "name" if order == 0 else "father_name"
            lbl = "Cardholder Name" if order == 0 else "Father's Name"
            tag = "NAME MASKED" if order == 0 else "FATHER NAME"
            regions.append(
                {
                    "id": _make_id(cat),
                    "category": cat,
                    "label": lbl,
                    "text": line["text"],
                    "x": line["x"],
                    "y": line["y"],
                    "w": line["w"],
                    "h": line["h"],
                    "confidence": 0.74,
                    "enabled": True,
                    "manual": False,
                    "tag": tag,
                }
            )

    # 3c) Bilingual regional-name companion (catches Hindi/Tamil/Telugu/etc. name line directly above English Name!)
    english_name_boxes = [r for r in regions if r["category"] == "name" and not has_non_latin_letters(str(r.get("text", "")))]
    if english_name_boxes:
        regional_companions = detect_bilingual_regional_name_above(bgr, english_name_boxes, regions, ocr_lines)
        for rc in regional_companions:
            regions.append({"id": _make_id("name"), **rc})

    # 4) Signature detection
    sig = _detect_signature_region(bgr, ocr_lines, regions)
    if sig:
        regions.append(sig)

    # 5) Custom keywords & regex
    if custom_keywords:
        for kw in custom_keywords:
            kw = kw.strip()
            if not kw:
                continue
            kw_re = re.compile(re.escape(kw), re.I)
            for line in ocr_lines:
                regions.extend(_match_regex_in_line(line, kw_re, "custom", f'Keyword: "{kw}"', "REDACTED", 0.99))

    if custom_regex and custom_regex.strip():
        try:
            cre = re.compile(custom_regex.strip(), re.I)
            for line in ocr_lines:
                regions.extend(_match_regex_in_line(line, cre, "custom", "Custom Pattern", "REDACTED", 0.95))
        except re.error:
            pass

    # Clean deduplication: prefer higher confidence & larger enclosing boxes; drop redundant sub-boxes
    deduped: List[Dict[str, Any]] = []
    regions.sort(key=lambda r: (r.get("confidence", 0), r["w"] * r["h"]), reverse=True)
    for r in regions:
        dup = False
        for e in deduped:
            if r["category"] == e["category"] and (_box_iou(r, e) > 0.42 or _intersection_ratio(r, e) > 0.72):
                dup = True
                break
            # Drop redundant generic `number` sub-boxes already fully covered by a specific ID box
            if r["category"] == "number" and e["category"] in ("aadhaar", "pan", "dob", "phone", "email") and _intersection_ratio(r, e) > 0.55:
                dup = True
                break
            if r["category"] in ("phone", "aadhaar") and e["category"] in ("pan", "dob") and _box_iou(r, e) > 0.5:
                dup = True
                break
            if r["category"] == "custom" and e["category"] == "custom" and _box_iou(r, e) > 0.5:
                dup = True
                break
        if not dup:
            deduped.append(r)

    # Friendly display order: PAN -> Aadhaar -> Name -> Father's Name -> DOB -> Photo -> QR -> Signature -> rest
    order_map = {
        "pan": 0,
        "aadhaar": 1,
        "name": 2,
        "father_name": 3,
        "dob": 4,
        "photo": 5,
        "qr": 6,
        "signature": 7,
        "phone": 8,
        "email": 9,
        "number": 10,
        "custom": 11,
    }
    deduped.sort(key=lambda r: (order_map.get(r["category"], 99), r["y"], r["x"]))

    return {
        "regions": deduped,
        "ocr_engine": ocr_engine,
        "ocr_line_count": len(ocr_lines),
        "image_width": img_w,
        "image_height": img_h,
        "qr_decoded_count": len(qr_payloads),
        "has_pan_context": has_pan_card_context,
    }


def verify_redacted_image(
    redacted_pil: Image.Image,
    original_regions: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Post-redaction security audit: check whether any QR codes or masked text remain readable."""
    rgb = redacted_pil.convert("RGB")
    bgr = cv2.cvtColor(np.array(rgb), cv2.COLOR_RGB2BGR)

    # 1) Check if ANY QR code is still decodable
    qr_regions, qr_payloads = _detect_qr_regions(bgr)
    qr_readable = len(qr_payloads) > 0

    # 2) Run OCR on masked image and check if enabled sensitive text (or any 4+ digit sequence) leaked
    ocr_lines, ocr_engine = extract_ocr_lines(rgb, thorough=False)
    combined_ocr = " ".join(l["text"] for l in ocr_lines).upper()
    combined_compact = re.sub(r"[^A-Z0-9]", "", combined_ocr)

    leaked_items: List[Dict[str, str]] = []
    for r in original_regions:
        if not r.get("enabled", True):
            continue
        cat = r.get("category", "")
        if cat in ("photo", "qr", "signature"):
            continue
        txt = str(r.get("text", "")).strip()
        if not txt or txt.startswith("["):
            continue
        txt_u = txt.upper()
        txt_compact = re.sub(r"[^A-Z0-9]", "", txt_u)
        if len(txt_compact) < 4:
            continue
        if txt_u in combined_ocr or (len(txt_compact) >= 6 and txt_compact in combined_compact):
            leaked_items.append({"category": cat, "label": r.get("label", cat), "value_preview": txt[:3] + "***"})

    # Also warn if any stray 12-digit / 4-4-4 Aadhaar pattern is still visible in the masked image
    for row in _merge_words_into_rows(ocr_lines):
        if AADHAAR_FLEX_RE.search(row.get("text", "")) or _detect_split_aadhaar_on_row(row):
            if not any(i["category"] == "aadhaar" for i in leaked_items):
                leaked_items.append({"category": "aadhaar", "label": "Aadhaar-like number", "value_preview": "****"})

    passed = (not qr_readable) and (len(leaked_items) == 0)
    return {
        "passed": passed,
        "qr_readable": qr_readable,
        "qr_patterns_remaining": len(qr_regions),
        "leaked_text_items": leaked_items,
        "ocr_engine": ocr_engine,
        "summary": (
            "All masked text and QR codes are unreadable in the output image."
            if passed
            else "Warning: Some masked data may still be readable. Switch to solid blackout and widen the box."
        ),
    }
