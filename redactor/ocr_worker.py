"""Isolated offline OCR worker process.

Runs Windows WinRT OCR (`winocr`) in a clean single-threaded process communicating
solely over stdin/stdout so images never touch disk and any WinRT runtime fault
(`_winrt.cp315-win_amd64.pyd`) can never crash the main Flask web server.
"""

from __future__ import annotations

import asyncio
import io
import json
import sys
from typing import Any, Dict, List, Tuple

from PIL import Image


def _get_available_winrt_langs() -> List[str]:
    if sys.platform != "win32":
        return []
    try:
        import winrt.windows.media.ocr as wmo  # type: ignore

        return [str(l.language_tag) for l in wmo.OcrEngine.available_recognizer_languages]
    except Exception:
        return []


def _recognize_winrt_single(pil_img: Image.Image, lang: str) -> List[Dict[str, Any]]:
    if sys.platform != "win32":
        return []
    import winocr  # type: ignore

    async def _invoke():
        return await winocr.recognize_pil(pil_img, lang=lang)

    try:
        result = asyncio.run(_invoke())
    except Exception:
        async def _invoke_default():
            return await winocr.recognize_pil(pil_img)

        result = asyncio.run(_invoke_default())

    lines: List[Dict[str, Any]] = []
    for line in getattr(result, "lines", []) or []:
        words: List[Dict[str, Any]] = []
        for word in getattr(line, "words", []) or []:
            br = word.bounding_rect
            text = str(word.text).strip()
            if not text:
                continue
            try:
                confidence = float(word.confidence)
            except (AttributeError, TypeError, ValueError):
                confidence = 0.0
            words.append(
                {
                    "text": text,
                    "x": int(round(br.x)),
                    "y": int(round(br.y)),
                    "w": int(round(br.width)),
                    "h": int(round(br.height)),
                    "confidence": confidence,
                    "lang": lang,
                }
            )
        if not words:
            continue
        x1 = min(w["x"] for w in words)
        y1 = min(w["y"] for w in words)
        x2 = max(w["x"] + w["w"] for w in words)
        y2 = max(w["y"] + w["h"] for w in words)
        lines.append(
            {
                "text": " ".join(w["text"] for w in words),
                "words": words,
                "x": x1,
                "y": y1,
                "w": x2 - x1,
                "h": y2 - y1,
                "cy": y1 + (y2 - y1) / 2.0,
                "lang": lang,
                "confidence": sum(w["confidence"] for w in words) / len(words),
            }
        )
    lines.sort(key=lambda l: (l["y"], l["x"]))
    return lines


def _iou(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    ax1, ay1, ax2, ay2 = a["x"], a["y"], a["x"] + a["w"], a["y"] + a["h"]
    bx1, by1, bx2, by2 = b["x"], b["y"], b["x"] + b["w"], b["y"] + b["h"]
    ix1, iy1 = max(ax1, bx1), max(ay1, by1)
    ix2, iy2 = min(ax2, bx2), min(ay2, by2)
    inter = max(0, ix2 - ix1) * max(0, iy2 - iy1)
    if inter == 0:
        return 0.0
    return inter / float(max(1, (ax2 - ax1) * (ay2 - ay1) + (bx2 - bx1) * (by2 - by1) - inter))


def _recognize(pil_img: Image.Image, lang: str = "auto") -> Tuple[List[Dict[str, Any]], List[str]]:
    available = _get_available_winrt_langs()
    if lang and lang.lower() != "auto":
        # Match requested prefix (e.g. "hi" -> "hi-IN")
        matched = [l for l in available if l.lower() == lang.lower() or l.lower().startswith(lang.lower() + "-")]
        targets = matched[:1] if matched else [lang]
    else:
        # Run English + up to 3 additional installed regional language packs automatically
        en_langs = [l for l in available if l.lower().startswith("en")]
        other_langs = [l for l in available if not l.lower().startswith("en")]
        targets = (en_langs[:1] + other_langs[:3]) if available else ["en"]

    merged: List[Dict[str, Any]] = []
    seen_words: List[Dict[str, Any]] = []
    for t_lang in targets:
        try:
            lines = _recognize_winrt_single(pil_img, t_lang)
        except Exception:
            continue
        for line in lines:
            new_words = []
            for w in line["words"]:
                if not any(_iou(w, sw) > 0.45 for sw in seen_words):
                    new_words.append(w)
                    seen_words.append(w)
            if new_words:
                x1 = min(w["x"] for w in new_words)
                y1 = min(w["y"] for w in new_words)
                x2 = max(w["x"] + w["w"] for w in new_words)
                y2 = max(w["y"] + w["h"] for w in new_words)
                merged.append(
                    {
                        "text": " ".join(w["text"] for w in new_words),
                        "words": new_words,
                        "x": x1,
                        "y": y1,
                        "w": x2 - x1,
                        "h": y2 - y1,
                        "cy": y1 + (y2 - y1) / 2.0,
                        "lang": t_lang,
                    }
                )
    merged.sort(key=lambda l: (l["y"], l["x"]))
    return merged, available


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--list-langs":
        sys.stdout.write(json.dumps({"languages": _get_available_winrt_langs()}))
        sys.stdout.flush()
        return

    lang = sys.argv[1] if len(sys.argv) > 1 else "auto"
    raw = sys.stdin.buffer.read()
    if not raw:
        sys.stdout.write(json.dumps({"lines": [], "available_langs": [], "error": "empty_input"}))
        sys.stdout.flush()
        return

    try:
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        lines, avail = _recognize(img, lang=lang)
        payload = {"lines": lines, "available_langs": avail, "error": None}
    except Exception:
        payload = {"lines": [], "available_langs": [], "error": "ocr_failed"}

    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
