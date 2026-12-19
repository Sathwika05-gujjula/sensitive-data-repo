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
from typing import Any, Dict, List

from PIL import Image


def _recognize(pil_img: Image.Image, lang: str = "en") -> List[Dict[str, Any]]:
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
            words.append(
                {
                    "text": text,
                    "x": int(round(br.x)),
                    "y": int(round(br.y)),
                    "w": int(round(br.width)),
                    "h": int(round(br.height)),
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
            }
        )
    lines.sort(key=lambda l: (l["y"], l["x"]))
    return lines


def main() -> None:
    lang = sys.argv[1] if len(sys.argv) > 1 else "en"
    raw = sys.stdin.buffer.read()
    if not raw:
        sys.stdout.write(json.dumps({"lines": [], "error": "empty_input"}))
        sys.stdout.flush()
        return

    try:
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        lines = _recognize(img, lang=lang)
        payload = {"lines": lines, "error": None}
    except Exception as exc:
        payload = {"lines": [], "error": str(exc)}

    sys.stdout.write(json.dumps(payload))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
