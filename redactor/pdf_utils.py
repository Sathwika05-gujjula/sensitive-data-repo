"""PDF rendering and flattened redacted PDF export utilities using PyMuPDF."""

from __future__ import annotations

import io
from math import ceil
from typing import List, Optional, Tuple

import pymupdf
from PIL import Image


def is_pdf_bytes(data: bytes) -> bool:
    return data[:5] == b"%PDF-"


def get_pdf_page_count(pdf_bytes: bytes) -> int:
    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    try:
        return len(doc)
    finally:
        doc.close()


def render_pdf_page(
    pdf_bytes: bytes,
    page_index: int = 0,
    dpi: int = 200,
    max_pixels: Optional[int] = None,
) -> Tuple[Image.Image, int]:
    """Render a single PDF page to a PIL RGB Image. Returns (image, total_pages)."""
    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    try:
        total = len(doc)
        if total == 0:
            raise ValueError("PDF has no pages.")
        idx = max(0, min(page_index, total - 1))
        page = doc[idx]
        zoom = dpi / 72.0
        if max_pixels is not None:
            output_pixels = ceil(page.rect.width * zoom) * ceil(page.rect.height * zoom)
            if max_pixels < 1 or output_pixels > max_pixels:
                raise ValueError("PDF page dimensions exceed the processing limit.")
        matrix = pymupdf.Matrix(zoom, zoom)
        pix = page.get_pixmap(matrix=matrix, alpha=False)
        img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
        return img, total
    finally:
        doc.close()


def images_to_pdf_bytes(images: List[Image.Image], jpeg_quality: int = 92) -> bytes:
    """Create a flattened, metadata-free PDF from rasterized PIL images.

    Because pages are written solely as re-encoded raster images, no underlying
    selectable text layer, hidden annotations, or original metadata can leak.
    """
    if not images:
        raise ValueError("At least one image is required to build a PDF.")

    out_doc = pymupdf.open()
    try:
        for img in images:
            rgb = img.convert("RGB")
            buf = io.BytesIO()
            rgb.save(buf, format="JPEG", quality=jpeg_quality, optimize=True)
            img_bytes = buf.getvalue()

            # Preserve 150-200 DPI physical dimensions roughly in points (72 pt/in)
            w_pt = rgb.width * 72.0 / 200.0
            h_pt = rgb.height * 72.0 / 200.0
            page = out_doc.new_page(width=w_pt, height=h_pt)
            page.insert_image(pymupdf.Rect(0, 0, w_pt, h_pt), stream=img_bytes)

        # Strip all PDF metadata
        out_doc.set_metadata({})
        return out_doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        out_doc.close()
