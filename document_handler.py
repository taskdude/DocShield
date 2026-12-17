"""
document_handler.py
Handles safe file validation, duplicate filename resolution,
protected snapshot storage, and structured extraction for
Word (.docx), Excel (.xlsx), Image (.png, .jpg, .jpeg, .webp, .bmp),
and Video (.mp4, .avi, .mov, .mkv) files.
"""

from pathlib import Path
import re
import uuid
import cv2
from docx import Document
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException
from PIL import Image, UnidentifiedImageError

BASE_DIR = Path(__file__).resolve().parent
UPLOADS_DIR = BASE_DIR / "uploads"
SNAPSHOTS_DIR = BASE_DIR / "snapshots"

DOC_EXTENSIONS = {".docx", ".xlsx"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
VIDEO_EXTENSIONS = {".mp4", ".avi", ".mov", ".mkv"}
ALLOWED_EXTENSIONS = DOC_EXTENSIONS | IMAGE_EXTENSIONS | VIDEO_EXTENSIONS
MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024


def ensure_storage_dirs() -> None:
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)


def sanitize_filename(filename: str) -> str:
    clean_name = Path(filename).name
    clean_name = re.sub(r"[^A-Za-z0-9._ -]", "_", clean_name).strip()
    return clean_name or "uploaded_file"


def get_file_extension(filename: str) -> str:
    return Path(filename).suffix.lower()


def get_category_from_ext(ext: str) -> str:
    clean_ext = ext.lower()
    if not clean_ext.startswith("."):
        clean_ext = f".{clean_ext}"
    if clean_ext == ".docx":
        return "docx"
    if clean_ext == ".xlsx":
        return "xlsx"
    if clean_ext in IMAGE_EXTENSIONS:
        return "image"
    if clean_ext in VIDEO_EXTENSIONS:
        return "video"
    return clean_ext.lstrip(".")


def validate_uploaded_file(filename: str, file_bytes: bytes) -> tuple[bool, str]:
    if not filename or not file_bytes:
        return False, "No file content received. Please choose a valid document, image, or video file."

    if len(file_bytes) > MAX_FILE_SIZE_BYTES:
        return False, "File exceeds the maximum allowed size of 100 MB."

    ext = get_file_extension(filename)
    if ext not in ALLOWED_EXTENSIONS:
        return (
            False,
            f"Unsupported file type '{ext or 'unknown'}'. Supported formats: .docx, .xlsx, images (.png, .jpg, .jpeg, .webp, .bmp), and videos (.mp4, .avi, .mov, .mkv).",
        )

    if ext in DOC_EXTENSIONS:
        if not file_bytes.startswith(b"PK"):
            return (
                False,
                f"Invalid or corrupted {ext} file header. A valid {ext} document is a ZIP-based OpenXML archive.",
            )

    temp_path = UPLOADS_DIR / f"_tmp_validate_{uuid.uuid4().hex}{ext}"
    ensure_storage_dirs()
    try:
        temp_path.write_bytes(file_bytes)
        if ext == ".docx":
            doc = Document(str(temp_path))
            _ = len(doc.paragraphs)
            _ = len(doc.tables)
        elif ext == ".xlsx":
            wb = load_workbook(filename=str(temp_path), data_only=False)
            _ = wb.sheetnames
            wb.close()
        elif ext in IMAGE_EXTENSIONS:
            with Image.open(str(temp_path)) as img:
                img.verify()
            with Image.open(str(temp_path)) as img2:
                _ = img2.size
                _ = img2.mode
        elif ext in VIDEO_EXTENSIONS:
            cap = cv2.VideoCapture(str(temp_path))
            try:
                if not cap.isOpened():
                    return False, f"File appears corrupted or unreadable as {ext} video."
                frame_count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
                width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
                height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
                if width <= 0 or height <= 0:
                    return False, f"Invalid or unreadable video dimensions in {filename}."
                ret, frame = cap.read()
                if not ret or frame is None or frame_count < 0:
                    return False, f"Unable to decode video frames from {filename}."
            finally:
                cap.release()
        return True, "File validated successfully."
    except (InvalidFileException, UnidentifiedImageError, KeyError, ValueError, OSError, Exception) as exc:
        return False, f"File appears corrupted or unreadable as {ext}: {exc}"
    finally:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


def build_unique_display_name(desired_name: str, existing_names: set[str]) -> str:
    clean = sanitize_filename(desired_name)
    if clean not in existing_names:
        return clean

    stem = Path(clean).stem
    suffix = Path(clean).suffix
    counter = 1
    while True:
        candidate = f"{stem} ({counter}){suffix}"
        if candidate not in existing_names:
            return candidate
        counter += 1


def save_original_snapshot(doc_id: str, display_name: str, file_bytes: bytes) -> Path:
    ensure_storage_dirs()
    ext = get_file_extension(display_name)
    safe_stem = re.sub(r"[^A-Za-z0-9_-]", "_", Path(display_name).stem)
    snapshot_filename = f"{doc_id}_{safe_stem}{ext}"
    snapshot_path = SNAPSHOTS_DIR / snapshot_filename

    if snapshot_path.exists():
        raise FileExistsError(f"Snapshot already exists for {snapshot_filename}; refusing overwrite.")

    snapshot_path.write_bytes(file_bytes)
    return snapshot_path


def extract_docx_structure(file_path: str | Path) -> dict:
    doc = Document(str(file_path))
    paragraphs = [p.text for p in doc.paragraphs]

    tables = []
    for t_idx, table in enumerate(doc.tables):
        rows_data = []
        for row in table.rows:
            rows_data.append([cell.text.strip() for cell in row.cells])
        tables.append({
            "table_index": t_idx,
            "rows": rows_data,
        })

    return {
        "file_type": "docx",
        "paragraphs": paragraphs,
        "tables": tables,
    }


def extract_xlsx_structure(file_path: str | Path) -> dict:
    wb = load_workbook(filename=str(file_path), data_only=False)
    sheets = {}
    try:
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            max_row = ws.max_row or 0
            max_col = ws.max_column or 0
            cells = {}
            for r in range(1, max_row + 1):
                for c in range(1, max_col + 1):
                    coord = ws.cell(row=r, column=c).coordinate
                    val = ws.cell(row=r, column=c).value
                    cells[coord] = val
            sheets[sheet_name] = {
                "max_row": max_row,
                "max_col": max_col,
                "cells": cells,
            }
    finally:
        wb.close()

    return {
        "file_type": "xlsx",
        "sheet_order": wb.sheetnames if hasattr(wb, "sheetnames") else list(sheets.keys()),
        "sheets": sheets,
    }


def extract_image_metadata(file_path: str | Path) -> dict:
    path = Path(file_path)
    with Image.open(str(path)) as img:
        width, height = img.size
        return {
            "file_type": "image",
            "format": img.format or path.suffix.lstrip(".").upper(),
            "mode": img.mode,
            "width": width,
            "height": height,
            "dimensions": f"{width} x {height}",
            "size_bytes": path.stat().st_size,
        }


def extract_video_metadata(file_path: str | Path) -> dict:
    path = Path(file_path)
    cap = cv2.VideoCapture(str(path))
    try:
        width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
        height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
        fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
        frame_count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        sampled_frames = []
        idx = 0
        while True:
            ret, frame = cap.read()
            if not ret or frame is None:
                break
            sampled_frames.append((idx, frame))
            idx += 1
        actual_frames = frame_count if frame_count > 0 else len(sampled_frames)
        duration_sec = round(actual_frames / fps, 2) if fps > 0 and actual_frames > 0 else 0.0
        return {
            "file_type": "video",
            "format": path.suffix.lstrip(".").upper(),
            "width": width,
            "height": height,
            "resolution": f"{width} x {height}",
            "fps": round(fps, 2),
            "frame_count": actual_frames,
            "duration_sec": duration_sec,
            "size_bytes": path.stat().st_size,
            "frames": sampled_frames,
        }
    finally:
        cap.release()
