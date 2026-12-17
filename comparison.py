"""
comparison.py
Performs detailed comparison between a preserved original snapshot
and a candidate file for Word (.docx), Excel (.xlsx), Image files, and Video files.
"""

import difflib
from pathlib import Path
import numpy as np
from PIL import Image, ImageChops
from document_handler import (
    extract_docx_structure,
    extract_image_metadata,
    extract_video_metadata,
    extract_xlsx_structure,
)


def compare_docx_files(original_path: str | Path, candidate_path: str | Path) -> dict:
    orig = extract_docx_structure(original_path)
    cand = extract_docx_structure(candidate_path)

    orig_paras = [p.strip() for p in orig["paragraphs"] if p.strip()]
    cand_paras = [p.strip() for p in cand["paragraphs"] if p.strip()]

    added_paragraphs = []
    deleted_paragraphs = []
    modified_paragraphs = []

    matcher = difflib.SequenceMatcher(None, orig_paras, cand_paras)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        elif tag == "replace":
            pair_count = min(i2 - i1, j2 - j1)
            for offset in range(pair_count):
                modified_paragraphs.append({
                    "original_index": i1 + offset + 1,
                    "candidate_index": j1 + offset + 1,
                    "original_text": orig_paras[i1 + offset],
                    "modified_text": cand_paras[j1 + offset],
                })
            if (i2 - i1) > pair_count:
                for extra_i in range(i1 + pair_count, i2):
                    deleted_paragraphs.append({
                        "original_index": extra_i + 1,
                        "text": orig_paras[extra_i],
                    })
            if (j2 - j1) > pair_count:
                for extra_j in range(j1 + pair_count, j2):
                    added_paragraphs.append({
                        "candidate_index": extra_j + 1,
                        "text": cand_paras[extra_j],
                    })
        elif tag == "delete":
            for idx in range(i1, i2):
                deleted_paragraphs.append({
                    "original_index": idx + 1,
                    "text": orig_paras[idx],
                })
        elif tag == "insert":
            for idx in range(j1, j2):
                added_paragraphs.append({
                    "candidate_index": idx + 1,
                    "text": cand_paras[idx],
                })

    table_changes = []
    orig_tables = orig["tables"]
    cand_tables = cand["tables"]
    max_tables = max(len(orig_tables), len(cand_tables))

    for t_idx in range(max_tables):
        if t_idx >= len(orig_tables):
            table_changes.append({
                "table_number": t_idx + 1,
                "change_type": "Table Added",
                "location": f"Table {t_idx + 1}",
                "original_value": "<None>",
                "modified_value": f"Added table with {len(cand_tables[t_idx]['rows'])} row(s)",
            })
            continue
        if t_idx >= len(cand_tables):
            table_changes.append({
                "table_number": t_idx + 1,
                "change_type": "Table Deleted",
                "location": f"Table {t_idx + 1}",
                "original_value": f"Original table with {len(orig_tables[t_idx]['rows'])} row(s)",
                "modified_value": "<Deleted>",
            })
            continue

        o_rows = orig_tables[t_idx]["rows"]
        c_rows = cand_tables[t_idx]["rows"]
        max_r = max(len(o_rows), len(c_rows))
        for r_idx in range(max_r):
            o_row = o_rows[r_idx] if r_idx < len(o_rows) else []
            c_row = c_rows[r_idx] if r_idx < len(c_rows) else []
            max_c = max(len(o_row), len(c_row))
            for c_idx in range(max_c):
                o_val = o_row[c_idx] if c_idx < len(o_row) else "<Missing Cell>"
                c_val = c_row[c_idx] if c_idx < len(c_row) else "<Missing Cell>"
                if o_val != c_val:
                    table_changes.append({
                        "table_number": t_idx + 1,
                        "change_type": "Cell Modified",
                        "location": f"Table {t_idx + 1}, Row {r_idx + 1}, Col {c_idx + 1}",
                        "original_value": o_val,
                        "modified_value": c_val,
                    })

    has_differences = bool(
        added_paragraphs or deleted_paragraphs or modified_paragraphs or table_changes
    )

    return {
        "file_type": "docx",
        "has_differences": has_differences,
        "added_paragraphs": added_paragraphs,
        "deleted_paragraphs": deleted_paragraphs,
        "modified_paragraphs": modified_paragraphs,
        "table_changes": table_changes,
    }


def compare_xlsx_files(original_path: str | Path, candidate_path: str | Path) -> dict:
    orig = extract_xlsx_structure(original_path)
    cand = extract_xlsx_structure(candidate_path)

    orig_sheets = orig["sheets"]
    cand_sheets = cand["sheets"]

    added_sheets = [s for s in cand_sheets if s not in orig_sheets]
    deleted_sheets = [s for s in orig_sheets if s not in cand_sheets]

    modified_cells = []
    dimension_changes = []

    common_sheets = [s for s in orig_sheets if s in cand_sheets]
    for sheet_name in common_sheets:
        o_info = orig_sheets[sheet_name]
        c_info = cand_sheets[sheet_name]

        if o_info["max_row"] != c_info["max_row"] or o_info["max_col"] != c_info["max_col"]:
            dimension_changes.append({
                "worksheet": sheet_name,
                "original_dimensions": f"{o_info['max_row']} rows x {o_info['max_col']} cols",
                "modified_dimensions": f"{c_info['max_row']} rows x {c_info['max_col']} cols",
            })

        all_coords = sorted(
            set(o_info["cells"].keys()) | set(c_info["cells"].keys()),
            key=lambda coord: (
                "".join(ch for ch in coord if ch.isalpha()),
                int("".join(ch for ch in coord if ch.isdigit()) or "0"),
            ),
        )
        for coord in all_coords:
            o_val = o_info["cells"].get(coord, None)
            c_val = c_info["cells"].get(coord, None)
            if o_val != c_val:
                modified_cells.append({
                    "worksheet": sheet_name,
                    "cell": coord,
                    "original_value": "<Empty>" if o_val is None else str(o_val),
                    "modified_value": "<Empty>" if c_val is None else str(c_val),
                })

    has_differences = bool(
        added_sheets or deleted_sheets or modified_cells or dimension_changes
    )

    return {
        "file_type": "xlsx",
        "has_differences": has_differences,
        "added_sheets": added_sheets,
        "deleted_sheets": deleted_sheets,
        "modified_cells": modified_cells,
        "dimension_changes": dimension_changes,
    }


def compare_image_files(original_path: str | Path, candidate_path: str | Path) -> dict:
    orig_meta = extract_image_metadata(original_path)
    cand_meta = extract_image_metadata(candidate_path)

    property_changes = []
    for key, label in [
        ("format", "Image Format"),
        ("mode", "Color Mode"),
        ("dimensions", "Dimensions (W x H)"),
        ("size_bytes", "File Size (Bytes)"),
    ]:
        if orig_meta[key] != cand_meta[key]:
            property_changes.append({
                "property": label,
                "original_value": str(orig_meta[key]),
                "modified_value": str(cand_meta[key]),
            })

    changed_pixels = 0
    total_pixels = cand_meta["width"] * cand_meta["height"]
    changed_pixel_pct = 0.0
    pixel_comparison_note = ""

    with Image.open(str(original_path)) as img_o, Image.open(str(candidate_path)) as img_c:
        if img_o.size == img_c.size:
            rgb_o = img_o.convert("RGB")
            rgb_c = img_c.convert("RGB")
            diff_img = ImageChops.difference(rgb_o, rgb_c)
            gray_diff = diff_img.convert("L")
            histogram = gray_diff.histogram()
            unchanged_pixels = histogram[0] if histogram else 0
            changed_pixels = max(0, total_pixels - unchanged_pixels)
            changed_pixel_pct = round((changed_pixels / total_pixels) * 100, 4) if total_pixels > 0 else 0.0
            pixel_comparison_note = (
                f"{changed_pixels:,} of {total_pixels:,} pixels modified ({changed_pixel_pct}%)."
            )
        else:
            pixel_comparison_note = (
                f"Dimensions changed from {orig_meta['dimensions']} to {cand_meta['dimensions']}; "
                "direct pixel-by-pixel map skipped due to size mismatch."
            )

    has_differences = bool(property_changes or changed_pixels > 0)

    return {
        "file_type": "image",
        "has_differences": has_differences,
        "original_meta": orig_meta,
        "candidate_meta": cand_meta,
        "property_changes": property_changes,
        "changed_pixels": changed_pixels,
        "total_pixels": total_pixels,
        "changed_pixel_pct": changed_pixel_pct,
        "pixel_comparison_note": pixel_comparison_note,
    }


def compare_video_files(original_path: str | Path, candidate_path: str | Path) -> dict:
    orig_meta = extract_video_metadata(original_path)
    cand_meta = extract_video_metadata(candidate_path)

    property_changes = []
    for key, label in [
        ("resolution", "Resolution (W x H)"),
        ("fps", "Frame Rate (FPS)"),
        ("frame_count", "Frame Count"),
        ("duration_sec", "Duration (sec)"),
        ("size_bytes", "File Size (Bytes)"),
    ]:
        if orig_meta[key] != cand_meta[key]:
            property_changes.append({
                "property": label,
                "original_value": str(orig_meta[key]),
                "modified_value": str(cand_meta[key]),
            })

    o_frames = {idx: fr for idx, fr in orig_meta["frames"]}
    c_frames = {idx: fr for idx, fr in cand_meta["frames"]}
    all_frame_indices = sorted(set(o_frames.keys()) | set(c_frames.keys()))

    changed_frame_indices = []
    for f_idx in all_frame_indices:
        if f_idx not in o_frames or f_idx not in c_frames:
            changed_frame_indices.append(f_idx)
            continue
        fr_o = o_frames[f_idx]
        fr_c = c_frames[f_idx]
        if fr_o.shape != fr_c.shape:
            changed_frame_indices.append(f_idx)
            continue
        mean_abs_diff = float(np.mean(np.abs(fr_o.astype(np.int16) - fr_c.astype(np.int16))))
        if mean_abs_diff > 0.5:
            changed_frame_indices.append(f_idx)

    changed_frames_count = len(changed_frame_indices)
    total_compared_frames = len(all_frame_indices)
    frame_summary = (
        f"{changed_frames_count} of {total_compared_frames} analyzed frame(s) changed"
        + (f" (indices: {changed_frame_indices[:15]})." if changed_frames_count > 0 else ".")
    )

    clean_orig_meta = {k: v for k, v in orig_meta.items() if k != "frames"}
    clean_cand_meta = {k: v for k, v in cand_meta.items() if k != "frames"}

    has_differences = bool(property_changes or changed_frames_count > 0)

    return {
        "file_type": "video",
        "has_differences": has_differences,
        "original_meta": clean_orig_meta,
        "candidate_meta": clean_cand_meta,
        "property_changes": property_changes,
        "changed_frames_count": changed_frames_count,
        "total_compared_frames": total_compared_frames,
        "changed_frame_indices": changed_frame_indices,
        "frame_summary": frame_summary,
    }


def compare_documents(file_type: str, original_path: str | Path, candidate_path: str | Path) -> dict:
    ft = file_type.lower().lstrip(".")
    if ft == "docx":
        return compare_docx_files(original_path, candidate_path)
    elif ft == "xlsx":
        return compare_xlsx_files(original_path, candidate_path)
    elif ft == "image":
        return compare_image_files(original_path, candidate_path)
    elif ft == "video":
        return compare_video_files(original_path, candidate_path)
    else:
        raise ValueError(f"Unsupported document type for comparison: {file_type}")
