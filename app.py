"""
app.py
DocShield - Document, Image & Video Integrity / Tampering Detection System
Streamlit Web Application with a dark cybersecurity interface.
"""

from datetime import datetime, timezone
from pathlib import Path
import tempfile
import uuid
import pandas as pd
import streamlit as st

from comparison import compare_documents
from database import (
    DB_PATH,
    get_all_registered_names,
    get_connection,
    get_dashboard_metrics,
    get_document_by_id,
    init_db,
    list_registered_documents,
    list_verification_logs,
    record_verification_attempt,
)
from document_handler import (
    ALLOWED_EXTENSIONS,
    build_unique_display_name,
    ensure_storage_dirs,
    get_category_from_ext,
    get_file_extension,
    save_original_snapshot,
    validate_uploaded_file,
)
from integrity_checker import compute_sha256_bytes, generate_record_hmac, get_or_create_hmac_key

UPLOAD_TYPES = [ext.lstrip(".") for ext in sorted(ALLOWED_EXTENSIONS)]

st.set_page_config(
    page_title="DocShield | Document, Image & Video Integrity Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    .stApp {
        background-color: #0b0f19;
        color: #e6edf3;
    }
    [data-testid="stSidebar"] {
        background-color: #111827;
        border-right: 1px solid #1f2937;
    }
    .hero-banner {
        background: linear-gradient(135deg, #111827 0%, #0f2438 100%);
        border: 1px solid #1e3a5f;
        border-radius: 12px;
        padding: 20px 24px;
        margin-bottom: 20px;
    }
    .hero-title {
        font-size: 1.85rem;
        font-weight: 700;
        color: #38bdf8;
        margin: 0 0 6px 0;
    }
    .hero-subtitle {
        color: #9ca3af;
        font-size: 0.98rem;
        margin: 0;
    }
    .status-verified {
        background-color: rgba(16, 185, 129, 0.14);
        border: 1px solid #10b981;
        color: #34d399;
        padding: 14px 18px;
        border-radius: 10px;
        font-weight: 600;
        margin: 12px 0;
    }
    .status-tampered {
        background-color: rgba(239, 68, 68, 0.15);
        border: 1px solid #ef4444;
        color: #f87171;
        padding: 14px 18px;
        border-radius: 10px;
        font-weight: 600;
        margin: 12px 0;
    }
    .info-box {
        background-color: #111827;
        border-left: 4px solid #38bdf8;
        border-radius: 8px;
        padding: 14px 16px;
        margin: 10px 0;
        color: #cbd5e1;
    }
    .hash-code {
        font-family: "Consolas", "Courier New", monospace;
        background-color: #090d16;
        border: 1px solid #1f2937;
        padding: 8px 12px;
        border-radius: 6px;
        color: #7dd3fc;
        word-break: break-all;
        font-size: 0.88rem;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

ensure_storage_dirs()
init_db()


def render_header(title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="hero-banner">
            <div class="hero-title">{title}</div>
            <div class="hero-subtitle">{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_dashboard() -> None:
    render_header(
        "🛡️ DocShield — Security Operations & Integrity Overview",
        "Real-time monitoring of registered baseline files (.docx, .xlsx, images, and videos), SHA-256 digests, and verification outcomes.",
    )

    metrics = get_dashboard_metrics()
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Registered Files", metrics["total_registered"])
    col2.metric("Verification Attempts", metrics["total_verification_attempts"])
    col3.metric("Verified Matches", metrics["verified_attempts"])
    col4.metric("Tampering Alerts", metrics["tampered_attempts"])

    st.markdown("---")

    col_chart, col_recent = st.columns([1.1, 1.4])

    with col_chart:
        st.subheader("📊 Verification Outcome Summary")
        chart_df = pd.DataFrame({
            "Outcome": ["Verified", "Tampering Detected"],
            "Count": [metrics["verified_attempts"], metrics["tampered_attempts"]],
        })
        if metrics["total_verification_attempts"] > 0:
            st.bar_chart(chart_df.set_index("Outcome"), height=260)
        else:
            st.info("No verification attempts recorded yet. Register a file and run a check under 'Verify Document'.")

    with col_recent:
        st.subheader("📁 Registered Baseline Files")
        docs = list_registered_documents()
        if docs:
            table_rows = [
                {
                    "ID": d["doc_id"],
                    "Name": d["display_name"],
                    "Category": d["file_type"].upper(),
                    "HMAC": "VALID" if d["hmac_valid"] else "ALERT",
                    "Latest Status": d["last_status"],
                    "Registered (UTC)": d["registered_at"],
                }
                for d in docs
            ]
            st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No files registered yet. Go to **Register Document** to establish your first trusted baseline.")


def render_register_page() -> None:
    render_header(
        "📥 Register Original File (Baseline Creation)",
        "Upload a Word (.docx), Excel (.xlsx), Image (.png, .jpg, .jpeg, .webp, .bmp), or Video (.mp4, .avi, .mov, .mkv) file to compute its SHA-256 hash, sign with HMAC-SHA256, and save a snapshot.",
    )

    st.markdown(
        """
        <div class="info-box">
            <strong>Important Security Note:</strong> First-time registration establishes the <strong>trusted baseline</strong>.
            Uploading a file for the first time does <em>not</em> prove a file was authentic before upload—it records the current state
            as the reference baseline for future verification.
        </div>
        """,
        unsafe_allow_html=True,
    )

    uploaded_file = st.file_uploader(
        "Select a Word (.docx), Excel (.xlsx), Image, or Video file",
        type=UPLOAD_TYPES,
        key="register_uploader",
    )

    if uploaded_file is not None:
        raw_bytes = uploaded_file.getvalue()
        is_valid, validation_msg = validate_uploaded_file(uploaded_file.name, raw_bytes)

        if not is_valid:
            st.error(f"Validation Failed: {validation_msg}")
            return

        st.success(validation_msg)
        ext = get_file_extension(uploaded_file.name)
        category = get_category_from_ext(ext)

        if category == "image":
            st.image(raw_bytes, caption=f"Preview: {uploaded_file.name}", width=320)
        elif category == "video":
            st.video(raw_bytes)

        preview_hash = compute_sha256_bytes(raw_bytes)
        st.markdown("**Computed SHA-256 Digest:**")
        st.markdown(f'<div class="hash-code">{preview_hash}</div>', unsafe_allow_html=True)

        existing_names = get_all_registered_names()
        suggested_name = build_unique_display_name(uploaded_file.name, existing_names)
        if suggested_name != uploaded_file.name:
            st.warning(
                f"A file named '{uploaded_file.name}' is already registered. "
                f"To prevent overwriting existing records, it will be saved as '{suggested_name}'."
            )

        if st.button("🔒 Register Baseline File", type="primary"):
            try:
                existing_now = get_all_registered_names()
                final_name = build_unique_display_name(uploaded_file.name, existing_now)
                record_id = f"DOC-{uuid.uuid4().hex[:10].upper()}"
                snap_path = save_original_snapshot(record_id, final_name, raw_bytes)

                init_db(DB_PATH)
                registered_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                hmac_sig = generate_record_hmac(
                    doc_id=record_id,
                    original_filename=final_name,
                    sha256_hash=preview_hash,
                    registered_at=registered_at,
                    secret_key=get_or_create_hmac_key(),
                )
                with get_connection(DB_PATH) as conn:
                    conn.execute(
                        """
                        INSERT INTO documents (
                            doc_id, display_name, original_filename, file_type,
                            sha256_hash, hmac_signature, snapshot_path, file_size_bytes,
                            registered_at, last_status, last_checked_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            record_id,
                            final_name,
                            uploaded_file.name,
                            category,
                            preview_hash,
                            hmac_sig,
                            str(snap_path),
                            len(raw_bytes),
                            registered_at,
                            "BASELINE REGISTERED",
                            None,
                        ),
                    )
                    conn.commit()

                st.success(f"File registered successfully as **{final_name}** (ID: `{record_id}`).")
                st.write(f"**Protected Snapshot Saved:** `{snap_path.name}`")
            except Exception as exc:
                st.error(f"Registration error: {exc}")


def render_verify_page() -> None:
    render_header(
        "🔍 Verify Integrity & Compare Changes",
        "Select a registered baseline file and upload a candidate file to verify its SHA-256 hash and inspect detailed differences.",
    )

    docs = list_registered_documents()
    if not docs:
        st.info("No registered baseline files found. Please register a file first under **Register Document**.")
        return

    doc_options = {f"{d['display_name']} [{d['file_type'].upper()}] ({d['doc_id']})": d["doc_id"] for d in docs}
    selected_label = st.selectbox("Choose Registered Baseline File", list(doc_options.keys()))
    selected_doc_id = doc_options[selected_label]
    baseline_doc = get_document_by_id(selected_doc_id)

    if not baseline_doc:
        st.error("Unable to load selected baseline record.")
        return

    if not baseline_doc["hmac_valid"]:
        st.error(
            "⚠️ Database Record HMAC Check Failed! The stored baseline hash or metadata in SQLite may have been altered outside DocShield."
        )

    st.markdown("**Baseline SHA-256 Hash (Never Overwritten):**")
    st.markdown(f'<div class="hash-code">{baseline_doc["sha256_hash"]}</div>', unsafe_allow_html=True)

    candidate_file = st.file_uploader(
        f"Upload candidate file to verify against '{baseline_doc['display_name']}'",
        type=UPLOAD_TYPES,
        key="verify_uploader",
    )

    if candidate_file is not None:
        cand_bytes = candidate_file.getvalue()
        is_valid, msg = validate_uploaded_file(candidate_file.name, cand_bytes)
        if not is_valid:
            st.error(f"Candidate File Invalid: {msg}")
            return

        cand_ext = get_file_extension(candidate_file.name)
        cand_category = get_category_from_ext(cand_ext)
        if cand_category != baseline_doc["file_type"]:
            st.error(
                f"File category mismatch: Baseline is **{baseline_doc['file_type'].upper()}**, "
                f"but uploaded file is **{cand_category.upper()}**."
            )
            return

        if st.button("🛡️ Run Integrity Verification", type="primary"):
            cand_hash = compute_sha256_bytes(cand_bytes)
            expected_hash = baseline_doc["sha256_hash"]
            is_match = (cand_hash == expected_hash)

            st.markdown("**Uploaded File SHA-256 Hash:**")
            st.markdown(f'<div class="hash-code">{cand_hash}</div>', unsafe_allow_html=True)

            with tempfile.NamedTemporaryFile(delete=False, suffix=cand_ext) as tmp_cand:
                tmp_cand.write(cand_bytes)
                tmp_cand_path = Path(tmp_cand.name)

            try:
                snapshot_path = Path(baseline_doc["snapshot_path"])
                diff_report = compare_documents(baseline_doc["file_type"], snapshot_path, tmp_cand_path)
            finally:
                if tmp_cand_path.exists():
                    try:
                        tmp_cand_path.unlink()
                    except OSError:
                        pass

            if is_match and not diff_report["has_differences"]:
                status = "VERIFIED"
                summary = "SHA-256 hash matches registered baseline and no differences found."
                record_verification_attempt(
                    doc_id=baseline_doc["doc_id"],
                    display_name=baseline_doc["display_name"],
                    computed_sha256=cand_hash,
                    expected_sha256=expected_hash,
                    status=status,
                    summary=summary,
                )
                st.markdown(
                    '<div class="status-verified">✅ VERIFIED — File matches the registered SHA-256 baseline with no detected modifications.</div>',
                    unsafe_allow_html=True,
                )
            else:
                status = "TAMPERING DETECTED"
                if not is_match and not diff_report["has_differences"]:
                    summary = (
                        "File-level SHA-256 hash changed even though extracted content/frames appear identical "
                        "(likely metadata, container tags, or re-encoding)."
                    )
                else:
                    summary = "Content, frame/pixel, or hash mismatch detected against preserved original snapshot."

                record_verification_attempt(
                    doc_id=baseline_doc["doc_id"],
                    display_name=baseline_doc["display_name"],
                    computed_sha256=cand_hash,
                    expected_sha256=expected_hash,
                    status=status,
                    summary=summary,
                )
                st.markdown(
                    '<div class="status-tampered">🚨 TAMPERING DETECTED — Uploaded file differs from the registered baseline.</div>',
                    unsafe_allow_html=True,
                )
                st.warning(summary)

                st.subheader("🔎 Detailed Comparison Against Original Snapshot")
                if diff_report["file_type"] == "docx":
                    if diff_report["modified_paragraphs"]:
                        st.markdown("**Modified Paragraphs**")
                        st.dataframe(pd.DataFrame(diff_report["modified_paragraphs"]), use_container_width=True, hide_index=True)
                    if diff_report["added_paragraphs"]:
                        st.markdown("**Added Paragraphs**")
                        st.dataframe(pd.DataFrame(diff_report["added_paragraphs"]), use_container_width=True, hide_index=True)
                    if diff_report["deleted_paragraphs"]:
                        st.markdown("**Deleted Paragraphs**")
                        st.dataframe(pd.DataFrame(diff_report["deleted_paragraphs"]), use_container_width=True, hide_index=True)
                    if diff_report["table_changes"]:
                        st.markdown("**Table Modifications**")
                        st.dataframe(pd.DataFrame(diff_report["table_changes"]), use_container_width=True, hide_index=True)

                elif diff_report["file_type"] == "xlsx":
                    if diff_report["added_sheets"]:
                        st.write("**Added Worksheets:**", ", ".join(diff_report["added_sheets"]))
                    if diff_report["deleted_sheets"]:
                        st.write("**Deleted Worksheets:**", ", ".join(diff_report["deleted_sheets"]))
                    if diff_report["dimension_changes"]:
                        st.markdown("**Worksheet Dimension Changes (Rows / Columns)**")
                        st.dataframe(pd.DataFrame(diff_report["dimension_changes"]), use_container_width=True, hide_index=True)
                    if diff_report["modified_cells"]:
                        st.markdown("**Modified Cells (Worksheet & Exact Cell Address)**")
                        st.dataframe(pd.DataFrame(diff_report["modified_cells"]), use_container_width=True, hide_index=True)

                elif diff_report["file_type"] == "image":
                    st.write("**Pixel Diff Summary:**", diff_report["pixel_comparison_note"])
                    meta_df = pd.DataFrame([
                        {
                            "Version": "Original Snapshot",
                            "Format": diff_report["original_meta"]["format"],
                            "Mode": diff_report["original_meta"]["mode"],
                            "Dimensions": diff_report["original_meta"]["dimensions"],
                            "Size (Bytes)": diff_report["original_meta"]["size_bytes"],
                        },
                        {
                            "Version": "Uploaded Candidate",
                            "Format": diff_report["candidate_meta"]["format"],
                            "Mode": diff_report["candidate_meta"]["mode"],
                            "Dimensions": diff_report["candidate_meta"]["dimensions"],
                            "Size (Bytes)": diff_report["candidate_meta"]["size_bytes"],
                        },
                    ])
                    st.dataframe(meta_df, use_container_width=True, hide_index=True)
                    if diff_report["property_changes"]:
                        st.markdown("**Detected Image Property Changes**")
                        st.dataframe(pd.DataFrame(diff_report["property_changes"]), use_container_width=True, hide_index=True)

                    img_col1, img_col2 = st.columns(2)
                    with img_col1:
                        st.image(str(snapshot_path), caption="Original Snapshot", width=320)
                    with img_col2:
                        st.image(cand_bytes, caption="Uploaded Candidate", width=320)

                elif diff_report["file_type"] == "video":
                    st.write("**Frame Diff Summary:**", diff_report["frame_summary"])
                    vid_meta_df = pd.DataFrame([
                        {
                            "Version": "Original Snapshot",
                            "Format": diff_report["original_meta"]["format"],
                            "Resolution": diff_report["original_meta"]["resolution"],
                            "FPS": diff_report["original_meta"]["fps"],
                            "Frames": diff_report["original_meta"]["frame_count"],
                            "Duration (s)": diff_report["original_meta"]["duration_sec"],
                            "Size (Bytes)": diff_report["original_meta"]["size_bytes"],
                        },
                        {
                            "Version": "Uploaded Candidate",
                            "Format": diff_report["candidate_meta"]["format"],
                            "Resolution": diff_report["candidate_meta"]["resolution"],
                            "FPS": diff_report["candidate_meta"]["fps"],
                            "Frames": diff_report["candidate_meta"]["frame_count"],
                            "Duration (s)": diff_report["candidate_meta"]["duration_sec"],
                            "Size (Bytes)": diff_report["candidate_meta"]["size_bytes"],
                        },
                    ])
                    st.dataframe(vid_meta_df, use_container_width=True, hide_index=True)
                    if diff_report["property_changes"]:
                        st.markdown("**Detected Video Property Changes**")
                        st.dataframe(pd.DataFrame(diff_report["property_changes"]), use_container_width=True, hide_index=True)


def render_history_page() -> None:
    render_header(
        "📜 Document & Verification History",
        "Audit log of all verification checks, timestamps, hash comparisons, and outcomes.",
    )

    logs = list_verification_logs()
    if not logs:
        st.info("No verification history entries yet.")
        return

    st.dataframe(pd.DataFrame(logs), use_container_width=True, hide_index=True)


def render_about_page() -> None:
    render_header(
        "ℹ️ About DocShield",
        "Architecture, cryptographic integrity concepts, and viva defense guide for DocShield.",
    )

    st.markdown(
        """
        ### How DocShield Works
        1. **Baseline Registration:** When a `.docx`, `.xlsx`, image (`.png`, `.jpg`, `.jpeg`, `.webp`, `.bmp`), or video (`.mp4`, `.avi`, `.mov`, `.mkv`) file is registered, DocShield computes its **SHA-256** hash, saves a protected snapshot in `snapshots/`, and signs the SQLite record using **HMAC-SHA256** with a key stored outside the public source code (`data/.hmac_secret.key` or `DOCSHIELD_HMAC_KEY`).
        2. **Important Limitations & Security Notes:**
           - **First-Time Upload ≠ Proven Authenticity:** Registering a file establishes a baseline from that point onward; it does not prove prior origin before registration.
           - **Hash Sensitivity to Metadata/Formatting/Re-encoding:** A file-level SHA-256 hash can change even when visible content/frames look similar—for instance, due to metadata, container headers, compression/re-encoding, or formatting edits.
           - **Snapshot Comparison:** Detailed comparisons check paragraphs/tables in Word, sheets/cells in Excel, dimensions/pixels in images, and resolution/FPS/frame count/frames in videos against the preserved original snapshot.
           - **Immutable Baseline Hash:** Verification logs every attempt in SQLite without ever overwriting the original registered SHA-256 hash.
        """
    )


def main() -> None:
    st.sidebar.markdown("## 🛡️ DocShield Navigation")
    page = st.sidebar.radio(
        "Go to",
        [
            "Dashboard",
            "Register Document",
            "Verify Document",
            "Document History",
            "About Project",
        ],
        label_visibility="collapsed",
    )

    st.sidebar.markdown("---")
    st.sidebar.caption("Supported: `.docx`, `.xlsx`, Images, Videos")
    st.sidebar.caption("Integrity Stack: SHA-256 + HMAC + SQLite")

    if page == "Dashboard":
        render_dashboard()
    elif page == "Register Document":
        render_register_page()
    elif page == "Verify Document":
        render_verify_page()
    elif page == "Document History":
        render_history_page()
    elif page == "About Project":
        render_about_page()


if __name__ == "__main__":
    main()
