import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Tuple

from utils.config import (
    ALLOWED_EXTENSIONS,
    MAX_UPLOAD_SIZE_BYTES,
    MAX_UPLOAD_SIZE_MB,
    UPLOADS_DIR,
)
from utils.logger import get_logger

logger = get_logger("cybercage.validator")

# Valid 4-byte binary headers for PCAP (microsecond/nanosecond, big/little endian) and PCAPNG
VALID_MAGIC_HEADERS = {
    b"\xd4\xc3\xb2\xa1": "PCAP (Little-Endian, Microsecond)",
    b"\xa1\xb2\xc3\xd4": "PCAP (Big-Endian, Microsecond)",
    b"\x4d\x3c\xb2\xa1": "PCAP (Little-Endian, Nanosecond)",
    b"\xa1\xb2\x3c\x4d": "PCAP (Big-Endian, Nanosecond)",
    b"\x0a\x0d\x0d\x0a": "PCAPNG (Section Header Block)",
}


def sanitize_filename(raw_filename: str) -> str:
    """
    Strip directory traversal sequences and replace unsafe characters.
    Returns a safe, timestamp-prefixed filename.
    """
    # Extract only the base filename, stripping any '../' or '/' paths
    base_name = Path(raw_filename).name.strip()

    # Replace any character other than alphanumeric, dot, underscore, or hyphen
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base_name)

    # Prevent hidden files or empty names
    cleaned = cleaned.lstrip(".")
    if not cleaned:
        cleaned = "capture.pcap"

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{timestamp}_{cleaned}"


def format_file_size(size_bytes: int) -> str:
    """Convert raw byte count into a human-readable string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"
    return f"{size_bytes / (1024 * 1024):.2f} MB"


def _inspect_with_capinfos(file_path: Path) -> Tuple[bool, str, dict[str, Any]]:
    """
    Run capinfos to validate packet structure and extract basic capture metadata.
    """
    try:
        result = subprocess.run(
            ["capinfos", "-M", str(file_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except FileNotFoundError:
        logger.error("capinfos binary not found on system.")
        return False, "System validation tool 'capinfos' is missing.", {}
    except subprocess.TimeoutExpired:
        logger.error("capinfos timed out validating %s", file_path.name)
        return False, "Capture validation timed out (file may be malformed).", {}

    if result.returncode != 0:
        err_detail = result.stderr.strip() or "Corrupted or unreadable capture structure."
        logger.warning("capinfos rejected %s: %s", file_path.name, err_detail)
        return False, f"Corrupted or invalid PCAP file: {err_detail}", {}

    parsed_info: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if ":" in line:
            key, val = line.split(":", 1)
            parsed_info[key.strip().lower()] = val.strip()

    raw_packets = parsed_info.get("number of packets", "0")
    try:
        # Handle formats like "1,250" or "1250"
        packet_count = int(raw_packets.replace(",", "").split()[0])
    except (ValueError, IndexError):
        packet_count = 0

    if packet_count <= 0:
        return False, "The uploaded capture contains 0 packets.", {}

    metadata = {
        "file_type": parsed_info.get("file type", "Unknown"),
        "encapsulation": parsed_info.get("file encapsulation", "Unknown"),
        "packet_count": packet_count,
        "duration": parsed_info.get("capture duration", "Unknown"),
    }
    return True, "Capture structure verified.", metadata


def validate_pcap_file(file_path: Path) -> Tuple[bool, str, dict[str, Any]]:
    """
    Validate an existing PCAP/PCAPNG file on disk across extension, size,
    magic bytes, and capinfos structural checks.
    """
    if not file_path.exists() or not file_path.is_file():
        return False, "File does not exist on disk.", {}

    ext = file_path.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return (
            False,
            f"Unsupported file extension '{ext}'. Only .pcap and .pcapng are allowed.",
            {},
        )

    size_bytes = file_path.stat().st_size
    if size_bytes == 0:
        return False, "Uploaded file is empty (0 bytes).", {}

    if size_bytes > MAX_UPLOAD_SIZE_BYTES:
        return (
            False,
            f"File size ({format_file_size(size_bytes)}) exceeds the {MAX_UPLOAD_SIZE_MB} MB limit.",
            {},
        )

    # Check 4-byte binary magic header
    try:
        with open(file_path, "rb") as f:
            header = f.read(4)
    except OSError as exc:
        logger.error("Failed reading header of %s: %s", file_path.name, exc)
        return False, "Unable to read file header.", {}

    magic_desc = VALID_MAGIC_HEADERS.get(header)
    if not magic_desc:
        logger.warning("Invalid PCAP magic bytes (%s) in %s", header.hex(), file_path.name)
        return (
            False,
            "Invalid PCAP/PCAPNG binary signature. The file is not a valid packet capture.",
            {},
        )

    # Validate internal packet structure via capinfos
    is_valid, message, cap_meta = _inspect_with_capinfos(file_path)
    if not is_valid:
        return False, message, {}

    metadata = {
        "saved_filename": file_path.name,
        "file_path": str(file_path.resolve()),
        "size_bytes": size_bytes,
        "size_human": format_file_size(size_bytes),
        "header_format": magic_desc,
        **cap_meta,
    }
    return True, "Valid PCAP/PCAPNG file verified.", metadata


def save_and_validate_upload(uploaded_file: Any) -> Tuple[bool, str, dict[str, Any]]:
    """
    Safely save a Streamlit UploadedFile into UPLOADS_DIR, validate it,
    and remove it immediately if validation fails.
    """
    original_name = getattr(uploaded_file, "name", "")
    file_size = getattr(uploaded_file, "size", 0)

    if not original_name:
        return False, "No file name provided.", {}

    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        logger.warning("Rejected upload with invalid extension: %s", original_name)
        return (
            False,
            f"Invalid file type '{ext}'. Please upload a .pcap or .pcapng file.",
            {},
        )

    if file_size == 0:
        return False, "Uploaded file is empty (0 bytes).", {}

    if file_size > MAX_UPLOAD_SIZE_BYTES:
        logger.warning("Rejected oversized upload: %s (%d bytes)", original_name, file_size)
        return (
            False,
            f"File size ({format_file_size(file_size)}) exceeds the maximum limit of {MAX_UPLOAD_SIZE_MB} MB.",
            {},
        )

    safe_name = sanitize_filename(original_name)
    dest_path = (UPLOADS_DIR / safe_name).resolve()

    # Strict path traversal verification
    if dest_path.parent != UPLOADS_DIR.resolve():
        logger.error("Path traversal attempt blocked for filename: %s", original_name)
        return False, "Security violation: unsafe file path detected.", {}

    try:
        dest_path.write_bytes(uploaded_file.getvalue())
    except OSError as exc:
        logger.error("Failed to save uploaded file %s: %s", safe_name, exc)
        return False, "Internal error saving uploaded file.", {}

    is_valid, message, metadata = validate_pcap_file(dest_path)
    if not is_valid:
        # Remove invalid or corrupted capture from uploads directory
        dest_path.unlink(missing_ok=True)
        logger.warning("Deleted invalid upload %s: %s", safe_name, message)
        return False, message, {}

    metadata["original_filename"] = Path(original_name).name
    logger.info(
        "Validated upload: original='%s' saved='%s' packets=%s size=%s",
        metadata["original_filename"],
        safe_name,
        metadata["packet_count"],
        metadata["size_human"],
    )
    return True, message, metadata
