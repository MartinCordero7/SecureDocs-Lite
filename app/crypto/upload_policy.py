"""Bounded TXT/PDF validation for the project's fictional document uploads."""
import re
from pathlib import PurePosixPath
from unicodedata import category, normalize

from werkzeug.utils import secure_filename

MAX_DOCUMENT_BYTES = 10 * 1024 * 1024
UPLOAD_OVERHEAD_BYTES = 64 * 1024
SUPPORTED_EXTENSIONS = frozenset({"txt", "pdf"})
DEFAULT_EXTENSIONS = "txt,pdf"
_WINDOWS_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", re.I)


class InvalidUpload(ValueError):
    """The provided file does not satisfy the documented upload policy."""


def configure_upload_policy(config):
    raw_limit = config["DOCUMENT_MAX_BYTES"]
    raw_extensions = config["DOCUMENT_ALLOWED_EXTENSIONS"]
    if isinstance(raw_limit, str) and len(raw_limit) <= 8 and re.fullmatch(r"[0-9]+", raw_limit):
        raw_limit = int(raw_limit)
    if type(raw_limit) is not int or not 1 <= raw_limit <= MAX_DOCUMENT_BYTES:
        raise RuntimeError("DOCUMENT_MAX_BYTES debe estar entre 1 y 10485760.")
    if not isinstance(raw_extensions, str):
        raise RuntimeError("DOCUMENT_ALLOWED_EXTENSIONS debe ser una lista separada por comas.")
    extensions = frozenset(part.strip().lower() for part in raw_extensions.split(","))
    if not extensions <= SUPPORTED_EXTENSIONS:
        raise RuntimeError("DOCUMENT_ALLOWED_EXTENSIONS admite únicamente txt y pdf.")
    config["DOCUMENT_MAX_BYTES"] = raw_limit
    config["DOCUMENT_ALLOWED_EXTENSIONS"] = ",".join(sorted(extensions))


def validate_upload(data, filename, *, max_bytes, allowed_extensions):
    if not data:
        raise InvalidUpload("El archivo está vacío.")
    if len(data) > max_bytes:
        raise InvalidUpload("El archivo supera el límite configurado.")
    if (not filename or len(filename) > 180 or filename != filename.strip()
            or filename.startswith(".") or filename.endswith(".")
            or any(c in "/\\:<>|\"?*" or category(c).startswith("C") for c in filename)):
        raise InvalidUpload("Nombre de archivo inseguro.")
    # Werkzeug prefixes device names on Windows (NUL.txt -> _NUL.txt),
    # so reject the original normalized device name before sanitizing it.
    normalized = normalize("NFKD", filename).encode("ascii", "ignore").decode("ascii")
    if _WINDOWS_DEVICE.fullmatch(normalized.split(".", 1)[0].strip(" .")):
        raise InvalidUpload("Nombre de archivo inseguro.")
    safe_name = secure_filename(filename)
    stem, separator, _ = safe_name.rpartition(".")
    if (not separator or not stem or len(safe_name) > 180
            or _WINDOWS_DEVICE.fullmatch(stem.split(".", 1)[0])):
        raise InvalidUpload("Nombre de archivo inseguro.")
    extension = PurePosixPath(safe_name).suffix[1:].lower()
    if extension not in allowed_extensions:
        raise InvalidUpload("Formato de archivo no permitido.")
    if extension == "txt":
        try:
            content = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise InvalidUpload("El TXT debe contener texto UTF-8.") from None
        if not content.strip() or any(category(c).startswith("C") and c not in "\t\r\n" for c in content):
            raise InvalidUpload("El TXT contiene controles no permitidos o no tiene texto.")
        if data.startswith(b"%PDF-"):
            raise InvalidUpload("La extensión no coincide con el contenido.")
    elif extension == "pdf":
        # Check the document envelope only. Do not render or execute PDF content.
        trailer = data[-2048:]
        offset_match = re.search(rb"(?:\r\n|\n|\r)startxref[ \t\r\n]+([0-9]{1,9})[ \t\r\n]+%%EOF[ \t\r\n]*\Z", trailer)
        if not re.match(rb"%PDF-(?:1\.[0-7]|2\.0)(?:\r\n|\n|\r)", data) or not offset_match:
            raise InvalidUpload("El archivo no tiene la estructura básica de un PDF.")
        offset = int(offset_match[1])
        # Both traditional xref tables and xref streams are permitted.
        if offset < 9 or offset >= len(data) - len(trailer) + offset_match.start() or not re.match(
                rb"(?:xref[\x00\t\r\n ]|[0-9]+[ \t]+[0-9]+[ \t]+obj\b)", data[offset:offset + 64]):
            raise InvalidUpload("El archivo no tiene la estructura básica de un PDF.")
    return safe_name
