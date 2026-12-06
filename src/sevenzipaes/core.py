"""7z archive gate: signature, encoded header, coder graph and file sizes."""

from __future__ import annotations

ERROR = "invalid 7z archive"
STAGES = ("signature", "header", "folders", "files", "policy")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MAJOR = 0
MINOR = 4
HEADER_METHODS = ("aes", "lzma2")
CODER_METHODS = ("copy", "lzma2", "aes")
STRENGTHS = (128, 192, 256)
AES_STRENGTH = 256
MAX_FOLDERS = 8
MAX_FILES = 8
MAX_CODERS = 3
MAX_NAME = 64
MAX_UINT32 = 4294967295
MAX_BYTES = 1000000

BLOCKS = ("signature", "header", "folders", "files")


class Reject(ValueError):
    """Validation failure that remembers the stage which rejected the input."""

    def __init__(self, stage):
        super().__init__(ERROR)
        self.stage = stage


def _count(value, low, high, stage):
    if not isinstance(value, int) or isinstance(value, bool):
        raise Reject(stage)
    if not low <= value <= high:
        raise Reject(stage)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the archive budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "version": [MAJOR, MINOR],
        "header_methods": list(HEADER_METHODS),
        "coder_methods": list(CODER_METHODS),
        "strengths": list(STRENGTHS),
        "max_folders": MAX_FOLDERS,
        "max_files": MAX_FILES,
    }


def _signature_record(archive):
    """Top level shape and the version record; major and minor must both match."""
    if not isinstance(archive, dict) or set(archive) != set(BLOCKS):
        raise Reject("signature")
    signature = archive["signature"]
    if not isinstance(signature, dict) or set(signature) != {"major", "minor"}:
        raise Reject("signature")
    major = _count(signature["major"], 0, 99, "signature")
    minor = _count(signature["minor"], 0, 99, "signature")
    if major != MAJOR or minor != MINOR:
        raise Reject("signature")
    return major, minor


def _header_shape(header):
    """Field shapes of the header record, without the encoded/plain coherence."""
    if not isinstance(header, dict) or set(header) != {"encoded", "crc", "method"}:
        raise Reject("header")
    if not isinstance(header["encoded"], bool):
        raise Reject("header")
    crc = _count(header["crc"], 0, MAX_UINT32, "header")
    method = header["method"]
    if method is not None and (
        not isinstance(method, str) or method not in HEADER_METHODS
    ):
        raise Reject("header")
    return {"encoded": header["encoded"], "crc": crc, "method": method}


def _header_checked(archive):
    """Header semantics: encoded headers are AES with a CRC, plain ones name no method."""
    _signature_record(archive)
    header = _header_shape(archive["header"])
    if header["encoded"]:
        if header["method"] != "aes" or header["crc"] == 0:
            raise Reject("header")
    elif header["method"] is not None:
        raise Reject("header")
    return header


def _coder_shape(coder):
    if not isinstance(coder, dict) or set(coder) != {"method", "strength"}:
        raise Reject("folders")
    method = coder["method"]
    if not isinstance(method, str) or method not in CODER_METHODS:
        raise Reject("folders")
    strength = coder["strength"]
    if strength is not None:
        if isinstance(strength, bool) or not isinstance(strength, int):
            raise Reject("folders")
        if strength not in STRENGTHS:
            raise Reject("folders")
    return {"method": method, "strength": strength}


def _folder_shape(raw):
    """Field shapes of one folder and its coder chain, without the chain order."""
    if not isinstance(raw, dict):
        raise Reject("folders")
    if set(raw) != {"coders", "packed", "unpacked", "crc"}:
        raise Reject("folders")
    coders = raw["coders"]
    if not isinstance(coders, list) or not 1 <= len(coders) <= MAX_CODERS:
        raise Reject("folders")
    return {
        "coders": [_coder_shape(coder) for coder in coders],
        "packed": _count(raw["packed"], 0, MAX_BYTES, "folders"),
        "unpacked": _count(raw["unpacked"], 0, MAX_BYTES, "folders"),
        "crc": _count(raw["crc"], 0, MAX_UINT32, "folders"),
    }


def _folder_checked(raw):
    """Coder chain semantics: AES is the single outermost coder, keyed with 256 bits."""
    folder = _folder_shape(raw)
    rows = folder["coders"]
    aes_positions = [index for index, row in enumerate(rows) if row["method"] == "aes"]
    if aes_positions:
        if len(aes_positions) != 1 or aes_positions[0] != len(rows) - 1:
            raise Reject("folders")
        if rows[-1]["strength"] != AES_STRENGTH:
            raise Reject("folders")
        if any(row["strength"] is not None for row in rows[:-1]):
            raise Reject("folders")
    elif any(row["strength"] is not None for row in rows):
        raise Reject("folders")
    return folder


def _folder_list_shape(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_FOLDERS:
        raise Reject("folders")
    return raw


def _valid_name(name):
    """Printable ASCII, 1..64 chars, no traversal segments, no edge or backslash."""
    if not isinstance(name, str) or not 1 <= len(name) <= MAX_NAME:
        return False
    if any(not 0x20 <= ord(char) <= 0x7E for char in name):
        return False
    if name.startswith("/") or name.endswith("/") or "\\" in name:
        return False
    if any(part == ".." for part in name.split("/")):
        return False
    return True


def _file_shape(raw):
    if not isinstance(raw, dict):
        raise Reject("files")
    if set(raw) != {"name", "size", "folder", "crc"}:
        raise Reject("files")
    if not isinstance(raw["name"], str):
        raise Reject("files")
    return {
        "name": raw["name"],
        "size": _count(raw["size"], 0, MAX_BYTES, "files"),
        "folder": _count(raw["folder"], 0, MAX_FOLDERS - 1, "files"),
        "crc": _count(raw["crc"], 0, MAX_UINT32, "files"),
    }


def _file_checked(raw, folder_count):
    """One file must name a real folder and carry a safe, printable name."""
    file = _file_shape(raw)
    if not _valid_name(file["name"]):
        raise Reject("files")
    if file["folder"] >= folder_count:
        raise Reject("files")
    return file


def _file_list_shape(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_FILES:
        raise Reject("files")
    return raw


def _file_set(archive, folders):
    """Checked files and their per folder byte totals; totals must equal unpacked."""
    files = [
        _file_checked(raw, len(folders))
        for raw in _file_list_shape(archive["files"])
    ]
    totals = {}
    for file in files:
        totals[file["folder"]] = totals.get(file["folder"], 0) + file["size"]
    for index, folder in enumerate(folders):
        if totals.get(index, 0) != folder["unpacked"]:
            raise Reject("files")
    return files, totals


def parse_archive(archive):
    """Validate the signature record, the header and the folder and file shapes."""
    major, minor = _signature_record(archive)
    header = _header_shape(archive["header"])
    folders = [_folder_shape(raw) for raw in _folder_list_shape(archive["folders"])]
    files = [_file_shape(raw) for raw in _file_list_shape(archive["files"])]
    return {
        "major": major,
        "minor": minor,
        "encoded": header["encoded"],
        "header_crc": header["crc"],
        "header_method": header["method"],
        "folders": folders,
        "files": files,
    }


def header_state(archive):
    """Header of one archive: encrypted headers must be AES and carry a CRC."""
    header = _header_checked(archive)
    if header["encoded"]:
        return {"encoded": True, "method": "aes", "crc": header["crc"]}
    return {"encoded": False, "method": None, "crc": 0}


def folder_summary(folder):
    """Coder chain of one folder: AES is the last stage and uses a 256 bit key."""
    state = _folder_checked(folder)
    methods = [coder["method"] for coder in state["coders"]]
    if "aes" in methods:
        return {"aes": True, "strength": AES_STRENGTH, "methods": methods}
    return {"aes": False, "strength": None, "methods": methods}


def file_totals(archive):
    """Per folder byte totals; names stay inside the archive and must add up."""
    major, minor = _signature_record(archive)
    _header_shape(archive["header"])
    folders = [_folder_shape(raw) for raw in _folder_list_shape(archive["folders"])]
    files, totals = _file_set(archive, folders)
    return totals


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "policy": policy,
        "folders": 0,
        "files": 0,
        "aes": 0,
        "bytes": 0,
        "encoded": False,
        "methods": [],
    }


def check_archive(archive, policy=DEFAULT_POLICY):
    """Run signature, header, folders, files and the sealing policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    reasons = {
        "signature": "signature_shape",
        "header": "header_shape",
        "folders": "coder_chain",
        "files": "file_layout",
    }
    try:
        _signature_record(archive)
        header = _header_checked(archive)
    except Reject as exc:
        return _reject(exc.stage, reasons[exc.stage], policy)
    try:
        folders = [
            _folder_checked(raw) for raw in _folder_list_shape(archive["folders"])
        ]
    except Reject as exc:
        return _reject(exc.stage, reasons[exc.stage], policy)
    try:
        files, totals = _file_set(archive, folders)
    except Reject as exc:
        return _reject(exc.stage, reasons[exc.stage], policy)

    summaries = [
        folder_summary(folder) for folder in folders
    ]
    aes = sum(1 for item in summaries if item["aes"])
    methods = []
    for item in summaries:
        for name in item["methods"]:
            if name not in methods:
                methods.append(name)
    sealed = header["encoded"] and aes == len(folders)
    if policy == "strict" and not sealed:
        return _reject("policy", "sealing_policy", policy)
    return {
        "state": "sealed" if sealed else "mixed",
        "stage": "policy",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "folders": len(folders),
        "files": len(files),
        "aes": aes,
        "bytes": sum(totals.values()),
        "encoded": header["encoded"],
        "methods": methods,
    }
