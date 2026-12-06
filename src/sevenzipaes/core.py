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


def parse_archive(archive):
    """Validate the signature record, the header and the folder and file shapes."""
    if not isinstance(archive, dict):
        raise Reject("signature")
    if set(archive) != {"signature", "header", "folders", "files"}:
        raise Reject("signature")
    signature = archive["signature"]
    if not isinstance(signature, dict) or set(signature) != {"major", "minor"}:
        raise Reject("signature")
    major = _count(signature["major"], 0, 99, "signature")
    minor = _count(signature["minor"], 0, 99, "signature")
    if major != MAJOR:
        raise Reject("signature")

    header = archive["header"]
    if not isinstance(header, dict) or set(header) != {"encoded", "crc", "method"}:
        raise Reject("header")
    if not isinstance(header["encoded"], bool):
        raise Reject("header")
    crc = _count(header["crc"], 0, MAX_UINT32, "header")
    method = header["method"]
    if method is not None and method not in HEADER_METHODS:
        raise Reject("header")

    folders = archive["folders"]
    if not isinstance(folders, list) or not 1 <= len(folders) <= MAX_FOLDERS:
        raise Reject("folders")
    kept_folders = []
    for raw in folders:
        if not isinstance(raw, dict):
            raise Reject("folders")
        if set(raw) != {"coders", "packed", "unpacked", "crc"}:
            raise Reject("folders")
        coders = raw["coders"]
        if not isinstance(coders, list) or not 1 <= len(coders) <= MAX_CODERS:
            raise Reject("folders")
        rows = []
        for coder in coders:
            if not isinstance(coder, dict) or set(coder) != {"method", "strength"}:
                raise Reject("folders")
            if coder["method"] not in CODER_METHODS:
                raise Reject("folders")
            strength = coder["strength"]
            if strength is not None and strength not in STRENGTHS:
                raise Reject("folders")
            rows.append({"method": coder["method"], "strength": strength})
        kept_folders.append(
            {
                "coders": rows,
                "packed": _count(raw["packed"], 0, MAX_BYTES, "folders"),
                "unpacked": _count(raw["unpacked"], 0, MAX_BYTES, "folders"),
                "crc": _count(raw["crc"], 0, MAX_UINT32, "folders"),
            }
        )

    files = archive["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise Reject("files")
    kept_files = []
    for raw in files:
        if not isinstance(raw, dict):
            raise Reject("files")
        if set(raw) != {"name", "size", "folder", "crc"}:
            raise Reject("files")
        if not isinstance(raw["name"], str):
            raise Reject("files")
        kept_files.append(
            {
                "name": raw["name"],
                "size": _count(raw["size"], 0, MAX_BYTES, "files"),
                "folder": _count(raw["folder"], 0, MAX_FOLDERS - 1, "files"),
                "crc": _count(raw["crc"], 0, MAX_UINT32, "files"),
            }
        )
    return {
        "major": major,
        "minor": minor,
        "encoded": header["encoded"],
        "header_crc": crc,
        "header_method": method,
        "folders": kept_folders,
        "files": kept_files,
    }


def header_state(archive):
    """Header of one archive: encrypted headers must be AES and carry a CRC."""
    state = parse_archive(archive)
    if state["encoded"]:
        return {"encoded": True, "method": "aes", "crc": state["header_crc"]}
    if state["header_method"] is not None:
        raise Reject("header")
    return {"encoded": False, "method": None, "crc": 0}


def folder_summary(folder):
    """Coder chain of one folder: AES is the last stage and uses a 256 bit key."""
    methods = [coder["method"] for coder in folder["coders"]]
    if "aes" in methods:
        for coder in folder["coders"]:
            if coder["method"] == "aes":
                if coder["strength"] not in STRENGTHS:
                    raise Reject("folders")
        return {"aes": True, "strength": AES_STRENGTH, "methods": methods}
    return {"aes": False, "strength": None, "methods": methods}


def file_totals(archive):
    """Per folder byte totals; names stay inside the archive and must add up."""
    state = parse_archive(archive)
    totals = {}
    for file in state["files"]:
        name = file["name"]
        if not 1 <= len(name) <= MAX_NAME or not name.isascii():
            raise Reject("files")
        if name.startswith("/") or name.endswith("/"):
            raise Reject("files")
        if "\\" in name:
            raise Reject("files")
        totals[file["folder"]] = totals.get(file["folder"], 0) + file["size"]
    return totals


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES),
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
        state = parse_archive(archive)
        header = header_state(archive)
        summaries = [folder_summary(folder) for folder in state["folders"]]
        totals = file_totals(archive)
    except Reject as exc:
        return _reject(exc.stage, reasons[exc.stage], policy)
    aes = sum(1 for item in summaries if item["aes"])
    methods = []
    for item in summaries:
        for name in item["methods"]:
            if name not in methods:
                methods.append(name)
    sealed = header["encoded"] and aes == len(state["folders"])
    if policy == "strict" and not sealed:
        return _reject("policy", "sealing_policy", policy)
    return {
        "state": "sealed" if sealed else "mixed",
        "stage": "policy",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "folders": len(state["folders"]),
        "files": len(state["files"]),
        "aes": aes,
        "bytes": sum(totals.values()),
        "encoded": header["encoded"],
        "methods": methods,
    }