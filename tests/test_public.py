"""Public smoke tests for the 7z AES archive exercise."""

from __future__ import annotations

import pytest

from sevenzipaes import (
    STAGES,
    check_archive,
    file_totals,
    folder_summary,
    header_state,
    parse_archive,
    profile,
)


def coder(method="lzma2", strength=None):
    return {"method": method, "strength": strength}


def folder(coders=None, packed=100, unpacked=100, crc=7):
    return {
        "coders": list(
            coders if coders is not None else [coder(), coder("aes", 256)]
        ),
        "packed": packed,
        "unpacked": unpacked,
        "crc": crc,
    }


def file(name="a.txt", size=100, folder_index=0, crc=1):
    return {"name": name, "size": size, "folder": folder_index, "crc": crc}


def archive(signature=None, header=None, folders=None, files=None):
    return {
        "signature": dict(signature or {"major": 0, "minor": 4}),
        "header": dict(
            header or {"encoded": True, "crc": 12345, "method": "aes"}
        ),
        "folders": list(folders if folders is not None else [folder()]),
        "files": list(files if files is not None else [file()]),
    }


def test_profile_and_signature_gate():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["version"] == [0, 4]
    assert prof["strengths"] == [128, 192, 256]
    assert parse_archive(archive())["minor"] == 4
    with pytest.raises(ValueError):
        parse_archive(archive(signature={"major": 0, "minor": 3}))
    with pytest.raises(ValueError):
        profile("loose")


def test_encoded_header_rules():
    assert header_state(archive())["method"] == "aes"
    plain = archive(header={"encoded": False, "crc": 0, "method": None})
    assert header_state(plain)["encoded"] is False
    with pytest.raises(ValueError):
        header_state(archive(header={"encoded": True, "crc": 1, "method": "lzma2"}))
    with pytest.raises(ValueError):
        header_state(archive(header={"encoded": True, "crc": 0, "method": "aes"}))
    with pytest.raises(ValueError):
        header_state(archive(header={"encoded": False, "crc": 1, "method": "aes"}))
    out = check_archive(archive(header={"encoded": True, "crc": 0, "method": "aes"}))
    assert out["stage"] == "header" and out["stages"] == list(STAGES[:2])


def test_folder_coder_chain():
    assert folder_summary(folder())["aes"] is True
    assert folder_summary(folder([coder()]))["aes"] is False
    with pytest.raises(ValueError):
        folder_summary(folder([coder("aes", 256), coder()]))
    with pytest.raises(ValueError):
        folder_summary(folder([coder(), coder("aes", 128)]))
    out = check_archive(archive(folders=[folder([coder("aes", 256), coder()])]))
    assert out["stage"] == "folders" and out["stages"] == list(STAGES[:3])


def test_file_layout_and_totals():
    assert file_totals(archive()) == {0: 100}
    with pytest.raises(ValueError):
        file_totals(archive(files=[file("a/../b.txt")]))
    with pytest.raises(ValueError):
        file_totals(archive(folders=[folder(unpacked=0)],
                            files=[file(size=0, folder_index=5)]))
    with pytest.raises(ValueError):
        file_totals(archive(files=[file(size=90)]))
    out = check_archive(archive(files=[file(size=90)]))
    assert out["stage"] == "files" and out["stages"] == list(STAGES[:4])


def test_sealing_policy():
    sealed = check_archive(archive())
    assert sealed["state"] == "sealed" and sealed["aes"] == 1
    plain_folder = archive(folders=[folder([coder()])])
    assert check_archive(plain_folder)["stage"] == "policy"
    mixed = check_archive(plain_folder, "relaxed")
    assert mixed["state"] == "mixed" and mixed["aes"] == 0
    plain_header = archive(header={"encoded": False, "crc": 0, "method": None})
    assert check_archive(plain_header)["stage"] == "policy"
    assert check_archive(plain_header, "relaxed")["state"] == "mixed"
    weak = archive(folders=[folder([coder(), coder("aes", 192)])])
    assert check_archive(weak)["stage"] == "folders"