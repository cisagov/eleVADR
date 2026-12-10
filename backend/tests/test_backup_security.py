from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from backend.auth import backup_restore as br

ROOT = Path(__file__).resolve().parents[2]
PASSPHRASE = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _small_chunks(monkeypatch):
    # Tiny chunks so multi-chunk behavior is exercised with a few hundred bytes.
    monkeypatch.setattr(br, "CHUNK_SIZE", 64)


def _decrypt(enc: Path, work: Path, monkeypatch, passphrase: str = PASSPHRASE) -> bytes:
    monkeypatch.setenv("ELEVADR_BACKUP_PASSPHRASE", passphrase)
    work.mkdir(exist_ok=True)
    return br._materialize_archive(enc, work).read_bytes()


# ---- chunked encryption ------------------------------------------------------

@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 128, 64 * 5 + 17])
def test_round_trip_across_chunk_boundaries(tmp_path, monkeypatch, size):
    plain = tmp_path / "plain.bin"
    data = bytes(range(256)) * (size // 256 + 1)
    plain.write_bytes(data[:size])
    enc = tmp_path / "x.evbackup"
    br._encrypt_file(plain, enc, PASSPHRASE)
    assert enc.read_bytes().startswith(br.MAGIC_V2)
    assert _decrypt(enc, tmp_path / "w", monkeypatch) == data[:size]


def test_ciphertext_does_not_contain_plaintext(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"VERY-RECOGNIZABLE-PLAINTEXT" * 20)
    enc = tmp_path / "x.evbackup"
    br._encrypt_file(plain, enc, PASSPHRASE)
    assert b"RECOGNIZABLE" not in enc.read_bytes()


def test_every_chunk_uses_a_distinct_nonce(tmp_path):
    """Identical plaintext chunks must not produce identical ciphertext (no nonce reuse under one key)."""
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"A" * (br.CHUNK_SIZE * 4))
    enc = tmp_path / "x.evbackup"
    br._encrypt_file(plain, enc, PASSPHRASE)
    data = enc.read_bytes()[29:]
    size = br.CHUNK_SIZE + br._GCM_TAG_BYTES
    bodies = [data[i * size:i * size + br.CHUNK_SIZE] for i in range(4)]
    assert len(set(bodies)) == 4


def test_encrypting_twice_gives_different_output(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"same input" * 30)
    first, second = tmp_path / "a.evbackup", tmp_path / "b.evbackup"
    br._encrypt_file(plain, first, PASSPHRASE)
    br._encrypt_file(plain, second, PASSPHRASE)
    assert first.read_bytes() != second.read_bytes()  # fresh salt and nonce prefix each time


def _encrypted_sample(tmp_path) -> tuple[Path, int]:
    plain = tmp_path / "plain.bin"
    plain.write_bytes(bytes(range(200)))  # 4 chunks of <=64 bytes
    enc = tmp_path / "x.evbackup"
    br._encrypt_file(plain, enc, PASSPHRASE)
    return enc, 29  # header length: magic(9) + salt(16) + nonce prefix(4)


def _expect_failure(enc: Path, work: Path, monkeypatch, passphrase: str = PASSPHRASE, match: str = "decryption failed") -> None:
    with pytest.raises(ValueError, match=match):
        _decrypt(enc, work, monkeypatch, passphrase)


def test_wrong_passphrase_is_rejected(tmp_path, monkeypatch):
    enc, _ = _encrypted_sample(tmp_path)
    _expect_failure(enc, tmp_path / "w", monkeypatch, passphrase="a different passphrase")


def test_missing_passphrase_is_rejected(tmp_path, monkeypatch):
    enc, _ = _encrypted_sample(tmp_path)
    monkeypatch.delenv("ELEVADR_BACKUP_PASSPHRASE", raising=False)
    (tmp_path / "w").mkdir()
    with pytest.raises(ValueError, match="requires ELEVADR_BACKUP_PASSPHRASE"):
        br._materialize_archive(enc, tmp_path / "w")


def test_flipped_byte_is_detected(tmp_path, monkeypatch):
    enc, header = _encrypted_sample(tmp_path)
    data = bytearray(enc.read_bytes())
    data[header + 70] ^= 0x01
    enc.write_bytes(bytes(data))
    _expect_failure(enc, tmp_path / "w", monkeypatch)


def test_truncation_at_a_chunk_boundary_is_detected(tmp_path, monkeypatch):
    enc, header = _encrypted_sample(tmp_path)
    chunk = br.CHUNK_SIZE + br._GCM_TAG_BYTES
    enc.write_bytes(enc.read_bytes()[: header + 2 * chunk])  # drop the final chunks cleanly
    _expect_failure(enc, tmp_path / "w", monkeypatch)


def test_reordered_chunks_are_detected(tmp_path, monkeypatch):
    enc, header = _encrypted_sample(tmp_path)
    chunk = br.CHUNK_SIZE + br._GCM_TAG_BYTES
    data = enc.read_bytes()
    first, second = data[header:header + chunk], data[header + chunk:header + 2 * chunk]
    enc.write_bytes(data[:header] + second + first + data[header + 2 * chunk:])
    _expect_failure(enc, tmp_path / "w", monkeypatch)


def test_appended_data_and_truncated_header_are_detected(tmp_path, monkeypatch):
    enc, header = _encrypted_sample(tmp_path)
    original = enc.read_bytes()
    enc.write_bytes(original + b"\x00" * 40)
    _expect_failure(enc, tmp_path / "w1", monkeypatch)
    enc.write_bytes(original[: header - 5])
    _expect_failure(enc, tmp_path / "w2", monkeypatch)


def test_legacy_v1_archives_can_still_be_read(tmp_path, monkeypatch):
    import os

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    plain = b"PK\x03\x04legacy archive body" * 10
    salt, nonce = os.urandom(16), os.urandom(12)
    key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(PASSPHRASE.encode())
    legacy = tmp_path / "old.evbackup"
    legacy.write_bytes(br.MAGIC_V1 + salt + nonce + AESGCM(key).encrypt(nonce, plain, br.MAGIC_V1))
    assert br._is_encrypted(legacy)
    assert _decrypt(legacy, tmp_path / "w", monkeypatch) == plain


def test_validate_accepts_an_encrypted_backup(tmp_path, monkeypatch):
    manifest = {
        "format": br.FORMAT, "createdAt": "2026-01-01T00:00:00+00:00", "database": "elevadr",
        "collections": {}, "storageFiles": {}, "settings": {}, "secretMaterialIncluded": False,
    }
    plain_zip = tmp_path / "plain.zip"
    with zipfile.ZipFile(plain_zip, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
    enc = tmp_path / "ok.evbackup"
    br._encrypt_file(plain_zip, enc, PASSPHRASE)
    monkeypatch.setenv("ELEVADR_BACKUP_PASSPHRASE", PASSPHRASE)
    assert br.validate_backup(enc)["format"] == br.FORMAT


# ---- backup defaults -----------------------------------------------------------

class _Reached(Exception):
    pass


def _boom(*_args, **_kwargs):
    raise _Reached


def test_backup_refuses_to_run_unencrypted_by_default(monkeypatch):
    monkeypatch.delenv("ELEVADR_BACKUP_PASSPHRASE", raising=False)
    monkeypatch.setattr(br, "_connect", lambda: pytest.fail("must refuse before touching the database"))
    with pytest.raises(ValueError, match="encrypted by default"):
        br.create_backup()


def test_backup_rejects_short_passphrase(monkeypatch):
    monkeypatch.setenv("ELEVADR_BACKUP_PASSPHRASE", "short")
    monkeypatch.setattr(br, "_connect", lambda: pytest.fail("must refuse before touching the database"))
    with pytest.raises(ValueError, match="at least 12"):
        br.create_backup()


def test_backup_proceeds_with_passphrase_or_explicit_opt_out(monkeypatch):
    monkeypatch.setattr(br, "_connect", _boom)
    monkeypatch.setenv("ELEVADR_BACKUP_PASSPHRASE", PASSPHRASE)
    with pytest.raises(_Reached):
        br.create_backup()
    monkeypatch.delenv("ELEVADR_BACKUP_PASSPHRASE")
    with pytest.raises(_Reached):
        br.create_backup(allow_unencrypted=True)


# ---- restore defaults ------------------------------------------------------------

def test_restore_refuses_plain_archives_without_explicit_confirmation(tmp_path, monkeypatch):
    plain = tmp_path / "plain.zip"
    with zipfile.ZipFile(plain, "w") as zf:
        zf.writestr("manifest.json", "{}")
    monkeypatch.setattr(br, "_connect", _boom)
    with pytest.raises(ValueError, match="--allow-unencrypted"):
        br.restore_backup(plain, yes=True)
    with pytest.raises(_Reached):  # with the confirmation it proceeds to the database step
        br.restore_backup(plain, yes=True, allow_unencrypted=True)


def test_restore_accepts_encrypted_archives_without_the_flag(tmp_path, monkeypatch):
    src = tmp_path / "plain.zip"
    src.write_bytes(b"PK\x03\x04x")
    enc = tmp_path / "e.evbackup"
    br._encrypt_file(src, enc, PASSPHRASE)
    monkeypatch.setattr(br, "_connect", _boom)
    with pytest.raises(_Reached):
        br.restore_backup(enc, yes=True)


def test_restore_reports_a_missing_archive(tmp_path):
    with pytest.raises(FileNotFoundError):
        br.restore_backup(tmp_path / "nope.zip", yes=True)


# ---- repository hygiene --------------------------------------------------------------

def test_backup_artifacts_are_git_ignored():
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    lines = {line.strip() for line in ignore}
    assert {"backups/", "*.evbackup", "elevadr-backup-*.zip"} <= lines


def test_intermediate_zip_is_not_written_beside_the_final_archive():
    source = Path(br.__file__).read_text(encoding="utf-8")
    assert 'tmpzip = base / "backup.zip"' in source
    assert "with_suffix(destination.suffix" not in source
