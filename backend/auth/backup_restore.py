"""Consistent local backup/validation/restore tooling for eleVADR platform state."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import tempfile
import zipfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from .config import load_auth_config

ROOT = Path(__file__).resolve().parents[2]
# Same default and override as the report and capture stores, so a relocated storage root is backed up too.
STORAGE_ROOT = Path(os.environ.get("ELEVADR_STORAGE_ROOT", str(ROOT / "storage"))).resolve()
BACKUP_ROOT = Path(os.environ.get("ELEVADR_BACKUP_ROOT", str(ROOT / "backups")))
FORMAT = "elevadr.platform-backup.v1"
MAGIC_V1 = b"EVADRBAK1"  # legacy: one AES-GCM message over the whole archive (still readable)
MAGIC_V2 = b"EVADRBAK2"  # current: chunked AES-GCM, constant memory
ENCRYPTED_MAGIC = MAGIC_V2  # magic written by new backups
CHUNK_SIZE = 1024 * 1024  # plaintext bytes per encrypted chunk
MIN_PASSPHRASE_CHARS = 12
_GCM_TAG_BYTES = 16
_DECRYPT_FAILED = "Backup decryption failed; passphrase is missing or incorrect, or archive was modified"

# Limits applied while reading an archive we did not necessarily create ourselves.
_SAFE_COLLECTION = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")
MAX_BSON_DOCUMENT_BYTES = 16 * 1024 * 1024 + 16 * 1024  # MongoDB's own document limit plus headroom
MAX_ARCHIVE_ENTRIES = 500_000
RESTORE_BATCH = 500


def _backup_passphrase() -> str:
    return os.environ.get("ELEVADR_BACKUP_PASSPHRASE", "")


def _is_encrypted(path: Path) -> bool:
    with path.open("rb") as handle:
        return handle.read(len(MAGIC_V2)) in (MAGIC_V1, MAGIC_V2)


def _crypto() -> tuple[Any, Any, Any]:
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError as exc:
        raise RuntimeError("cryptography is required for encrypted backups") from exc
    return InvalidTag, AESGCM, Scrypt


def _derive_key(passphrase: str, salt: bytes, scrypt_cls: Any) -> bytes:
    return scrypt_cls(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode("utf-8"))


def _chunk_nonce(prefix: bytes, index: int) -> bytes:
    return prefix + index.to_bytes(8, "big")


def _chunk_aad(index: int, final: bool) -> bytes:
    # Binding the position and the "last chunk" flag makes reordering, dropping
    # or truncating chunks fail authentication.
    return MAGIC_V2 + index.to_bytes(8, "big") + (b"\x01" if final else b"\x00")


def _restrict_permissions(path: Path) -> None:
    """Best effort: owner-only access (POSIX modes, or an icacls ACL on Windows)."""
    from backend.fs_permissions import restrict_to_owner

    restrict_to_owner(path)


def _encrypt_file(source: Path, destination: Path, passphrase: str) -> None:
    """Encrypt ``source`` chunk by chunk (EVADRBAK2); memory use is one chunk."""
    _invalid_tag, aesgcm, scrypt = _crypto()
    salt = os.urandom(16)
    prefix = os.urandom(4)
    aead = aesgcm(_derive_key(passphrase, salt, scrypt))
    with source.open("rb") as src, destination.open("wb") as out:
        out.write(MAGIC_V2 + salt + prefix)
        index = 0
        chunk = src.read(CHUNK_SIZE)
        while True:
            following = src.read(CHUNK_SIZE)
            final = not following
            out.write(aead.encrypt(_chunk_nonce(prefix, index), chunk, _chunk_aad(index, final)))
            if final:
                break
            chunk = following
            index += 1
        out.flush()
        os.fsync(out.fileno())


def _decrypt_v2(archive: Path, target: Path, passphrase: str) -> None:
    invalid_tag, aesgcm, scrypt = _crypto()
    header_len = len(MAGIC_V2) + 16 + 4
    with archive.open("rb") as src:
        header = src.read(header_len)
        if len(header) != header_len:
            raise ValueError(_DECRYPT_FAILED)
        salt = header[len(MAGIC_V2):len(MAGIC_V2) + 16]
        prefix = header[len(MAGIC_V2) + 16:]
        aead = aesgcm(_derive_key(passphrase, salt, scrypt))
        size = CHUNK_SIZE + _GCM_TAG_BYTES
        with target.open("wb") as out:
            index = 0
            chunk = src.read(size)
            while True:
                if len(chunk) < _GCM_TAG_BYTES:
                    raise ValueError(_DECRYPT_FAILED)
                following = src.read(size)
                final = not following
                try:
                    plain = aead.decrypt(_chunk_nonce(prefix, index), chunk, _chunk_aad(index, final))
                except (invalid_tag, ValueError) as exc:
                    raise ValueError(_DECRYPT_FAILED) from exc
                out.write(plain)
                if final:
                    break
                chunk = following
                index += 1


def _decrypt_v1(archive: Path, target: Path, passphrase: str) -> None:
    """Read archives written by earlier versions (whole file in memory)."""
    invalid_tag, aesgcm, scrypt = _crypto()
    data = archive.read_bytes()
    salt = data[len(MAGIC_V1):len(MAGIC_V1) + 16]
    nonce = data[len(MAGIC_V1) + 16:len(MAGIC_V1) + 28]
    ciphertext = data[len(MAGIC_V1) + 28:]
    key = _derive_key(passphrase, salt, scrypt)
    try:
        plain = aesgcm(key).decrypt(nonce, ciphertext, MAGIC_V1)
    except (invalid_tag, ValueError) as exc:
        raise ValueError(_DECRYPT_FAILED) from exc
    target.write_bytes(plain)


def _materialize_archive(archive: Path, temp_dir: Path) -> Path:
    with archive.open("rb") as handle:
        magic = handle.read(len(MAGIC_V2))
    if magic not in (MAGIC_V1, MAGIC_V2):
        return archive
    passphrase = _backup_passphrase()
    if not passphrase:
        raise ValueError("Encrypted backup requires ELEVADR_BACKUP_PASSPHRASE")
    target = temp_dir / "decrypted.zip"
    if magic == MAGIC_V2:
        _decrypt_v2(archive, target, passphrase)
    else:
        _decrypt_v1(archive, target, passphrase)
    return target


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _connect():
    from pymongo import MongoClient
    cfg = load_auth_config()
    client = MongoClient(cfg.mongodb_uri, serverSelectionTimeoutMS=5000)
    client.admin.command("ping")
    return client, cfg


def _dump_database(db: Any, out: Path) -> dict[str, Any]:
    from bson import BSON
    out.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {}
    for name in sorted(n for n in db.list_collection_names() if not n.startswith("system.")):
        target = out / f"{name}.bsonseq"
        count = 0
        with target.open("wb") as fh:
            for doc in db[name].find({}):
                fh.write(BSON.encode(doc))
                count += 1
        result[name] = {"count": count, "sha256": _sha256(target), "file": f"mongo/{target.name}"}
    return result


def _iter_bsonseq(path: Path):
    """Yield the documents of a BSON sequence one at a time (constant memory)."""
    from bson import BSON

    with path.open("rb") as handle:
        while True:
            head = handle.read(4)
            if not head:
                return
            if len(head) < 4:
                raise ValueError(f"Truncated BSON sequence: {path.name}")
            size = struct.unpack("<i", head)[0]
            if size < 5 or size > MAX_BSON_DOCUMENT_BYTES:
                raise ValueError(f"Invalid BSON document length in {path.name}")
            body = handle.read(size - 4)
            if len(body) != size - 4:
                raise ValueError(f"Truncated BSON sequence: {path.name}")
            yield BSON(head + body).decode()


def _read_bsonseq(path: Path) -> list[dict[str, Any]]:
    return list(_iter_bsonseq(path))


def _scan_bsonseq(path: Path) -> int:
    """Count the documents in a BSON sequence by walking the length headers only."""
    count = 0
    total = path.stat().st_size
    with path.open("rb") as handle:
        position = 0
        while position < total:
            head = handle.read(4)
            if len(head) < 4:
                raise ValueError(f"Truncated BSON sequence: {path.name}")
            size = struct.unpack("<i", head)[0]
            if size < 5 or size > MAX_BSON_DOCUMENT_BYTES or position + size > total:
                raise ValueError(f"Invalid BSON document length in {path.name}")
            position += size
            handle.seek(position)
            count += 1
    return count


def _copy_storage(source: Path, dest: Path) -> dict[str, Any]:
    files: dict[str, Any] = {}
    users = source / "users"
    if not users.exists():
        return files
    for src in sorted(p for p in users.rglob("*") if p.is_file()):
        rel = src.relative_to(source).as_posix()
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        files[rel] = {"size": src.stat().st_size, "sha256": _sha256(target)}
    return files


def _replace_storage_contents(root: Path, source: Path, files: Iterable[str] | None = None) -> None:
    """Empty root without removing it (it may be a mounted volume), then copy source, or only files if given."""
    root.mkdir(parents=True, exist_ok=True)
    for child in root.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    if not source.exists():
        return
    if files is None:
        shutil.copytree(source, root, dirs_exist_ok=True)
        return
    for rel in files:
        safe = _safe_storage_path(rel)
        target = root / safe
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / safe, target)


def create_backup(destination: Path | None = None, *, allow_unencrypted: bool = False) -> Path:
    passphrase = _backup_passphrase()
    if passphrase and len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"ELEVADR_BACKUP_PASSPHRASE must be at least {MIN_PASSPHRASE_CHARS} characters")
    if not passphrase and not allow_unencrypted:
        raise ValueError(
            "Backups contain every user's PCAPs, reports and password hashes, so they are encrypted by default. "
            "Set ELEVADR_BACKUP_PASSPHRASE (recommended), or pass --allow-unencrypted to write a plain archive."
        )
    client, cfg = _connect()
    try:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        destination = destination or (BACKUP_ROOT / f"elevadr-backup-{stamp}{'.evbackup' if passphrase else '.zip'}")
        destination = destination.resolve()
        existed = destination.parent.exists()
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not existed:
            _restrict_permissions(destination.parent)
        with tempfile.TemporaryDirectory(prefix="elevadr-backup-") as td:
            base = Path(td)
            stage = base / "stage"
            stage.mkdir()
            collections = _dump_database(client[cfg.mongodb_database], stage / "mongo")
            storage_files = _copy_storage(STORAGE_ROOT, stage / "storage")
            manifest = {
                "format": FORMAT,
                "createdAt": datetime.now(UTC).isoformat(),
                "database": cfg.mongodb_database,
                "collections": collections,
                "storageFiles": storage_files,
                "settings": {
                    "pcapRetentionDays": cfg.pcap_retention_days,
                    "pcapStorageLimitBytes": cfg.pcap_storage_limit_bytes,
                },
                "secretMaterialIncluded": False,
            }
            (stage / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
            # The intermediate ZIP lives in the private temp directory, never beside the final archive.
            tmpzip = base / "backup.zip"
            with zipfile.ZipFile(tmpzip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                for p in sorted(x for x in stage.rglob("*") if x.is_file()):
                    zf.write(p, p.relative_to(stage).as_posix())
            partial = destination.with_name(destination.name + ".partial")
            try:
                if passphrase:
                    _encrypt_file(tmpzip, partial, passphrase)
                else:
                    shutil.copyfile(tmpzip, partial)
                    print("WARNING: backup is NOT encrypted (--allow-unencrypted); it can be read and modified by anyone who gets the file.")
                os.replace(partial, destination)
            finally:
                partial.unlink(missing_ok=True)
        _restrict_permissions(destination)
    finally:
        client.close()
    validate_backup(destination)
    return destination


def _unpack_limit(dest: Path) -> int:
    """Largest total size we will unpack: the configured cap, but never more than 90% of free disk."""
    try:
        configured = int(float(os.environ.get("ELEVADR_BACKUP_MAX_UNPACKED_GB", "64")) * 1024**3)
    except ValueError:
        configured = 64 * 1024**3
    return max(0, min(configured, int(shutil.disk_usage(dest).free * 0.9)))


def _safe_extract(archive: Path, dest: Path) -> None:
    """Unpack ``archive`` into ``dest`` refusing unsafe names, links and oversized (bomb) archives."""
    root = dest.resolve()
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ValueError(f"Backup has too many entries ({len(infos)})")
        limit = _unpack_limit(dest)
        declared = sum(info.file_size for info in infos)
        if declared > limit:
            raise ValueError(
                f"Backup would unpack to {declared} bytes, more than the {limit} allowed "
                "(raise ELEVADR_BACKUP_MAX_UNPACKED_GB if this is a genuine backup and the disk has room)"
            )
        written = 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or _DRIVE_PREFIX.match(name) or ".." in Path(name).parts:
                raise ValueError(f"Unsafe archive member: {info.filename}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"Unsafe archive member (link): {info.filename}")
            target = (dest / name).resolve()
            if root not in target.parents and target != root:
                raise ValueError(f"Unsafe archive member: {info.filename}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as source, target.open("wb") as out:
                while chunk := source.read(1024 * 1024):
                    written += len(chunk)
                    if written > limit:  # the real stream is larger than the headers claimed
                        raise ValueError("Backup unpacked larger than allowed; refusing to continue")
                    out.write(chunk)


def _safe_storage_path(rel: object) -> str:
    """Validate a storage path taken from a manifest: relative, under users/, no traversal."""
    posix = str(rel).replace("\\", "/")
    parts = PurePosixPath(posix).parts
    if (
        len(parts) < 2
        or parts[0] != "users"
        or posix.startswith("/")
        or _DRIVE_PREFIX.match(posix)
        or any(part in {"", ".", ".."} for part in parts)
    ):
        raise ValueError(f"Unsafe storage path in backup manifest: {rel!r}")
    canonical = PurePosixPath(*parts).as_posix()
    if canonical != posix:  # "users//u1/x" or "users/./u1/x": refuse rather than silently normalize
        raise ValueError(f"Unsafe storage path in backup manifest: {rel!r}")
    return canonical


def _validate_extracted(stage: Path) -> dict[str, Any]:
    manifest_path = stage / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("Backup is missing manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("format") != FORMAT:
        raise ValueError("Unsupported eleVADR backup format")
    if manifest.get("secretMaterialIncluded") is not False:
        raise ValueError("Backup manifest does not assert secret exclusion")
    collections = manifest.get("collections", {})
    storage_files = manifest.get("storageFiles", {})
    if not isinstance(collections, dict) or not isinstance(storage_files, dict):
        raise ValueError("Backup manifest is malformed")
    expected = {"manifest.json"}
    for name, meta in collections.items():
        if (
            not _SAFE_COLLECTION.fullmatch(str(name))
            or str(name).startswith(("system.", "."))
            or ".." in str(name)
        ):
            raise ValueError(f"Unsafe collection name in backup manifest: {name!r}")
        # Backups always write mongo/<name>.bsonseq; anything else is a crafted manifest.
        if not isinstance(meta, dict) or meta.get("file") != f"mongo/{name}.bsonseq":
            raise ValueError(f"Unexpected data file for collection {name!r} in backup manifest")
        path = stage / meta["file"]
        if not path.is_file() or _sha256(path) != meta.get("sha256"):
            raise ValueError(f"MongoDB backup hash mismatch: {name}")
        if _scan_bsonseq(path) != int(meta.get("count", -1)):
            raise ValueError(f"MongoDB backup count mismatch: {name}")
        expected.add(str(meta["file"]))
    for rel, meta in storage_files.items():
        safe = _safe_storage_path(rel)
        path = stage / "storage" / safe
        if not path.is_file() or path.stat().st_size != int(meta.get("size", -1)) or _sha256(path) != meta.get("sha256"):
            raise ValueError(f"Storage backup mismatch: {rel}")
        expected.add(f"storage/{safe}")
    forbidden = {".elevadr-platform.env", "jwt_secret", "mongo_root_password"}
    for p in stage.rglob("*"):
        if not p.is_file():
            continue
        if p.name.lower() in forbidden:
            raise ValueError(f"Backup contains forbidden secret file: {p.name}")
        if p.relative_to(stage).as_posix() not in expected:
            raise ValueError(f"Backup contains a file the manifest does not list: {p.relative_to(stage).as_posix()}")
    return manifest


def validate_backup(archive: Path) -> dict[str, Any]:
    archive = archive.resolve()
    if not archive.is_file():
        raise FileNotFoundError(archive)
    with tempfile.TemporaryDirectory(prefix="elevadr-validate-") as td:
        base = Path(td); stage = base / "stage"; stage.mkdir()
        materialized = _materialize_archive(archive, base)
        _safe_extract(materialized, stage)
        return _validate_extracted(stage)


def _restore_database(db: Any, stage: Path, manifest: dict[str, Any]) -> None:
    for name in db.list_collection_names():
        if not name.startswith("system."):
            db[name].drop()
    for name, meta in manifest.get("collections", {}).items():
        batch: list[dict[str, Any]] = []
        for document in _iter_bsonseq(stage / str(meta["file"])):
            batch.append(document)
            if len(batch) >= RESTORE_BATCH:
                db[name].insert_many(batch, ordered=True)
                batch = []
        if batch:
            db[name].insert_many(batch, ordered=True)


def restore_backup(archive: Path, *, yes: bool = False, allow_unencrypted: bool = False) -> None:
    if not yes:
        raise ValueError("Restore requires --yes because it replaces current MongoDB and storage state")
    archive = archive.resolve()
    if not archive.is_file():
        raise FileNotFoundError(archive)
    if not _is_encrypted(archive) and not allow_unencrypted:
        raise ValueError(
            "This backup is not encrypted, so its contents cannot be authenticated: anyone who could write the file "
            "could have added an administrator account. Restore only an archive you created yourself, and re-run with "
            "--allow-unencrypted to confirm."
        )
    client, cfg = _connect()
    with tempfile.TemporaryDirectory(prefix="elevadr-restore-") as td:
        base = Path(td)
        stage = base / "incoming"
        stage.mkdir(parents=True)
        materialized = _materialize_archive(archive.resolve(), base)
        _safe_extract(materialized, stage)
        manifest = _validate_extracted(stage)
        if manifest.get("database") != cfg.mongodb_database:
            raise ValueError("Backup database name does not match configured eleVADR database")

        rollback = Path(td) / "rollback"
        old_manifest = _dump_database(client[cfg.mongodb_database], rollback / "mongo")
        old_storage = _copy_storage(STORAGE_ROOT, rollback / "storage")
        rollback_manifest = {"collections": old_manifest, "storageFiles": old_storage}

        new_storage = stage / "storage"
        storage_old = Path(td) / "storage-old"
        try:
            if STORAGE_ROOT.exists():
                shutil.copytree(STORAGE_ROOT, storage_old)
            _replace_storage_contents(STORAGE_ROOT, new_storage, manifest.get("storageFiles", {}))
            _restore_database(client[cfg.mongodb_database], stage, manifest)
        except Exception:
            _replace_storage_contents(STORAGE_ROOT, storage_old)
            _restore_database(client[cfg.mongodb_database], rollback, rollback_manifest)
            raise
    client.close()


def _summary(manifest: dict[str, Any]) -> str:
    docs = sum(int(v.get("count", 0)) for v in manifest.get("collections", {}).values())
    files = len(manifest.get("storageFiles", {}))
    size = sum(int(v.get("size", 0)) for v in manifest.get("storageFiles", {}).values())
    return f"collections={len(manifest.get('collections', {}))}, documents={docs}, storage_files={files}, storage_bytes={size}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Backup, validate, or restore eleVADR persistent platform state")
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("backup")
    b.add_argument("destination", nargs="?")
    b.add_argument("--allow-unencrypted", action="store_true", help="write a plain, unencrypted archive")
    v = sub.add_parser("validate")
    v.add_argument("archive")
    r = sub.add_parser("restore")
    r.add_argument("archive")
    r.add_argument("--yes", action="store_true")
    r.add_argument("--allow-unencrypted", action="store_true", help="confirm restoring an archive that cannot be authenticated")
    args = parser.parse_args()
    try:
        if args.command == "backup":
            path = create_backup(Path(args.destination) if args.destination else None, allow_unencrypted=args.allow_unencrypted)
            manifest = validate_backup(path)
            print(f"PASS: backup created and validated: {path}")
            print(_summary(manifest))
        elif args.command == "validate":
            manifest = validate_backup(Path(args.archive))
            encrypted = _is_encrypted(Path(args.archive))
            print(f"PASS: backup is valid ({'encrypted' if encrypted else 'NOT encrypted: integrity-checked only'}): {Path(args.archive).resolve()}")
            print(_summary(manifest))
        else:
            restore_backup(Path(args.archive), yes=args.yes, allow_unencrypted=args.allow_unencrypted)
            print("PASS: eleVADR persistent state restored successfully.")
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
