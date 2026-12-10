# eleVADR backup and restore

Stage 10 backs up persistent platform state that must move together: MongoDB documents plus `storage/users/` report and retained-PCAP files.

## Backup

Run `backup_elevadr.bat` with `ELEVADR_BACKUP_PASSPHRASE` set (12+ characters). By default it writes a timestamped `.evbackup` under `backups/` (override with `ELEVADR_BACKUP_ROOT`; the folder is git-ignored); an optional destination path may be supplied. Without a passphrase the command refuses unless `--allow-unencrypted` is given, which writes a plain `.zip`.

The archive contains a versioned `manifest.json`, one BSON sequence per MongoDB collection, and persistent files under `storage/users/`. The manifest records document/file counts, SHA-256 hashes, sizes, database name, and non-secret retention/quota settings.

`.elevadr-platform.env`, MongoDB root passwords, JWT secrets, Docker internals, browser sessions, and temporary analysis files are excluded. User password hashes remain part of the MongoDB user records so restored accounts continue to work.

For the most consistent backup, do not start analyses or mutate saved reports/captures while backup is running.

## Validate

Run `validate_elevadr_backup.bat <backup.zip>`. This is non-destructive and checks format, safe archive paths, BSON document counts, storage sizes, and SHA-256 hashes.

Validation and restore treat the archive as untrusted input. They refuse an archive with an absolute, drive-lettered or `..` member name, a symbolic link, or more than 500,000 entries; one that would unpack to more than `ELEVADR_BACKUP_MAX_UNPACKED_GB` (default 64, and never more than 90% of the free disk space) while it is read; a manifest that names a collection `system.*`, an unusual collection name, a data file other than `mongo/<collection>.bsonseq`, or a storage path outside `users/`; and any file in the archive that the manifest does not list. A backup made by eleVADR always passes these checks.

## Restore

Validate first. Stop the eleVADR backend so users cannot mutate state, but leave MongoDB running. Then run `restore_elevadr.bat <backup.zip> --yes`.

Restore copies only the storage files the manifest lists and inserts MongoDB documents in batches, so memory use does not grow with the size of a collection. It refuses to run without `--yes`, refuses a plain (unencrypted) archive unless `--allow-unencrypted` is also given because such an archive cannot be authenticated, validates again, replaces storage and MongoDB documents, and attempts rollback of prior local state if restoration raises an error. Restart eleVADR and run `run_platform_regression_tests.bat` afterward.

## Backup confidentiality

Backups contain sensitive operational data, including report content, retained PCAPs, usernames, audit metadata, and password hashes. They are therefore encrypted by default. Plain ZIP backups (`--allow-unencrypted`) are integrity-checked but neither confidential nor authenticated: anyone who can write the file can alter the manifest and its hashes together, for example to add an administrator account.

Encrypted `.evbackup` archives (format `EVADRBAK2`) use scrypt key derivation and chunked AES-GCM; each chunk authenticates its position and whether it is the last one, so reordering, dropping or truncating chunks fails validation, and memory use stays constant for large archives. Archives written by earlier versions (`EVADRBAK1`) can still be validated and restored. Validation and restore require the same passphrase. The passphrase itself is never written into the backup manifest and should not be committed to source control.

The intermediate ZIP is built in a private temporary directory and removed afterward; it is never written next to the final archive.
