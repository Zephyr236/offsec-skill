"""EXFIL: compress -> chunk -> randomize names -> simulated upload."""

from __future__ import annotations

import gzip
import hashlib
import secrets
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from ..errors import ModuleError
from .base import ModuleContext, StageModule

MIN_CHUNK = 512
MAX_CHUNK = 64 * 1024 * 1024


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class ExfilModule(StageModule):
    stage = "EXFIL"
    name = "tar-chunk-drop"

    def validate(self) -> None:
        if self.cfg.get("mode", "mock") != "mock":
            raise ModuleError("exfil only ships the local_drop mock transport")
        if self.cfg.get("transport", "local_drop") != "local_drop":
            raise ModuleError("exfil.transport supports only 'local_drop' in this build")
        size = int(self.cfg.get("chunk_size", 4096))
        if not MIN_CHUNK <= size <= MAX_CHUNK:
            raise ModuleError(f"exfil.chunk_size must be between {MIN_CHUNK} and {MAX_CHUNK}")

    def _source(self) -> Path:
        return self.resolve(self.cfg.get("source", "loot"))

    def _files(self) -> list:
        source = self._source()
        if not source.exists():
            raise ModuleError(f"exfil source not found: {source}")
        root = source.resolve()
        files = []
        for path in sorted(source.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            try:
                path.resolve().relative_to(root)
            except ValueError:
                continue  # symlinked directory escaping the source tree
            files.append(path)
        return files

    def _chunk_size(self) -> int:
        return int(self.cfg.get("chunk_size", 4096))

    # ------------------------------------------------------------------ plan
    def plan(self, ctx: ModuleContext) -> dict:
        files = self._files()
        total = sum(p.stat().st_size for p in files)
        chunk = self._chunk_size()
        return {
            "stage": self.stage,
            "module": self.name,
            "mode": "mock",
            "source": str(self._source()),
            "files": [p.relative_to(self._source()).as_posix() for p in files],
            "raw_bytes": total,
            "chunk_size": chunk,
            "estimated_chunks": (total + chunk - 1) // chunk if total else 0,
            "transport": "local_drop",
            "note": "dry-run: no archive, no chunk, no upload",
        }

    # ------------------------------------------------------------------- run
    def run(self, ctx: ModuleContext) -> dict:
        ctx.check("exfil:start")
        source = self._source()
        files = self._files()
        if not files:
            raise ModuleError(f"no files to exfiltrate under {source}")
        exfil_dir = ctx.artifacts.dir("exfil")
        staging = exfil_dir / "staging"
        remote = exfil_dir / "remote"
        staging.mkdir(parents=True, exist_ok=True)
        remote.mkdir(parents=True, exist_ok=True)

        archive = staging / f"bundle_{secrets.token_hex(4)}.tar.gz"
        ctx.log.info(self.stage, "building archive", files=len(files), archive=archive.name)
        # mtime=0 + zeroed ownership keeps the archive hash reproducible for verification.
        with archive.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w") as tar:
                    for path in files:
                        ctx.check("exfil:tar")
                        info = tar.gettarinfo(
                            str(path), arcname=path.relative_to(source).as_posix()
                        )
                        info.mtime = 0
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        with path.open("rb") as fh:
                            tar.addfile(info, fh)

        archive_size = archive.stat().st_size
        archive_sha = _sha256_file(archive)
        ctx.log.info(
            self.stage,
            "archive ready",
            bytes=archive_size,
            sha256=archive_sha[:16] + "...",
        )

        chunk_size = self._chunk_size()
        extensions = self.cfg.get("extensions") or [".bin"]
        chunks = []
        with archive.open("rb") as fh:
            index = 0
            while True:
                ctx.check("exfil:chunk")
                data = fh.read(chunk_size)
                if not data:
                    break
                index += 1
                name = f"{secrets.token_hex(4)}{secrets.choice(extensions)}"
                dest = remote / name
                dest.write_bytes(data)
                chunks.append(
                    {
                        "index": index,
                        "remote_name": name,
                        "remote_path": ctx.artifacts.relative(dest, ctx.base_dir),
                        "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                )
                ctx.log.debug(self.stage, "chunk uploaded", index=index, name=name, bytes=len(data))

        if not chunks:
            raise ModuleError("archive produced no chunks")
        manifest = {
            "version": 1,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": str(source),
            "archive": {
                "path": ctx.artifacts.relative(archive, ctx.base_dir),
                "name": archive.name,
                "size": archive_size,
                "sha256": archive_sha,
            },
            "chunk_size": chunk_size,
            "chunk_count": len(chunks),
            "chunks": chunks,
            "remote_dir": ctx.artifacts.relative(remote, ctx.base_dir),
            "transport": "local_drop",
            "note": "local_drop simulates the remote end; replace the transport for real egress",
        }
        manifest_path = ctx.artifacts.write_json("exfil", "manifest.json", manifest)
        manifest_rel = (
            ctx.artifacts.relative(manifest_path, ctx.base_dir) if manifest_path else None
        )

        ctx.artifacts.add_action(
            {
                "type": "exfil_files",
                "host": "remote-drop",
                "files": [c["remote_path"] for c in chunks],
                "note": "mock remote chunks",
            }
        )
        ctx.artifacts.add_action(
            {"type": "file", "path": manifest["archive"]["path"], "note": "staging archive"}
        )
        if manifest_rel:
            ctx.artifacts.add_action(
                {"type": "file", "path": manifest_rel, "note": "exfil manifest"}
            )

        result = {
            "source": str(source),
            "file_count": len(files),
            "archive_sha256": archive_sha,
            "archive_size": archive_size,
            "chunk_size": chunk_size,
            "chunk_count": len(chunks),
            "remote_dir": manifest["remote_dir"],
            "manifest": manifest_rel,
            "transport": "local_drop",
        }
        ctx.artifacts.write_json("exfil", "result.json", result)
        ctx.log.info(
            self.stage,
            "simulated upload complete",
            chunks=len(chunks),
            chunk_size=chunk_size,
            remote=manifest["remote_dir"],
        )
        return result
