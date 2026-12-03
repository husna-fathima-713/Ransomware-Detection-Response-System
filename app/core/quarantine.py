
import logging
import os
import shutil
import stat
from pathlib import Path


logger = logging.getLogger(__name__)


class QuarantineManager:
    """Safely copy suspicious files into the quarantine directory."""

    def __init__(
        self,
        quarantine_path: str = "data/quarantine",
        simulation_mode: bool = True,
    ) -> None:
        if not isinstance(quarantine_path, (str, os.PathLike)):
            raise TypeError("quarantine_path must be a string or path.")

        if not str(quarantine_path).strip():
            raise ValueError("quarantine_path cannot be empty.")

        if not isinstance(simulation_mode, bool):
            raise TypeError("simulation_mode must be a boolean.")

        self.quarantine_path = Path(quarantine_path)
        self.simulation_mode = simulation_mode

    def _reserve_destination(self, source: Path) -> tuple[Path, int]:
        """Atomically reserve a unique destination and return its open descriptor."""
        counter = 0

        while True:
            if counter == 0:
                filename = source.name
            else:
                filename = f"{source.stem}_{counter}{source.suffix}"

            destination = self.quarantine_path / filename

            try:
                descriptor = os.open(
                    destination,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    0o600,
                )
                return destination, descriptor

            except FileExistsError:
                counter += 1

    @staticmethod
    def _same_file_identity(first, second) -> bool:
        """Check that two stat results describe the same file."""
        return (
            first.st_dev == second.st_dev
            and first.st_ino == second.st_ino
        )

    @staticmethod
    def _file_changed(before, after) -> bool:
        """Detect changes to the opened source during copying."""
        return (
            before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
        )

    def quarantine_file(self, file_path: str) -> str | None:
        """Copy a suspicious regular file without modifying its source."""
        if not isinstance(file_path, (str, os.PathLike)):
            raise TypeError("file_path must be a string or path.")

        source = Path(file_path)
        destination = None
        source_fd = None
        destination_fd = None

        try:
            try:
                initial_stat = source.lstat()
            except FileNotFoundError:
                logger.warning(
                    "Quarantine skipped: source file does not exist: %s",
                    source,
                )
                return None

            if stat.S_ISLNK(initial_stat.st_mode):
                logger.warning(
                    "Quarantine skipped: symbolic link: %s",
                    source,
                )
                return None

            if not stat.S_ISREG(initial_stat.st_mode):
                logger.warning(
                    "Quarantine skipped: source is not a regular file: %s",
                    source,
                )
                return None

            source_resolved = source.resolve(strict=True)

            if self.quarantine_path.is_symlink():
                logger.warning(
                    "Quarantine skipped: destination directory is a symbolic link."
                )
                return None

            self.quarantine_path.mkdir(
                parents=True,
                exist_ok=True,
            )

            quarantine_resolved = self.quarantine_path.resolve(strict=True)

            if not quarantine_resolved.is_dir():
                logger.warning(
                    "Quarantine destination is not a directory."
                )
                return None

            if (
                source_resolved == quarantine_resolved
                or source_resolved.is_relative_to(quarantine_resolved)
            ):
                logger.warning(
                    "Quarantine skipped: source is already inside quarantine: %s",
                    source,
                )
                return None

            # Open the resolved source without following a final-component
            # symbolic link where the operating system supports O_NOFOLLOW.
            open_flags = os.O_RDONLY
            open_flags |= getattr(os, "O_BINARY", 0)
            open_flags |= getattr(os, "O_NOFOLLOW", 0)

            source_fd = os.open(source_resolved, open_flags)
            opened_stat = os.fstat(source_fd)

            if not stat.S_ISREG(opened_stat.st_mode):
                logger.warning(
                    "Quarantine skipped: opened source is not a regular file: %s",
                    source,
                )
                return None

            if not self._same_file_identity(initial_stat, opened_stat):
                logger.warning(
                    "Quarantine skipped: source changed during validation: %s",
                    source,
                )
                return None

            destination, destination_fd = self._reserve_destination(source)

            # Keep quarantined evidence private regardless of source permissions.
            if hasattr(os, "fchmod"):
                os.fchmod(destination_fd, 0o600)

            with os.fdopen(source_fd, "rb") as source_file:
                source_fd = None

                with os.fdopen(destination_fd, "wb") as destination_file:
                    destination_fd = None

                    shutil.copyfileobj(
                        source_file,
                        destination_file,
                    )
                    destination_file.flush()

                final_stat = os.fstat(source_file.fileno())

            if self._file_changed(opened_stat, final_stat):
                raise OSError(
                    "Source file changed while quarantine copy was in progress."
                )

            logger.info(
                "File copied to quarantine: %s",
                destination,
            )

            return str(destination)

        except (OSError, ValueError):
            logger.exception(
                "Quarantine copy failed for: %s",
                source,
            )

            if destination is not None:
                try:
                    destination.unlink(missing_ok=True)
                except OSError:
                    logger.exception(
                        "Failed to remove incomplete quarantine file: %s",
                        destination,
                    )

            return None

        finally:
            if source_fd is not None:
                try:
                    os.close(source_fd)
                except OSError:
                    logger.exception("Failed to close source file descriptor.")

            if destination_fd is not None:
                try:
                    os.close(destination_fd)
                except OSError:
                    logger.exception(
                        "Failed to close quarantine file descriptor."
                    )

    def quarantine_files(self, file_paths: list[str]) -> list[str]:
        """Quarantine multiple files while continuing after individual failures."""
        if not isinstance(file_paths, list):
            raise TypeError("file_paths must be a list.")

        quarantined = []

        for file_path in file_paths:
            result = self.quarantine_file(file_path)

            if result:
                quarantined.append(result)

        return quarantined
