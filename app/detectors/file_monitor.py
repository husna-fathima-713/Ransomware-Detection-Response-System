
import logging
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers.polling import PollingObserver as Observer

from app.core.response import ResponseEngine
from app.database.database import create_database
from app.database.repository import save_file_event
from app.detectors.event import FileEvent
from app.detectors.event_history import EventHistory
from app.detectors.event_stats import EventStats
from app.detectors.threat_detector import ThreatDetector
from app.detectors.threat_scorer import ThreatScorer


logger = logging.getLogger(__name__)


def _get_existing_affected_files(paths: list[str]) -> list[str]:
    """Return unique existing regular files, excluding symbolic links."""
    existing_files = []

    for path in paths:
        if not isinstance(path, str) or not path:
            continue

        try:
            candidate = Path(path)

            if candidate.is_file() and not candidate.is_symlink():
                existing_files.append(path)

        except (OSError, ValueError, TypeError):
            continue

    return list(dict.fromkeys(existing_files))


class RDRSEventHandler(FileSystemEventHandler):
    """Handle file-system events and respond to suspicious activity."""

    def __init__(
        self,
        window_seconds: int = 60,
        thresholds: dict | None = None,
        scoring_weights: dict | None = None,
        scoring_levels: dict | None = None,
        response_config: dict | None = None,
    ) -> None:
        super().__init__()

        self.event_count = 0
        self.history = EventHistory(window_seconds)
        self.stats = EventStats(self.history)

        self.thresholds = thresholds or {
            "files_modified_per_minute": 20,
            "rename_count": 10,
            "extension_change_count": 5,
            "average_entropy": 7.2,
            "cpu_spike_percent": 80.0,
        }

        self.detector = ThreatDetector(
            self.stats,
            self.thresholds,
        )

        self.scorer = ThreatScorer(
            weights=scoring_weights or {},
            levels=scoring_levels,
        )

        response_config = response_config or {}

        self.response_engine = ResponseEngine(
            simulation_mode=response_config.get(
                "simulation_mode",
                True,
            ),
            quarantine_path=response_config.get(
                "quarantine_path",
                "data/quarantine",
            ),
        )

    def _handle_event(
        self,
        event_type: str,
        path: str,
        old_extension: str = "",
    ) -> None:
        """Process one filesystem event without terminating the monitor."""
        try:
            self._process_event(
                event_type,
                path,
                old_extension,
            )
        except Exception:
            logger.exception(
                "Failed to process filesystem event: type=%s path=%s",
                event_type,
                path,
            )

    def _process_event(
        self,
        event_type: str,
        path: str,
        old_extension: str = "",
    ) -> None:
        """Run the event storage, detection, scoring, and response pipeline."""
        event = FileEvent.create(
            event_type,
            path,
            old_extension,
        )

        self.event_count += 1
        self.history.add(event)

        save_file_event(
            event_type=event.event_type,
            path=event.path,
            extension=event.extension,
            old_extension=event.old_extension,
            timestamp=event.timestamp,
        )

        statistics = self.stats.calculate()

        # Keep the complete event history for accurate detection.
        affected_files = list(
            dict.fromkeys(
                recent_event.path
                for recent_event in self.history.get_events()
                if recent_event.event_type in {
                    "create",
                    "modify",
                    "rename",
                }
            )
        )

        detection = self.detector.detect(
            affected_files=affected_files,
        )

        scored_detection = self.scorer.score_detection(
            detection
        )

        print(
            f"[EVENT] {event.event_type.upper()} | "
            f"{event.timestamp.isoformat()} | "
            f"{event.path} | "
            f"{event.extension or '[no extension]'}"
        )

        print(
            f"[STATS] total={statistics['total_events']} | "
            f"created={statistics['created']} | "
            f"modified={statistics['modified']} | "
            f"deleted={statistics['deleted']} | "
            f"renamed={statistics['renamed']} | "
            f"extension_changes="
            f"{statistics['extension_changes']}"
        )

        process_statistics = detection["process_statistics"]

        print(
            f"[PROCESS] highest_cpu="
            f"{process_statistics['highest_cpu_percent']:.2f}% | "
            f"high_cpu_count="
            f"{process_statistics['high_cpu_count']}"
        )

        if scored_detection["detected"]:
            score = scored_detection["score"]
            level = scored_detection["level"]

            triggered_rules = scored_detection[
                "triggered_rules"
            ]

            # Only pass existing files to the response engine.
            response_files = _get_existing_affected_files(
                affected_files
            )

            quarantined_files = (
                self.response_engine.handle_detection(
                    score=score,
                    level=level,
                    triggered_rules=triggered_rules,
                    affected_files=response_files,
                )
            )

            print(
                f"[THREAT] DETECTED | "
                f"score={score} | "
                f"level={level} | "
                f"rules={triggered_rules}"
            )

            if quarantined_files:
                print(
                    f"[RESPONSE] Quarantined: "
                    f"{quarantined_files}"
                )

    def on_created(self, event) -> None:
        if not event.is_directory:
            self._handle_event(
                "create",
                event.src_path,
            )

    def on_modified(self, event) -> None:
        if not event.is_directory:
            self._handle_event(
                "modify",
                event.src_path,
            )

    def on_deleted(self, event) -> None:
        if not event.is_directory:
            self._handle_event(
                "delete",
                event.src_path,
            )

    def on_moved(self, event) -> None:
        if not event.is_directory:
            old_extension = Path(event.src_path).suffix

            self._handle_event(
                "rename",
                event.dest_path,
                old_extension,
            )


def start_monitor(
    watch_path: str,
    window_seconds: int = 60,
    thresholds: dict | None = None,
    scoring_weights: dict | None = None,
    scoring_levels: dict | None = None,
    response_config: dict | None = None,
) -> Observer:
    """Start monitoring a directory."""
    create_database()

    observer = Observer()

    handler = RDRSEventHandler(
        window_seconds=window_seconds,
        thresholds=thresholds,
        scoring_weights=scoring_weights,
        scoring_levels=scoring_levels,
        response_config=response_config,
    )

    observer.schedule(
        handler,
        path=watch_path,
        recursive=True,
    )

    observer.start()

    return observer
