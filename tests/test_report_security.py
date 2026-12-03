
import csv

from app.reports.report_generator import (
    ReportGenerator,
    _spreadsheet_safe_value,
)


def test_formula_prefixes_are_escaped():
    dangerous_values = [
        "=1+1",
        "+SUM(A1:A2)",
        "-1+2",
        "@SUM(A1)",
        "  =1+1",
        "\t=1+1",
        "\r=1+1",
        "\n=1+1",
    ]

    for value in dangerous_values:
        assert _spreadsheet_safe_value(value) == "'" + value


def test_normal_text_is_unchanged():
    values = [
        "normal.txt",
        "data/sandbox/file.locked",
        "rapid_file_modification",
        "critical",
        "",
    ]

    for value in values:
        assert _spreadsheet_safe_value(value) == value


def test_non_string_values_are_unchanged():
    assert _spreadsheet_safe_value(95) == 95
    assert _spreadsheet_safe_value(None) is None
    assert _spreadsheet_safe_value(12.5) == 12.5


def test_csv_report_escapes_untrusted_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "app.reports.report_generator.get_recent_events",
        lambda limit: [
            {
                "id": 1,
                "event_type": "create",
                "path": "=HYPERLINK(\"https://example.com\")",
                "timestamp": "2026-12-03T10:00:00",
            }
        ],
    )

    monkeypatch.setattr(
        "app.reports.report_generator.get_recent_alerts",
        lambda limit: [
            {
                "id": 2,
                "score": 95,
                "level": "critical",
                "rule": "+SUM(A1:A2)",
                "timestamp": "2026-12-03T10:01:00",
            }
        ],
    )

    monkeypatch.setattr(
        "app.reports.report_generator.get_recent_incidents",
        lambda limit: [
            {
                "id": 3,
                "affected_files": ["@malicious.txt", "normal.locked"],
                "score": 95,
                "level": "critical",
                "status": "open",
                "timestamp": "2026-12-03T10:02:00",
            }
        ],
    )

    generator = ReportGenerator(str(tmp_path))
    report_path = generator.generate_csv()

    with open(report_path, encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert rows[0]["path"].startswith("'=")
    assert rows[1]["rule"].startswith("'+")
    assert rows[2]["path"].startswith("'@")
    assert "normal.locked" in rows[2]["path"]


def test_report_filenames_do_not_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "app.reports.report_generator.get_recent_events",
        lambda limit: [],
    )
    monkeypatch.setattr(
        "app.reports.report_generator.get_recent_alerts",
        lambda limit: [],
    )
    monkeypatch.setattr(
        "app.reports.report_generator.get_recent_incidents",
        lambda limit: [],
    )

    generator = ReportGenerator(str(tmp_path))

    first = generator.generate_csv()
    second = generator.generate_csv()

    assert first != second
