
from app.detectors.file_monitor import _get_existing_affected_files


def test_existing_files_are_preserved(tmp_path):
    first_file = tmp_path / "first.txt"
    second_file = tmp_path / "second.locked"

    first_file.write_text("first", encoding="utf-8")
    second_file.write_text("second", encoding="utf-8")

    result = _get_existing_affected_files(
        [
            str(first_file),
            str(second_file),
        ]
    )

    assert result == [
        str(first_file),
        str(second_file),
    ]


def test_missing_files_are_excluded(tmp_path):
    existing_file = tmp_path / "existing.txt"
    missing_file = tmp_path / "missing.txt"

    existing_file.write_text("data", encoding="utf-8")

    result = _get_existing_affected_files(
        [
            str(existing_file),
            str(missing_file),
        ]
    )

    assert result == [str(existing_file)]


def test_directories_are_excluded(tmp_path):
    directory = tmp_path / "folder"
    directory.mkdir()

    result = _get_existing_affected_files(
        [str(directory)]
    )

    assert result == []


def test_duplicate_paths_are_removed(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("data", encoding="utf-8")

    result = _get_existing_affected_files(
        [
            str(file_path),
            str(file_path),
        ]
    )

    assert result == [str(file_path)]


def test_invalid_paths_are_ignored(tmp_path):
    valid_file = tmp_path / "valid.txt"
    valid_file.write_text("data", encoding="utf-8")

    result = _get_existing_affected_files(
        [
            str(valid_file),
            "",
            None,
            123,
            "invalid\x00path",
        ]
    )

    assert result == [str(valid_file)]


def test_symbolic_links_are_excluded_when_supported(tmp_path):
    target = tmp_path / "target.txt"
    link = tmp_path / "link.txt"

    target.write_text("data", encoding="utf-8")

    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        return

    result = _get_existing_affected_files(
        [
            str(target),
            str(link),
        ]
    )

    assert result == [str(target)]
