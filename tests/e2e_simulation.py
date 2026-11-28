
import time
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SANDBOX = PROJECT_ROOT / "data" / "sandbox" / "e2e_test"

FILE_PREFIX = "e2e_simulation_"
FILE_COUNT = 12
MODIFICATION_COUNT = 22
RENAME_COUNT = 10

EVENT_DELAY_SECONDS = 1.2
FILE_SIZE = 4096


def prepare_sandbox():
    """Create a clean, dedicated simulation workspace."""
    SANDBOX.mkdir(parents=True, exist_ok=True)

    for path in SANDBOX.iterdir():
        if (
            path.is_file()
            and not path.is_symlink()
            and path.name.startswith(FILE_PREFIX)
            and path.suffix in {".txt", ".locked"}
        ):
            path.unlink()

    print("[1] Creating harmless test files...")

    files = []

    for index in range(FILE_COUNT):
        path = SANDBOX / f"{FILE_PREFIX}{index}.txt"

        content = (
            f"RDRS harmless simulation file {index}\n".encode()
            * (FILE_SIZE // 40 + 1)
        )[:FILE_SIZE]

        path.write_bytes(content)
        files.append(path)

    return files


def simulate_rapid_modifications(files):
    """Generate repeated modifications to one monitored file."""
    print("[2] Simulating rapid file modifications...")

    target = files[0]

    for index in range(MODIFICATION_COUNT):
        marker = f"RDRS benign modification {index:03d}\n".encode()

        content = (
            marker + b"X" * FILE_SIZE
        )[:FILE_SIZE]

        target.write_bytes(content)

        print(
            f"Modification {index + 1}/{MODIFICATION_COUNT}"
        )

        time.sleep(EVENT_DELAY_SECONDS)


def simulate_mass_renaming(files):
    """Rename files to simulate suspicious extension changes."""
    print("[3] Simulating mass file renaming...")

    for index, path in enumerate(files[:RENAME_COUNT]):
        renamed = path.with_suffix(".locked")

        if renamed.exists():
            raise FileExistsError(
                f"Destination already exists: {renamed}"
            )

        path.rename(renamed)

        print(
            f"Rename {index + 1}/{RENAME_COUNT}: "
            f"{path.name} -> {renamed.name}"
        )

        time.sleep(EVENT_DELAY_SECONDS)


def main():
    print("RDRS END-TO-END SIMULATION")
    print("=" * 40)

    files = prepare_sandbox()

    simulate_rapid_modifications(files)

    simulate_mass_renaming(files)

    print("\n[4] Simulation completed.")
    print(f"Sandbox: {SANDBOX}")
    print("Original files were not encrypted or deleted.")
    print("Renamed test files remain in the sandbox.")


if __name__ == "__main__":
    main()
