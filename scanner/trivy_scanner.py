
import json
import shutil
import subprocess
import uuid
from pathlib import Path


class TrivyScannerError(Exception):
    pass


def scan_docker_image(image_name, output_directory, timeout=300):
    """
    Scan a Docker image using Trivy and return its JSON results.
    """

    trivy_path = shutil.which("trivy")

    if not trivy_path:
        raise TrivyScannerError(
            "Trivy was not found. Check that it is installed and in PATH."
        )

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)

    output_file = output_directory / f"trivy_{uuid.uuid4().hex}.json"

    command = [
        trivy_path,
        "image",
        "--scanners", "vuln",
        "--format", "json",
        "--output", str(output_file),
        image_name
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

        if result.returncode != 0:
            raise TrivyScannerError(
                result.stderr.strip() or "Trivy scan failed."
            )

        if not output_file.exists():
            raise TrivyScannerError(
                "Trivy did not generate its JSON output."
            )

        with output_file.open("r", encoding="utf-8") as file:
            scan_data = json.load(file)

        return scan_data

    except subprocess.TimeoutExpired:
        raise TrivyScannerError(
            f"Image scan exceeded the {timeout}-second time limit."
        )

    except json.JSONDecodeError:
        raise TrivyScannerError(
            "Trivy returned invalid JSON output."
        )

    finally:
        if output_file.exists():
            output_file.unlink()
