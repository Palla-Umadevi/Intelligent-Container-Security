
import json
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path


class DockerfileScannerError(Exception):
    pass


def scan_dockerfile(dockerfile_path, output_directory, timeout=180):
    """Scan a Dockerfile using Trivy config."""

    trivy_path = shutil.which("trivy")

    if not trivy_path:
        raise DockerfileScannerError(
            "Trivy was not found. Check your PATH."
        )

    dockerfile_path = Path(dockerfile_path)

    if not dockerfile_path.is_file():
        raise DockerfileScannerError("Dockerfile does not exist.")

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)

    output_file = output_directory / f"config_{uuid.uuid4().hex}.json"

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            scan_directory = Path(temp_dir)
            scan_file = scan_directory / "Dockerfile"
            shutil.copy2(dockerfile_path, scan_file)

            command = [
                trivy_path,
                "config",
                "--format", "json",
                "--output", str(output_file),
                str(scan_directory)
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False
            )

            if result.returncode != 0:
                raise DockerfileScannerError(
                    result.stderr.strip() or "Trivy configuration scan failed."
                )

            if not output_file.exists():
                raise DockerfileScannerError(
                    "Trivy did not generate configuration scan results."
                )

            with output_file.open("r", encoding="utf-8") as file:
                return json.load(file)

    except subprocess.TimeoutExpired:
        raise DockerfileScannerError(
            f"Dockerfile scan exceeded {timeout} seconds."
        )

    except json.JSONDecodeError:
        raise DockerfileScannerError(
            "Trivy returned invalid JSON."
        )

    finally:
        if output_file.exists():
            output_file.unlink()
