#!/usr/bin/env python3

from pathlib import Path
import os
import shutil
import subprocess


DIAGRAM_DIR = Path(__file__).resolve().parent
DOCKER_IMAGE = "minlag/mermaid-cli:latest"


def main() -> None:
    sources = sorted(DIAGRAM_DIR.glob("*.mmd"))
    if not sources:
        raise SystemExit(f"No Mermaid sources found in {DIAGRAM_DIR}")

    mmdc = shutil.which("mmdc")
    docker = shutil.which("docker")
    if mmdc is None and docker is None:
        raise SystemExit("Install Mermaid CLI (mmdc) or Docker to render diagrams")

    for source in sources:
        output = source.with_suffix(".png")
        if mmdc is not None:
            command = [
                mmdc,
                "--input",
                str(source),
                "--output",
                str(output),
                "--backgroundColor",
                "white",
            ]
        else:
            command = [
                docker,
                "run",
                "--rm",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--volume",
                f"{DIAGRAM_DIR}:/data",
                DOCKER_IMAGE,
                "--input",
                source.name,
                "--output",
                output.name,
                "--backgroundColor",
                "white",
            ]

        subprocess.run(command, check=True)
        print(f"Rendered {output.name}")


if __name__ == "__main__":
    main()
