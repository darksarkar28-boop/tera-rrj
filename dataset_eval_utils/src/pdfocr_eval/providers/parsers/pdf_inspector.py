"""Adapter for the external pdf-inspector `pdf2md` CLI."""

import shutil
import subprocess
from pathlib import Path

from .base import ParserProvider


class PdfInspectorProvider(ParserProvider):
    """Extract Markdown with pdf-inspector (install with cargo install pdf-inspector)."""

    def __init__(self, executable: str = "pdf2md", timeout: float = 300):
        self.executable = executable
        self.timeout = timeout

    def extract_text(self, file_path: Path) -> str:
        executable = shutil.which(self.executable)
        if executable is None:
            raise RuntimeError("pdf2md was not found; install it with `cargo install pdf-inspector`")
        # --raw is documented by pdf-inspector 1.19 and omits diagnostic headers.
        result = subprocess.run(
            [executable, str(file_path.resolve()), "--raw"],
            check=True, capture_output=True, text=True, timeout=self.timeout,
        )
        return result.stdout
