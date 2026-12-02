"""Bounded PDF text extraction worker. Invoked in a separate interpreter."""

from pathlib import Path
import sys

from pypdf import PdfReader


def main(source, destination):
    reader = PdfReader(source, strict=False)
    if reader.is_encrypted or len(reader.pages) > 30:
        raise ValueError("Expected an unencrypted PDF with at most 30 pages")
    total = 0
    with Path(destination).open("x", encoding="utf-8") as out:
        for page in reader.pages:
            text = page.extract_text() or ""
            total += len(text) + 1
            if total > 160_000:
                raise ValueError("PDF contains too much text")
            out.write(text + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
