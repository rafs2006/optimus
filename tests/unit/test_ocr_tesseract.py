"""The Tesseract readers live apart from the text rules in ocr_extract.

ocr_extract.py had to shed a concern to stay under the 500-line limit once
the stacked text-side fixes land together; the image readers moved here,
and extract_text keeps calling them under their old names.
"""

import ast
from pathlib import Path

from optimus.hashing import ocr_extract, ocr_read, ocr_tesseract

_TEXT_RULES = "optimus.hashing.ocr_extract"


def _imported_modules(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def test_extract_text_runs_the_moved_readers() -> None:
    assert ocr_extract.extract_text is ocr_read.extract_text
    assert ocr_read._ocr_confident_text is ocr_tesseract._ocr_confident_text
    assert ocr_read._ocr_simple is ocr_tesseract._ocr_simple
    assert ocr_read._preprocess_variants is ocr_tesseract._preprocess_variants


def test_the_readers_do_not_import_the_text_rules() -> None:
    assert _TEXT_RULES not in _imported_modules(Path(ocr_tesseract.__file__))


def test_the_import_check_sees_every_import_form(tmp_path: Path) -> None:
    forms = [
        "from optimus.hashing.ocr_extract import extract_text",
        "from optimus.hashing import ocr_extract",
        "import optimus.hashing.ocr_extract",
    ]
    for i, line in enumerate(forms):
        probe = tmp_path / f"probe_{i}.py"
        probe.write_text(line + "\n", encoding="utf-8")
        assert _TEXT_RULES in _imported_modules(probe), line
