import shutil
import tempfile
from pathlib import Path

FORGE = Path(__file__).resolve().parents[1]
EXAMPLE = FORGE / "examples" / "expense_approver"


def copy_example(tmp: str) -> Path:
    dst = Path(tmp) / "proj"
    shutil.copytree(EXAMPLE, dst, ignore=shutil.ignore_patterns(".vectocheck"))
    return dst


class TmpDir:
    def __enter__(self):
        self._t = tempfile.TemporaryDirectory()
        return self._t.name

    def __exit__(self, *a):
        self._t.cleanup()
