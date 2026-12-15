import os
import pathlib
import sys
import tempfile

# Use a throwaway database and make the backend modules importable as top-level names.
os.environ["AETHERSOC_DB_URL"] = f"sqlite:///{pathlib.Path(tempfile.mkdtemp()).as_posix()}/test.db"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
