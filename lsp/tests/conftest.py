# conftest.py -- after the server/client split the server package lives in ../server.
# Put it on sys.path so the sibling-style imports in these tests resolve from either layout.
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "sepinject"))
