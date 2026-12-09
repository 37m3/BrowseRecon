import pytest

from browserecon.case import Case
from tests.fixtures.make_profiles import make_tree


@pytest.fixture
def source_tree(tmp_path):
    root = tmp_path / "source"
    make_tree(root)
    return root


@pytest.fixture
def case(tmp_path):
    return Case.create(tmp_path / "cases", "TEST-001", "Test Examiner", "unit test")
