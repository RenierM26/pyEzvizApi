"""Domain-organised regression tests."""

import pytest

# Helpers moved out of test modules still need rich assertions, including under -O.
pytest.register_assert_rewrite("tests.streaming._talk_tls", "tests.streaming._talk_audio")
