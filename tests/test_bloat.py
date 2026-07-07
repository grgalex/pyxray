from pyxray.bloat import normalize_namespace


class TestNormalizeNamespace:
    def test_slash_to_dot(self):
        assert normalize_namespace("foo/bar/baz") == "foo.bar.baz"

    def test_strips_parens(self):
        assert normalize_namespace("foo.bar()") == "foo.bar"

    def test_strips_trailing_dots(self):
        assert normalize_namespace("foo.bar.") == "foo.bar"

    def test_combined(self):
        assert normalize_namespace("foo/bar/baz()") == "foo.bar.baz"

    def test_simple(self):
        assert normalize_namespace("mymodule.myfunc") == "mymodule.myfunc"
