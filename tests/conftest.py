def pytest_addoption(parser):
    parser.addoption(
        "--force-regen", action="store_true", default=False,
        help="Pass -A to pyxray commands (force regeneration of all cached data)")
