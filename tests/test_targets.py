from sa_domain_watch.targets import normalize_domain


def test_normalize_url_and_www():
    assert normalize_domain("https://www.Example.SA/path") == "example.sa"
