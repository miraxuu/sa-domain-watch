from sa_domain_watch.candidates import generate_tld_swaps, registration_query_domain


def test_generate_tld_swaps():
    assert generate_tld_swaps("brand.sa", "sa", ("se", "as")) == ["brand.se", "brand.as"]


def test_registration_query_domain_strips_subdomain():
    assert registration_query_domain("www.brand.se") == "brand.se"
