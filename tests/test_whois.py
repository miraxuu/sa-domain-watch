from sa_domain_watch.registration import parse_whois


def test_parse_registered_whois():
    text = """Domain Name: example.se\ncreated: 2026-08-01\nupdated: 2026-08-02\n"""
    result = parse_whois(text)
    assert result.status == "registered"
    assert result.created_at.startswith("2026-08-01")


def test_parse_unregistered_whois():
    result = parse_whois("No match for example.se")
    assert result.status == "unregistered"
