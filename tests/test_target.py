from scanner.nmap import valid_target
def test_target():
    assert valid_target("192.168.56.0/24")
    assert not valid_target("192.168.56.0/16")
    assert not valid_target("1.2.3.4;rm -rf /")
