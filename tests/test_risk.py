from risk_engine.scoring import priority, severity
def test_critical():
    assert severity(9.8, False) == "Critical"
def test_kev():
    assert severity(5.0, True) == "Critical"
def test_priority_range():
    x=priority(9.8,.9,True,"external",95)
    assert 0 <= x <= 100
