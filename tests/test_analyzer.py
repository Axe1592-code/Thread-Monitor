import pytest
from analysis.analyzer import analyze_suricata, analyze_vulners, analyze_virustotal

def test_analyze_suricata():
    """Тест 1: Проверка анализа логов Suricata"""
    mock_events = [
        {"event_type": "dns", "src_ip": "192.168.1.45"},
        {"event_type": "dns", "src_ip": "192.168.1.45"},
        {"event_type": "alert", "src_ip": "192.168.1.67", "alert": {"severity": 1}}
    ]
    result = analyze_suricata(mock_events)
    assert result["dns_counts"]["192.168.1.45"] == 2
    assert "192.168.1.67" in result["suspicious_ips"]

def test_analyze_vulners():
    """Тест 2: Проверка фильтрации уязвимостей по CVSS"""
    mock_data = {
        "data": {
            "search": [
                {"id": "CVE-1", "cvss": {"score": 9.5}},
                {"id": "CVE-2", "cvss": {"score": 4.0}}
            ]
        }
    }
    result = analyze_vulners(mock_data)
    assert result["dangerous_count"] == 1
    assert result["dangerous"][0]["id"] == "CVE-1"

def test_analyze_virustotal():
    """Тест 3: Проверка поиска malicious IP"""
    mock_data = {
        "1.1.1.1": {"data": {"attributes": {"last_analysis_stats": {"malicious": 5}}}},
        "2.2.2.2": {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}}
    }
    result = analyze_virustotal(mock_data)
    assert result["malicious_count"] == 1
    assert result["malicious_ips"][0]["ip"] == "1.1.1.1"