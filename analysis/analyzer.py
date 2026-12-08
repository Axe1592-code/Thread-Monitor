import pandas as pd
import config

def analyze_suricata(events: list[dict]) -> dict:
    """Анализирует логи Suricata и находит частые DNS-запросы и алерты"""
    if not events:
        return {"dns_counts": {}, "alerts": [], "suspicious_ips": []}

    df = pd.DataFrame(events)

    dns_events = df[df["event_type"] == "dns"] if "event_type" in df.columns else pd.DataFrame()
    dns_counts = {}
    if not dns_events.empty and "src_ip" in dns_events.columns:
        dns_counts = dns_events["src_ip"].value_counts().to_dict()

    alerts = []
    if "event_type" in df.columns:
        alert_events = df[df["event_type"] == "alert"]
        for _, row in alert_events.iterrows():
            alerts.append({
                "src_ip": row.get("src_ip"),
                "dest_ip": row.get("dest_ip"),
                "signature": row.get("alert", {}).get("signature", "unknown"),
                "severity": row.get("alert", {}).get("severity", 3),
            })

    suspicious_ips = set()
    for ip, count in dns_counts.items():
        if count >= config.DNS_THRESHOLD:
            suspicious_ips.add(ip)
    for alert in alerts:
        if alert["severity"] <= 2:
            suspicious_ips.add(alert["src_ip"])

    return {
        "dns_counts": dns_counts,
        "alerts": alerts,
        "suspicious_ips": sorted(suspicious_ips),
    }

def analyze_vulners(vulners_data: dict) -> dict:
    """Анализирует данные от Vulners и фильтрует опасные уязвимости по CVSS"""
    vulns = vulners_data.get("data", {}).get("search", [])
    dangerous = []
    all_cvss = []

    for v in vulns:
        score = v.get("cvss", {}).get("score", 0)
        all_cvss.append(score)
        if score >= config.CVSS_THRESHOLD:
            dangerous.append({
                "id": v.get("id"),
                "title": v.get("title"),
                "cvss": score,
                "description": v.get("description", ""),
            })

    return {
        "total": len(vulns),
        "dangerous": dangerous,
        "dangerous_count": len(dangerous),
        "all_cvss": all_cvss,
    }

def analyze_virustotal(vt_results: dict[str, dict]) -> dict:
    """Анализирует результаты VirusTotal и выделяет опасные IP-адреса"""
    malicious_ips = []
    stats_summary = []

    for ip, data in vt_results.items():
        if "error" in data:
            continue
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        stats_summary.append({
            "ip": ip,
            "malicious": malicious,
            "suspicious": suspicious,
            "country": attrs.get("country", "unknown"),
        })
        if malicious >= 3:
            malicious_ips.append({
                "ip": ip,
                "malicious": malicious,
                "country": attrs.get("country", "unknown"),
            })

    return {
        "total_checked": len(vt_results),
        "malicious_ips": malicious_ips,
        "malicious_count": len(malicious_ips),
        "stats_summary": stats_summary,
    }