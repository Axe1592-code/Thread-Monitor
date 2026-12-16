import pandas as pd
import config
from sklearn.cluster import KMeans
import numpy as np

def detect_anomalies_ml(suricata_result: dict) -> list:
    """ML-детектор аномалий (KMeans): находит IP с нетипичным поведением"""
    dns_counts = suricata_result.get("dns_counts", {})
    if len(dns_counts) < 3:
        return []

    ips = list(dns_counts.keys())
    X = np.array([[count] for count in dns_counts.values()])

    kmeans = KMeans(n_clusters=2, random_state=42, n_init=10)
    kmeans.fit(X)

    labels = kmeans.labels_
    mean_0 = np.mean([X[i][0] for i in range(len(X)) if labels[i] == 0]) if 0 in labels else 0
    mean_1 = np.mean([X[i][0] for i in range(len(X)) if labels[i] == 1]) if 1 in labels else 0
    anomaly_label = 0 if mean_0 > mean_1 else 1
    
    anomalies = []
    for i, label in enumerate(labels):
        if label == anomaly_label:
            anomalies.append({
                "ip": ips[i],
                "dns_count": int(X[i][0]),
                "reason": "ML-детектор: Аномально высокая DNS-активность"
            })
    return anomalies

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
        
        if score >= 9.0:
            level = "Критический"
        elif score >= 7.0:
            level = "Высокий"
        elif score >= 4.0:
            level = "Средний"
        else:
            level = "Низкий"
        
        if score >= config.CVSS_THRESHOLD:
            dangerous.append({
                "id": v.get("id"),
                "title": v.get("title"),
                "cvss": score,
                "level": level,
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

def analyze_new_sources(abuse_results: dict, otx_results: dict) -> dict:
    """Анализирует данные от AbuseIPDB и AlienVault"""
    malicious_ips = []
    
    for ip, data in abuse_results.items():
        if "error" in data: continue
        score = data.get("data", {}).get("abuseConfidenceScore", 0)
        if score > 50:
            malicious_ips.append({"ip": ip, "source": "AbuseIPDB", "score": f"{score}%"})
            
    for ip, data in otx_results.items():
        if "error" in data: continue
        count = data.get("pulse_info", {}).get("count", 0)
        if count > 0:
            malicious_ips.append({"ip": ip, "source": "AlienVault", "score": f"{count} pulses"})
            
    return {
        "malicious_count": len(malicious_ips),
        "malicious_ips": malicious_ips
    }

def calculate_risk_scores(suricata_result: dict, vt_result: dict, vulners_result: dict) -> dict:
    """Сопоставляет данные из разных источников и вычисляет риск для каждого IP"""
    scored_threats = []
    
    all_ips = set(suricata_result.get("suspicious_ips", []))
    for ip_item in vt_result.get("malicious_ips", []):
        all_ips.add(ip_item["ip"])
        
    for ip in all_ips:
        score = 0
        factors = []
        
        vt_malicious = 0
        for item in vt_result.get("malicious_ips", []):
            if item["ip"] == ip:
                vt_malicious = item["malicious"]
                break
        vt_score = min(vt_malicious * 5, 50)
        score += vt_score
        if vt_score > 0: factors.append(f"VT: {vt_malicious} детектов (+{vt_score})")
        
        dns_count = suricata_result.get("dns_counts", {}).get(ip, 0)
        dns_score = min(dns_count * 2, 30)
        score += dns_score
        if dns_score > 0: factors.append(f"DNS: {dns_count} запросов (+{dns_score})")
        
        alerts = [a for a in suricata_result.get("alerts", []) if a.get("src_ip") == ip]
        alert_score = min(len(alerts) * 10, 20)
        score += alert_score
        if alert_score > 0: factors.append(f"Алерты: {len(alerts)} (+{alert_score})")
        
        if score > 0:
            if score >= 80:
                level = "Критический"
            elif score >= 50:
                level = "Высокий"
            elif score >= 20:
                level = "Средний"
            else:
                level = "Низкий"
                
            scored_threats.append({
                "ip": ip,
                "score": score,
                "level": level,
                "factors": ", ".join(factors)
            })
            
    scored_threats.sort(key=lambda x: x["score"], reverse=True)
    
    return {
        "threats": scored_threats,
        "critical_count": sum(1 for t in scored_threats if t["level"] == "Критический"),
        "high_count": sum(1 for t in scored_threats if t["level"] == "Высокий"),
        "medium_count": sum(1 for t in scored_threats if t["level"] == "Средний"),
        "low_count": sum(1 for t in scored_threats if t["level"] == "Низкий"),
    }