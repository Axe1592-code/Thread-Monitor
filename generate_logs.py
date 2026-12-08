import json
import random
from datetime import datetime, timedelta

def generate_logs(filename="data/suricata.log", num_lines=3000):
    """Генерирует реалистичный файл логов Suricata. Делал для тестового режима чтобы данных было много!"""
    events = []
    base_time = datetime.now() - timedelta(days=1)
    
    normal_ips = [f"192.168.1.{i}" for i in range(10, 80)]
    malicious_ips = ["185.220.101.5", "45.33.32.156", "104.244.42.1", "198.51.100.7"]
    
    domains_normal = ["google.com", "yandex.ru", "github.com", "stackoverflow.com", 
                      "microsoft.com", "wikipedia.org", "youtube.com", "vk.com"]
    domains_malicious = ["c2-server.evil", "malware-c2.ru", "exfiltrate-data.top", 
                         "suspicious-domain.xyz", "botnet-cc.net"]
    
    signatures = [
        ("ET MALWARE C2 Beacon", 1, "A Network Trojan was detected"),
        ("ET SCAN SSH Bruteforce", 2, "Attempted Information Leak"),
        ("ET TROJAN Possible C2", 1, "A Network Trojan was detected"),
        ("ET POLICY Suspicious User-Agent", 3, "Potential Corporate Privacy Violation"),
        ("ET EXPLOIT Apache Log4j RCE", 1, "Attempted Administrator Privilege Gain")
    ]
    
    for _ in range(num_lines):
        base_time += timedelta(seconds=random.randint(1, 45))
        ts = base_time.isoformat() + "+0000"
        is_malicious = random.random() < 0.15
        
        if is_malicious:
            ip = random.choice(malicious_ips)
        else:
            ip = random.choice(normal_ips)
            
        event_type = random.choices(["dns", "alert", "http"], weights=[0.7, 0.15, 0.15])[0]
        
        if event_type == "dns":
            if is_malicious:
                domain = random.choice(domains_malicious)
            else:
                domain = random.choice(domains_normal)
            event = {
                "timestamp": ts,
                "event_type": "dns",
                "src_ip": ip,
                "dest_ip": "8.8.8.8",
                "dns": {"rrname": domain, "rcode": "NOERROR"}
            }
        elif event_type == "alert":
            sig, sev, cat = random.choice(signatures)
            event = {
                "timestamp": ts,
                "event_type": "alert",
                "src_ip": ip,
                "dest_ip": random.choice(malicious_ips) if is_malicious else f"8.8.8.{random.randint(1,254)}",
                "alert": {"signature": sig, "severity": sev, "category": cat}
            }
        else:
            event = {
                "timestamp": ts,
                "event_type": "http",
                "src_ip": ip,
                "dest_ip": f"93.184.216.{random.randint(1,254)}",
                "http": {"hostname": random.choice(domains_normal), "method": "GET", "status": 200}
            }
            
        events.append(event)
        
    events.sort(key=lambda x: x["timestamp"])
    
    with open(filename, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
            
    print(f"Сгенерировано {num_lines} строк в {filename}")

if __name__ == "__main__":
    generate_logs()