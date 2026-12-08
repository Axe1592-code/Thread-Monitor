import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import config

def build_charts(suricata_result: dict, vulners_result: dict) -> list[str]:
    """Строит графики топ-5 IP и распределения CVSS, сохраняя их в PNG"""
    os.makedirs(config.OUTPUT_DIR, exist_ok=True)
    ts = int(datetime.now().timestamp())
    paths = []

    sns.set_theme(style="darkgrid", palette="rocket")

    dns_counts = suricata_result.get("dns_counts", {})
    if dns_counts:
        top5 = sorted(dns_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        ips = [x[0] for x in top5]
        counts = [x[1] for x in top5]
        fig, ax = plt.subplots(figsize=(8, 5))
        sns.barplot(x=counts, y=ips, ax=ax, hue=ips, palette="rocket", legend=False)
        ax.set_title("Топ-5 IP по количеству DNS-запросов")
        ax.set_xlabel("Количество DNS-запросов")
        ax.set_ylabel("IP")
        p = os.path.join(config.OUTPUT_DIR, f"top_ips_{ts}.png")
        plt.tight_layout()
        plt.savefig(p, dpi=120)
        plt.close()
        paths.append(p)

    cvss_list = vulners_result.get("all_cvss", [])
    if cvss_list:
        fig, ax = plt.subplots(figsize=(8, 5))
        sns.histplot(cvss_list, bins=10, kde=True, ax=ax, color="#f85149")
        ax.axvline(7.0, color="yellow", linestyle="--", label="Порог CVSS 7.0")
        ax.set_title("Распределение CVSS-баллов уязвимостей")
        ax.set_xlabel("CVSS")
        ax.set_ylabel("Количество")
        ax.legend()
        p = os.path.join(config.OUTPUT_DIR, f"cvss_distribution_{ts}.png")
        plt.tight_layout()
        plt.savefig(p, dpi=120)
        plt.close()
        paths.append(p)

    return paths