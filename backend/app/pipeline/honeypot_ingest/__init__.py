import logging
from app.pipeline.honeypot_ingest.cowrie_parser import CowrieParser

logger = logging.getLogger(__name__)

def ingest_honeypot_data(log_path: str):
    """
    Ingests and analyzes honeypot logs.
    1. Parses Cowrie/Dionaea logs.
    2. Extracts IOCs.
    3. Detects attack patterns.
    """
    parser = CowrieParser()
    events = parser.ingest_logs(log_path)

    # Pattern detection (lazy: count events per IP)
    stats = {}
    for event in events:
        ip = event["src_ip"]
        stats[ip] = stats.get(ip, 0) + 1

    # Identify high-frequency attackers
    attackers = [ip for ip, count in stats.items() if count > 10]

    return {
        "total_events": len(events),
        "top_attackers": attackers,
        "events": events
    }
