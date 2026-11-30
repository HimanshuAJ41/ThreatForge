import logging
from typing import List, Dict

logger = logging.getLogger(__name__)

def correlate_campaigns(samples: List[Dict]):
    """
    Clusters samples into campaigns based on shared IOCs and behavioral patterns.
    Lazy implementation: simple overlap of IOCs.
    """
    campaigns = {}

    for sample in samples:
        iocs = set(sample.get("iocs", []))
        # Find a campaign with overlapping IOCs
        matched = False
        for camp_id, camp_iocs in campaigns.items():
            if iocs.intersection(camp_iocs):
                campaigns[camp_id].update(iocs)
                matched = True
                break

        if not matched:
            camp_id = f"camp_{len(campaigns) + 1}"
            campaigns[camp_id] = iocs

    return {
        "campaign_count": len(campaigns),
        "clusters": campaigns
    }
