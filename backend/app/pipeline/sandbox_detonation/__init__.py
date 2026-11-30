import logging
from app.pipeline.sandbox_detonation.cuckoo_client import CuckooClient
from app.models.database import get_db_session

logger = logging.getLogger(__name__)

def detonate_sample(sample_path: str):
    """
    Orchestrates the sandbox detonation process.
    1. Submits sample to Cuckoo.
    2. Polls for completion.
    3. Extracts behavioral markers and network activity.
    """
    client = CuckooClient()

    # 1. Submit
    submission = client.submit_sample(sample_path)
    if not submission:
        return {"error": "Submission failed"}

    task_id = submission.get('task_id')

    # 2. Poll (Lazy approach: simple while loop with sleep)
    import time
    status = "pending"
    while status != "completed" and status != "error":
        time.sleep(10)
        status = client.check_status(task_id)
        if status == "error":
            return {"error": "Sandbox analysis failed"}

    # 3. Get Report
    report = client.get_report(task_id)
    if not report:
        return {"error": "Failed to retrieve report"}

    # Extract behavioral data
    behavior = {
        "process_tree": report.get('analysis', {}).get('process_tree', {}),
        "network": report.get('network', {}).get('flows', []),
        "registry": report.get('analysis', {}).get('registry', {}),
        "score": report.get('score', 0)
    }

    return behavior
