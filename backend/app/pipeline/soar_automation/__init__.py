import logging
from app.pipeline.soar_automation.thehive_integration import TheHiveIntegration
from app.pipeline.soar_automation.shuffle_playbooks import ShufflePlaybooks

logger = logging.getLogger(__name__)

def trigger_soar_response(ioc: str, threat_type: str):
    """
    Automates the SOAR response.
    1. Creates a case in TheHive.
    2. Executes a Shuffle playbook for blocking/isolation.
    """
    hive = TheHiveIntegration()
    shuffle = ShufflePlaybooks()

    # 1. Case Creation
    case = hive.create_case(
        title=f"Threat Detected: {threat_type}",
        description=f"Automated alert for IOC: {ioc}"
    )

    # 2. Playbook Execution
    playbook_result = shuffle.execute_playbook("ip-blocker", {"ioc": ioc})

    return {
        "case": case,
        "playbook": playbook_result,
        "status": "triggered"
    }
