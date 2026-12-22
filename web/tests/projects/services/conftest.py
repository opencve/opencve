MINIMAL_ALERT_CONFIGURATION = {
    "triggers": ["cve_enters_project"],
    "conditions": {"operator": "OR", "children": []},
    "actions": [
        {"type": "send_notification", "value": "00000000-0000-0000-0000-000000000001"}
    ],
}
