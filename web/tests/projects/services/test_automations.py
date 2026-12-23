import pytest
from django.core.exceptions import ValidationError

from projects.models import Automation
from projects.services.automations import (
    AUTOMATION_NAME_TAKEN_MESSAGE,
    validate_and_normalize_automation_write,
    validate_automation_configuration,
    validate_automation_name,
    validate_automation_schedule,
    validate_conditions_tree,
)

from tests.projects.services.conftest import MINIMAL_ALERT_CONFIGURATION


def test_validate_automation_name_reserved():
    """Reject reserved automation name 'add'."""
    with pytest.raises(ValidationError, match="reserved"):
        validate_automation_name("add")


def test_validate_automation_name_invalid_chars():
    """Reject automation names containing invalid characters."""
    with pytest.raises(ValidationError, match="Special characters"):
        validate_automation_name("bad@name")


def test_validate_automation_name_taken(
    create_organization, create_project, create_automation
):
    """Reject duplicate automation name within the same project."""
    org = create_organization(name="org")
    project = create_project(name="proj", organization=org)
    create_automation(name="existing", project=project)

    with pytest.raises(ValidationError, match=AUTOMATION_NAME_TAKEN_MESSAGE):
        validate_automation_name("existing", project=project)


def test_validate_automation_name_exclude_automation(
    create_organization, create_project, create_automation
):
    """Allow keeping the same name when updating an existing automation."""
    org = create_organization(name="org")
    project = create_project(name="proj", organization=org)
    automation = create_automation(name="existing", project=project)

    validate_automation_name(
        "existing",
        project=project,
        exclude_automation=automation,
    )


def _tree(*conditions):
    return {
        "operator": "OR",
        "children": [{"operator": "AND", "children": [*conditions]}],
    }


@pytest.mark.parametrize(
    "tree",
    [
        {"operator": "OR", "children": []},
        {"operator": "OR", "children": [{"operator": "AND", "children": []}]},
        {
            "operator": "OR",
            "children": [
                {
                    "operator": "AND",
                    "children": [
                        {"type": "kev_present", "value": True},
                        {"type": "epss_gte", "value": 0.5},
                    ],
                },
                {
                    "operator": "AND",
                    "children": [{"type": "kev_present", "value": True}],
                },
            ],
        },
    ],
)
def test_validate_conditions_tree_accepts_ui_shape(tree):
    """Accept an OR of AND groups of conditions, including empty groups."""
    validate_conditions_tree(tree)


@pytest.mark.parametrize(
    "value",
    [
        {"version": "v3.1", "value": None},
        {"version": "v3.1"},
        None,
        "",
        {"version": "v3.1", "value": "high"},
    ],
)
def test_validate_conditions_tree_rejects_non_numeric_cvss(value):
    """Reject cvss_gte leaves whose score is missing or not numeric."""
    with pytest.raises(
        ValidationError, match="cvss_gte condition requires a numeric score"
    ):
        validate_conditions_tree(_tree({"type": "cvss_gte", "value": value}))


def test_validate_conditions_tree_accepts_numeric_cvss():
    """Accept cvss_gte leaves with a numeric score, including zero."""
    validate_conditions_tree(
        _tree({"type": "cvss_gte", "value": {"version": "v3.1", "value": 0}})
    )
    validate_conditions_tree(_tree({"type": "cvss_gte", "value": 7.5}))


def test_validate_conditions_tree_rejects_non_numeric_epss():
    """Reject epss_gte leaves whose score is missing or not numeric."""
    with pytest.raises(
        ValidationError, match="epss_gte condition requires a numeric score"
    ):
        validate_conditions_tree(_tree({"type": "epss_gte", "value": None}))


@pytest.mark.parametrize(
    "condition",
    [
        {"type": "cvss_gte", "value": {"version": "v4.0", "value": 9}},
        {"type": "cvss_gte", "value": {"value": 10}},
        {"type": "epss_gte", "value": 0},
        {"type": "epss_gte", "value": 0.5},
        {"type": "epss_gte", "value": 1},
        {"type": "kev_present", "value": False},
        {"type": "cve_unassigned", "value": True},
        {"type": "vendor_equals", "value": "microsoft"},
        {"type": "product_equals", "value": "windows"},
        {"type": "cve_newer_than", "value": 7},
        {"type": "cve_newer_than", "value": 30.0},
        {"type": "cve_newer_than", "value": 730},
        {"type": "cve_newer_than", "value": 36500},
        {"type": "cve_status", "value": "to_evaluate"},
    ],
)
def test_validate_conditions_tree_accepts_valid_leaves(condition):
    """Accept every condition type with the value shape produced by the UI."""
    validate_conditions_tree(_tree(condition))


@pytest.mark.parametrize(
    "condition,message",
    [
        ({"type": "epss_gte", "value": {"value": 0.5}}, "not an object"),
        ({"type": "epss_gte", "value": "0.5"}, "requires a numeric score"),
        ({"type": "epss_gte", "value": True}, "requires a numeric score"),
        ({"type": "epss_gte", "value": 1.5}, "between 0 and 1"),
        ({"type": "epss_gte", "value": -0.1}, "between 0 and 1"),
        ({"type": "cvss_gte", "value": 11}, "between 0 and 10"),
        ({"type": "cvss_gte", "value": {"value": {"value": 7}}}, "numeric score"),
        ({"type": "cvss_gte", "value": {"version": "v9", "value": 7}}, "version"),
        ({"type": "cvss_gte", "value": {"version": ["v3.1"], "value": 7}}, "version"),
        ({"type": "kev_present", "value": "true"}, "must be a boolean"),
        ({"type": "kev_present", "value": None}, "must be a boolean"),
        ({"type": "cve_unassigned", "value": 1}, "must be a boolean"),
        ({"type": "vendor_equals", "value": ""}, "non-empty string"),
        ({"type": "vendor_equals", "value": {"value": "microsoft"}}, "non-empty"),
        ({"type": "product_equals", "value": None}, "non-empty string"),
        ({"type": "cve_newer_than", "value": "7"}, "whole number of days"),
        ({"type": "cve_newer_than", "value": 1.5}, "whole number of days"),
        ({"type": "cve_newer_than", "value": 36501}, "between 0 and 36500"),
        ({"type": "cve_newer_than", "value": -1}, "between 0 and 36500"),
        ({"type": "cve_newer_than", "value": float("inf")}, "between 0 and 36500"),
        ({"type": "cve_newer_than", "value": float("nan")}, "between 0 and 36500"),
        ({"type": "cve_status", "value": "unknown"}, "cve_status value is invalid"),
        ({"type": "cve_status", "value": ["to_evaluate"]}, "cve_status value"),
        ({"type": "severity", "value": "high"}, "Unknown condition type"),
        ({"type": ["cvss_gte"], "value": 7}, "Unknown condition type"),
        ({"type": "cvss_gte"}, "must have 'value'"),
        (
            {"type": "cvss_gte", "value": {"score": 7, "version": "v3.1"}, "x": 1},
            "Unknown key in condition: 'x'",
        ),
        (
            {"type": "cvss_gte", "value": 7, "version": "v3.1"},
            "Unknown key in condition: 'version'",
        ),
    ],
)
def test_validate_conditions_tree_rejects_invalid_leaves(condition, message):
    """Reject leaves whose type is unknown or whose value has the wrong shape."""
    with pytest.raises(ValidationError, match=message):
        validate_conditions_tree(_tree(condition))


@pytest.mark.parametrize(
    "tree,message",
    [
        ("cvss_gte", "Conditions root must be an object"),
        ({}, "Conditions root operator must be OR"),
        ({"type": "kev_present", "value": True}, "Conditions root operator must be OR"),
        ({"operator": "AND", "children": []}, "Conditions root operator must be OR"),
        ({"operator": "OR", "children": {"type": "kev_present"}}, "must be a list"),
        ({"operator": "OR", "children": [None]}, "Condition group must be an object"),
        (
            {"operator": "OR", "children": [{"type": "kev_present", "value": True}]},
            "Condition group operator must be AND",
        ),
        (
            {"operator": "OR", "children": [{"operator": "OR", "children": []}]},
            "Condition group operator must be AND",
        ),
        (
            {"operator": "OR", "children": [{"operator": "AND", "children": None}]},
            "must be a list",
        ),
        (
            {"operator": "OR", "children": [], "type": "kev_present"},
            "Unknown key in conditions root: 'type'",
        ),
        (
            {
                "operator": "OR",
                "children": [{"operator": "AND", "children": [], "x": 1}],
            },
            "Unknown key in condition group: 'x'",
        ),
        (_tree(None), "Condition must be an object"),
        (
            _tree({"operator": "AND", "children": []}),
            "Condition groups cannot be nested",
        ),
    ],
)
def test_validate_conditions_tree_rejects_invalid_shapes(tree, message):
    """Reject anything that is not an OR of AND groups of conditions."""
    with pytest.raises(ValidationError, match=message):
        validate_conditions_tree(tree)


@pytest.mark.parametrize(
    "action",
    [
        {
            "type": "send_notification",
            "value": "00000000-0000-0000-0000-000000000001",
            "notification_name": "Slack",
        },
        {
            "type": "assign_user",
            "value": "00000000-0000-0000-0000-000000000002",
            "username": "john",
        },
        {
            "type": "send_notification",
            "value": "0E2FA5B5-BF9E-4274-BD6D-A0603EEE3021",
        },
        {"type": "change_status", "value": "pending_review", "label": "Pending"},
        {"type": "generate_report", "value": True},
    ],
)
def test_validate_automation_configuration_accepts_valid_actions(action):
    """Accept every action type with the value shape produced by the UI."""
    validate_automation_configuration(
        {**MINIMAL_ALERT_CONFIGURATION, "actions": [action]},
        trigger_type=Automation.TRIGGER_ALERT,
    )


@pytest.mark.parametrize(
    "action,message",
    [
        ("send_notification", "must be an object"),
        ({"type": "send_notification", "value": "notif-1"}, "valid identifier"),
        ({"type": "send_notification", "value": None}, "valid identifier"),
        (
            {
                "type": "send_notification",
                "value": "urn:uuid:0e2fa5b5-bf9e-4274-bd6d-a0603eee3021",
            },
            "valid identifier",
        ),
        (
            {
                "type": "send_notification",
                "value": "{0e2fa5b5-bf9e-4274-bd6d-a0603eee3021}",
            },
            "valid identifier",
        ),
        (
            {"type": "assign_user", "value": "0e2fa5b5bf9e4274bd6da0603eee3021"},
            "valid identifier",
        ),
        ({"type": "assign_user", "value": 42}, "valid identifier"),
        (
            {
                "type": "assign_user",
                "value": {"value": "00000000-0000-0000-0000-000000000002"},
            },
            "valid identifier",
        ),
        ({"type": "change_status", "value": "closed"}, "change_status value"),
        ({"type": "generate_report", "value": "yes"}, "must be a boolean"),
        ({"type": "delete_project", "value": True}, "Unknown action type"),
        ({"value": True}, "Unknown action type"),
        (
            {"type": "generate_report", "value": True, "name": "x"},
            "Unknown key in action: 'name'",
        ),
    ],
)
def test_validate_automation_configuration_rejects_invalid_actions(action, message):
    """Reject actions that are not objects, unknown, or with an invalid value."""
    with pytest.raises(ValidationError, match=message):
        validate_automation_configuration(
            {**MINIMAL_ALERT_CONFIGURATION, "actions": [action]},
            trigger_type=Automation.TRIGGER_ALERT,
        )


@pytest.mark.parametrize(
    "triggers,message",
    [
        ("cve_enters_project", "Triggers must be a list"),
        ([{"type": "cve_enters_project"}], "must be a string"),
        (["cve_enters_project", "unknown_event"], "Unknown trigger"),
    ],
)
def test_validate_automation_configuration_rejects_invalid_triggers(triggers, message):
    """Reject triggers that are not a list of known event names."""
    with pytest.raises(ValidationError, match=message):
        validate_automation_configuration(
            {**MINIMAL_ALERT_CONFIGURATION, "triggers": triggers},
            trigger_type=Automation.TRIGGER_ALERT,
        )


def test_validate_automation_configuration_missing_conditions():
    """Reject configuration missing required conditions and actions keys."""
    with pytest.raises(ValidationError, match="Configuration must contain"):
        validate_automation_configuration({}, trigger_type=Automation.TRIGGER_ALERT)


def test_validate_automation_configuration_rejects_unknown_keys():
    """Reject top-level configuration keys outside the allowlist."""
    with pytest.raises(ValidationError, match="Unknown key in configuration: 'note'"):
        validate_automation_configuration(
            {**MINIMAL_ALERT_CONFIGURATION, "note": "x"},
            trigger_type=Automation.TRIGGER_ALERT,
        )


def test_validate_automation_configuration_alert_requires_triggers():
    """Reject alert configuration without triggers."""
    with pytest.raises(ValidationError) as exc:
        validate_automation_configuration(
            {"conditions": {"operator": "OR", "children": []}, "actions": []},
            trigger_type=Automation.TRIGGER_ALERT,
        )
    assert "event" in str(exc.value.messages[0]).lower()


def test_validate_automation_schedule_invalid_timezone():
    """Reject report schedules with an invalid IANA timezone."""
    with pytest.raises(ValidationError) as exc:
        validate_automation_schedule(
            {
                "frequency": Automation.FREQUENCY_DAILY,
                "schedule_timezone": "Invalid/Timezone",
                "schedule_time": "09:00",
            },
            trigger_type=Automation.TRIGGER_REPORT,
        )
    assert "schedule_timezone" in exc.value.message_dict


def test_validate_automation_schedule_half_hour_minute():
    """Reject schedule times that are not aligned to full hours."""
    with pytest.raises(ValidationError) as exc:
        validate_automation_schedule(
            {"schedule_time": "09:30"},
            trigger_type=Automation.TRIGGER_REPORT,
        )
    assert "schedule_time" in exc.value.message_dict


def test_validate_automation_schedule_weekly_without_weekday():
    """Reject weekly report schedules missing a weekday."""
    with pytest.raises(ValidationError) as exc:
        validate_automation_schedule(
            {
                "frequency": Automation.FREQUENCY_WEEKLY,
                "schedule_timezone": "UTC",
                "schedule_time": "09:00",
            },
            trigger_type=Automation.TRIGGER_REPORT,
        )
    assert "schedule_weekday" in exc.value.message_dict


def test_validate_automation_schedule_report_requires_fields():
    """Reject report schedules missing required schedule fields."""
    with pytest.raises(ValidationError) as exc:
        validate_automation_schedule(
            {"frequency": None, "schedule_timezone": None, "schedule_time": None},
            trigger_type=Automation.TRIGGER_REPORT,
        )
    assert "frequency" in exc.value.message_dict


def test_validate_and_normalize_alert_clears_schedule(
    create_organization, create_project, create_notification
):
    """Clear schedule fields when normalizing alert automation writes."""
    org = create_organization(name="org")
    project = create_project(name="proj", organization=org)
    notification = create_notification(name="alerts", project=project)
    configuration = {
        **MINIMAL_ALERT_CONFIGURATION,
        "actions": [{"type": "send_notification", "value": str(notification.id)}],
    }

    normalized = validate_and_normalize_automation_write(
        {
            "name": "my-alert",
            "trigger_type": Automation.TRIGGER_ALERT,
            "frequency": Automation.FREQUENCY_DAILY,
            "schedule_timezone": "UTC",
            "schedule_time": "09:00",
            "configuration": configuration,
        },
        project=project,
    )

    assert normalized["frequency"] is None
    assert normalized["schedule_timezone"] is None
    assert normalized["schedule_time"] is None


def test_validate_and_normalize_automation_write_partial_update(
    create_organization, create_project, create_automation
):
    """Normalize only the fields included in a partial automation update."""
    org = create_organization(name="org")
    project = create_project(name="proj", organization=org)
    automation = create_automation(
        name="my-report",
        project=project,
        trigger_type=Automation.TRIGGER_REPORT,
        frequency=Automation.FREQUENCY_DAILY,
        schedule_timezone="UTC",
        schedule_time="09:00",
        configuration={
            "conditions": {"operator": "OR", "children": []},
            "actions": [{"type": "generate_report", "value": True}],
        },
    )

    normalized = validate_and_normalize_automation_write(
        {"schedule_time": "10:00"},
        project=project,
        instance=automation,
        partial=True,
    )

    assert normalized == {"schedule_time": "10:00"}


def test_validate_automation_configuration_rejects_duplicate_assign_user():
    """Reject more than one assign_user action."""
    with pytest.raises(ValidationError, match="Only one assign_user"):
        validate_automation_configuration(
            {
                **MINIMAL_ALERT_CONFIGURATION,
                "actions": [
                    {
                        "type": "assign_user",
                        "value": "00000000-0000-0000-0000-000000000002",
                    },
                    {
                        "type": "assign_user",
                        "value": "00000000-0000-0000-0000-000000000003",
                    },
                ],
            },
            trigger_type=Automation.TRIGGER_ALERT,
        )


def test_validate_automation_configuration_report_requires_generate_report():
    """Reject report automations that do not enable generate_report."""
    with pytest.raises(ValidationError, match="generate_report"):
        validate_automation_configuration(
            {
                "conditions": {"operator": "OR", "children": []},
                "actions": [],
            },
            trigger_type=Automation.TRIGGER_REPORT,
        )


def test_validate_and_normalize_rejects_trigger_type_change(
    create_organization, create_project, create_automation, create_notification
):
    """Reject changing trigger_type after creation."""
    org = create_organization(name="org")
    project = create_project(name="proj", organization=org)
    notification = create_notification(name="alerts", project=project)
    automation = create_automation(
        name="my-alert",
        project=project,
        trigger_type=Automation.TRIGGER_ALERT,
        configuration={
            "triggers": ["cve_enters_project"],
            "conditions": {"operator": "OR", "children": []},
            "actions": [{"type": "send_notification", "value": str(notification.id)}],
        },
    )

    with pytest.raises(ValidationError) as exc:
        validate_and_normalize_automation_write(
            {"trigger_type": Automation.TRIGGER_REPORT},
            project=project,
            instance=automation,
            partial=True,
        )
    assert "trigger_type" in exc.value.message_dict


def test_validate_and_normalize_revalidates_configuration_on_partial_update(
    create_organization, create_project, create_automation
):
    """Partial updates without configuration still revalidate the stored config."""
    org = create_organization(name="org")
    project = create_project(name="proj", organization=org)
    automation = create_automation(
        name="broken-report",
        project=project,
        trigger_type=Automation.TRIGGER_REPORT,
        frequency=Automation.FREQUENCY_DAILY,
        schedule_timezone="UTC",
        schedule_time="09:00",
        configuration={
            "conditions": {"operator": "OR", "children": []},
            "actions": [],
        },
    )

    with pytest.raises(ValidationError) as exc:
        validate_and_normalize_automation_write(
            {"is_enabled": False},
            project=project,
            instance=automation,
            partial=True,
        )
    assert "configuration" in exc.value.message_dict


def test_validate_and_normalize_rejects_unknown_notification_uuid(
    create_organization, create_project
):
    """Reject send_notification UUIDs that do not belong to the project."""
    org = create_organization(name="org")
    project = create_project(name="proj", organization=org)

    with pytest.raises(ValidationError) as exc:
        validate_and_normalize_automation_write(
            {
                "name": "my-alert",
                "trigger_type": Automation.TRIGGER_ALERT,
                "configuration": MINIMAL_ALERT_CONFIGURATION,
            },
            project=project,
        )
    assert "configuration" in exc.value.message_dict
