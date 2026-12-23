import re
import uuid
from datetime import datetime

from django.core.exceptions import ValidationError
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from authorization.helpers import assignable_tracker_users
from cves.constants import CVSS_VERSIONS
from projects.automations import TRIGGER_LABELS
from projects.models import (
    Automation,
    CveTracker,
    Notification,
    get_default_automation_config,
)

_CVSS_VERSION_VALUES = frozenset(version for version, _label in CVSS_VERSIONS)
_CVE_STATUS_VALUES = frozenset(status for status, _label in CveTracker.STATUS_CHOICES)
CVE_NEWER_THAN_MAX_DAYS = 36500

_CONFIGURATION_KEYS = frozenset({"triggers", "conditions", "actions"})
_CONDITION_GROUP_KEYS = frozenset({"operator", "children"})
_CONDITION_LEAF_KEYS = frozenset({"type", "value"})
_ACTION_KEYS = frozenset({"type", "value", "notification_name", "username", "label"})

RESERVED_AUTOMATION_NAMES = frozenset({"add"})
AUTOMATION_NAME_RESERVED_MESSAGE = "This name is reserved."
AUTOMATION_NAME_TAKEN_MESSAGE = "This name already exists."
AUTOMATION_NAME_INVALID_MESSAGE = (
    "Special characters (except dash and underscore) are not accepted"
)

AUTOMATION_WRITE_FIELDS = (
    "name",
    "is_enabled",
    "trigger_type",
    "frequency",
    "schedule_timezone",
    "schedule_time",
    "schedule_weekday",
    "configuration",
)

SCHEDULE_FIELDS = frozenset(
    {"frequency", "schedule_timezone", "schedule_time", "schedule_weekday"}
)

_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9\-_ ]+$")


def _schedule_time_minute(schedule_time):
    """Get the minute of the schedule time"""
    if schedule_time is None:
        return None

    if hasattr(schedule_time, "minute"):
        return schedule_time.minute

    if isinstance(schedule_time, str):
        for fmt in ("%H:%M", "%H:%M:%S"):
            try:
                return datetime.strptime(schedule_time, fmt).time().minute
            except ValueError:
                continue

    return None


def validate_automation_name(name, *, project=None, exclude_automation=None):
    """Validate the automation name"""
    if name in RESERVED_AUTOMATION_NAMES:
        raise ValidationError(AUTOMATION_NAME_RESERVED_MESSAGE)

    if not _NAME_PATTERN.match(name):
        raise ValidationError(AUTOMATION_NAME_INVALID_MESSAGE)

    if project is None:
        return

    # Check if the automation name is already taken
    queryset = Automation.objects.filter(project=project, name=name)
    if exclude_automation is not None:
        queryset = queryset.exclude(pk=exclude_automation.pk)

    if queryset.exists():
        raise ValidationError(AUTOMATION_NAME_TAKEN_MESSAGE)


def _is_real_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_uuid(value):
    # Only the canonical form: uuid.UUID() also parses forms Postgres rejects
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value.lower()
    except ValueError:
        return False


def _validate_cvss_gte(value):
    if isinstance(value, dict):
        threshold = value.get("value")
        version = value.get("version")
        if version is not None and (
            not isinstance(version, str) or version not in _CVSS_VERSION_VALUES
        ):
            raise ValidationError("cvss_gte version is invalid.")
    else:
        threshold = value

    if not _is_real_number(threshold):
        raise ValidationError("cvss_gte condition requires a numeric score.")
    if not 0 <= threshold <= 10:
        raise ValidationError("cvss_gte score must be between 0 and 10.")


def _validate_epss_gte(value):
    if isinstance(value, dict):
        raise ValidationError("epss_gte value must be a number, not an object.")
    if not _is_real_number(value):
        raise ValidationError("epss_gte condition requires a numeric score.")
    if not 0 <= value <= 1:
        raise ValidationError("epss_gte score must be between 0 and 1.")


def _validate_boolean(condition_type):
    def _validate(value):
        if not isinstance(value, bool):
            raise ValidationError(f"{condition_type} value must be a boolean.")

    return _validate


def _validate_non_empty_string(condition_type):
    def _validate(value):
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(f"{condition_type} value must be a non-empty string.")

    return _validate


def _validate_cve_newer_than(value):
    if not _is_real_number(value):
        raise ValidationError("cve_newer_than value must be a whole number of days.")
    # Range check first: it also rejects inf and nan before int() is called
    if not 0 <= value <= CVE_NEWER_THAN_MAX_DAYS:
        raise ValidationError(
            f"cve_newer_than value must be between 0 and {CVE_NEWER_THAN_MAX_DAYS}."
        )
    if value != int(value):
        raise ValidationError("cve_newer_than value must be a whole number of days.")


def _is_cve_status(value):
    return isinstance(value, str) and value in _CVE_STATUS_VALUES


def _validate_cve_status(value):
    if not _is_cve_status(value):
        raise ValidationError("cve_status value is invalid.")


_CONDITION_VALIDATORS = {
    "cvss_gte": _validate_cvss_gte,
    "epss_gte": _validate_epss_gte,
    "kev_present": _validate_boolean("kev_present"),
    "cve_unassigned": _validate_boolean("cve_unassigned"),
    "vendor_equals": _validate_non_empty_string("vendor_equals"),
    "product_equals": _validate_non_empty_string("product_equals"),
    "cve_newer_than": _validate_cve_newer_than,
    "cve_status": _validate_cve_status,
}


def _reject_unknown_keys(obj, allowed_keys, location):
    unknown = sorted(key for key in obj if key not in allowed_keys)
    if unknown:
        raise ValidationError(f"Unknown key in {location}: {unknown[0]!r}.")


def _validate_condition_leaf(node):
    _reject_unknown_keys(node, _CONDITION_LEAF_KEYS, "condition")
    if "value" not in node:
        raise ValidationError("Condition leaf must have 'value'.")

    condition_type = node.get("type")
    validator = (
        _CONDITION_VALIDATORS.get(condition_type)
        if isinstance(condition_type, str)
        else None
    )
    if validator is None:
        raise ValidationError(f"Unknown condition type: {condition_type!r}.")

    validator(node["value"])


def _validate_action(action):
    if not isinstance(action, dict):
        raise ValidationError("Each action must be an object.")
    _reject_unknown_keys(action, _ACTION_KEYS, "action")

    action_type = action.get("type")
    value = action.get("value")

    if action_type in ("send_notification", "assign_user"):
        if not _is_uuid(value):
            raise ValidationError(f"{action_type} value must be a valid identifier.")
    elif action_type == "change_status":
        if not _is_cve_status(value):
            raise ValidationError("change_status value is invalid.")
    elif action_type == "generate_report":
        if not isinstance(value, bool):
            raise ValidationError("generate_report value must be a boolean.")
    else:
        raise ValidationError(f"Unknown action type: {action_type!r}.")


def _validate_condition_group(node, operator, location):
    if not isinstance(node, dict):
        raise ValidationError(f"{location} must be an object.")
    if node.get("operator") != operator:
        raise ValidationError(f"{location} operator must be {operator}.")
    _reject_unknown_keys(node, _CONDITION_GROUP_KEYS, location.lower())

    children = node.get("children")
    if not isinstance(children, list):
        raise ValidationError("Children must be a list.")
    return children


def validate_conditions_tree(tree):
    """Validate the conditions tree: an OR of AND groups of conditions."""
    for group in _validate_condition_group(tree, "OR", "Conditions root"):
        for condition in _validate_condition_group(group, "AND", "Condition group"):
            if not isinstance(condition, dict):
                raise ValidationError("Condition must be an object.")
            if "operator" in condition:
                raise ValidationError("Condition groups cannot be nested.")
            _validate_condition_leaf(condition)


def _validate_automation_action_rules(configuration, *, trigger_type):
    """Enforce uniqueness and report-only action constraints."""
    action_types = [action.get("type") for action in configuration["actions"]]

    if action_types.count("assign_user") > 1:
        raise ValidationError("Only one assign_user action is allowed.")
    if action_types.count("change_status") > 1:
        raise ValidationError("Only one change_status action is allowed.")

    if trigger_type == Automation.TRIGGER_REPORT:
        if "assign_user" in action_types or "change_status" in action_types:
            raise ValidationError(
                "Report automations cannot assign users or change CVE status."
            )
        generate_report_actions = [
            action
            for action in configuration["actions"]
            if action.get("type") == "generate_report"
        ]
        if (
            not generate_report_actions
            or generate_report_actions[0].get("value") is not True
        ):
            raise ValidationError(
                "Report automations require generate_report to be true."
            )


def _validate_automation_action_references(configuration, project):
    """Ensure notification and assignee UUIDs belong to the project."""
    notification_ids = {
        str(notification_id)
        for notification_id in Notification.objects.filter(project=project).values_list(
            "id", flat=True
        )
    }
    assignable_ids = {
        str(user_id)
        for user_id in assignable_tracker_users(
            project.organization, project
        ).values_list("id", flat=True)
    }

    for action in configuration["actions"]:
        action_type = action.get("type")
        value = action.get("value")
        if action_type == "send_notification" and value not in notification_ids:
            raise ValidationError(
                "send_notification must reference a notification of this project."
            )
        if action_type == "assign_user" and value not in assignable_ids:
            raise ValidationError(
                "assign_user must reference an assignable user of this project."
            )


def validate_automation_configuration(configuration, *, trigger_type, project=None):
    """Validate the automation configuration"""
    if not isinstance(configuration, dict):
        raise ValidationError("Invalid configuration format.")

    if "conditions" not in configuration or "actions" not in configuration:
        raise ValidationError("Configuration must contain 'conditions' and 'actions'.")
    _reject_unknown_keys(configuration, _CONFIGURATION_KEYS, "configuration")

    validate_conditions_tree(configuration["conditions"])

    if not isinstance(configuration["actions"], list):
        raise ValidationError("Actions must be a list.")
    for action in configuration["actions"]:
        _validate_action(action)

    if "triggers" in configuration:
        if not isinstance(configuration["triggers"], list):
            raise ValidationError("Triggers must be a list.")
        for trigger in configuration["triggers"]:
            if not isinstance(trigger, str):
                raise ValidationError("Each trigger must be a string.")
            if trigger not in TRIGGER_LABELS:
                raise ValidationError(f"Unknown trigger: {trigger!r}.")
        if len(configuration["triggers"]) != len(set(configuration["triggers"])):
            raise ValidationError("Triggers must be unique.")

    _validate_automation_action_rules(configuration, trigger_type=trigger_type)

    if trigger_type == Automation.TRIGGER_ALERT:
        triggers = configuration.get("triggers") or []
        if not triggers:
            raise ValidationError(
                "At least one event is required for alert automations."
            )
        if not configuration["actions"]:
            raise ValidationError(
                "At least one action is required for alert automations."
            )

    if project is not None:
        _validate_automation_action_references(configuration, project)

    return configuration


def validate_automation_schedule(data, *, trigger_type):
    """Validate the automation schedule"""
    errors = {}
    frequency = data.get("frequency")
    schedule_timezone = data.get("schedule_timezone")
    schedule_time = data.get("schedule_time")
    schedule_weekday = data.get("schedule_weekday")

    if trigger_type == Automation.TRIGGER_REPORT:
        if not frequency:
            errors["frequency"] = ["Frequency is required when trigger type is report."]
        if not schedule_timezone:
            errors["schedule_timezone"] = [
                "Timezone is required when trigger type is report."
            ]
        if not schedule_time:
            errors["schedule_time"] = [
                "Run time is required when trigger type is report."
            ]

    if schedule_timezone:
        try:
            ZoneInfo(schedule_timezone)
        except ZoneInfoNotFoundError:
            errors["schedule_timezone"] = [
                "Invalid timezone, please use an IANA timezone (example: Europe/Paris)."
            ]

    if schedule_time is not None:
        minute = _schedule_time_minute(schedule_time)
        if minute not in (None, 0):
            errors["schedule_time"] = [
                "Run time must be aligned to a full hour (HH:00) because the DAG runs hourly."
            ]

    if (
        trigger_type == Automation.TRIGGER_REPORT
        and frequency == Automation.FREQUENCY_WEEKLY
        and not schedule_weekday
    ):
        errors["schedule_weekday"] = [
            "A weekday is required for weekly report automations."
        ]

    if errors:
        raise ValidationError(errors)


def normalize_automation_schedule_fields(data, *, trigger_type):
    """Normalize the automation schedule fields"""
    normalized = dict(data)

    if trigger_type == Automation.TRIGGER_ALERT:
        normalized["frequency"] = None
        normalized["schedule_timezone"] = None
        normalized["schedule_time"] = None
        normalized["schedule_weekday"] = None
    elif trigger_type == Automation.TRIGGER_REPORT:
        if normalized.get("frequency") == Automation.FREQUENCY_DAILY:
            normalized["schedule_weekday"] = None

    return normalized


def _build_effective_automation_data(attrs, *, instance=None, partial=False):
    """Build the effective automation data"""
    if instance is not None:
        effective = {
            "name": instance.name,
            "is_enabled": instance.is_enabled,
            "trigger_type": instance.trigger_type,
            "frequency": instance.frequency,
            "schedule_timezone": instance.schedule_timezone,
            "schedule_time": instance.schedule_time,
            "schedule_weekday": instance.schedule_weekday,
            "configuration": instance.configuration,
        }
        effective.update(attrs)
        return effective

    if partial:
        raise ValueError("partial updates require an instance")

    effective = {
        "is_enabled": True,
        "trigger_type": Automation.TRIGGER_ALERT,
        "frequency": None,
        "schedule_timezone": None,
        "schedule_time": None,
        "schedule_weekday": None,
        "configuration": get_default_automation_config(),
    }
    effective.update(attrs)
    return effective


def validate_and_normalize_automation_write(
    attrs, *, project, instance=None, partial=False
):
    """Validate and normalize the automation write data"""
    effective = _build_effective_automation_data(
        attrs, instance=instance, partial=partial
    )
    errors = {}

    # Validate the automation name
    try:
        validate_automation_name(
            effective["name"],
            project=project,
            exclude_automation=instance,
        )
    except ValidationError as exc:
        errors["name"] = exc.messages

    if (
        instance is not None
        and "trigger_type" in attrs
        and attrs["trigger_type"] != instance.trigger_type
    ):
        errors["trigger_type"] = ["Trigger type cannot be changed."]

    # Validate the automation schedule
    trigger_type = effective["trigger_type"]
    try:
        validate_automation_schedule(effective, trigger_type=trigger_type)
    except ValidationError as exc:
        errors.update(exc.message_dict)

    # Always revalidate the effective configuration, including partial updates
    configuration = effective.get("configuration")
    if configuration is None:
        configuration = get_default_automation_config()
    try:
        effective["configuration"] = validate_automation_configuration(
            configuration,
            trigger_type=trigger_type,
            project=project,
        )
    except ValidationError as exc:
        errors["configuration"] = exc.messages

    if errors:
        raise ValidationError(errors)

    # Normalize the automation schedule fields
    normalized = normalize_automation_schedule_fields(
        effective, trigger_type=trigger_type
    )

    if partial:
        keys_to_update = set(attrs.keys())
        if "trigger_type" in attrs:
            keys_to_update |= SCHEDULE_FIELDS
        return {
            key: normalized[key]
            for key in keys_to_update
            if key in AUTOMATION_WRITE_FIELDS
        }

    return {key: normalized[key] for key in AUTOMATION_WRITE_FIELDS}
