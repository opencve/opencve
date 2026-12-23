from django.db import migrations


def _and_group(children):
    return {"operator": "AND", "children": children}


def normalize_conditions(conditions):
    """
    Return the conditions rewritten as an OR of AND groups, the only shape
    accepted by the validation, or None if they need no change.
    The rewrite keeps the scheduler evaluation unchanged.
    """
    if not isinstance(conditions, dict):
        return None

    if "type" in conditions:
        return {"operator": "OR", "children": [_and_group([conditions])]}

    children = conditions.get("children")
    if not isinstance(children, list):
        return None

    operator = conditions.get("operator")
    if operator == "AND":
        return {"operator": "OR", "children": [conditions]}

    if operator == "OR":
        normalized = [
            (
                _and_group([child])
                if isinstance(child, dict) and "type" in child
                else child
            )
            for child in children
        ]
        if normalized != children:
            return {"operator": "OR", "children": normalized}

    return None


def normalize_automation_conditions(apps, schema_editor):
    """
    This migration rewrites the conditions created through the API with a root
    AND group, or with conditions directly under the root OR group.
    """
    Automation = apps.get_model("projects", "Automation")

    for automation in Automation.objects.iterator():
        configuration = automation.configuration
        if not isinstance(configuration, dict):
            continue

        conditions = normalize_conditions(configuration.get("conditions"))
        if conditions is None:
            continue

        automation.configuration = {**configuration, "conditions": conditions}
        automation.save(update_fields=["configuration", "updated_at"])


def noop(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ("projects", "0012_migrate_project_memberships_data"),
    ]

    operations = [
        migrations.RunPython(normalize_automation_conditions, noop),
    ]
