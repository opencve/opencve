import pytest
from unittest.mock import MagicMock

from django.utils import timezone

from dashboards.models import Dashboard
from dashboards.widgets import list_widgets
from organizations.models import Membership
from projects.models import ProjectMembership

TREND_CONFIG = {
    "legend": "auto",
    "period": "90d",
    "series": [{"type": "organization"}],
    "compare_previous": True,
}
SEVERITY_CONFIG = {
    "chart": "vertical_bar",
    "limit": 5,
    "legend": "right",
    "period": "all",
    "source": {"type": "organization"},
    "group_by": "severity_highest",
}
KEV_CONFIG = {
    "chart": "donut",
    "limit": 5,
    "legend": "auto",
    "period": "all",
    "source": {"type": "organization"},
    "group_by": "kev",
}
PRODUCT_CONFIG = {
    "chart": "horizontal_bar",
    "limit": 10,
    "legend": "right",
    "period": "all",
    "source": {"type": "organization"},
    "group_by": "product",
}
ASSIGNMENT_CONFIG = {"status": [], "project_id": "", "assignee_id": ""}


def _layout(config):
    """Grid position and size (x, y, w, h) of each widget."""
    return [(w["x"], w["y"], w["w"], w["h"]) for w in config["widgets"]]


@pytest.mark.django_db
def test_dashboard_model(create_user, create_organization, create_dashboard):
    user = create_user(username="dash_user")
    org = create_organization(name="dash_org", user=user)
    dashboard = create_dashboard(organization=org, user=user, name="Default Dashboard")

    # Assert attributes and relationships
    assert dashboard.organization == org
    assert dashboard.user == user
    assert dashboard.name == "Default Dashboard"
    assert dashboard.config == {}
    assert dashboard.is_default is False

    # Verify relationship access
    assert user.dashboards.count() == 1
    assert user.dashboards.first() == dashboard
    assert org.dashboards.count() == 1
    assert org.dashboards.first() == dashboard

    # Custom config
    config_data = {"key": "value"}
    dashboard = create_dashboard(
        organization=org,
        user=user,
        name="Config Dash",
        is_default=True,
        config=config_data,
    )
    assert dashboard.is_default is True
    assert dashboard.name == "Config Dash"
    assert dashboard.config == config_data


@pytest.mark.django_db
def test_dashboard_get_default_config_with_project(
    create_user, create_organization, create_project
):
    """
    Test get_default_config when an active project exists.
    """
    user = create_user()
    org = create_organization("org_with_proj", user=user)
    project = create_project(name="Active Project", organization=org, active=True)

    # Get the default config
    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org
    default_config = Dashboard.get_default_config(mock_request)

    # Assertions
    assert "widgets" in default_config
    assert isinstance(default_config["widgets"], list)

    widgets = [
        {"type": w.get("type"), "config": w.get("config")}
        for w in default_config["widgets"]
    ]

    assert widgets == [
        {"type": "cve_trend", "config": TREND_CONFIG},
        {"type": "cve_breakdown", "config": SEVERITY_CONFIG},
        {"type": "cve_breakdown", "config": KEV_CONFIG},
        {
            "type": "project_cves",
            "config": {
                "project_id": str(project.id),
                "show_project_info": 0,
            },
        },
        {"type": "cve_breakdown", "config": PRODUCT_CONFIG},
        {"type": "assignment_cves", "config": ASSIGNMENT_CONFIG},
    ]
    assert _layout(default_config) == [
        (0, 0, 6, 3),
        (6, 0, 3, 3),
        (9, 0, 3, 3),
        (0, 3, 7, 5),
        (7, 3, 5, 5),
        (0, 8, 12, 4),
    ]
    assert [w["title"] for w in default_config["widgets"]] == [
        "CVE Publication Trend",
        "CVEs by Severity",
        "CVEs in KEV",
        "Project CVEs",
        "CVEs by Product",
        "CVEs by Assignment",
    ]


@pytest.mark.django_db
def test_dashboard_get_default_config_without_project(
    create_user, create_organization, create_project
):
    """
    Test get_default_config when no active project exists.
    """
    user = create_user()
    org = create_organization("org_no_proj", user=user)
    create_project(name="Inactive Project", organization=org, active=False)

    # Get the default config
    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org
    default_config = Dashboard.get_default_config(mock_request)

    # Assertions
    assert "widgets" in default_config
    assert isinstance(default_config["widgets"], list)

    widgets = [
        {"type": w.get("type"), "config": w.get("config")}
        for w in default_config["widgets"]
    ]

    assert widgets == [
        {"type": "cve_trend", "config": TREND_CONFIG},
        {"type": "cve_breakdown", "config": SEVERITY_CONFIG},
        {"type": "cve_breakdown", "config": KEV_CONFIG},
        {"type": "cve_breakdown", "config": PRODUCT_CONFIG},
        {"type": "assignment_cves", "config": ASSIGNMENT_CONFIG},
    ]
    assert _layout(default_config) == [
        (0, 0, 6, 3),
        (6, 0, 3, 3),
        (9, 0, 3, 3),
        (0, 3, 12, 5),
        (0, 8, 12, 4),
    ]
    assert [w["title"] for w in default_config["widgets"]] == [
        "CVE Publication Trend",
        "CVEs by Severity",
        "CVEs in KEV",
        "CVEs by Product",
        "CVEs by Assignment",
    ]


@pytest.mark.django_db
@pytest.mark.parametrize("with_project", [True, False])
def test_dashboard_get_default_config_widgets_are_valid(
    create_user, create_organization, create_project, with_project
):
    """Every default widget passes its own config validation unchanged."""
    user = create_user()
    org = create_organization("org1", user=user)
    if with_project:
        create_project(name="project1", organization=org, active=True)

    request = MagicMock()
    request.user = user
    request.current_organization = org

    for data in Dashboard.get_default_config(request)["widgets"]:
        widget = list_widgets()[data["type"]]["class"](request, data)
        assert widget.configuration == data["config"]


@pytest.mark.django_db
def test_dashboard_get_default_config_uses_accessible_project(
    create_user, create_organization, create_project
):
    """A member only gets the project CVEs widget for a project they can access."""
    owner = create_user(username="owner")
    member = create_user(username="member")
    org = create_organization("org1", user=owner)
    create_project(name="aaa-private", organization=org, active=True)
    shared = create_project(name="bbb-shared", organization=org, active=True)
    membership = Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=timezone.now(),
        date_joined=timezone.now(),
    )

    request = MagicMock()
    request.user = member
    request.current_organization = org

    def project_ids():
        return [
            w["config"]["project_id"]
            for w in Dashboard.get_default_config(request)["widgets"]
            if w["type"] == "project_cves"
        ]

    assert project_ids() == []

    ProjectMembership.objects.create(
        project=shared, membership=membership, role=ProjectMembership.CONTRIBUTOR
    )
    assert project_ids() == [str(shared.id)]
