import re
import uuid
from types import SimpleNamespace
from urllib.parse import unquote
from unittest.mock import patch, MagicMock
from datetime import date, datetime, timezone as dt_timezone

import pytest
from django.utils import timezone
from changes.models import Change, Report
from organizations.models import Membership
from projects.models import Automation, CveTracker, Project
from users.models import UserTag

from cves.models import Cve
from dashboards.chart_data import (
    EMPTY_PERIOD,
    EMPTY_SUBSCRIPTIONS,
    build_breakdown,
    build_trend,
    period_interval,
)
from dashboards.widgets import (
    list_widgets,
    Widget,
    ActivityWidget,
    ViewsWidget,
    ViewCvesWidget,
    ProjectCvesWidget,
    TagsWidget,
    ProjectsWidget,
    LastReportsWidget,
    MyAssignedCvesWidget,
    AssignmentCvesWidget,
    CveTrendWidget,
    CveBreakdownWidget,
)


def test_list_widgets():
    """
    Test the list_widgets function.
    """
    mock_widget1 = MagicMock()
    mock_widget1.id = "widget1"
    mock_widget1.name = "Widget 1"
    mock_widget1.description = "Description 1"

    mock_widget2 = MagicMock()
    mock_widget2.id = "widget2"
    mock_widget2.name = "Widget 2"
    mock_widget2.description = "Description 2"

    # Mock Widget.__subclasses__ to return fake widgets
    with patch(
        "dashboards.widgets.Widget.__subclasses__",
        return_value=[mock_widget1, mock_widget2],
    ):
        result = list_widgets()

        assert len(result) == 2
        assert "widget1" in result
        assert "widget2" in result

        assert result["widget1"]["type"] == "widget1"
        assert result["widget1"]["name"] == "Widget 1"
        assert result["widget1"]["description"] == "Description 1"
        assert result["widget1"]["class"] == mock_widget1

        assert result["widget2"]["type"] == "widget2"
        assert result["widget2"]["name"] == "Widget 2"
        assert result["widget2"]["description"] == "Description 2"
        assert result["widget2"]["class"] == mock_widget2


## Widget class


def test_widget_init():
    """
    Test the Widget.__init__ method.
    """
    mock_request = MagicMock()
    data = {
        "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
        "type": "activity",
        "title": "Test Widget",
        "config": {"key": "value"},
    }

    with patch("dashboards.widgets.Widget.allowed_config_keys", ["key"]):
        widget = Widget(mock_request, data)

        assert widget.request == mock_request
        assert widget.id == "296862cf-664d-4724-84d6-ffd91c1f83d1"
        assert widget.type == "activity"
        assert widget.title == "Test Widget"
        assert widget.configuration == {"key": "value"}

        # Test without config and no default value raises an error
        with pytest.raises(
            ValueError, match="Missing required configuration keys: key"
        ):
            data_no_config = {
                "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
                "type": "activity",
                "title": "Test Widget",
            }
            Widget(mock_request, data_no_config)

        # Test without config and with default value
        with patch("dashboards.widgets.Widget.default_config_values", {"key": "value"}):
            data_no_config = {
                "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
                "type": "activity",
                "title": "Test Widget",
            }
            widget = Widget(mock_request, data_no_config)
            assert widget.configuration == {"key": "value"}


def test_widget_validate_id():
    """
    Test the Widget.validate_id method.
    """
    # Valid UUID
    valid_uuid = "296862cf-664d-4724-84d6-ffd91c1f83d1"
    assert Widget.validate_id(valid_uuid) == valid_uuid

    # Invalid UUID
    invalid_uuid = "not-a-uuid"
    with pytest.raises(
        ValueError, match=re.escape(f"Invalid widget ID ({invalid_uuid})")
    ):
        Widget.validate_id(invalid_uuid)


def test_widget_validate_type():
    """
    Test the Widget.validate_type method.
    """
    mock_widgets = {
        "widget1": {
            "type": "activity",
            "name": "Widget 1",
            "description": "Description 1",
            "class": MagicMock(),
        },
        "widget2": {
            "type": "views",
            "name": "Widget 2",
            "description": "Description 2",
            "class": MagicMock(),
        },
    }

    with patch("dashboards.widgets.list_widgets", return_value=mock_widgets):
        # Valid types
        assert Widget.validate_type("activity") == "activity"
        assert Widget.validate_type("views") == "views"

        # Invalid type
        with pytest.raises(
            ValueError, match=re.escape(f"Invalid widget type (invalid_type)")
        ):
            Widget.validate_type("invalid_type")


def test_widget_validate_config():
    """
    Test the Widget.validate_config method.
    """
    # Mock allowed_config_keys
    with patch("dashboards.widgets.Widget.allowed_config_keys", ["key1", "key2"]):
        widget = Widget(
            MagicMock(),
            {
                "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
                "type": "activity",
                "title": "Test",
                "config": {"key1": "value1", "key2": "value2"},
            },
        )

        # Test with all allowed keys
        config = {"key1": "value1", "key2": "value2"}
        assert widget.validate_config(config) == config

        # Test with some allowed keys
        config = {"key1": "value1", "key2": "value2", "key3": "value3"}
        assert widget.validate_config(config) == {"key1": "value1", "key2": "value2"}

        # Test with no allowed keys
        config = {"key3": "value3", "key4": "value4"}
        with pytest.raises(
            ValueError, match="Missing required configuration keys: key1, key2"
        ):
            widget.validate_config(config)

        # Test with no allowed keys and default values
        with patch(
            "dashboards.widgets.Widget.default_config_values",
            {"key1": "value1", "key2": "value2"},
        ):
            config = {}
            assert widget.validate_config(config) == {
                "key1": "value1",
                "key2": "value2",
            }


def test_widget_index_config_methods():
    """
    Test that index() and config() call their respective render methods.
    """
    widget = Widget(
        MagicMock(),
        {
            "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
            "type": "activity",
            "title": "Test",
        },
    )

    with patch.object(widget, "render_index") as mock_render_index:
        widget.index()
        mock_render_index.assert_called_once()

    with patch.object(widget, "render_config") as mock_render_config:
        widget.config()
        mock_render_config.assert_called_once()


def test_widget_render_index_config_methods():
    """
    Test that render_index and render_config call render_to_string with correct arguments.
    """
    mock_request = MagicMock()
    widget = Widget(
        mock_request,
        {
            "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
            "type": "activity",
            "title": "Test Widget",
            "config": {"key": "value"},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.render_index()
        mock_render.assert_called_with(
            "dashboards/widgets/activity/index.html",
            {
                "widget_id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
                "widget_type": "activity",
                "title": "Test Widget",
                "config": {},
                "request": mock_request,
            },
        )

        widget.render_config()
        mock_render.assert_called_with(
            "dashboards/widgets/activity/config.html",
            {
                "widget_id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
                "widget_type": "activity",
                "title": "Test Widget",
                "config": {},
                "request": mock_request,
            },
        )

        # Test with additional kwargs
        widget.render_index(extra="value")
        mock_render.assert_called_with(
            "dashboards/widgets/activity/index.html",
            {
                "widget_id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
                "widget_type": "activity",
                "title": "Test Widget",
                "config": {},
                "request": mock_request,
                "extra": "value",
            },
        )


# ActivityWidget class


def test_activity_widget_validate_config():
    """
    Test the ActivityWidget.validate_config method.
    """
    widget = ActivityWidget(
        MagicMock(),
        {
            "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
            "type": "activity",
            "title": "Test",
            "config": {"activities_view": "all"},
        },
    )

    # Test valid values
    assert widget.validate_config({"activities_view": "all"}) == {
        "activities_view": "all"
    }
    assert widget.validate_config({"activities_view": "subscriptions"}) == {
        "activities_view": "subscriptions"
    }

    # Test invalid value
    with pytest.raises(
        ValueError, match=re.escape(f"Invalid activities view (invalid)")
    ):
        widget.validate_config({"activities_view": "invalid"})

    # Test with empty config and default value
    assert widget.validate_config({}) == {"activities_view": "all"}


@pytest.mark.django_db
def test_activity_widget_index(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """
    Test ActivityWidget.index when activities_view is 'all'.
    """
    user = create_user()
    organization = create_organization("orga1", user)
    create_project(name="P_TomExam", organization=organization, vendors=["tomexam"])

    # Create CVEs known to have associated changes
    create_cve("CVE-2021-34181")  # tomexam
    create_cve("CVE-2022-20698")  # clamav

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = organization

    # All changes
    widget_data = {
        "id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
        "type": "activity",
        "title": "Test Activity All",
        "config": {"activities_view": "all"},
    }
    widget = ActivityWidget(mock_request, widget_data)
    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/activity/index.html"

    actual_context = actual_call_args[1]
    actual_changes = actual_context.pop("changes")
    assert actual_context == {
        "widget_id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
        "widget_type": "activity",
        "title": "Test Activity All",
        "config": {"activities_view": "all"},
        "request": mock_request,
    }
    assert list(actual_changes) == list(Change.objects.all())

    # Subscriptions' changes
    widget_data["config"]["activities_view"] = "subscriptions"
    widget = ActivityWidget(mock_request, widget_data)
    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/activity/index.html"

    actual_context = actual_call_args[1]
    actual_changes = actual_context.pop("changes")
    assert actual_context == {
        "widget_id": "296862cf-664d-4724-84d6-ffd91c1f83d1",
        "widget_type": "activity",
        "title": "Test Activity All",
        "config": {"activities_view": "subscriptions"},
        "request": mock_request,
    }
    assert list(actual_changes) == list(
        Change.objects.filter(cve__cve_id="CVE-2021-34181")
    )


@pytest.mark.django_db
def test_views_widget_index(
    create_user,
    create_organization,
    create_view,
):
    """
    Test ViewsWidget.index to ensure correct views are returned.
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org1 = create_organization("org1", user=user1)
    org2 = create_organization("org2", user=user2)

    view_public_org1 = create_view(
        name="Public Org1", query="test", organization=org1, privacy="public"
    )
    view_private_user1_org1 = create_view(
        name="Private User1 Org1",
        query="test",
        organization=org1,
        privacy="private",
        user=user1,
    )

    view_public_org2 = create_view(
        name="Public Org2", query="test", organization=org2, privacy="public"
    )
    view_private_user1_org2 = create_view(
        name="Private User1 Org2",
        query="test",
        organization=org2,
        privacy="private",
        user=user1,
    )
    view_private_user2_org1 = create_view(
        name="Private User2 Org1",
        query="test",
        organization=org1,
        privacy="private",
        user=user2,
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = ViewsWidget(
        mock_request,
        {
            "id": "a7b8c9d0-e1f2-a3b4-c5d6-e7f8a9b0c1d2",
            "type": "views",
            "title": "Test Views Widget",
            "config": {},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    # Assertions
    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/views/index.html"

    actual_context = actual_call_args[1]
    actual_views = actual_context.pop("views")
    assert actual_context == {
        "widget_id": "a7b8c9d0-e1f2-a3b4-c5d6-e7f8a9b0c1d2",
        "widget_type": "views",
        "title": "Test Views Widget",
        "config": {},
        "request": mock_request,
    }
    assert list(actual_views) == [view_private_user1_org1, view_public_org1]

    # Explicitly check that excluded views are not present
    returned_view_ids = {v.id for v in actual_views}
    assert view_public_org2.id not in returned_view_ids
    assert view_private_user1_org2.id not in returned_view_ids
    assert view_private_user2_org1.id not in returned_view_ids


@pytest.mark.django_db
def test_view_cves_widget_validate_config(
    create_user,
    create_organization,
    create_view,
):
    """
    Test ViewCvesWidget.validate_config for various scenarios:
    - Invalid view_id format
    - View not found
    - Private view owned by another user
    - Correct handling of show_view_info
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org1 = create_organization("org1", user=user1)
    org2 = create_organization("org2", user=user2)

    public_view_org1 = create_view(
        name="Public Org1", query="test", organization=org1, privacy="public"
    )
    public_view_org2 = create_view(
        name="Public Org2", query="test", organization=org2, privacy="public"
    )
    private_view_user1_org1 = create_view(
        name="Private User1 Org1",
        query="test",
        organization=org1,
        privacy="private",
        user=user1,
    )
    private_view_user2_org1 = create_view(
        name="Private User2 Org1",
        query="test",
        organization=org1,
        privacy="private",
        user=user2,
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = ViewCvesWidget(
        mock_request,
        {
            "id": "d8e9f0a1-b2c3-d4e5-f6a7-b8c9d0e1f2a3",
            "type": "view_cves",
            "title": "Test View CVEs",
            "config": {"view_id": str(public_view_org1.id), "show_view_info": True},
        },
    )

    # Invalid view_id format (not UUID)
    with pytest.raises(
        ValueError, match=re.escape("Invalid view ID (not-a-valid-uuid)")
    ):
        widget.validate_config({"view_id": "not-a-valid-uuid", "show_view_info": True})

    # View does not exist
    non_existent_uuid = str(uuid.uuid4())
    with pytest.raises(
        ValueError, match=re.escape(f"View not found ({non_existent_uuid})")
    ):
        widget.validate_config({"view_id": non_existent_uuid, "show_view_info": True})

    # View is public but in another organization
    with pytest.raises(
        ValueError, match=re.escape(f"View not found ({public_view_org2.id})")
    ):
        widget.validate_config(
            {"view_id": str(public_view_org2.id), "show_view_info": True}
        )

    # View is private but belongs to another user (user2)
    with pytest.raises(
        ValueError, match=re.escape(f"View not found ({private_view_user2_org1.id})")
    ):
        widget.validate_config(
            {"view_id": str(private_view_user2_org1.id), "show_view_info": True}
        )

    # Public View with show_view_info=True
    valid_config_public_show = widget.validate_config(
        {"view_id": str(public_view_org1.id), "show_view_info": True}
    )
    assert valid_config_public_show == {
        "view_id": str(public_view_org1.id),
        "show_view_info": 1,
    }

    # Public View with missing show_view_info and default value
    assert widget.validate_config({"view_id": str(public_view_org1.id)}) == {
        "view_id": str(public_view_org1.id),
        "show_view_info": 0,
    }

    # Public View with show_view_info=False
    valid_config_public_noshow_explicit = widget.validate_config(
        {"view_id": str(public_view_org1.id), "show_view_info": False}
    )
    assert valid_config_public_noshow_explicit == {
        "view_id": str(public_view_org1.id),
        "show_view_info": 0,
    }

    # Private View (user1) with show_view_info=True
    valid_config_private_show = widget.validate_config(
        {"view_id": str(private_view_user1_org1.id), "show_view_info": True}
    )
    assert valid_config_private_show == {
        "view_id": str(private_view_user1_org1.id),
        "show_view_info": 1,
    }

    # Private View with missing show_view_info
    assert widget.validate_config({"view_id": str(private_view_user1_org1.id)}) == {
        "view_id": str(private_view_user1_org1.id),
        "show_view_info": 0,
    }


@pytest.mark.django_db
def test_view_cves_widget_config(
    create_user,
    create_organization,
    create_view,
):
    """
    Test ViewCvesWidget.config to ensure correct views are passed to the config template.
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org1 = create_organization("org1", user=user1)
    org2 = create_organization("org2", user=user2)

    view_public_org1 = create_view(
        name="Public Org1", query="test", organization=org1, privacy="public"
    )
    view_private_user1_org1 = create_view(
        name="Private User1 Org1",
        query="test",
        organization=org1,
        privacy="private",
        user=user1,
    )
    view_public_org2 = create_view(
        name="Public Org2", query="test", organization=org2, privacy="public"
    )
    view_private_user1_org2 = create_view(
        name="Private User1 Org2",
        query="test",
        organization=org2,
        privacy="private",
        user=user1,
    )
    view_private_user2_org1 = create_view(
        name="Private User2 Org1",
        query="test",
        organization=org1,
        privacy="private",
        user=user2,
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1
    widget = ViewCvesWidget(
        mock_request,
        {
            "id": "f9a0b1c2-d3e4-f5a6-b7c8-d9e0f1a2b3c4",
            "type": "view_cves",
            "title": "Test View CVEs Config",
            "config": {"view_id": str(view_public_org1.id), "show_view_info": True},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.config()

    # Assertions
    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/view_cves/config.html"

    actual_context = actual_call_args[1]
    actual_views = actual_context.pop("views")
    assert actual_context == {
        "widget_id": "f9a0b1c2-d3e4-f5a6-b7c8-d9e0f1a2b3c4",
        "widget_type": "view_cves",
        "title": "Test View CVEs Config",
        "config": widget.configuration,
        "request": mock_request,
    }
    assert list(actual_views) == [view_public_org1, view_private_user1_org1]

    # Explicitly check that excluded views are not present
    returned_view_ids = {v.id for v in actual_views}
    assert view_public_org2.id not in returned_view_ids
    assert view_private_user1_org2.id not in returned_view_ids
    assert view_private_user2_org1.id not in returned_view_ids


@pytest.mark.django_db
def test_view_cves_widget_index(
    create_user,
    create_organization,
    create_view,
    create_cve,
):
    """
    Test ViewCvesWidget.index to ensure correct view and associated CVEs are passed to the template.
    """
    user = create_user()
    org = create_organization("org1", user=user)
    cve = create_cve("CVE-2024-31331")

    view = create_view(
        name="Test View for CVE",
        query="cve:CVE-2024-31331",
        organization=org,
        privacy="public",
    )

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org

    widget = ViewCvesWidget(
        mock_request,
        {
            "id": "b1c2d3e4-f5a6-b7c8-d9e0-f1a2b3c4d5e6",
            "type": "view_cves",
            "title": "CVEs for Test View",
            "config": {
                "view_id": str(view.id),
                "show_view_info": 1,
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    # Assertions
    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/view_cves/index.html"

    actual_context = actual_call_args[1]
    actual_view = actual_context.pop("view")
    actual_cves = actual_context.pop("cves")
    assert actual_context == {
        "widget_id": "b1c2d3e4-f5a6-b7c8-d9e0-f1a2b3c4d5e6",
        "widget_type": "view_cves",
        "title": "CVEs for Test View",
        "config": widget.configuration,
        "request": mock_request,
    }
    assert actual_view == view
    assert list(actual_cves) == [cve]


# ProjectCvesWidget class


@pytest.mark.django_db
def test_project_cves_widget_validate_config(
    create_user,
    create_organization,
    create_project,
):
    """
    Test the ProjectCvesWidget.validate_config method.
    """
    user1 = create_user(username="user1")
    org1 = create_organization(name="org1", user=user1)
    project1 = create_project(name="project1", organization=org1, active=True)
    project2 = create_project(name="project2", organization=org1, active=False)

    user2 = create_user(username="user2")
    org2 = create_organization(name="org2", user=user2)
    project3 = create_project(name="project3", organization=org2)

    request = MagicMock()
    request.user = user1
    request.current_organization = org1
    widget = ProjectCvesWidget(
        request,
        {
            "id": "123e4567-e89b-12d3-a456-426614174000",
            "type": "project_cves",
            "title": "Test Project CVEs",
            "config": {"project_id": str(project1.id), "show_project_info": True},
        },
    )

    # Valid config with show_project_info=True
    valid_config_true = {"project_id": str(project1.id), "show_project_info": True}
    cleaned_config = widget.validate_config(valid_config_true)
    assert cleaned_config == {"project_id": str(project1.id), "show_project_info": 1}

    # Valid config with show_project_info=False
    valid_config_false = {"project_id": str(project1.id), "show_project_info": False}
    cleaned_config = widget.validate_config(valid_config_false)
    assert cleaned_config == {"project_id": str(project1.id), "show_project_info": 0}

    # Invalid config without show_project_info and default value
    assert widget.validate_config({"project_id": str(project1.id)}) == {
        "project_id": str(project1.id),
        "show_project_info": 0,
    }

    # Invalid project_id (not UUID)
    invalid_uuid_config = {"project_id": "not-a-uuid", "show_project_info": True}
    with pytest.raises(ValueError, match=re.escape("Invalid project ID (not-a-uuid)")):
        widget.validate_config(invalid_uuid_config)

    # Project does not exist
    non_existent_uuid = str(uuid.uuid4())
    non_existent_config = {"project_id": non_existent_uuid, "show_project_info": True}
    with pytest.raises(
        ValueError, match=re.escape(f"Project not found ({non_existent_uuid})")
    ):
        widget.validate_config(non_existent_config)

    # Project is inactive
    inactive_config = {"project_id": str(project2.id), "show_project_info": True}
    with pytest.raises(
        ValueError, match=re.escape(f"Inactive project ({project2.id})")
    ):
        widget.validate_config(inactive_config)

    # Project belongs to another organization
    other_org_config = {"project_id": str(project3.id), "show_project_info": True}
    with pytest.raises(
        ValueError, match=re.escape(f"Project not found ({project3.id})")
    ):
        widget.validate_config(other_org_config)

    # Config with extra keys (should be ignored)
    extra_keys_config = {
        "project_id": str(project1.id),
        "show_project_info": True,
        "extra_key": "some_value",
    }
    cleaned_config = widget.validate_config(extra_keys_config)
    assert cleaned_config == {"project_id": str(project1.id), "show_project_info": 1}


@pytest.mark.django_db
def test_project_cves_widget_config(
    create_user,
    create_organization,
    create_project,
):
    """
    Test ProjectCvesWidget.config to ensure correct projects are passed to the config template.
    """
    user1 = create_user(username="user1")
    org1 = create_organization(name="org1", user=user1)
    project_active_org1 = create_project(
        name="Active Org1", organization=org1, active=True
    )
    project_inactive_org1 = create_project(
        name="Inactive Org1", organization=org1, active=False
    )

    user2 = create_user(username="user2")
    org2 = create_organization(name="org2", user=user2)
    project_active_org2 = create_project(
        name="Active Org2", organization=org2, active=True
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = ProjectCvesWidget(
        mock_request,
        {
            "id": "a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6",
            "type": "project_cves",
            "title": "Test Project CVEs Config",
            "config": {
                "project_id": str(project_active_org1.id),
                "show_project_info": True,
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.config()

    # Assertions
    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/project_cves/config.html"

    actual_context = actual_call_args[1]
    actual_projects = actual_context.pop("projects")
    assert actual_context == {
        "widget_id": "a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6",
        "widget_type": "project_cves",
        "title": "Test Project CVEs Config",
        "config": widget.configuration,
        "request": mock_request,
    }

    # Verify only the active project from org1 is passed
    assert list(actual_projects) == [project_active_org1]

    # Explicitly check that excluded projects are not present
    returned_project_ids = {p.id for p in actual_projects}
    assert project_inactive_org1.id not in returned_project_ids
    assert project_active_org2.id not in returned_project_ids


@pytest.mark.django_db
def test_project_cves_widget_index(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """
    Test ProjectCvesWidget.index to ensure correct project and associated CVEs are passed to the template.
    """
    user = create_user(username="testuser")
    org = create_organization(name="org1", user=user)

    project_tomexam = create_project(
        name="Project TomExam",
        organization=org,
        active=True,
        vendors=["tomexam"],
        products=["tomexam$PRODUCT$tomexam"],
    )
    project_no_subs = create_project(
        name="Project No Subs", organization=org, active=True, vendors=[], products=[]
    )

    cve_tomexam = create_cve("CVE-2021-34181")  # Associated with tomexam
    cve_google = create_cve("CVE-2024-31331")  # Associated with google

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org

    # Project with tomexam subscription
    widget = ProjectCvesWidget(
        mock_request,
        {
            "id": "b1c2d3e4-f5a6-b7c8-d9e0-f1a2b3c4d5e6",
            "type": "project_cves",
            "title": "CVEs for Project TomExam",
            "config": {
                "project_id": str(project_tomexam.id),
                "show_project_info": 1,
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    mock_render.assert_called_once()
    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/project_cves/index.html"

    actual_context = actual_call_args[1]
    actual_project = actual_context.pop("project")
    actual_cves = actual_context.pop("cves")

    assert actual_context == {
        "widget_id": "b1c2d3e4-f5a6-b7c8-d9e0-f1a2b3c4d5e6",
        "widget_type": "project_cves",
        "title": "CVEs for Project TomExam",
        "config": widget.configuration,
        "request": mock_request,
    }
    assert actual_project == project_tomexam
    assert list(actual_cves) == [cve_tomexam]
    assert cve_google not in actual_cves

    # Project with no subscription
    widget_no_subs = ProjectCvesWidget(
        mock_request,
        {
            "id": "c2d3e4f5-a6b7-c8d9-e0f1-a2b3c4d5e6f7",
            "type": "project_cves",
            "title": "CVEs for Project No Subs",
            "config": {
                "project_id": str(project_no_subs.id),
                "show_project_info": 0,
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render_no_subs:
        widget_no_subs.index()

    mock_render_no_subs.assert_called_once()
    actual_call_args_ns, _ = mock_render_no_subs.call_args
    actual_template_name_ns = actual_call_args_ns[0]
    assert actual_template_name_ns == "dashboards/widgets/project_cves/index.html"

    actual_context_ns = actual_call_args_ns[1]
    actual_project_ns = actual_context_ns.pop("project")
    actual_cves_ns = actual_context_ns.pop("cves")

    assert actual_context_ns == {
        "widget_id": "c2d3e4f5-a6b7-c8d9-e0f1-a2b3c4d5e6f7",
        "widget_type": "project_cves",
        "title": "CVEs for Project No Subs",
        "config": widget_no_subs.configuration,
        "request": mock_request,
        "no_subscriptions": True,
    }
    assert actual_project_ns == project_no_subs
    assert list(actual_cves_ns) == []


# TagsWidget class


@pytest.mark.django_db
def test_tags_widget_index(
    create_user,
    create_organization,
):
    """
    Test TagsWidget.index to ensure only the current user's tags are returned.
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org = create_organization(name="org1", user=user1)

    tag1_user1 = UserTag.objects.create(name="tag1_u1", user=user1)
    tag2_user1 = UserTag.objects.create(name="tag2_u1", user=user1)
    tag1_user2 = UserTag.objects.create(name="tag1_u2", user=user2)

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org

    widget = TagsWidget(
        mock_request,
        {
            "id": "d1e2f3a4-b5c6-d7e8-f9a0-b1c2d3e4f5a6",
            "type": "tags",
            "title": "My Tags",
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    # Assertions
    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/tags/index.html"

    actual_context = actual_call_args[1]
    actual_tags = actual_context.pop("tags")
    assert actual_context == {
        "widget_id": "d1e2f3a4-b5c6-d7e8-f9a0-b1c2d3e4f5a6",
        "widget_type": "tags",
        "title": "My Tags",
        "config": widget.configuration,
        "request": mock_request,
    }

    assert list(actual_tags) == [tag1_user1, tag2_user1]
    assert tag1_user2 not in actual_tags


# ProjectsWidget class


@pytest.mark.django_db
def test_projects_widget_index(
    create_user,
    create_organization,
    create_project,
):
    """
    Test ProjectsWidget.index to ensure only projects from the current organization are returned.
    """
    user1 = create_user(username="user1")
    org1 = create_organization(name="Org Alpha", user=user1)
    user2 = create_user(username="user2")
    org2 = create_organization(name="Org Beta", user=user2)

    proj_b_org1 = create_project(name="Project B", organization=org1)
    proj_a_org1 = create_project(name="Project A", organization=org1)
    proj_c_org2 = create_project(name="Project C", organization=org2)

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = ProjectsWidget(
        mock_request,
        {
            "id": "e1f2a3b4-c5d6-e7f8-a9b0-c1d2e3f4a5b6",
            "type": "projects",
            "title": "Organization Projects",
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    # Assertions
    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/projects/index.html"

    actual_context = actual_call_args[1]
    actual_organization = actual_context.pop("organization")
    actual_projects = actual_context.pop("projects")
    assert actual_context == {
        "widget_id": "e1f2a3b4-c5d6-e7f8-a9b0-c1d2e3f4a5b6",
        "widget_type": "projects",
        "title": "Organization Projects",
        "config": widget.configuration,
        "request": mock_request,
    }

    assert actual_organization == org1
    assert list(actual_projects) == [proj_a_org1, proj_b_org1]
    assert proj_c_org2 not in actual_projects


# LastReportsWidget class


@pytest.mark.django_db
def test_last_reports_widget_index(
    create_user,
    create_organization,
    create_project,
    create_automation,
    create_cve,
):
    """
    Test LastReportsWidget.index to ensure only reports from the current
    organization's projects are returned, ordered by created_at, with
    changes_summary attached.
    """
    user1 = create_user(username="user1")
    org1 = create_organization(name="Org Alpha", user=user1)
    proj_org1 = create_project(name="Project Alpha", organization=org1)

    user2 = create_user(username="user2")
    org2 = create_organization(name="Org Beta", user=user2)
    proj_org2 = create_project(name="Project Beta", organization=org2)

    automation_org1 = create_automation(
        name="daily-report",
        project=proj_org1,
        trigger_type=Automation.TRIGGER_REPORT,
    )

    # Reports for org1
    report_old_org1 = Report.objects.create(
        project=proj_org1,
        day=date(2024, 1, 15),
        automation=automation_org1,
    )
    Report.objects.filter(pk=report_old_org1.pk).update(
        created_at=datetime(2024, 1, 15, tzinfo=dt_timezone.utc)
    )
    report_old_org1.refresh_from_db()

    report_new_org1 = Report.objects.create(
        project=proj_org1,
        day=date(2024, 1, 20),
        automation=automation_org1,
    )
    Report.objects.filter(pk=report_new_org1.pk).update(
        created_at=datetime(2024, 1, 20, tzinfo=dt_timezone.utc)
    )
    report_new_org1.refresh_from_db()

    cve = create_cve("CVE-2021-34181")
    change = Change.objects.create(
        cve=cve,
        path="2021/CVE-2021-34181.json",
        commit="a" * 40,
        types=["created"],
    )
    report_new_org1.changes.add(change)

    # Report for org2
    report_org2 = Report.objects.create(project=proj_org2, day=date(2024, 1, 18))

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = LastReportsWidget(
        mock_request,
        {
            "id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
            "type": "last_reports",
            "title": "Latest Reports",
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    # Assertions
    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/last_reports/index.html"

    actual_context = actual_call_args[1]
    actual_organization = actual_context.pop("organization")
    actual_reports = actual_context.pop("reports")
    assert actual_context == {
        "widget_id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
        "widget_type": "last_reports",
        "title": "Latest Reports",
        "config": widget.configuration,
        "request": mock_request,
    }

    assert actual_organization == org1
    assert list(actual_reports) == [report_new_org1, report_old_org1]
    assert report_org2 not in actual_reports

    assert hasattr(actual_reports[0], "changes_summary")
    assert actual_reports[0].changes_summary["count"] == 1
    assert hasattr(actual_reports[1], "changes_summary")
    assert actual_reports[1].changes_summary["count"] == 0


@pytest.mark.django_db
def test_last_reports_widget_validate_config(
    create_user,
    create_organization,
    create_project,
    create_automation,
):
    """Test LastReportsWidget.validate_config for automation_ids validation."""
    user1 = create_user(username="user1")
    org1 = create_organization(name="org1", user=user1)
    org2 = create_organization(name="org2", user=user1)
    project_org1 = create_project(name="project1", organization=org1, active=True)
    project_org2 = create_project(name="project2", organization=org2, active=True)
    project_inactive = create_project(name="inactive", organization=org1, active=False)

    report_automation = create_automation(
        name="daily-report",
        project=project_org1,
        trigger_type=Automation.TRIGGER_REPORT,
    )
    alert_automation = create_automation(
        name="my-alert",
        project=project_org1,
        trigger_type=Automation.TRIGGER_ALERT,
    )
    report_automation_org2 = create_automation(
        name="other-report",
        project=project_org2,
        trigger_type=Automation.TRIGGER_REPORT,
    )
    report_automation_inactive = create_automation(
        name="inactive-report",
        project=project_inactive,
        trigger_type=Automation.TRIGGER_REPORT,
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = LastReportsWidget(
        mock_request,
        {
            "id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
            "type": "last_reports",
            "title": "Latest Reports",
            "config": {"automation_ids": []},
        },
    )

    # Valid empty config
    assert widget.validate_config({}) == {"automation_ids": []}

    # Invalid automation_id format
    with pytest.raises(
        ValueError, match=re.escape("Invalid automation ID (not-a-uuid)")
    ):
        widget.validate_config({"automation_ids": "not-a-uuid"})

    # Automation not found (non-existent UUID)
    non_existent_uuid = str(uuid.uuid4())
    with pytest.raises(
        ValueError, match=re.escape(f"Automation not found ({non_existent_uuid})")
    ):
        widget.validate_config({"automation_ids": [non_existent_uuid]})

    # Automation in different organization
    with pytest.raises(
        ValueError,
        match=re.escape(f"Automation not found ({report_automation_org2.id})"),
    ):
        widget.validate_config({"automation_ids": [str(report_automation_org2.id)]})

    # Alert automation (not report type)
    with pytest.raises(
        ValueError, match=re.escape(f"Automation not found ({alert_automation.id})")
    ):
        widget.validate_config({"automation_ids": [str(alert_automation.id)]})

    # Automation in inactive project
    with pytest.raises(
        ValueError,
        match=re.escape(f"Automation not found ({report_automation_inactive.id})"),
    ):
        widget.validate_config({"automation_ids": [str(report_automation_inactive.id)]})

    # Valid automation_id
    valid_config = widget.validate_config(
        {"automation_ids": [str(report_automation.id)]}
    )
    assert valid_config == {"automation_ids": [str(report_automation.id)]}

    # Valid multiple automation_ids
    valid_multi = widget.validate_config(
        {"automation_ids": [str(report_automation.id), str(report_automation.id)]}
    )
    assert valid_multi == {
        "automation_ids": [str(report_automation.id), str(report_automation.id)]
    }


@pytest.mark.django_db
def test_last_reports_widget_config(
    create_user,
    create_organization,
    create_project,
    create_automation,
):
    """Test LastReportsWidget.config passes report automations to the template."""
    user1 = create_user(username="user1")
    org1 = create_organization(name="org1", user=user1)
    org2 = create_organization(name="org2", user=user1)

    project_active_org1 = create_project(
        name="Active Org1", organization=org1, active=True
    )
    project_inactive_org1 = create_project(
        name="Inactive Org1", organization=org1, active=False
    )
    project_active_org2 = create_project(
        name="Active Org2", organization=org2, active=True
    )

    report_auto_org1 = create_automation(
        name="daily-report",
        project=project_active_org1,
        trigger_type=Automation.TRIGGER_REPORT,
    )
    create_automation(
        name="my-alert",
        project=project_active_org1,
        trigger_type=Automation.TRIGGER_ALERT,
    )
    create_automation(
        name="inactive-report",
        project=project_inactive_org1,
        trigger_type=Automation.TRIGGER_REPORT,
    )
    create_automation(
        name="other-report",
        project=project_active_org2,
        trigger_type=Automation.TRIGGER_REPORT,
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = LastReportsWidget(
        mock_request,
        {
            "id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
            "type": "last_reports",
            "title": "Latest Reports Config",
            "config": {"automation_ids": []},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.config()

    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/last_reports/config.html"

    actual_context = actual_call_args[1]
    actual_automations = actual_context.pop("automations")
    assert actual_context == {
        "widget_id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
        "widget_type": "last_reports",
        "title": "Latest Reports Config",
        "config": widget.configuration,
        "request": mock_request,
    }

    assert list(actual_automations) == [report_auto_org1]


@pytest.mark.django_db
def test_last_reports_widget_index_filters_by_automation_ids(
    create_user,
    create_organization,
    create_project,
    create_automation,
):
    """Test LastReportsWidget.index filters reports by selected automations."""
    user1 = create_user(username="user1")
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)

    automation_a = create_automation(
        name="report-a",
        project=project,
        trigger_type=Automation.TRIGGER_REPORT,
    )
    automation_b = create_automation(
        name="report-b",
        project=project,
        trigger_type=Automation.TRIGGER_REPORT,
    )

    report_a = Report.objects.create(
        project=project,
        day=date(2024, 1, 10),
        automation=automation_a,
    )
    Report.objects.filter(pk=report_a.pk).update(
        created_at=datetime(2024, 1, 10, tzinfo=dt_timezone.utc)
    )
    report_a.refresh_from_db()

    report_b = Report.objects.create(
        project=project,
        day=date(2024, 1, 11),
        automation=automation_b,
    )
    Report.objects.filter(pk=report_b.pk).update(
        created_at=datetime(2024, 1, 11, tzinfo=dt_timezone.utc)
    )
    report_b.refresh_from_db()

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = LastReportsWidget(
        mock_request,
        {
            "id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
            "type": "last_reports",
            "title": "Filtered Reports",
            "config": {"automation_ids": [str(automation_a.id)]},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    actual_reports = mock_render.call_args[0][1]["reports"]
    assert list(actual_reports) == [report_a]
    assert report_b not in actual_reports


@pytest.mark.django_db
def test_last_reports_widget_index_no_filter_shows_all_automations(
    create_user,
    create_organization,
    create_project,
    create_automation,
):
    """Test empty automation_ids shows reports from all automations."""
    user1 = create_user(username="user1")
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)

    automation_a = create_automation(
        name="report-a",
        project=project,
        trigger_type=Automation.TRIGGER_REPORT,
    )
    automation_b = create_automation(
        name="report-b",
        project=project,
        trigger_type=Automation.TRIGGER_REPORT,
    )

    report_a = Report.objects.create(
        project=project,
        day=date(2024, 1, 10),
        automation=automation_a,
    )
    Report.objects.filter(pk=report_a.pk).update(
        created_at=datetime(2024, 1, 10, tzinfo=dt_timezone.utc)
    )
    report_a.refresh_from_db()

    report_b = Report.objects.create(
        project=project,
        day=date(2024, 1, 11),
        automation=automation_b,
    )
    Report.objects.filter(pk=report_b.pk).update(
        created_at=datetime(2024, 1, 11, tzinfo=dt_timezone.utc)
    )
    report_b.refresh_from_db()

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = LastReportsWidget(
        mock_request,
        {
            "id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
            "type": "last_reports",
            "title": "All Reports",
            "config": {"automation_ids": []},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    actual_reports = mock_render.call_args[0][1]["reports"]
    assert list(actual_reports) == [report_b, report_a]


def _align_project_subscriptions_with_cves(project, *cves, vendor_key="vendor-a"):
    """Align project subscriptions and CVE vendor keys for in-scope widget tests."""
    project.subscriptions = {"vendors": [vendor_key], "products": []}
    project.save(update_fields=["subscriptions"])
    for cve in cves:
        cve.vendors = [vendor_key]
        cve.save(update_fields=["vendors"])


# MyAssignedCvesWidget class


@pytest.mark.django_db
def test_my_assigned_cves_widget_index(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """
    Test MyAssignedCvesWidget.index to ensure only CVEs assigned to the current user
    across organization projects are returned.
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org1 = create_organization(name="org1", user=user1)
    org2 = create_organization(name="org2", user=user2)

    project1_org1 = create_project(name="Project1 Org1", organization=org1, active=True)
    project2_org1 = create_project(name="Project2 Org1", organization=org1, active=True)
    project1_org2 = create_project(name="Project1 Org2", organization=org2, active=True)

    cve1 = create_cve("CVE-2021-34181")
    cve2 = create_cve("CVE-2022-20698")
    cve3 = create_cve("CVE-2023-22490")
    cve4 = create_cve("CVE-2024-31331")

    _align_project_subscriptions_with_cves(project1_org1, cve1, cve3)
    _align_project_subscriptions_with_cves(project2_org1, cve2)
    _align_project_subscriptions_with_cves(project1_org2, cve4)

    # Create trackers: user1 assigned to cve1 and cve2 in org1 projects
    CveTracker.update_tracker(
        project=project1_org1, cve=cve1, assignee=user1, status="to_evaluate"
    )
    CveTracker.update_tracker(
        project=project2_org1, cve=cve2, assignee=user1, status="pending_review"
    )
    # user2 assigned to cve3 in org1 (should not appear for user1)
    CveTracker.update_tracker(
        project=project1_org1, cve=cve3, assignee=user2, status="to_evaluate"
    )
    # user1 assigned to cve4 in org2 (should not appear, different org)
    CveTracker.update_tracker(
        project=project1_org2, cve=cve4, assignee=user1, status="to_evaluate"
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = MyAssignedCvesWidget(
        mock_request,
        {
            "id": "a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6",
            "type": "my_assignment_cves",
            "title": "My Assigned CVEs",
            "config": {},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    # Assertions
    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/my_assignment_cves/index.html"

    actual_context = actual_call_args[1]
    actual_trackers = actual_context.pop("trackers")
    assert actual_context == {
        "widget_id": "a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6",
        "widget_type": "my_assignment_cves",
        "title": "My Assigned CVEs",
        "config": {},
        "request": mock_request,
        "explore_url": None,
    }

    # Verify only trackers for CVEs assigned to user1 in org1 are returned
    returned_cve_ids = {t.cve.cve_id for t in actual_trackers}
    assert cve1.cve_id in returned_cve_ids
    assert cve2.cve_id in returned_cve_ids
    assert cve3.cve_id not in returned_cve_ids  # Assigned to user2
    assert cve4.cve_id not in returned_cve_ids  # Different organization


# AssignmentCvesWidget class


@pytest.mark.django_db
def test_assignment_cves_widget_validate_config(
    create_user,
    create_organization,
    create_project,
):
    """
    Test AssignmentCvesWidget.validate_config for various scenarios:
    - Invalid assignee_id format
    - Assignee not found or not in organization
    - Invalid status
    - Invalid project_id format
    - Project not found or inactive
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org1 = create_organization(name="org1", user=user1)
    org2 = create_organization(name="org2", user=user2)

    project1_org1 = create_project(name="project1", organization=org1, active=True)
    project2_org1 = create_project(name="project2", organization=org1, active=False)
    project1_org2 = create_project(name="project3", organization=org2, active=True)

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "b1c2d3e4-f5a6-b7c8-d9e0-f1a2b3c4d5e6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {"assignee_id": "", "status": "", "project_id": ""},
        },
    )

    # Valid empty config
    assert widget.validate_config({}) == {
        "assignee_id": "",
        "status": [],
        "project_id": "",
    }

    # Invalid assignee_id format (not UUID)
    with pytest.raises(ValueError, match=re.escape("Invalid assignee ID (not-a-uuid)")):
        widget.validate_config(
            {"assignee_id": "not-a-uuid", "status": "", "project_id": ""}
        )

    # Assignee not found
    non_existent_uuid = str(uuid.uuid4())
    with pytest.raises(
        ValueError, match=re.escape(f"Assignee not found ({non_existent_uuid})")
    ):
        widget.validate_config(
            {"assignee_id": non_existent_uuid, "status": "", "project_id": ""}
        )

    # Assignee in different organization (user2 is not member of org1 yet)
    with pytest.raises(ValueError, match=re.escape(f"Assignee not found ({user2.id})")):
        widget.validate_config(
            {"assignee_id": str(user2.id), "status": "", "project_id": ""}
        )

    # Valid assignee_id (user1 is owner of org1)
    valid_config_assignee = widget.validate_config(
        {"assignee_id": str(user1.id), "status": "", "project_id": ""}
    )
    assert valid_config_assignee == {
        "assignee_id": str(user1.id),
        "status": [],
        "project_id": "",
    }

    # Now add user2 as member of org1 and test again
    Membership.objects.create(
        user=user2,
        organization=org1,
        role=Membership.MEMBER,
        date_invited=timezone.now(),
        date_joined=timezone.now(),
    )

    # Valid assignee_id for user2 (now member of org1)
    valid_config_assignee_user2 = widget.validate_config(
        {"assignee_id": str(user2.id), "status": "", "project_id": ""}
    )
    assert valid_config_assignee_user2 == {
        "assignee_id": str(user2.id),
        "status": [],
        "project_id": "",
    }

    # Invalid status
    with pytest.raises(ValueError, match=re.escape("Invalid status (invalid_status)")):
        widget.validate_config(
            {"assignee_id": "", "status": "invalid_status", "project_id": ""}
        )

    # Valid status
    valid_config_status = widget.validate_config(
        {"assignee_id": "", "status": "to_evaluate", "project_id": ""}
    )
    assert valid_config_status == {
        "assignee_id": "",
        "status": ["to_evaluate"],
        "project_id": "",
    }

    # Invalid project_id format
    with pytest.raises(ValueError, match=re.escape("Invalid project ID (not-a-uuid)")):
        widget.validate_config(
            {"assignee_id": "", "status": "", "project_id": "not-a-uuid"}
        )

    # Project not found
    non_existent_project_uuid = str(uuid.uuid4())
    with pytest.raises(
        ValueError,
        match=re.escape(f"Project not found ({non_existent_project_uuid})"),
    ):
        widget.validate_config(
            {
                "assignee_id": "",
                "status": "",
                "project_id": non_existent_project_uuid,
            }
        )

    # Project in different organization
    with pytest.raises(
        ValueError, match=re.escape(f"Project not found ({project1_org2.id})")
    ):
        widget.validate_config(
            {"assignee_id": "", "status": "", "project_id": str(project1_org2.id)}
        )

    # Inactive project
    with pytest.raises(
        ValueError, match=re.escape(f"Inactive project ({project2_org1.id})")
    ):
        widget.validate_config(
            {"assignee_id": "", "status": "", "project_id": str(project2_org1.id)}
        )

    # Valid project_id
    valid_config_project = widget.validate_config(
        {"assignee_id": "", "status": "", "project_id": str(project1_org1.id)}
    )
    assert valid_config_project == {
        "assignee_id": "",
        "status": [],
        "project_id": str(project1_org1.id),
    }

    # Valid config with all fields
    valid_config_all = widget.validate_config(
        {
            "assignee_id": str(user1.id),
            "status": "resolved",
            "project_id": str(project1_org1.id),
        }
    )
    assert valid_config_all == {
        "assignee_id": str(user1.id),
        "status": ["resolved"],
        "project_id": str(project1_org1.id),
    }


@pytest.mark.django_db
def test_assignment_cves_widget_config(
    create_user,
    create_organization,
    create_project,
):
    """
    Test AssignmentCvesWidget.config to ensure correct members, projects,
    and status choices are passed to the config template.
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org1 = create_organization(name="org1", user=user1)
    org2 = create_organization(name="org2", user=user2)

    project_active_org1 = create_project(
        name="Active Org1", organization=org1, active=True
    )
    project_inactive_org1 = create_project(
        name="Inactive Org1", organization=org1, active=False
    )
    project_active_org2 = create_project(
        name="Active Org2", organization=org2, active=True
    )

    # Add user2 as member of org1 for testing
    Membership.objects.create(
        user=user2,
        organization=org1,
        role=Membership.MEMBER,
        date_invited=timezone.now(),
        date_joined=timezone.now(),
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "c1d2e3f4-a5b6-c7d8-e9f0-a1b2c3d4e5f6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment Config",
            "config": {"assignee_id": "", "status": "", "project_id": ""},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.config()

    # Assertions
    mock_render.assert_called_once()

    actual_call_args, _ = mock_render.call_args
    actual_template_name = actual_call_args[0]
    assert actual_template_name == "dashboards/widgets/assignment_cves/config.html"

    actual_context = actual_call_args[1]
    actual_members = actual_context.pop("members")
    actual_projects = actual_context.pop("projects")
    actual_status_choices = actual_context.pop("status_choices")
    assert actual_context == {
        "widget_id": "c1d2e3f4-a5b6-c7d8-e9f0-a1b2c3d4e5f6",
        "widget_type": "assignment_cves",
        "title": "CVEs by Assignment Config",
        "config": widget.configuration,
        "request": mock_request,
        "no_status_value": AssignmentCvesWidget.NO_STATUS_VALUE,
    }

    # Verify only active project from org1 is passed
    assert list(actual_projects) == [project_active_org1]
    returned_project_ids = {p.id for p in actual_projects}
    assert project_inactive_org1.id not in returned_project_ids
    assert project_active_org2.id not in returned_project_ids

    # Verify members from org1 are included
    returned_member_ids = {m.id for m in actual_members}
    assert user1.id in returned_member_ids
    assert user2.id in returned_member_ids  # user2 is member of org1

    # Verify status choices are passed
    assert actual_status_choices == CveTracker.STATUS_CHOICES


@pytest.mark.django_db
def test_assignment_cves_widget_index(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """
    Test AssignmentCvesWidget.index to ensure CVEs are filtered correctly
    by assignee, status, and project.
    """
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org1 = create_organization(name="org1", user=user1)

    project1 = create_project(name="Project1", organization=org1, active=True)
    project2 = create_project(name="Project2", organization=org1, active=True)

    # Add user2 as member of org1 for testing
    Membership.objects.create(
        user=user2,
        organization=org1,
        role=Membership.MEMBER,
        date_invited=timezone.now(),
        date_joined=timezone.now(),
    )

    cve1 = create_cve("CVE-2021-34181")
    cve2 = create_cve("CVE-2022-20698")
    cve3 = create_cve("CVE-2023-22490")
    cve4 = create_cve("CVE-2024-31331")

    _align_project_subscriptions_with_cves(project1, cve1, cve2, cve3)
    _align_project_subscriptions_with_cves(project2, cve4)

    # Create trackers with different combinations
    CveTracker.update_tracker(
        project=project1, cve=cve1, assignee=user1, status="to_evaluate"
    )
    CveTracker.update_tracker(
        project=project1, cve=cve2, assignee=user1, status="resolved"
    )
    CveTracker.update_tracker(
        project=project1, cve=cve3, assignee=user2, status="to_evaluate"
    )
    CveTracker.update_tracker(
        project=project2, cve=cve4, assignee=user1, status="to_evaluate"
    )

    mock_request = MagicMock()
    mock_request.user = user1
    mock_request.current_organization = org1

    # Test with no filters (all CVEs in organization)
    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "d1e2f3a4-b5c6-d7e8-f9a0-b1c2d3e4f5a6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {"assignee_id": "", "status": "", "project_id": ""},
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    mock_render.assert_called_once()
    actual_call_args, _ = mock_render.call_args
    actual_context = actual_call_args[1]
    actual_trackers = actual_context.pop("trackers")
    returned_cve_ids = {t.cve.cve_id for t in actual_trackers}

    assert cve1.cve_id in returned_cve_ids
    assert cve2.cve_id in returned_cve_ids
    assert cve3.cve_id in returned_cve_ids
    assert cve4.cve_id in returned_cve_ids

    # Test with assignee filter
    widget_assignee = AssignmentCvesWidget(
        mock_request,
        {
            "id": "e1f2a3b4-c5d6-e7f8-a9b0-c1d2e3f4a5b6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {
                "assignee_id": str(user1.id),
                "status": "",
                "project_id": "",
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render_assignee:
        widget_assignee.index()

    actual_call_args_assignee, _ = mock_render_assignee.call_args
    actual_context_assignee = actual_call_args_assignee[1]
    actual_trackers_assignee = actual_context_assignee.pop("trackers")
    returned_cve_ids_assignee = {t.cve.cve_id for t in actual_trackers_assignee}

    assert cve1.cve_id in returned_cve_ids_assignee
    assert cve2.cve_id in returned_cve_ids_assignee
    assert cve4.cve_id in returned_cve_ids_assignee
    assert cve3.cve_id not in returned_cve_ids_assignee  # Assigned to user2

    # Test with status filter
    widget_status = AssignmentCvesWidget(
        mock_request,
        {
            "id": "f1a2b3c4-d5e6-f7a8-b9c0-d1e2f3a4b5c6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {
                "assignee_id": "",
                "status": "to_evaluate",
                "project_id": "",
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render_status:
        widget_status.index()

    actual_call_args_status, _ = mock_render_status.call_args
    actual_context_status = actual_call_args_status[1]
    actual_trackers_status = actual_context_status.pop("trackers")
    returned_cve_ids_status = {t.cve.cve_id for t in actual_trackers_status}

    assert cve1.cve_id in returned_cve_ids_status
    assert cve3.cve_id in returned_cve_ids_status
    assert cve4.cve_id in returned_cve_ids_status
    assert cve2.cve_id not in returned_cve_ids_status  # Status is "resolved"

    # Test with project filter
    widget_project = AssignmentCvesWidget(
        mock_request,
        {
            "id": "a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {
                "assignee_id": "",
                "status": "",
                "project_id": str(project1.id),
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render_project:
        widget_project.index()

    actual_call_args_project, _ = mock_render_project.call_args
    actual_context_project = actual_call_args_project[1]
    actual_trackers_project = actual_context_project.pop("trackers")
    returned_cve_ids_project = {t.cve.cve_id for t in actual_trackers_project}

    assert cve1.cve_id in returned_cve_ids_project
    assert cve2.cve_id in returned_cve_ids_project
    assert cve3.cve_id in returned_cve_ids_project
    assert cve4.cve_id not in returned_cve_ids_project  # In project2

    # Test with all filters combined
    widget_all = AssignmentCvesWidget(
        mock_request,
        {
            "id": "b1c2d3e4-f5a6-b7c8-d9e0-f1a2b3c4d5e6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {
                "assignee_id": str(user1.id),
                "status": "to_evaluate",
                "project_id": str(project1.id),
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render_all:
        widget_all.index()

    actual_call_args_all, _ = mock_render_all.call_args
    actual_context_all = actual_call_args_all[1]
    actual_trackers_all = actual_context_all.pop("trackers")
    returned_cve_ids_all = {t.cve.cve_id for t in actual_trackers_all}

    assert cve1.cve_id in returned_cve_ids_all
    assert cve2.cve_id not in returned_cve_ids_all  # Status is "resolved"
    assert cve3.cve_id not in returned_cve_ids_all  # Assigned to user2
    assert cve4.cve_id not in returned_cve_ids_all  # In project2


@pytest.mark.django_db
def test_assignment_cves_widget_validate_config_status_list_with_no_status(
    create_user,
    create_organization,
):
    """Validate list-based statuses and the special No status token."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org

    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "7b5dc53d-6705-4f9e-a433-26b1d9ac4c03",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {"assignee_id": "", "status": "", "project_id": ""},
        },
    )

    cleaned = widget.validate_config(
        {
            "assignee_id": "",
            "status": ["to_evaluate", AssignmentCvesWidget.NO_STATUS_VALUE],
            "project_id": "",
        }
    )
    assert cleaned["status"] == ["to_evaluate", AssignmentCvesWidget.NO_STATUS_VALUE]


@pytest.mark.django_db
def test_assignment_cves_widget_index_no_status_selected_project_includes_no_tracker_cves(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """No status on one project includes CVEs without project trackers."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)
    project = create_project(name="Project1", organization=org, active=True)
    project.subscriptions = {"vendors": ["vendor-a"], "products": []}
    project.save(update_fields=["subscriptions"])

    cve_with_tracker = create_cve("CVE-2021-34181")
    cve_with_tracker.vendors = ["vendor-a"]
    cve_with_tracker.save(update_fields=["vendors"])
    cve_without_tracker = create_cve("CVE-2022-20698")
    cve_without_tracker.vendors = ["vendor-a"]
    cve_without_tracker.save(update_fields=["vendors"])

    CveTracker.update_tracker(
        project=project, cve=cve_with_tracker, assignee=user, status="to_evaluate"
    )

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org

    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "31a62737-c2af-4dd2-9f78-c1648f020ed6",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {
                "assignee_id": "",
                "status": [AssignmentCvesWidget.NO_STATUS_VALUE],
                "project_id": str(project.id),
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    actual_context = mock_render.call_args[0][1]
    actual_trackers = actual_context["trackers"]
    returned_cve_ids = {t.cve.cve_id for t in actual_trackers}

    assert cve_without_tracker.cve_id in returned_cve_ids
    assert cve_with_tracker.cve_id not in returned_cve_ids


@pytest.mark.django_db
def test_assignment_cves_widget_index_no_status_all_projects_includes_no_tracker_cves(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """No status on all projects includes no-tracker CVEs per project."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)
    project1 = create_project(name="Project1", organization=org, active=True)
    project2 = create_project(name="Project2", organization=org, active=True)
    project1.subscriptions = {"vendors": ["vendor-a"], "products": []}
    project1.save(update_fields=["subscriptions"])
    project2.subscriptions = {"vendors": ["vendor-b"], "products": []}
    project2.save(update_fields=["subscriptions"])

    cve_no_tracker_project1 = create_cve("CVE-2023-22490")
    cve_no_tracker_project1.vendors = ["vendor-a"]
    cve_no_tracker_project1.save(update_fields=["vendors"])
    cve_no_tracker_project2 = create_cve("CVE-2024-31331")
    cve_no_tracker_project2.vendors = ["vendor-b"]
    cve_no_tracker_project2.save(update_fields=["vendors"])

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org

    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "4e9d34b5-f791-4993-8224-9cf5f586f214",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {
                "assignee_id": "",
                "status": [AssignmentCvesWidget.NO_STATUS_VALUE],
                "project_id": "",
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    actual_context = mock_render.call_args[0][1]
    actual_trackers = actual_context["trackers"]
    returned_pairs = {(t.project.id, t.cve.cve_id) for t in actual_trackers}

    assert (project1.id, cve_no_tracker_project1.cve_id) in returned_pairs
    assert (project2.id, cve_no_tracker_project2.cve_id) in returned_pairs


@pytest.mark.django_db
def test_assignment_cves_widget_index_multiple_statuses_excludes_no_tracker_cves(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """Multiple status filter returns matching trackers and excludes no-tracker CVEs."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)
    project = create_project(name="Project1", organization=org, active=True)

    cve_to_evaluate = create_cve("CVE-2023-22490")
    cve_resolved = create_cve("CVE-2024-31331")
    cve_no_tracker = create_cve("CVE-2025-2239")

    _align_project_subscriptions_with_cves(
        project, cve_to_evaluate, cve_resolved, cve_no_tracker
    )

    CveTracker.update_tracker(
        project=project,
        cve=cve_to_evaluate,
        assignee=user,
        status="to_evaluate",
    )
    CveTracker.update_tracker(
        project=project,
        cve=cve_resolved,
        assignee=user,
        status="resolved",
    )

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org

    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "c0e8d2c1-6e72-4b3d-8784-3f9c608f7e6e",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {
                "assignee_id": "",
                "status": ["to_evaluate", "resolved"],
                "project_id": str(project.id),
            },
        },
    )

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    actual_context = mock_render.call_args[0][1]
    actual_trackers = actual_context["trackers"]
    returned_cve_ids = {tracker.cve.cve_id for tracker in actual_trackers}

    assert cve_to_evaluate.cve_id in returned_cve_ids
    assert cve_resolved.cve_id in returned_cve_ids
    assert cve_no_tracker.cve_id not in returned_cve_ids


@pytest.mark.django_db
def test_assignment_cves_widget_legacy_single_status_config_is_supported(
    create_user,
    create_organization,
    create_project,
    create_cve,
):
    """Legacy widgets storing status as a string are still supported."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)
    project = create_project(name="Project1", organization=org, active=True)

    cve_to_evaluate = create_cve("CVE-2021-34181")
    cve_resolved = create_cve("CVE-2022-20698")
    _align_project_subscriptions_with_cves(project, cve_to_evaluate, cve_resolved)
    CveTracker.update_tracker(
        project=project, cve=cve_to_evaluate, assignee=user, status="to_evaluate"
    )
    CveTracker.update_tracker(
        project=project, cve=cve_resolved, assignee=user, status="resolved"
    )

    mock_request = MagicMock()
    mock_request.user = user
    mock_request.current_organization = org

    widget = AssignmentCvesWidget(
        mock_request,
        {
            "id": "5c1203e7-bf47-47ba-b2d9-8bce741eb82d",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            # Legacy persisted format: single string instead of list.
            "config": {
                "assignee_id": "",
                "status": "to_evaluate",
                "project_id": str(project.id),
            },
        },
    )

    # Normalization should convert legacy string status to a list.
    assert widget.configuration["status"] == ["to_evaluate"]

    with patch("dashboards.widgets.render_to_string") as mock_render:
        widget.index()

    actual_context = mock_render.call_args[0][1]
    actual_trackers = actual_context["trackers"]
    returned_cve_ids = {tracker.cve.cve_id for tracker in actual_trackers}

    assert cve_to_evaluate.cve_id in returned_cve_ids
    assert cve_resolved.cve_id not in returned_cve_ids


def _assignment_cves_widget(user, organization, project_id=""):
    """Build an AssignmentCvesWidget for the given user and organization."""
    return AssignmentCvesWidget(
        _request(user, organization),
        {
            "id": "0b7c8f5e-6a43-4d8e-9c1f-2f5a3b4c6d7e",
            "type": "assignment_cves",
            "title": "CVEs by Assignment",
            "config": {"assignee_id": "", "status": [], "project_id": project_id},
        },
    )


@pytest.mark.django_db
def test_assignment_cves_widget_explore_url_without_trackers(
    create_user, create_organization, create_project
):
    """The empty state links to the vulnerabilities of the only project, or to the projects list."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)
    project1 = create_project(name="project1", organization=org, active=True)

    with patch("dashboards.widgets.render_to_string") as mock_render:
        _assignment_cves_widget(user, org).index()
    assert (
        mock_render.call_args[0][1]["explore_url"]
        == "/org/org1/projects/project1/vulnerabilities"
    )

    create_project(name="project2", organization=org, active=True)
    with patch("dashboards.widgets.render_to_string") as mock_render:
        _assignment_cves_widget(user, org).index()
    assert mock_render.call_args[0][1]["explore_url"] == "/org/org1/projects/"

    with patch("dashboards.widgets.render_to_string") as mock_render:
        _assignment_cves_widget(user, org, project_id=str(project1.id)).index()
    assert (
        mock_render.call_args[0][1]["explore_url"]
        == "/org/org1/projects/project1/vulnerabilities"
    )


@pytest.mark.django_db
def test_assignment_cves_widget_explore_url_with_trackers(
    create_user, create_organization, create_project, create_cve
):
    """No empty state link is computed when trackers are displayed."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, active=True)
    cve = create_cve("CVE-2021-34181")
    _align_project_subscriptions_with_cves(project, cve)
    CveTracker.update_tracker(project=project, cve=cve, assignee=user)

    with patch("dashboards.widgets.render_to_string") as mock_render:
        _assignment_cves_widget(user, org).index()

    context = mock_render.call_args[0][1]
    assert len(context["trackers"]) == 1
    assert context["explore_url"] is None


@pytest.mark.django_db
def test_assignment_cves_widget_empty_state_rendering(
    create_user, create_organization, create_project
):
    """The empty widget renders the onboarding call to action instead of the table."""
    user = create_user(username="user1")
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org, active=True)

    html = _assignment_cves_widget(user, org).index()

    assert "Start tracking your vulnerabilities" in html
    assert 'href="/org/org1/projects/project1/vulnerabilities"' in html
    assert "Explore project CVEs" in html
    assert "No CVEs found." not in html
    assert "<table" not in html


WIDGET_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
NOW = datetime(2026, 6, 15, 12, 0, tzinfo=dt_timezone.utc)


def _request(user, organization):
    """Fake request carrying the user and the current organization."""
    request = MagicMock()
    request.user = user
    request.current_organization = organization
    return request


def _cve(cve_id, created_at, vendors=None, weaknesses=None, metrics=None):
    """Create a CVE published at a given date, without loading a fixture file."""
    return Cve.objects.create(
        cve_id=cve_id,
        created_at=created_at,
        vendors=vendors or [],
        weaknesses=weaknesses or [],
        metrics=metrics or {},
    )


def _trend_widget(request):
    """Unconfigured trend widget, used to call validate_config directly."""
    return CveTrendWidget(
        request,
        {
            "id": WIDGET_ID,
            "type": "cve_trend",
            "title": "Trend",
            "config": {},
        },
        validate_config=False,
    )


def _breakdown_widget(request):
    """Unconfigured breakdown widget, used to call validate_config directly."""
    return CveBreakdownWidget(
        request,
        {
            "id": WIDGET_ID,
            "type": "cve_breakdown",
            "title": "Breakdown",
            "config": {},
        },
        validate_config=False,
    )


@pytest.mark.django_db
def test_cve_chart_widgets_reject_unknown_type(create_user, create_organization):
    """A widget type that is not registered is refused."""
    user = create_user()
    org = create_organization("chart-org", user=user)
    request = _request(user, org)
    with pytest.raises(ValueError, match="Invalid widget type"):
        CveTrendWidget(
            request,
            {"id": WIDGET_ID, "type": "not_a_widget", "title": "Trend", "config": {}},
            validate_config=False,
        )


@pytest.mark.django_db
def test_cve_trend_validate_config(
    create_user, create_organization, create_project, create_view
):
    """Trend config: source types, access checks, series limits and compare_previous."""
    user = create_user(username="trend-owner")
    other = create_user(username="trend-other")
    org = create_organization("trend-org", user=user)
    create_organization("trend-other-org", user=other)
    project = create_project(
        name="opencve-app", organization=org, active=True, vendors=["linux"]
    )
    inactive = create_project(
        name="opencve-old", organization=org, active=False, vendors=["linux"]
    )
    view = create_view(
        name="Critical", query="vendor:linux", organization=org, privacy="public"
    )
    private = create_view(
        name="Secret",
        query="vendor:linux",
        organization=org,
        privacy="private",
        user=other,
    )
    empty_view = create_view(
        name="Empty", query="  ", organization=org, privacy="public"
    )
    request = _request(user, org)
    widget = _trend_widget(request)

    cleaned = widget.validate_config(
        {
            "series": [{"type": "view", "id": str(view.id)}],
            "period": "7d",
            "compare_previous": True,
        }
    )
    assert cleaned["compare_previous"] is True
    assert cleaned["period"] == "7d"

    with pytest.raises(ValueError, match="Invalid source type"):
        widget.validate_config({"series": [{"type": "query"}], "period": "90d"})
    with pytest.raises(ValueError, match="Invalid view ID"):
        widget.validate_config({"series": [{"type": "view"}], "period": "90d"})
    with pytest.raises(ValueError, match="Invalid view ID"):
        widget.validate_config(
            {"series": [{"type": "view", "id": "nope"}], "period": "90d"}
        )
    with pytest.raises(ValueError, match="View not found"):
        widget.validate_config(
            {"series": [{"type": "view", "id": str(private.id)}], "period": "90d"}
        )
    with pytest.raises(ValueError, match="View query is empty"):
        widget.validate_config(
            {"series": [{"type": "view", "id": str(empty_view.id)}], "period": "90d"}
        )
    with pytest.raises(ValueError, match="Inactive project"):
        widget.validate_config(
            {"series": [{"type": "project", "id": str(inactive.id)}], "period": "90d"}
        )
    with pytest.raises(ValueError, match="at most 4 series"):
        widget.validate_config(
            {
                "series": [{"type": "project", "id": str(project.id)}] * 5,
                "period": "90d",
            }
        )
    with pytest.raises(ValueError, match="only be selected once"):
        widget.validate_config(
            {
                "series": [{"type": "organization"}, {"type": "organization"}],
                "period": "90d",
            }
        )
    with pytest.raises(ValueError, match="Invalid period"):
        widget.validate_config(
            {"series": [{"type": "project", "id": str(project.id)}], "period": "2d"}
        )

    several = widget.validate_config(
        {
            "series": [
                {"type": "project", "id": str(project.id)},
                {"type": "organization"},
            ],
            "period": "30d",
            "compare_previous": True,
        }
    )
    assert several["compare_previous"] is False


@pytest.mark.django_db
def test_cve_breakdown_validate_config(
    create_user, create_organization, create_project
):
    """Breakdown config: a missing project id is refused, limit is ignored for severity."""
    user = create_user()
    org = create_organization("break-org", user=user)
    project = create_project(name="opencve-infra", organization=org, vendors=["apache"])
    request = _request(user, org)
    widget = _breakdown_widget(request)

    with pytest.raises(ValueError, match="Invalid project ID"):
        widget.validate_config(
            {
                "source": {"type": "project", "id": ""},
                "period": "90d",
                "group_by": "cvss31",
                "chart": "donut",
            }
        )
    cleaned = widget.validate_config(
        {
            "source": {"type": "project", "id": str(project.id)},
            "period": "90d",
            "group_by": "severity_highest",
            "chart": "donut",
            "limit": 3,
        }
    )
    assert cleaned["limit"] == 5


@pytest.mark.django_db
def test_cve_chart_widgets_reject_malformed_config(create_user, create_organization):
    """Configs that are not objects raise ValueError, and the form still renders."""
    user = create_user()
    org = create_organization("malformed-org", user=user)
    request = _request(user, org)
    trend = _trend_widget(request)
    breakdown = _breakdown_widget(request)

    for config in (["series"], "series", 42):
        with pytest.raises(ValueError, match="Invalid configuration"):
            trend.validate_config(config)
        with pytest.raises(ValueError, match="Invalid configuration"):
            breakdown.validate_config(config)

    with pytest.raises(ValueError, match="Invalid series"):
        trend.validate_config({"series": ["view"], "period": "90d"})
    with pytest.raises(ValueError, match="Invalid series"):
        trend.validate_config({"series": {"type": "organization"}, "period": "90d"})
    with pytest.raises(ValueError, match="Invalid source"):
        breakdown.validate_config(
            {"source": ["project"], "period": "90d", "group_by": "kev"}
        )

    for widget in (trend, breakdown):
        widget.raw_config = ["not", "a", "dict"]
        with patch("dashboards.widgets.render_to_string", return_value="form"):
            assert widget.config() == "form"


@pytest.mark.django_db
def test_cve_chart_widgets_config_default_source(create_user, create_organization):
    """New trend and breakdown widgets start on Organization, listed before Project and View."""
    user = create_user()
    org = create_organization("source-org", user=user)
    request = _request(user, org)

    for widget in (_trend_widget(request), _breakdown_widget(request)):
        with patch("dashboards.widgets.render_to_string") as mock_render:
            widget.config()
        context = mock_render.call_args[0][1]
        assert [choice["value"] for choice in context["source_choices"]] == [
            "organization",
            "project",
            "view",
        ]
        if widget.type == "cve_trend":
            assert context["series_rows"][0]["type"] == "organization"
        else:
            assert context["source"]["type"] == "organization"


@pytest.mark.django_db
def test_cve_chart_widgets_config_legend(create_user, create_organization):
    """The forms preselect the stored legend, or auto for a new widget."""
    user = create_user()
    org = create_organization("legend-org", user=user)
    request = _request(user, org)

    def form_context(widget, raw_config):
        widget.raw_config = raw_config
        with patch("dashboards.widgets.render_to_string") as mock_render:
            widget.config()
        return mock_render.call_args[0][1]

    trend = _trend_widget(request)
    breakdown = _breakdown_widget(request)
    assert form_context(trend, {})["selected_legend"] == "auto"
    assert form_context(breakdown, {})["selected_legend"] == "auto"
    assert form_context(trend, {"legend": "left"})["selected_legend"] == "left"
    assert form_context(breakdown, {"legend": "hidden"})["selected_legend"] == "hidden"
    assert [item["value"] for item in form_context(trend, {})["legend_choices"]] == [
        "auto",
        "top",
        "bottom",
        "left",
        "right",
        "hidden",
    ]


@pytest.mark.django_db
def test_cve_chart_widgets_config_period_choices(create_user, create_organization):
    """Only the breakdown form offers All time, last in the list and selected by default."""
    user = create_user()
    org = create_organization("period-org", user=user)
    request = _request(user, org)

    def form_context(widget, raw_config):
        widget.raw_config = raw_config
        with patch("dashboards.widgets.render_to_string") as mock_render:
            widget.config()
        return mock_render.call_args[0][1]

    trend = _trend_widget(request)
    breakdown = _breakdown_widget(request)
    trend_choices = form_context(trend, {})["period_choices"]
    breakdown_choices = form_context(breakdown, {})["period_choices"]
    assert [item["value"] for item in trend_choices] == [
        "7d",
        "15d",
        "30d",
        "90d",
        "365d",
    ]
    assert breakdown_choices[-1] == {"value": "all", "label": "All time"}
    assert form_context(breakdown, {})["selected_period"] == "all"
    assert form_context(breakdown, {"period": "2y"})["selected_period"] == "all"
    assert form_context(breakdown, {"period": "30d"})["selected_period"] == "30d"
    assert form_context(trend, {})["selected_period"] == "90d"
    assert form_context(trend, {"period": "all"})["selected_period"] == "90d"


@pytest.mark.django_db
def test_cve_chart_widgets_validate_all_time(
    create_user, create_organization, create_project
):
    """Breakdowns accept the All time period, trends refuse it."""
    user = create_user()
    org = create_organization("all-time-org", user=user)
    create_project(name="infra", organization=org, vendors=["apache"])
    request = _request(user, org)

    cleaned = _breakdown_widget(request).validate_config(
        {"source": {"type": "organization"}, "period": "all", "group_by": "kev"}
    )
    assert cleaned["period"] == "all"
    with pytest.raises(ValueError, match="Invalid period"):
        _trend_widget(request).validate_config(
            {"series": [{"type": "organization"}], "period": "all"}
        )


@pytest.mark.django_db
def test_cve_trend_buckets_and_previous_period(
    create_user, create_organization, create_project
):
    """Daily buckets fill gaps with 0, the previous period lines up, intervals follow the period."""
    user = create_user()
    org = create_organization("bucket-org", user=user)
    project = create_project(
        name="opencve-app",
        organization=org,
        vendors=["linux"],
        products=["linux$PRODUCT$kernel"],
    )
    request = _request(user, org)
    _cve(
        "CVE-2026-1001",
        datetime(2026, 6, 15, 10, tzinfo=dt_timezone.utc),
        vendors=["linux"],
    )
    _cve(
        "CVE-2026-1002",
        datetime(2026, 6, 13, 10, tzinfo=dt_timezone.utc),
        vendors=["linux"],
    )
    _cve(
        "CVE-2026-1003",
        datetime(2026, 6, 7, 10, tzinfo=dt_timezone.utc),
        vendors=["linux"],
    )
    _cve(
        "CVE-2026-1099", datetime(2026, 1, 1, tzinfo=dt_timezone.utc), vendors=["other"]
    )

    config = {
        "series": [{"type": "project", "id": str(project.id)}],
        "period": "7d",
        "compare_previous": True,
    }
    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        payload = build_trend(request, config)

    assert payload["interval"] == "day"
    assert payload["subtitle"] == "Published CVEs · daily"
    data = payload["chart"]["datasets"][0]["data"]
    previous = payload["chart"]["datasets"][1]["data"]
    assert payload["chart"]["datasets"][1]["label"] == "Previous period"
    assert sum(data) == 2
    assert 0 in data
    june14 = payload["chart"]["labels"].index("Jun 14")
    assert data[june14] == 0
    assert sum(previous) == 1
    assert "created<=7d" in unquote(payload["links"][0]["url"])
    assert "project:opencve-app" in unquote(payload["links"][0]["url"])

    for period, interval in (
        ("15d", "day"),
        ("30d", "week"),
        ("90d", "week"),
        ("365d", "month"),
    ):
        assert period_interval(period) == interval
        with patch("dashboards.chart_data.timezone.now", return_value=NOW):
            ranged = build_trend(
                request,
                {
                    "series": [{"type": "project", "id": str(project.id)}],
                    "period": period,
                },
            )
        assert ranged["interval"] == interval


@pytest.mark.django_db
def test_cve_trend_several_series_have_no_previous_dataset(
    create_user, create_organization, create_project, create_view
):
    """Several series give one line each and no previous-period dataset."""
    user = create_user()
    org = create_organization("multi-org", user=user)
    project = create_project(name="opencve-app", organization=org, vendors=["linux"])
    view = create_view(
        name="Linux view", query="vendor:linux", organization=org, privacy="public"
    )
    request = _request(user, org)
    _cve(
        "CVE-2026-2001",
        datetime(2026, 6, 14, tzinfo=dt_timezone.utc),
        vendors=["linux"],
    )
    config = {
        "series": [
            {"type": "view", "id": str(view.id)},
            {"type": "project", "id": str(project.id)},
        ],
        "period": "30d",
        "compare_previous": True,
    }
    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        payload = build_trend(request, config)
    labels = [dataset["label"] for dataset in payload["chart"]["datasets"]]
    assert labels == ["Linux view", "opencve-app"]
    assert payload["chart"]["chart"] == "line"
    assert "created<=30d" in unquote(payload["links"][0]["url"])
    assert "vendor:linux" in unquote(payload["links"][0]["url"])


@pytest.mark.django_db
def test_cve_breakdown_severity_kev_and_products(
    create_user, create_organization, create_project, create_view
):
    """Severity bands, highest CVSS, KEV, top products and the search links."""
    user = create_user()
    org = create_organization("mix-org", user=user)
    project = create_project(
        name="opencve-infra",
        organization=org,
        vendors=["apache"],
        products=[
            "apache$PRODUCT$httpd",
            "apache$PRODUCT$tomcat",
            "apache$PRODUCT$kafka",
            "apache$PRODUCT$spark",
        ],
    )
    view = create_view(
        name="Apache view",
        query="vendor:apache",
        organization=org,
        privacy="public",
    )
    request = _request(user, org)
    created = datetime(2026, 6, 10, tzinfo=dt_timezone.utc)
    _cve(
        "CVE-2026-3001",
        created,
        vendors=["apache", "apache$PRODUCT$httpd", "apache$PRODUCT$tomcat"],
        weaknesses=["CWE-79", "CWE-89"],
        metrics={
            "cvssV3_1": {"data": {"score": 4.2}},
            "cvssV4_0": {"data": {"score": 9.2}},
        },
    )
    _cve(
        "CVE-2026-3002",
        created,
        vendors=["apache", "apache$PRODUCT$httpd"],
        metrics={
            "cvssV3_1": {"data": {"score": 5.0}},
            "kev": {"data": {"dateAdded": "2026-06-01"}},
        },
    )
    _cve(
        "CVE-2026-3003",
        created,
        vendors=["apache", "apache$PRODUCT$kafka"],
        metrics={"cvssV3_1": {"data": {"score": 7.4}}},
    )
    _cve(
        "CVE-2026-3004",
        created,
        vendors=["apache", "apache$PRODUCT$spark"],
        metrics={"cvssV3_1": {"data": {"score": 2.0}}},
    )
    _cve("CVE-2026-3005", created, vendors=["apache"], metrics={})
    _cve(
        "CVE-2026-3999",
        datetime(2024, 1, 1, tzinfo=dt_timezone.utc),
        vendors=["apache"],
        metrics={"cvssV3_1": {"data": {"score": 10}}},
    )

    base = {
        "source": {"type": "project", "id": str(project.id)},
        "period": "90d",
        "limit": 3,
    }
    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        cvss = build_breakdown(
            request, {**base, "group_by": "cvss31", "chart": "donut"}
        )
        highest = build_breakdown(
            request, {**base, "group_by": "severity_highest", "chart": "vertical_bar"}
        )
        kev = build_breakdown(
            request, {**base, "group_by": "kev", "chart": "horizontal_bar"}
        )
        products = build_breakdown(
            request, {**base, "group_by": "product", "chart": "donut", "limit": 3}
        )
        view_payload = build_breakdown(
            request,
            {
                "source": {"type": "view", "id": str(view.id)},
                "period": "90d",
                "group_by": "cvss31",
                "chart": "donut",
            },
        )
        org_payload = build_breakdown(
            request,
            {
                "source": {"type": "organization"},
                "period": "90d",
                "group_by": "kev",
                "chart": "donut",
            },
        )

    assert cvss["chart"]["labels"] == ["Critical", "High", "Medium", "Low", "No score"]
    assert cvss["chart"]["datasets"][0]["data"] == [0, 1, 2, 1, 1]
    assert cvss["chart"]["center_total"] == 5
    assert highest["chart"]["datasets"][0]["data"] == [1, 1, 1, 1, 1]
    assert kev["chart"]["labels"] == ["In KEV", "Not in KEV"]
    assert kev["chart"]["datasets"][0]["data"] == [1, 4]
    assert products["chart"]["labels"] == ["httpd", "kafka", "spark"]
    assert products["chart"]["datasets"][0]["data"] == [2, 1, 1]
    assert products["multi_match_note"]
    assert "created<=90d" in unquote(view_payload["links"][0]["url"])
    assert "vendor:apache" in unquote(view_payload["links"][0]["url"])
    assert org_payload["links"] == []

    widget = _breakdown_widget(request)
    cleaned = widget.validate_config(
        {**base, "group_by": "severity_highest", "chart": "donut", "limit": 3}
    )
    assert cleaned["limit"] == 5
    with pytest.raises(ValueError, match="Invalid group by"):
        widget.validate_config({**base, "group_by": "epss", "chart": "donut"})
    with pytest.raises(ValueError, match="Invalid chart"):
        widget.validate_config({**base, "group_by": "vendor", "chart": "pie"})


@pytest.mark.django_db
def test_cve_breakdown_empty_subscriptions_skip_catalog(
    create_user, create_organization, create_project
):
    """A source without subscriptions never queries the whole CVE table."""
    user = create_user()
    org = create_organization("empty-org", user=user)
    project = create_project(name="bare", organization=org)
    request = _request(user, org)
    _cve(
        "CVE-2026-4001",
        datetime(2026, 6, 10, tzinfo=dt_timezone.utc),
        vendors=["linux"],
        metrics={"cvssV3_1": {"data": {"score": 9}}},
    )
    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        payload = build_breakdown(
            request,
            {
                "source": {"type": "project", "id": str(project.id)},
                "period": "90d",
                "group_by": "cvss31",
                "chart": "donut",
            },
        )
    assert payload["empty_message"] == EMPTY_SUBSCRIPTIONS
    assert payload["chart"] is None

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        quiet = build_breakdown(
            request,
            {
                "source": {
                    "type": "project",
                    "id": str(
                        create_project(
                            name="quiet", organization=org, vendors=["missing"]
                        ).id
                    ),
                },
                "period": "7d",
                "group_by": "vendor",
                "chart": "horizontal_bar",
            },
        )
    assert quiet["empty_message"] == EMPTY_PERIOD


def _widget(widget_class, user, organization, config=None):
    """Build a widget of the given class with a request usable by templates."""
    return widget_class(
        SimpleNamespace(user=user, current_organization=organization),
        {
            "id": WIDGET_ID,
            "type": widget_class.id,
            "title": widget_class.name,
            "config": config or {},
        },
    )


CHART_WIDGETS = [
    (CveTrendWidget, {"series": [{"type": "organization"}], "period": "30d"}),
    (
        CveBreakdownWidget,
        {
            "source": {"type": "organization"},
            "period": "30d",
            "group_by": "kev",
            "chart": "donut",
        },
    ),
]


@pytest.mark.django_db
@pytest.mark.parametrize("widget_class,config", CHART_WIDGETS)
def test_chart_widgets_display_without_subscriptions(
    create_user, create_organization, widget_class, config
):
    """Without subscriptions, charts invite the user to add some instead of drawing."""
    user = create_user()
    org = create_organization("org1", user=user)

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        html = _widget(widget_class, user, org, config).index()

    assert "No subscriptions yet" in html
    assert 'href="/vendors/"' in html
    assert "No matching CVEs" not in html
    assert "data-cve-chart" not in html
    assert "cve-chart-subtitle" not in html


@pytest.mark.django_db
@pytest.mark.parametrize("widget_class,config", CHART_WIDGETS)
def test_chart_widgets_display_without_cves_in_period(
    create_user, create_organization, create_project, widget_class, config
):
    """With subscriptions but no CVE in the period, charts say so without a link."""
    user = create_user()
    org = create_organization("org1", user=user)
    create_project(name="project1", organization=org, vendors=["linux"])
    _cve("CVE-2026-5001", datetime(2025, 1, 10, tzinfo=dt_timezone.utc), ["linux"])

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        html = _widget(widget_class, user, org, config).index()

    assert "No matching CVEs" in html
    assert "Nothing published in the last 30 days." in html
    assert "No subscriptions yet" not in html
    assert "widget-empty-state-link" not in html
    assert "data-cve-chart" not in html


ALL_TIME_BREAKDOWN = {
    "source": {"type": "organization"},
    "period": "all",
    "group_by": "kev",
    "chart": "donut",
}


@pytest.mark.django_db
def test_breakdown_widget_all_time_display_without_cves(
    create_user, create_organization, create_project
):
    """An All time breakdown without any matching CVE does not mention a period."""
    user = create_user()
    org = create_organization("org1", user=user)
    create_project(name="project1", organization=org, vendors=["linux"])

    html = _widget(CveBreakdownWidget, user, org, ALL_TIME_BREAKDOWN).index()

    assert "No matching CVEs" in html
    assert "No CVEs match this source yet." in html
    assert "Nothing published" not in html
    assert "data-cve-chart" not in html


@pytest.mark.django_db
def test_breakdown_widget_all_time_display_with_old_cves(
    create_user, create_organization, create_project
):
    """An All time breakdown draws CVEs published long before the last 12 months."""
    user = create_user()
    org = create_organization("org1", user=user)
    create_project(name="project1", organization=org, vendors=["linux"])
    _cve("CVE-2019-5001", datetime(2019, 1, 10, tzinfo=dt_timezone.utc), ["linux"])

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        html = _widget(CveBreakdownWidget, user, org, ALL_TIME_BREAKDOWN).index()

    assert "data-cve-chart" in html
    assert "Organization subscriptions · All time · KEV" in html
    assert "widget-empty-state" not in html


@pytest.mark.django_db
@pytest.mark.parametrize("widget_class,config", CHART_WIDGETS)
def test_chart_widgets_display_with_cves(
    create_user, create_organization, create_project, widget_class, config
):
    """With CVEs in the period, charts are drawn without any empty state."""
    user = create_user()
    org = create_organization("org1", user=user)
    create_project(name="project1", organization=org, vendors=["linux"])
    _cve("CVE-2026-5002", datetime(2026, 6, 10, tzinfo=dt_timezone.utc), ["linux"])

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        html = _widget(widget_class, user, org, config).index()

    assert "data-cve-chart" in html
    assert "cve-chart-subtitle" in html
    assert "widget-empty-state" not in html


@pytest.mark.django_db
@pytest.mark.parametrize(
    "widget_class,config,caption",
    [
        (
            CveTrendWidget,
            {"series": [{"type": "organization"}]},
            "Vulnerability trends",
        ),
        *[
            (
                CveBreakdownWidget,
                {"source": {"type": "organization"}, "group_by": group_by},
                caption,
            )
            for group_by, caption in [
                ("severity_highest", "Severity distribution"),
                ("cvss31", "Severity distribution"),
                ("cvss40", "Severity distribution"),
                ("kev", "KEV distribution"),
                ("vendor", "Top vendors"),
                ("product", "Top products"),
                ("cwe", "Top weaknesses"),
            ]
        ],
    ],
)
def test_chart_widgets_empty_state_caption(
    create_user, create_organization, widget_class, config, caption
):
    """The empty state of a chart names what the chart shows."""
    user = create_user()
    org = create_organization("org1", user=user)

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        html = _widget(widget_class, user, org, config).index()

    assert f'<p class="widget-empty-state-caption">{caption}</p>' in html


@pytest.mark.django_db
def test_project_cves_widget_display_without_subscriptions(
    create_user, create_organization, create_project
):
    """A project without subscriptions invites the user to add some."""
    user = create_user()
    org = create_organization("org1", user=user)
    project = create_project(name="project1", organization=org)

    html = _widget(
        ProjectCvesWidget, user, org, {"project_id": str(project.id)}
    ).index()

    assert "No subscriptions yet" in html
    assert 'href="/vendors/"' in html
    assert "No matching CVEs" not in html
    assert "<table" not in html


@pytest.mark.django_db
def test_project_cves_widget_display_without_cves(
    create_user, create_organization, create_project
):
    """A project whose subscriptions match no CVE says so without a link."""
    user = create_user()
    org = create_organization("org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["linux"])

    html = _widget(
        ProjectCvesWidget, user, org, {"project_id": str(project.id)}
    ).index()

    assert "No matching CVEs" in html
    assert "No subscriptions yet" not in html
    assert "widget-empty-state-link" not in html
    assert "<table" not in html


@pytest.mark.django_db
def test_project_cves_widget_display_with_cves(
    create_user, create_organization, create_project
):
    """A project with matching CVEs lists them without any empty state."""
    user = create_user()
    org = create_organization("org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["linux"])
    _cve("CVE-2026-5003", NOW, ["linux"])

    html = _widget(
        ProjectCvesWidget, user, org, {"project_id": str(project.id)}
    ).index()

    assert "CVE-2026-5003" in html
    assert "View All CVEs" in html
    assert "widget-empty-state" not in html


@pytest.mark.django_db
@pytest.mark.parametrize("with_cves", [False, True])
def test_view_cves_widget_display(
    create_user, create_organization, create_view, with_cves
):
    """A view lists its CVEs, or shows an empty state when its query matches none."""
    user = create_user()
    org = create_organization("org1", user=user)
    view = create_view(name="Linux", query="vendor:linux", organization=org)
    if with_cves:
        _cve("CVE-2026-5004", NOW, ["linux"])

    html = _widget(ViewCvesWidget, user, org, {"view_id": str(view.id)}).index()

    if with_cves:
        assert "CVE-2026-5004" in html
        assert "View All CVEs" in html
        assert "widget-empty-state" not in html
    else:
        assert "No matching CVEs" in html
        assert "View All CVEs" not in html
        assert "<table" not in html


@pytest.mark.django_db
@pytest.mark.parametrize("with_trackers", [False, True])
def test_my_assigned_cves_widget_display(
    create_user, create_organization, create_project, with_trackers
):
    """Assigned CVEs are listed, otherwise the widget invites to start tracking."""
    user = create_user()
    org = create_organization("org1", user=user)
    project = create_project(name="project1", organization=org)
    if with_trackers:
        cve = _cve("CVE-2026-5005", NOW)
        _align_project_subscriptions_with_cves(project, cve)
        CveTracker.update_tracker(project=project, cve=cve, assignee=user)

    html = _widget(MyAssignedCvesWidget, user, org).index()

    if with_trackers:
        assert "CVE-2026-5005" in html
        assert "Start tracking your vulnerabilities" not in html
    else:
        assert "Start tracking your vulnerabilities" in html
        assert 'href="/org/org1/projects/project1/vulnerabilities"' in html
        assert "<table" not in html


@pytest.mark.django_db
def test_last_reports_widget_display(
    create_user, create_organization, create_project, create_automation
):
    """Reports are listed, otherwise the empty state depends on the automation filter."""
    user = create_user()
    org = create_organization("org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(
        "weekly", project, trigger_type=Automation.TRIGGER_REPORT
    )
    no_filter = "Reports are generated by the report automations of your projects."
    with_filter = "The selected automations have not generated any report yet."

    html = _widget(LastReportsWidget, user, org).index()
    assert "No reports yet" in html
    assert no_filter in html
    assert with_filter not in html

    filtered = {"automation_ids": [str(automation.id)]}
    html = _widget(LastReportsWidget, user, org, filtered).index()
    assert "No reports yet" in html
    assert with_filter in html
    assert no_filter not in html

    Report.objects.create(project=project, day=date(2026, 6, 15), automation=automation)
    for config in (None, filtered):
        html = _widget(LastReportsWidget, user, org, config).index()
        assert "<table" in html
        assert "widget-empty-state" not in html


def _create_list_widget_item(widget_class, user, organization, create_view):
    """Create the object a list widget displays, returning the text it renders."""
    if widget_class is TagsWidget:
        UserTag.objects.create(name="critical-tag", user=user)
        return "critical-tag"
    if widget_class is ViewsWidget:
        create_view(name="Linux view", query="vendor:linux", organization=organization)
        return "Linux view"
    if widget_class is ProjectsWidget:
        Project.objects.create(name="project1", organization=organization)
        return "project1"
    Change.objects.create(
        cve=_cve("CVE-2026-5006", NOW),
        path="2026/CVE-2026-5006.json",
        commit="a" * 40,
        types=["created"],
    )
    return "CVE-2026-5006"


@pytest.mark.django_db
@pytest.mark.parametrize(
    "widget_class,title,action_url",
    [
        (TagsWidget, "Create your first tag", "/settings/tags/add"),
        (ViewsWidget, "Create your first view", "/org/org1/views/add/"),
        (ProjectsWidget, "Create your first project", "/org/org1/projects/add"),
        (ActivityWidget, "No activity yet", None),
    ],
)
@pytest.mark.parametrize("with_items", [False, True])
def test_list_widgets_display(
    create_user,
    create_organization,
    create_view,
    widget_class,
    title,
    action_url,
    with_items,
):
    """List widgets show their items, otherwise an empty state with their next step."""
    user = create_user()
    org = create_organization("org1", user=user)
    item = (
        _create_list_widget_item(widget_class, user, org, create_view)
        if with_items
        else None
    )

    html = _widget(widget_class, user, org).index()

    if with_items:
        assert item in html
        assert "widget-empty-state" not in html
        return

    assert "widget-empty-state-muted" in html
    assert title in html
    assert "alert-info" not in html
    if action_url:
        assert f'href="{action_url}"' in html
    else:
        assert "widget-empty-state-link" not in html
