import json
import re
import uuid
from datetime import date, timedelta
from unittest.mock import Mock, PropertyMock, patch

import pytest
from django.contrib.messages import get_messages
from django.test import RequestFactory, override_settings
from django.urls import reverse
from django.utils.timezone import now

from changes.models import Change, Report
from cves.models import Cve, Product, Vendor
from cves.search import BadQueryException, MaxFieldsExceededException
from organizations.models import Membership
from projects.forms import CveTrackerFilterForm
from projects.models import (
    Automation,
    AutomationRunResult,
    CveComment,
    CveTracker,
    Notification,
    Project,
    ProjectMembership,
)
from projects.services.subscriptions import subscribe_project, unsubscribe_project
from projects.views import ProjectVulnerabilitiesView, ReportView


def _subscribe_vendor(project, vendor_name):
    Vendor.objects.get_or_create(name=vendor_name)
    subscribe_project(project, vendor_name=vendor_name)


def _subscribe_cve_vendors(project, cve):
    for vendor_key in cve.vendors or []:
        if "$PRODUCT$" in vendor_key:
            vendor_name, product_name = vendor_key.split("$PRODUCT$", 1)
            vendor, _created = Vendor.objects.get_or_create(name=vendor_name)
            Product.objects.get_or_create(name=product_name, vendor=vendor)
            subscribe_project(
                project, vendor_name=vendor_name, product_name=product_name
            )
        else:
            _subscribe_vendor(project, vendor_key)


@override_settings(ENABLE_ONBOARDING=False)
def test_projects_list_view_requires_authentication(client):
    """Test that ProjectsListView requires authentication"""
    response = client.get(reverse("list_projects", kwargs={"org_name": "test-org"}))
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_projects_list_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Test that only organization members can access the projects list"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    create_project(name="project1", organization=org1)

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can access org1's projects
    client = auth_client(user1)
    response = client.get(reverse("list_projects", kwargs={"org_name": "org1"}))
    assert response.status_code == 200

    # User2 cannot access org1's projects
    client = auth_client(user2)
    response = client.get(reverse("list_projects", kwargs={"org_name": "org1"}))
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_projects_list_view_displays_projects(
    create_organization, create_user, create_project, auth_client
):
    """Test that ProjectsListView displays all projects for the organization"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project1 = create_project(name="project1", organization=org)
    project2 = create_project(name="project2", organization=org)

    client = auth_client(user)
    response = client.get(reverse("list_projects", kwargs={"org_name": "org1"}))
    assert response.status_code == 200
    assert project1 in response.context["projects"]
    assert project2 in response.context["projects"]
    assert len(response.context["projects"]) == 2


@override_settings(ENABLE_ONBOARDING=False)
def test_projects_list_view_hides_null_description(
    create_organization, create_user, auth_client
):
    """Projects with a NULL description must not render the literal 'None' text."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    Project.objects.create(name="legacy-project", organization=org)

    client = auth_client(user)
    response = client.get(reverse("list_projects", kwargs={"org_name": "org1"}))
    assert response.status_code == 200
    assert b"opencve-project-card" in response.content
    assert b"legacy-project" in response.content
    assert b">None<" not in response.content


@override_settings(ENABLE_ONBOARDING=False)
def test_projects_list_view_ordered_by_name(
    create_organization, create_user, create_project, auth_client
):
    """Test that projects are ordered by name"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="zebra", organization=org)
    create_project(name="alpha", organization=org)
    create_project(name="beta", organization=org)

    client = auth_client(user)
    response = client.get(reverse("list_projects", kwargs={"org_name": "org1"}))
    assert response.status_code == 200
    projects = list(response.context["projects"])
    assert projects[0].name == "alpha"
    assert projects[1].name == "beta"
    assert projects[2].name == "zebra"


@override_settings(ENABLE_ONBOARDING=False)
def test_project_detail_view_requires_authentication(client):
    """Test that ProjectDetailView requires authentication"""
    response = client.get(
        reverse(
            "project", kwargs={"org_name": "test-org", "project_name": "test-project"}
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_project_detail_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Test that only organization members can access project details"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can access project
    client = auth_client(user1)
    response = client.get(
        reverse("project", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200

    # User2 cannot access project
    client = auth_client(user2)
    response = client.get(
        reverse("project", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_project_detail_view_inactive_project(
    create_organization, create_user, create_project, auth_client
):
    """Test that inactive projects return 404"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, active=False)

    client = auth_client(user)
    response = client.get(
        reverse("project", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_project_detail_view_context_data(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that ProjectDetailView provides correct context data"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
        products=["git"],
    )
    cve = create_cve("CVE-2023-22490")  # git-scm vendor

    client = auth_client(user)
    response = client.get(
        reverse("project", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200
    assert response.context["project"] == project
    assert "overview_status_counters" in response.context
    assert "overview_latest_cves" in response.context
    assert "overview_reports" in response.context
    assert response.context["overview_has_subscriptions"] is True
    assert response.context["can_manage_subscriptions"] is True


@override_settings(ENABLE_ONBOARDING=False)
def test_project_detail_view_overview_without_subscriptions(
    create_organization, create_user, create_project, auth_client
):
    """Overview flags empty subscriptions and still exposes manage permissions for owners."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project-empty",
        organization=org,
        vendors=[],
        products=[],
    )
    response = auth_client(user).get(
        reverse("project", kwargs={"org_name": "org1", "project_name": project.name})
    )
    assert response.status_code == 200
    assert response.context["overview_has_subscriptions"] is False
    assert len(response.context["overview_latest_cves"]) == 0
    assert response.context["can_manage_subscriptions"] is True


@override_settings(ENABLE_ONBOARDING=False)
def test_project_detail_view_tracking_stats(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that CVE tracking statistics are displayed correctly"""
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org = create_organization(name="org1", user=user1)
    Membership.objects.create(
        user=user2,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
    )
    cve1 = create_cve("CVE-2023-22490")
    cve2 = create_cve("CVE-2021-44228")
    cve2.vendors = ["git-scm"]
    cve2.save(update_fields=["vendors"])

    # Create trackers
    CveTracker.update_tracker(
        project=project, cve=cve1, assignee=user1, status="to_evaluate"
    )
    CveTracker.update_tracker(
        project=project, cve=cve2, assignee=user2, status="resolved"
    )

    client = auth_client(user1)
    response = client.get(
        reverse("project", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200

    assignee_stats = response.context["overview_assignee_stats"]
    assert len(assignee_stats) == 2
    usernames = [stat["assignee__username"] for stat in assignee_stats]
    assert "user1" in usernames
    assert "user2" in usernames

    counter_keys = [c["key"] for c in response.context["overview_status_counters"]]
    assert "to_evaluate" in counter_keys
    assert "resolved" in counter_keys
    counter_map = {
        c["key"]: c["count"] for c in response.context["overview_status_counters"]
    }
    assert counter_map["to_evaluate"] == 1
    assert counter_map["resolved"] == 1


@override_settings(ENABLE_ONBOARDING=False)
def test_project_overview_tracking_stats_ignore_out_of_scope_trackers(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Overview counts exclude trackers whose CVE left subscription scope; data is kept."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
    )
    cve = create_cve("CVE-2023-22490")
    CveTracker.update_tracker(
        project=project, cve=cve, assignee=user, status="to_evaluate"
    )

    client = auth_client(user)
    url = reverse("project", kwargs={"org_name": "org1", "project_name": "project1"})

    response = client.get(url)
    assert response.status_code == 200
    counter_map = {
        c["key"]: c["count"] for c in response.context["overview_status_counters"]
    }
    assert counter_map["to_evaluate"] == 1

    unsubscribe_project(project, vendor_name="git-scm")
    assert CveTracker.objects.filter(project=project, cve=cve).exists()

    response = client.get(url)
    counter_map = {
        c["key"]: c["count"] for c in response.context["overview_status_counters"]
    }
    assert counter_map["to_evaluate"] == 0

    _subscribe_vendor(project, "git-scm")

    response = client.get(url)
    counter_map = {
        c["key"]: c["count"] for c in response.context["overview_status_counters"]
    }
    assert counter_map["to_evaluate"] == 1
    assert CveTracker.objects.filter(project=project, cve=cve).count() == 1


@override_settings(ENABLE_ONBOARDING=False)
def test_project_create_view_requires_authentication(client):
    """Test that ProjectCreateView requires authentication"""
    response = client.get(reverse("create_project", kwargs={"org_name": "test-org"}))
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_project_create_view_requires_org_project_create_permission(
    create_organization, create_user, auth_client
):
    """Owner and admin can create projects; org members cannot."""
    owner = create_user()
    org = create_organization(name="org1", user=owner, owner=True)

    admin = create_user()
    Membership.objects.create(
        user=admin,
        organization=org,
        role=Membership.ADMIN,
        date_invited=now(),
        date_joined=now(),
    )

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    assert (
        auth_client(owner)
        .get(reverse("create_project", kwargs={"org_name": "org1"}))
        .status_code
        == 200
    )
    assert (
        auth_client(admin)
        .get(reverse("create_project", kwargs={"org_name": "org1"}))
        .status_code
        == 200
    )

    response = auth_client(member).get(
        reverse("create_project", kwargs={"org_name": "org1"})
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_project_create_view_valid_form(create_organization, create_user, auth_client):
    """Test creating a project with valid form data"""
    user = create_user()
    org = create_organization(name="org1", user=user)

    client = auth_client(user)
    response = client.post(
        reverse("create_project", kwargs={"org_name": "org1"}),
        data={
            "name": "my-project",
            "description": "My project description",
            "active": "on",
        },
        follow=True,
    )

    assert response.status_code == 200
    project = Project.objects.get(name="my-project", organization=org)
    membership = Membership.objects.get(user=user, organization=org)
    assert ProjectMembership.objects.filter(
        project=project,
        membership=membership,
        role=ProjectMembership.PROJECT_ADMIN,
    ).exists()

    # Check success message
    messages = list(get_messages(response.wsgi_request))
    assert any("successfully created" in str(m) for m in messages)


@override_settings(ENABLE_ONBOARDING=False)
def test_project_create_view_adds_org_admin_as_project_admin(
    create_organization, create_user, auth_client
):
    """An organization admin who creates a project becomes its project admin."""
    owner = create_user(username="owner")
    admin = create_user(username="admin")
    org = create_organization(name="org1", user=owner)
    admin_membership = Membership.objects.create(
        user=admin,
        organization=org,
        role=Membership.ADMIN,
        date_invited=now(),
        date_joined=now(),
    )

    response = auth_client(admin).post(
        reverse("create_project", kwargs={"org_name": "org1"}),
        data={"name": "admin-project", "description": "", "active": "on"},
        follow=True,
    )

    assert response.status_code == 200
    project = Project.objects.get(name="admin-project", organization=org)
    assert ProjectMembership.objects.filter(
        project=project,
        membership=admin_membership,
        role=ProjectMembership.PROJECT_ADMIN,
    ).exists()
    assert not ProjectMembership.objects.filter(
        project=project, membership__user=owner
    ).exists()


@override_settings(ENABLE_ONBOARDING=False)
def test_project_create_view_invalid_form(
    create_organization, create_user, auth_client
):
    """Test creating a project with invalid form data"""
    user = create_user()
    org = create_organization(name="org1", user=user)

    client = auth_client(user)
    response = client.post(
        reverse("create_project", kwargs={"org_name": "org1"}),
        data={"name": "project|invalid", "description": "My description"},
    )

    assert response.status_code == 200
    assert not Project.objects.filter(name="project|invalid", organization=org).exists()
    assert response.context["form"].errors == {
        "name": ["Special characters (except dash) are not accepted"]
    }


@override_settings(ENABLE_ONBOARDING=False)
def test_project_edit_view_requires_authentication(client):
    """Test that ProjectEditView requires authentication"""
    response = client.get(
        reverse(
            "edit_project",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_project_edit_view_requires_project_admin(
    create_organization, create_user, create_project, auth_client
):
    """Only users with project edit permission can access project edit."""
    owner = create_user()
    org = create_organization(name="org1", user=owner)
    create_project(name="project1", organization=org)

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    assert (
        auth_client(owner)
        .get(
            reverse(
                "edit_project", kwargs={"org_name": "org1", "project_name": "project1"}
            )
        )
        .status_code
        == 200
    )

    response = auth_client(member).get(
        reverse("edit_project", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 302
    assert response.url == reverse("list_projects", kwargs={"org_name": "org1"})


@override_settings(ENABLE_ONBOARDING=False)
def test_project_edit_view_valid_form(
    create_organization, create_user, create_project, auth_client
):
    """Test editing a project with valid form data"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1", organization=org, description="Old description"
    )

    client = auth_client(user)
    response = client.post(
        reverse(
            "edit_project", kwargs={"org_name": "org1", "project_name": "project1"}
        ),
        data={
            "name": "project1",
            "description": "New description",
            "active": "on",
        },
        follow=True,
    )

    assert response.status_code == 200
    project.refresh_from_db()
    assert project.description == "New description"

    # Check success message
    messages = list(get_messages(response.wsgi_request))
    assert any("successfully updated" in str(m) for m in messages)


@override_settings(ENABLE_ONBOARDING=False)
def test_project_edit_view_rename_project(
    create_organization, create_user, create_project, auth_client
):
    """Test renaming a project updates its name"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1", organization=org, description="Some description"
    )

    client = auth_client(user)
    response = client.post(
        reverse(
            "edit_project", kwargs={"org_name": "org1", "project_name": "project1"}
        ),
        data={
            "name": "project-renamed",
            "description": "Some description",
            "active": "on",
        },
        follow=True,
    )

    assert response.status_code == 200
    project.refresh_from_db()
    assert project.name == "project-renamed"

    messages = list(get_messages(response.wsgi_request))
    assert any("successfully updated" in str(m) for m in messages)


@override_settings(ENABLE_ONBOARDING=False)
def test_project_edit_view_rename_project_name_conflict(
    create_organization, create_user, create_project, auth_client
):
    """Test renaming a project fails when the name already exists"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1", organization=org, description="Some description"
    )
    create_project(name="existing", organization=org)

    client = auth_client(user)
    response = client.post(
        reverse(
            "edit_project", kwargs={"org_name": "org1", "project_name": "project1"}
        ),
        data={
            "name": "existing",
            "description": "Some description",
            "active": "on",
        },
    )

    assert response.status_code == 200
    form = response.context["form"]
    assert form.errors == {"name": ["This project already exists."]}

    project.refresh_from_db()
    assert project.name == "project1"


@override_settings(ENABLE_ONBOARDING=False)
def test_project_delete_view_requires_authentication(client):
    """Test that ProjectDeleteView requires authentication"""
    response = client.get(
        reverse(
            "delete_project",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_project_delete_view_requires_org_project_delete_permission(
    create_organization, create_user, create_project, auth_client
):
    """Owner and admin can delete projects; org members cannot."""
    owner = create_user()
    org = create_organization(name="org1", user=owner)
    create_project(name="project1", organization=org)

    admin = create_user()
    Membership.objects.create(
        user=admin,
        organization=org,
        role=Membership.ADMIN,
        date_invited=now(),
        date_joined=now(),
    )

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    delete_url = reverse(
        "delete_project", kwargs={"org_name": "org1", "project_name": "project1"}
    )
    assert auth_client(owner).get(delete_url).status_code == 200
    assert auth_client(admin).get(delete_url).status_code == 200

    response = auth_client(member).get(delete_url)
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_project_delete_view_deletes_project(
    create_organization, create_user, create_project, auth_client
):
    """Test that deleting a project actually deletes it"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.post(
        reverse(
            "delete_project", kwargs={"org_name": "org1", "project_name": "project1"}
        ),
        follow=True,
    )

    assert response.status_code == 200
    assert not Project.objects.filter(id=project.id).exists()

    # Check success message
    messages = list(get_messages(response.wsgi_request))
    assert any("deleted" in str(m) for m in messages)


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_requires_authentication(client):
    """Test that ProjectVulnerabilitiesView requires authentication"""
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Test that only organization members can access vulnerabilities"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1, vendors=["git-scm"])

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can access
    client = auth_client(user1)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200

    # User2 cannot access
    client = auth_client(user2)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_displays_cves(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that ProjectVulnerabilitiesView displays CVEs matching project subscriptions"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
    )
    cve1 = create_cve("CVE-2023-22490")  # git-scm vendor
    create_cve("CVE-2021-44228")  # apache vendor (not subscribed)

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    assert len(cves) == 1
    assert cves[0].cve_id == "CVE-2023-22490"


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_filter_by_assignee(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test filtering vulnerabilities by assignee"""
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org = create_organization(name="org1", user=user1)
    Membership.objects.create(
        user=user2,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
    )
    cve1 = create_cve("CVE-2023-22490")
    cve2 = create_cve("CVE-2021-44228")

    # Create trackers
    CveTracker.update_tracker(project=project, cve=cve1, assignee=user1)
    CveTracker.update_tracker(project=project, cve=cve2, assignee=user2)

    client = auth_client(user1)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"assignee": user1.username},
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    assert len(cves) == 1
    assert cves[0].cve_id == "CVE-2023-22490"


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_filter_by_status(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test filtering vulnerabilities by status"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
    )
    cve1 = create_cve("CVE-2023-22490")
    cve2 = create_cve("CVE-2021-44228")

    # Create trackers with different statuses
    CveTracker.update_tracker(project=project, cve=cve1, status="to_evaluate")
    CveTracker.update_tracker(project=project, cve=cve2, status="resolved")

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"status": "to_evaluate"},
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    assert len(cves) == 1
    assert cves[0].cve_id == "CVE-2023-22490"


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_filter_by_multiple_statuses(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Filtering with multiple statuses returns CVEs matching any selected status."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm", "apache"],
    )
    cve1 = create_cve("CVE-2023-22490")
    cve2 = create_cve("CVE-2021-44228")
    cve3 = create_cve("CVE-2022-20698")

    CveTracker.update_tracker(project=project, cve=cve1, status="to_evaluate")
    CveTracker.update_tracker(project=project, cve=cve2, status="resolved")
    CveTracker.update_tracker(project=project, cve=cve3, status="risk_accepted")

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"status": ["to_evaluate", "resolved"]},
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    cve_ids = {cve.cve_id for cve in cves}
    assert cve1.cve_id in cve_ids
    assert cve2.cve_id in cve_ids
    assert cve3.cve_id not in cve_ids


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_filter_by_no_status_includes_no_tracker(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """No status includes CVEs with empty status and CVEs without tracker."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm", "apache"],
    )
    cve_no_status = create_cve("CVE-2023-22490")
    cve_with_status = create_cve("CVE-2021-44228")
    cve_without_tracker = create_cve("CVE-2022-20698")
    cve_without_tracker.vendors = ["git-scm"]
    cve_without_tracker.save(update_fields=["vendors"])

    CveTracker.update_tracker(project=project, cve=cve_no_status, status=None)
    CveTracker.update_tracker(project=project, cve=cve_with_status, status="resolved")

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"status": [CveTrackerFilterForm.NO_STATUS_VALUE]},
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    cve_ids = {cve.cve_id for cve in cves}
    assert cve_no_status.cve_id in cve_ids
    assert cve_without_tracker.cve_id in cve_ids
    assert cve_with_status.cve_id not in cve_ids


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_filter_by_statuses_and_no_status(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Combining statuses with No status matches both groups."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm", "apache"],
    )
    cve_with_selected_status = create_cve("CVE-2023-22490")
    cve_no_status = create_cve("CVE-2021-44228")
    cve_with_other_status = create_cve("CVE-2022-20698")
    cve_without_tracker = create_cve("CVE-2025-2239")
    cve_without_tracker.vendors = ["git-scm"]
    cve_without_tracker.save(update_fields=["vendors"])

    CveTracker.update_tracker(
        project=project, cve=cve_with_selected_status, status="to_evaluate"
    )
    CveTracker.update_tracker(project=project, cve=cve_no_status, status=None)
    CveTracker.update_tracker(
        project=project, cve=cve_with_other_status, status="risk_accepted"
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={
            "status": ["to_evaluate", CveTrackerFilterForm.NO_STATUS_VALUE],
        },
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    cve_ids = {cve.cve_id for cve in cves}
    assert cve_with_selected_status.cve_id in cve_ids
    assert cve_no_status.cve_id in cve_ids
    assert cve_without_tracker.cve_id in cve_ids
    assert cve_with_other_status.cve_id not in cve_ids


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_filter_by_query(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test filtering vulnerabilities by query parameter"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["git-scm", "apache"],
    )
    cve1 = create_cve("CVE-2023-22490")  # git-scm vendor
    cve2 = create_cve("CVE-2021-44228")  # apache vendor
    cve3 = create_cve("CVE-2022-22965")  # vmware vendor (not subscribed)

    client = auth_client(user)

    # Test without query (should return all subscribed CVEs)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    cve_ids = [cve.cve_id for cve in cves]
    assert "CVE-2023-22490" in cve_ids
    assert "CVE-2021-44228" in cve_ids
    assert "CVE-2022-22965" not in cve_ids  # Not subscribed

    # Test with query filtering by specific CVE ID
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"query": "cve:CVE-2023-22490"},
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    assert len(cves) == 1
    assert cves[0].cve_id == "CVE-2023-22490"
    assert cve2 not in cves
    assert cve3 not in cves

    # Test with query that matches no CVE
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"query": "cve:CVE-9999-99999"},
    )
    assert response.status_code == 200
    cves = list(response.context["cves"])
    assert len(cves) == 0


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_view_pagination(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that ProjectVulnerabilitiesView paginates results"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(
        name="project1",
        organization=org,
        vendors=["cisco"],  # CVE-2021-44228, CVE-2022-22965
    )

    # Create multiple CVEs that match the vendor
    cve_ids = [
        "CVE-2021-44228",
        "CVE-2022-22965",
        "CVE-2022-20698",
        "CVE-2022-48703",
        "CVE-2023-22490",
        "CVE-2024-31331",
        "CVE-2021-34181",
        "CVE-2025-2239",
        "CVE-2025-48543",
    ]
    for cve_id in cve_ids:
        create_cve(cve_id)

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200
    assert response.context["page_obj"].paginator.num_pages >= 1


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_export_csv_returns_csv(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Export CSV returns 200, text/csv, and contains header + CVE rows."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
    )
    create_cve("CVE-2023-22490")
    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities_export_csv",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200
    assert "text/csv" in response["Content-Type"]
    content = b"".join(response.streaming_content).decode("utf-8")
    lines = content.strip().split("\r\n")
    assert len(lines) == 2  # header + 1 CVE
    assert (
        lines[0]
        == "cve_id,title,description,vendors,weaknesses,created_at,updated_at,kev,epss,cvss_v4_0,cvss_v3_1,cvss_v3_0,cvss_v2_0"
    )
    assert (
        lines[1]
        == 'CVE-2023-22490,Git vulnerable to local clone-based data exfiltration with non-local transports,"Git is a revision control system. Using a specially-crafted repository, Git prior to versions 2.39.2, 2.38.4, 2.37.6, 2.36.5, 2.35.7, 2.34.7, 2.33.7, 2.32.6, 2.31.7, and 2.30.8 can be tricked into using its local clone optimization even when using a non-local transport. Though Git will abort local clones whose source `$GIT_DIR/objects` directory contains symbolic links, the `objects` directory itself may still be a symbolic link. These two may be combined to include arbitrary files based on known paths on the victim\'s filesystem within the malicious repository\'s working copy, allowing for data exfiltration in a similar manner as CVE-2022-39253. A fix has been prepared and will appear in v2.39.2 v2.38.4 v2.37.6 v2.36.5 v2.35.7 v2.34.7 v2.33.7 v2.32.6, v2.31.7 and v2.30.8. If upgrading is impractical, two short-term workarounds are available. Avoid cloning repositories from untrusted sources with `--recurse-submodules`. Instead, consider cloning repositories without recursively cloning their submodules, and instead run `git submodule update` at each layer. Before doing so, inspect each new `.gitmodules` file to ensure that it does not contain suspicious module URLs.","git-scm (git), redhat (enterprise_linux, rhel_eus)","CWE-402, CWE-59",2023-02-14T00:00:00Z,2024-08-02T10:13:48Z,false,,,5.5,,'
    )


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_export_csv_redirects_when_over_limit(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """When result count exceeds limit, redirect with error message."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(
        name="project1",
        organization=org,
        vendors=["git-scm"],
    )
    create_cve("CVE-2023-22490")
    client = auth_client(user)
    with patch("projects.views.CVE_CSV_EXPORT_MAX_ROWS", 0):
        response = client.get(
            reverse(
                "project_vulnerabilities_export_csv",
                kwargs={"org_name": "org1", "project_name": "project1"},
            ),
            follow=False,
        )
    assert response.status_code == 302
    expected_redirect = reverse(
        "project_vulnerabilities",
        kwargs={"org_name": "org1", "project_name": "project1"},
    )
    assert response.url.startswith(expected_redirect)
    response = client.get(
        reverse(
            "project_vulnerabilities_export_csv",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        follow=True,
    )
    messages_list = list(get_messages(response.wsgi_request))

    # First message is "You are now connected to the organization org1."
    assert (
        messages_list[1].message
        == "Export limit exceeded: 1 CVEs match your query. Please refine your search to export 10,000 CVEs or fewer."
    )


@override_settings(ENABLE_ONBOARDING=False)
def test_reports_view_requires_authentication(client):
    """Test that ReportsView requires authentication"""
    response = client.get(
        reverse(
            "reports", kwargs={"org_name": "test-org", "project_name": "test-project"}
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_reports_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Test that only organization members can access reports"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can access
    client = auth_client(user1)
    response = client.get(
        reverse("reports", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200

    # User2 cannot access
    client = auth_client(user2)
    response = client.get(
        reverse("reports", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_reports_view_displays_reports(
    create_organization, create_user, create_project, auth_client
):
    """Test that ReportsView displays project reports"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    report = Report.objects.create(project=project, day=date.today())

    client = auth_client(user)
    response = client.get(
        reverse("reports", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200
    assert report in response.context["reports"]


@override_settings(ENABLE_ONBOARDING=False)
def test_reports_view_filter_by_period(
    create_organization, create_user, create_project, auth_client
):
    """Reports list can be filtered by period type."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    daily_report = Report.objects.create(
        project=project, day=date.today(), period_type=Report.PERIOD_DAILY
    )
    weekly_report = Report.objects.create(
        project=project,
        day=date.today(),
        period_type=Report.PERIOD_WEEKLY,
    )

    client = auth_client(user)
    url = reverse("reports", kwargs={"org_name": "org1", "project_name": "project1"})

    response = client.get(url + "?period=daily")
    reports = list(response.context["reports"])
    assert daily_report in reports
    assert weekly_report not in reports

    response = client.get(url + "?period=weekly")
    reports = list(response.context["reports"])
    assert weekly_report in reports
    assert daily_report not in reports

    response = client.get(url)
    reports = list(response.context["reports"])
    assert daily_report in reports
    assert weekly_report in reports

    response = client.get(url)
    assert len(response.context["period_choices"]) == 2


@override_settings(ENABLE_ONBOARDING=False)
def test_report_view_escapes_ai_summary(
    create_organization, create_user, create_project, auth_client
):
    """Only <strong> tags are rendered from the LLM generated summary."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    report = Report.objects.create(
        project=project,
        day=date.today(),
        ai_summary=(
            "<strong>CVE-2026-1</strong>\n"
            '<strong onclick="x()">a</strong><script>window.__xss</script>'
        ),
    )

    response = auth_client(user).get(
        reverse(
            "report",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "report_id": report.id,
            },
        )
    )

    content = response.content.decode()
    assert response.status_code == 200
    assert "<strong>CVE-2026-1</strong><br>" in content
    assert "&lt;strong onclick=&quot;x()&quot;&gt;a</strong>" in content
    assert "<script>window.__xss" not in content
    assert "&lt;script&gt;window.__xss&lt;/script&gt;" in content


@override_settings(ENABLE_ONBOARDING=False)
def test_report_view_requires_authentication(
    client, create_organization, create_user, create_project
):
    """Test that ReportView requires authentication"""
    user = create_user()
    org = create_organization(name="test-org", user=user)
    project = create_project(name="test-project", organization=org)
    report = Report.objects.create(project=project, day=date.today())

    response = client.get(
        reverse(
            "report",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "report_id": report.id,
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_report_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Test that only organization members can access a report"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)
    report = Report.objects.create(project=project, day=date.today())

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can access
    client = auth_client(user1)
    response = client.get(
        reverse(
            "report",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "report_id": report.id,
            },
        )
    )
    assert response.status_code == 200

    # User2 cannot access
    client = auth_client(user2)
    response = client.get(
        reverse(
            "report",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "report_id": report.id,
            },
        )
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_report_view_not_found(
    create_organization, create_user, create_project, auth_client
):
    """Test that ReportView returns 404 for non-existent report"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "report",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "report_id": uuid.uuid4(),
            },
        )
    )
    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_report_view_statistics(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that ReportView returns statistics with report and changes"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    cve = create_cve("CVE-2024-31331")

    # Create a report with a change
    report = Report.objects.create(project=project, day=date.today())
    change = Change.objects.create(
        cve=cve,
        path=f"2024/CVE-2024-31331.json",
        commit="a" * 40,
        types=["created"],
    )
    report.changes.add(change)

    client = auth_client(user)
    response = client.get(
        reverse(
            "report",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "report_id": report.id,
            },
        )
    )

    assert response.status_code == 200
    context_object = response.context["object"]
    assert "report" in context_object
    assert "changes" in context_object
    assert context_object["report"] == report

    # Verify changes structure
    changes = list(context_object["changes"])
    assert len(changes) == 1
    change_data = changes[0]
    assert change_data["cve"] == cve
    assert "score" in change_data
    assert "kb_changes" in change_data
    assert isinstance(change_data["kb_changes"], list)


@override_settings(ENABLE_ONBOARDING=False)
def test_get_report_statistics_uses_highest_cvss(
    create_organization, create_user, create_project
):
    """Report detail uses the highest CVSS score across all versions."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    cve = Cve.objects.create(
        cve_id="CVE-2025-0001",
        metrics={
            "cvssV3_1": {"data": {"score": 5.0}},
            "cvssV4_0": {"data": {"score": 9.8}},
        },
    )
    report = Report.objects.create(project=project, day=date.today())
    change = Change.objects.create(
        cve=cve,
        path="2025/CVE-2025-0001.json",
        commit="a" * 40,
        types=["created"],
    )
    report.changes.add(change)

    with patch.object(
        Change, "change_data", new_callable=PropertyMock, return_value=None
    ):
        result = ReportView.get_report_statistics(report)
    change_data = list(result["changes"])[0]

    assert change_data["cvss_score"] == 9.8
    assert change_data["cvss_version"] == "v4.0"
    assert change_data["score"] == 9.8


@override_settings(ENABLE_ONBOARDING=False)
def test_subscriptions_view_requires_authentication(client):
    """Test that SubscriptionsView requires authentication"""
    response = client.get(
        reverse(
            "subscriptions",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_subscriptions_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Test that only organization members can access subscriptions"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can access
    client = auth_client(user1)
    response = client.get(
        reverse(
            "subscriptions",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200

    # User2 cannot access
    client = auth_client(user2)
    response = client.get(
        reverse(
            "subscriptions",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_notifications_view_requires_authentication(client):
    """Test that NotificationsView requires authentication"""
    response = client.get(
        reverse(
            "notifications",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_notifications_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Test that only organization members can access notifications"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can access
    client = auth_client(user1)
    response = client.get(
        reverse(
            "notifications",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200

    # User2 cannot access
    client = auth_client(user2)
    response = client.get(
        reverse(
            "notifications",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_notifications_view_displays_notifications(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Test that NotificationsView displays project notifications"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification1 = create_notification(name="notif1", project=project)
    notification2 = create_notification(name="notif2", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "notifications",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    assert response.status_code == 200
    notifications = list(response.context["notifications"])
    assert notification1 in notifications
    assert notification2 in notifications


@override_settings(ENABLE_ONBOARDING=False)
def test_notifications_view_filter_by_type(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Notifications list can be filtered by type."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    email_notif = create_notification(name="email-one", project=project, type="email")
    slack_notif = create_notification(name="slack-one", project=project, type="slack")

    client = auth_client(user)
    url = reverse(
        "notifications", kwargs={"org_name": "org1", "project_name": "project1"}
    )

    response = client.get(url + "?type=email")
    names = [n.name for n in response.context["notifications"]]
    assert "email-one" in names
    assert "slack-one" not in names

    response = client.get(url + "?type=slack")
    names = [n.name for n in response.context["notifications"]]
    assert "slack-one" in names
    assert "email-one" not in names

    response = client.get(url)
    names = [n.name for n in response.context["notifications"]]
    assert email_notif in response.context["notifications"]
    assert slack_notif in response.context["notifications"]

    response = client.get(url)
    assert len(response.context["notification_types"]) == 3


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_create_view_requires_authentication(client):
    """Test that NotificationCreateView requires authentication"""
    response = client.get(
        reverse(
            "create_notification",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_create_view_requires_project_admin(
    create_organization, create_user, create_project, auth_client
):
    """Org owner and project admin can create notifications; org member without access cannot."""
    owner = create_user()
    org = create_organization(name="org1", user=owner)
    create_project(name="project1", organization=org)

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    create_url = (
        reverse(
            "create_notification",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
        + "?type=email"
    )
    assert auth_client(owner).get(create_url).status_code == 200

    response = auth_client(member).get(create_url)
    assert response.status_code == 302
    assert response.url == reverse("list_projects", kwargs={"org_name": "org1"})


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_create_view_invalid_type(
    create_organization, create_user, create_project, auth_client
):
    """Test that NotificationCreateView requires a valid type"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_notification",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
        + "?type=invalid",
    )
    assert response.status_code == 404


@override_settings(
    ENABLE_ONBOARDING=False,
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
)
def test_notification_create_view_email(
    create_organization, create_user, create_project, auth_client
):
    """Test creating an email notification: disabled until confirmed, sends confirmation email."""
    user = create_user(email="owner@example.com")
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    from django.core.mail import outbox

    outbox.clear()

    client = auth_client(user)
    response = client.post(
        reverse(
            "create_notification",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
        + "?type=email",
        data={
            "name": "my-email-notif",
            "email": "test@example.com",
            "cvss31_score": 7,
            "created": True,
        },
        follow=True,
    )

    assert response.status_code == 200
    assert Notification.objects.filter(name="my-email-notif", project=project).exists()

    notification = Notification.objects.get(name="my-email-notif", project=project)
    assert notification.type == "email"
    assert notification.is_enabled is False
    assert "extras" in notification.configuration
    assert notification.configuration["extras"]["email"] == "test@example.com"
    assert (
        notification.configuration["extras"]["created_by_email"] == "owner@example.com"
    )
    assert "confirmation_token" in notification.configuration["extras"]
    assert "unsubscribe_token" not in notification.configuration["extras"]

    assert len(outbox) == 1
    assert outbox[0].to == ["test@example.com"]
    assert "Notification subscription confirmation" in outbox[0].subject
    assert "owner@example.com" in outbox[0].body
    assert "notifications/confirm/" in outbox[0].body


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_create_view_webhook_and_slack_enabled_without_tokens(
    create_organization, create_user, create_project, auth_client
):
    """Webhook and Slack notifications are created enabled and have no confirmation/unsubscribe tokens."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    client = auth_client(user)
    base_url = reverse(
        "create_notification",
        kwargs={"org_name": "org1", "project_name": "project1"},
    )
    common_data = {"cvss31_score": 5, "created": True}

    response_webhook = client.post(
        base_url + "?type=webhook",
        data={
            "name": "my-webhook-notif",
            "url": "https://example.com/webhook",
            "headers": "{}",
            **common_data,
        },
        follow=True,
    )
    assert response_webhook.status_code == 200
    notif_webhook = Notification.objects.get(name="my-webhook-notif", project=project)
    assert notif_webhook.type == "webhook"
    assert notif_webhook.is_enabled is True
    extras_webhook = notif_webhook.configuration.get("extras", {})
    assert "confirmation_token" not in extras_webhook
    assert "unsubscribe_token" not in extras_webhook

    response_slack = client.post(
        base_url + "?type=slack",
        data={
            "name": "my-slack-notif",
            "webhook_url": "https://hooks.slack.com/services/T00/B00/xxx",
            **common_data,
        },
        follow=True,
    )
    assert response_slack.status_code == 200
    notif_slack = Notification.objects.get(name="my-slack-notif", project=project)
    assert notif_slack.type == "slack"
    assert notif_slack.is_enabled is True
    extras_slack = notif_slack.configuration.get("extras", {})
    assert "confirmation_token" not in extras_slack
    assert "unsubscribe_token" not in extras_slack


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_update_view_requires_authentication(client):
    """Test that NotificationUpdateView requires authentication"""
    response = client.get(
        reverse(
            "edit_notification",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "notification": "test-notif",
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_update_view_requires_project_admin(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Org owner can update notifications; org member without project access cannot."""
    owner = create_user()
    org = create_organization(name="org1", user=owner)
    project = create_project(name="project1", organization=org)
    create_notification(
        name="notif1",
        project=project,
        type="email",
        configuration={
            "types": [],
            "metrics": {"cvss31": 0},
            "extras": {"email": "test@example.com"},
        },
    )

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    edit_url = reverse(
        "edit_notification",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "notification": "notif1",
        },
    )
    assert auth_client(owner).get(edit_url).status_code == 200

    response = auth_client(member).get(edit_url)
    assert response.status_code == 302
    assert response.url == reverse("list_projects", kwargs={"org_name": "org1"})


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_update_view_valid_form(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Test updating a notification with valid form data; preserves created_by_email and unsubscribe_token."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(
        name="notif1",
        project=project,
        type="email",
        configuration={
            "types": ["created"],
            "metrics": {"cvss31": 5},
            "extras": {
                "email": "old@example.com",
                "created_by_email": "creator@example.com",
                "unsubscribe_token": "some-unsubscribe-token",
            },
        },
    )

    client = auth_client(user)
    response = client.post(
        reverse(
            "edit_notification",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "notification": "notif1",
            },
        ),
        data={
            "name": "notif1",
            "email": "old@example.com",
            "cvss31_score": 7,
        },
        follow=True,
    )

    assert response.status_code == 200
    notification.refresh_from_db()
    assert notification.configuration["extras"]["email"] == "old@example.com"
    assert (
        notification.configuration["extras"]["created_by_email"]
        == "creator@example.com"
    )
    assert (
        notification.configuration["extras"]["unsubscribe_token"]
        == "some-unsubscribe-token"
    )


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_update_view_invalid_rename_keeps_delete_link(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Invalid rename keeps persisted notification name in navigation links."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(
        name="Email notifications",
        project=project,
        type="webhook",
        configuration={
            "types": [],
            "metrics": {"cvss31": "0"},
            "extras": {
                "url": "https://example.com/hook",
                "headers": {},
            },
        },
    )

    client = auth_client(user)
    response = client.post(
        reverse(
            "edit_notification",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "notification": "Email notifications",
            },
        ),
        data={
            "name": "Email:notifications",
            "url": "https://example.com/hook",
            "headers": "{}",
        },
    )
    assert response.status_code == 200
    assert response.context["notification_url_name"] == "Email notifications"
    delete_url = reverse(
        "delete_notification",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "notification": "Email notifications",
        },
    )
    invalid_delete_url = reverse(
        "delete_notification",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "notification": "Email:notifications",
        },
    )
    content = response.content.decode()
    assert delete_url in content
    assert invalid_delete_url not in content
    assert Notification.objects.filter(
        name="Email notifications", project=project
    ).exists()


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_resend_confirmation_view_requires_authentication(db, client):
    """Require authentication."""
    response = client.get(
        reverse(
            "resend_notification_confirmation",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "notification": "test-notif",
            },
        ),
        follow=True,
    )
    assert response.status_code == 200
    assert response.redirect_chain == [
        (
            reverse("account_login")
            + "?next="
            + reverse(
                "resend_notification_confirmation",
                kwargs={
                    "org_name": "test-org",
                    "project_name": "test-project",
                    "notification": "test-notif",
                },
            ),
            302,
        )
    ]


@override_settings(
    ENABLE_ONBOARDING=False,
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
)
def test_notification_resend_confirmation_view_sends_email(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Send confirmation email and redirect with success message."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(
        name="notif1",
        project=project,
        type="email",
        is_enabled=False,
        configuration={
            "types": ["created"],
            "metrics": {"cvss31": "5"},
            "extras": {
                "email": "recipient@example.com",
                "created_by_email": "owner@example.com",
                "confirmation_token": "resend-test-token",
            },
        },
    )

    from django.core.mail import outbox

    outbox.clear()
    client = auth_client(user)
    response = client.get(
        reverse(
            "resend_notification_confirmation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "notification": "notif1",
            },
        ),
        follow=True,
    )

    assert response.status_code == 200
    assert response.redirect_chain[-1][0] == reverse(
        "edit_notification",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "notification": "notif1",
        },
    )
    assert len(outbox) == 1
    assert outbox[0].to == ["recipient@example.com"]
    assert "confirmation" in outbox[0].subject.lower()
    assert "resend-test-token" in outbox[0].body
    messages = list(get_messages(response.wsgi_request))
    assert any("new confirmation email" in str(m).lower() for m in messages)
    assert any("recipient@example.com" in str(m) for m in messages)


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_resend_confirmation_view_not_email_type(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Return error when notification is not email type."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(
        name="notif1",
        project=project,
        type="webhook",
        configuration={
            "types": [],
            "metrics": {"cvss31": "0"},
            "extras": {
                "url": "https://example.com/hook",
                "headers": {},
            },
        },
    )

    from django.core.mail import outbox

    outbox.clear()
    client = auth_client(user)
    response = client.get(
        reverse(
            "resend_notification_confirmation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "notification": "notif1",
            },
        ),
        follow=True,
    )

    assert response.status_code == 200
    assert len(outbox) == 0
    messages = list(get_messages(response.wsgi_request))
    assert any("not an email notification" in str(m).lower() for m in messages)


@override_settings(
    ENABLE_ONBOARDING=False,
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
)
def test_notification_resend_confirmation_view_already_confirmed(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Do not send email when notification is already confirmed."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(
        name="notif1",
        project=project,
        type="email",
        is_enabled=True,
        configuration={
            "types": ["created"],
            "metrics": {"cvss31": "5"},
            "extras": {
                "email": "recipient@example.com",
                "unsubscribe_token": "unsub-token",
            },
        },
    )

    from django.core.mail import outbox

    outbox.clear()
    client = auth_client(user)
    response = client.get(
        reverse(
            "resend_notification_confirmation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "notification": "notif1",
            },
        ),
        follow=True,
    )

    assert response.status_code == 200
    assert len(outbox) == 0
    messages = list(get_messages(response.wsgi_request))
    assert any("already confirmed" in str(m).lower() for m in messages)


def test_notification_confirm_view_valid_token(
    create_organization, create_user, create_project, create_notification, client
):
    """NotificationConfirmView: valid token enables the notification and removes confirmation_token."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(
        name="notif1",
        project=project,
        type="email",
        is_enabled=False,
        configuration={
            "types": ["created"],
            "metrics": {"cvss31": "5"},
            "extras": {
                "email": "target@example.com",
                "confirmation_token": "valid-confirm-token",
            },
        },
    )

    response = client.get(
        reverse("notification_confirm", kwargs={"token": "valid-confirm-token"})
    )

    assert response.status_code == 200
    notification.refresh_from_db()
    assert notification.is_enabled is True

    # confirmation_token has been removed
    assert "confirmation_token" not in notification.configuration.get("extras", {})

    # unsubscribe_token has been created
    assert "unsubscribe_token" in notification.configuration.get("extras", {})


@pytest.mark.django_db
def test_notification_confirm_view_invalid_token(client):
    """NotificationConfirmView: invalid token returns 404."""
    response = client.get(
        reverse("notification_confirm", kwargs={"token": "invalid-token"})
    )
    assert response.status_code == 404


def test_notification_confirm_view_accessible_without_authentication(
    create_organization, create_user, create_project, create_notification, client
):
    """NotificationConfirmView: confirm URL is accessible without authentication."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(
        name="notif1",
        project=project,
        type="email",
        is_enabled=False,
        configuration={
            "types": ["created"],
            "metrics": {"cvss31": "5"},
            "extras": {
                "email": "target@example.com",
                "confirmation_token": "public-confirm-token",
                "unsubscribe_token": "unsub-token",
            },
        },
    )

    response = client.get(
        reverse(
            "notification_confirm",
            kwargs={"token": "public-confirm-token"},
        )
    )

    assert response.status_code == 200


def test_notification_unsubscribe_view_valid_token(
    create_organization, create_user, create_project, create_notification, client
):
    """NotificationUnsubscribeView: valid token disables the notification (on POST)."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(
        name="notif1",
        project=project,
        type="email",
        is_enabled=True,
        configuration={
            "types": ["created"],
            "metrics": {"cvss31": "5"},
            "extras": {
                "email": "target@example.com",
                "unsubscribe_token": "valid-unsub-token",
            },
        },
    )

    response = client.post(
        reverse("notification_unsubscribe", kwargs={"token": "valid-unsub-token"})
    )

    assert response.status_code == 200
    notification.refresh_from_db()
    assert notification.is_enabled is False

    # unsubscribe_token has been removed
    assert "unsubscribe_token" not in notification.configuration.get("extras", {})

    # confirmation_token has been created
    assert "confirmation_token" in notification.configuration.get("extras", {})


@pytest.mark.django_db
def test_notification_unsubscribe_view_invalid_token(client):
    """NotificationUnsubscribeView: invalid token returns 404."""
    response = client.get(
        reverse("notification_unsubscribe", kwargs={"token": "invalid-token"})
    )
    assert response.status_code == 404


def test_notification_unsubscribe_view_accessible_without_authentication(
    create_organization, create_user, create_project, create_notification, client
):
    """NotificationUnsubscribeView: unsubscribe URL (GET and POST) is accessible without authentication."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(
        name="notif1",
        project=project,
        type="email",
        is_enabled=True,
        configuration={
            "types": ["created"],
            "metrics": {"cvss31": "5"},
            "extras": {
                "email": "target@example.com",
                "unsubscribe_token": "public-unsub-token",
            },
        },
    )

    url = reverse(
        "notification_unsubscribe",
        kwargs={"token": "public-unsub-token"},
    )

    get_response = client.get(url)
    assert get_response.status_code == 200

    post_response = client.post(url)
    assert post_response.status_code == 200


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_delete_view_requires_authentication(client):
    """Test that NotificationDeleteView requires authentication"""
    response = client.get(
        reverse(
            "delete_notification",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "notification": "test-notif",
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_delete_view_requires_project_admin(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Org owner can delete notifications; org member without project access cannot."""
    owner = create_user()
    org = create_organization(name="org1", user=owner)
    project = create_project(name="project1", organization=org)
    create_notification(name="notif1", project=project)

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    delete_url = reverse(
        "delete_notification",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "notification": "notif1",
        },
    )
    assert auth_client(owner).get(delete_url).status_code == 200

    response = auth_client(member).get(delete_url)
    assert response.status_code == 302
    assert response.url == reverse("list_projects", kwargs={"org_name": "org1"})


@override_settings(ENABLE_ONBOARDING=False)
def test_notification_delete_view_deletes_notification(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """Test that deleting a notification actually deletes it"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(name="notif1", project=project)

    client = auth_client(user)
    response = client.post(
        reverse(
            "delete_notification",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "notification": "notif1",
            },
        ),
        follow=True,
    )

    assert response.status_code == 200
    assert not Notification.objects.filter(id=notification.id).exists()

    # Check success message
    messages = list(get_messages(response.wsgi_request))
    assert any("removed" in str(m) for m in messages)


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_requires_authentication(client):
    """Test that AssignCveUserView requires authentication"""
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": None}),
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_organization_member_access(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that only organization members can assign CVEs"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can assign
    client = auth_client(user1)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": None}),
    )
    assert response.status_code == 200

    # User2 cannot assign
    client = auth_client(user2)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": None}),
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_assign_user(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test assigning a user to a CVE"""
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org = create_organization(name="org1", user=user1)
    Membership.objects.create(
        user=user2,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )
    project = create_project(name="project1", organization=org)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")
    user2_membership = Membership.objects.get(user=user2, organization=org)
    ProjectMembership.objects.create(
        project=project,
        membership=user2_membership,
        role=ProjectMembership.CONTRIBUTOR,
    )

    client = auth_client(user1)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": str(user2.id)}),
    )

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["success"] is True
    assert data["assignee_username"] == "user2"

    # Verify tracker was created
    tracker = CveTracker.objects.get(project=project, cve=cve)
    assert tracker.assignee == user2


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_clear_assignee(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test clearing an assignee from a CVE"""
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org = create_organization(name="org1", user=user1)
    Membership.objects.create(
        user=user2,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )
    project = create_project(name="project1", organization=org)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")

    # First assign
    CveTracker.update_tracker(project=project, cve=cve, assignee=user2)

    client = auth_client(user1)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": None}),
    )

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["success"] is True
    assert data["assignee_username"] is None

    # Verify tracker was deleted (no status, no assignee)
    assert not CveTracker.objects.filter(project=project, cve=cve).exists()


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_invalid_cve(
    create_organization, create_user, create_project, auth_client
):
    """Test assigning to a non-existent CVE"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-9999-99999", "assignee_id": None}),
    )

    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_invalid_assignee(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test assigning to a user from a different organization"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")

    user2 = create_user()
    create_organization(name="org2", user=user2)

    client = auth_client(user1)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": str(user2.id)}),
    )
    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_invalid_json(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test assigning with invalid JSON payload"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    cve = create_cve("CVE-2023-22490")

    client = auth_client(user)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data="invalid json{",
    )

    assert response.status_code == 400
    data = json.loads(response.content)
    assert data["success"] is False
    assert "Invalid JSON payload" in data["error"]


@pytest.mark.parametrize(
    "endpoint",
    [
        "assign_cve_user",
        "update_cve_status",
        "create_cve_comment",
        "update_cve_comment",
        "delete_cve_comment",
    ],
)
@pytest.mark.parametrize("payload", ["[]", "null"])
@override_settings(ENABLE_ONBOARDING=False)
def test_tracker_endpoints_reject_non_object_json(
    endpoint, payload, create_organization, create_user, create_project, auth_client
):
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    response = auth_client(user).post(
        reverse(endpoint, kwargs={"org_name": "org1", "project_name": "project1"}),
        content_type="application/json",
        data=payload,
    )

    assert response.status_code == 400
    assert response.json() == {
        "success": False,
        "error": "Invalid JSON payload",
    }


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_unjoined_assignee(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test assigning to a user who hasn't joined the organization yet"""
    user1 = create_user()
    org = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")

    # Create membership but don't set date_joined (user hasn't accepted invitation)
    user2 = create_user()
    Membership.objects.create(
        user=user2,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=None,
    )

    client = auth_client(user1)
    response = client.post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": str(user2.id)}),
    )

    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_requires_authentication(client):
    """Test that UpdateCveStatusView requires authentication"""
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "status": "to_evaluate"}),
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_organization_member_access(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that only organization members can update CVE status"""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    project = create_project(name="project1", organization=org1)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")

    user2 = create_user()
    create_organization(name="org2", user=user2)

    # User1 can update
    client = auth_client(user1)
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "status": "to_evaluate"}),
    )
    assert response.status_code == 200

    # User2 cannot update
    client = auth_client(user2)
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "status": "to_evaluate"}),
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_set_status(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test setting a status on a CVE"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")

    client = auth_client(user)
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "status": "to_evaluate"}),
    )

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["success"] is True
    assert data["status"] == "To evaluate"

    # Verify tracker was created
    tracker = CveTracker.objects.get(project=project, cve=cve)
    assert tracker.status == "to_evaluate"


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_clear_status(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test clearing a status from a CVE"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    _subscribe_vendor(project, "git-scm")
    cve = create_cve("CVE-2023-22490")

    # First set status
    CveTracker.update_tracker(project=project, cve=cve, status="to_evaluate")

    client = auth_client(user)
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "status": ""}),
    )

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["success"] is True
    assert data["status"] is None

    # Verify tracker was deleted (no status, no assignee)
    assert not CveTracker.objects.filter(project=project, cve=cve).exists()


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_invalid_status(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test updating with an invalid status"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)
    cve = create_cve("CVE-2023-22490")

    client = auth_client(user)
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "status": "invalid_status"}),
    )

    assert response.status_code == 400
    data = json.loads(response.content)
    assert data["success"] is False
    assert "Invalid status" in data["error"]


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_invalid_cve(
    create_organization, create_user, create_project, auth_client
):
    """Test updating status for a non-existent CVE"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-9999-99999", "status": "to_evaluate"}),
    )

    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_all_valid_statuses(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test that all valid status choices can be set"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    valid_statuses = [
        "to_evaluate",
        "pending_review",
        "analysis_in_progress",
        "remediation_in_progress",
        "evaluated",
        "resolved",
        "not_applicable",
        "risk_accepted",
    ]

    cve_ids = [
        "CVE-2021-34181",
        "CVE-2021-44228",
        "CVE-2022-20698",
        "CVE-2022-22965",
        "CVE-2022-48703",
        "CVE-2023-22490",
        "CVE-2024-31331",
        "CVE-2025-48543",
    ]

    client = auth_client(user)

    for status, cve_id in zip(valid_statuses, cve_ids):
        cve = create_cve(cve_id)
        _subscribe_cve_vendors(project, cve)
        response = client.post(
            reverse(
                "update_cve_status",
                kwargs={"org_name": "org1", "project_name": "project1"},
            ),
            content_type="application/json",
            data=json.dumps({"cve_id": cve_id, "status": status}),
        )

        assert response.status_code == 200
        data = json.loads(response.content)
        assert data["success"] is True

        # Verify tracker was created with correct status
        tracker = CveTracker.objects.get(project=project, cve=cve)
        assert tracker.status == status


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_status_view_invalid_json(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Test updating status with invalid JSON payload"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    cve = create_cve("CVE-2023-22490")

    client = auth_client(user)
    response = client.post(
        reverse(
            "update_cve_status",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data="invalid json{",
    )

    assert response.status_code == 400
    data = json.loads(response.content)
    assert data["success"] is False
    assert "Invalid JSON payload" in data["error"]


@override_settings(ENABLE_ONBOARDING=False)
def test_apply_search_query_empty_query(
    create_organization, create_user, create_project, create_cve
):
    """Test that _apply_search_query returns base_queryset when query is empty"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])
    cve = create_cve("CVE-2023-22490")  # git-scm vendor

    rf = RequestFactory()
    request = rf.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    request.user = user
    request.current_organization = org

    view = ProjectVulnerabilitiesView()
    view.request = request
    view.project = project

    # Create base queryset
    base_queryset = Cve.objects.filter(vendors__has_any_keys=["git-scm"])

    # Test with empty query
    result = view._apply_search_query(base_queryset, "")
    assert result == base_queryset

    # Test with None query
    result = view._apply_search_query(base_queryset, None)
    assert result == base_queryset


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_apply_search_query_valid_query(
    create_organization, create_user, create_project, create_cve
):
    """Test that _apply_search_query applies valid query correctly"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])
    cve1 = create_cve("CVE-2023-22490")  # git-scm vendor
    cve2 = create_cve("CVE-2021-44228")  # apache vendor (not subscribed)

    rf = RequestFactory()
    request = rf.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    request.user = user
    request.current_organization = org

    view = ProjectVulnerabilitiesView()
    view.request = request
    view.project = project

    # Create base queryset
    base_queryset = Cve.objects.filter(vendors__has_any_keys=["git-scm"])

    # Test with valid queries
    result = view._apply_search_query(base_queryset, "cve:CVE-2023-22490")
    assert cve1 in result
    assert cve2 not in result

    result = view._apply_search_query(base_queryset, "cve:CVE-2021-44228")
    assert cve1 not in result
    assert cve2 not in result


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_apply_search_query_invalid_parse_exception(
    create_organization, create_user, create_project, create_cve
):
    """Test that _apply_search_query returns base_queryset on ParseException"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])
    cve = create_cve("CVE-2023-22490")

    rf = RequestFactory()
    request = rf.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    request.user = user
    request.current_organization = org

    view = ProjectVulnerabilitiesView()
    view.request = request
    view.project = project

    base_queryset = Cve.objects.filter(vendors__has_any_keys=["git-scm"])

    # Test with invalid syntax that causes ParseException
    result = view._apply_search_query(base_queryset, "invalid(syntax")
    assert result == base_queryset


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_apply_search_query_bad_query_exception(
    create_organization, create_user, create_project, create_cve
):
    """Test that _apply_search_query returns base_queryset on BadQueryException"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])
    cve = create_cve("CVE-2023-22490")

    rf = RequestFactory()
    request = rf.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    request.user = user
    request.current_organization = org

    view = ProjectVulnerabilitiesView()
    view.request = request
    view.project = project

    base_queryset = Cve.objects.filter(vendors__has_any_keys=["git-scm"])

    # Mock Search to raise BadQueryException
    with patch("projects.views.Search") as mock_search:
        mock_instance = Mock()
        mock_instance.validate_parsing.return_value = True
        type(mock_instance).query = PropertyMock(
            side_effect=BadQueryException("Invalid field")
        )
        mock_search.return_value = mock_instance

        result = view._apply_search_query(base_queryset, "invalidField:value")
        assert result == base_queryset


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_apply_search_query_max_fields_exceeded_exception(
    create_organization, create_user, create_project, create_cve
):
    """Test that _apply_search_query returns base_queryset on MaxFieldsExceededException"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])
    cve = create_cve("CVE-2023-22490")

    rf = RequestFactory()
    request = rf.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    request.user = user
    request.current_organization = org

    view = ProjectVulnerabilitiesView()
    view.request = request
    view.project = project

    base_queryset = Cve.objects.filter(vendors__has_any_keys=["git-scm"])

    # Mock Search to raise MaxFieldsExceededException
    with patch("projects.views.Search") as mock_search:
        mock_instance = Mock()
        mock_instance.validate_parsing.return_value = True
        type(mock_instance).query = PropertyMock(
            side_effect=MaxFieldsExceededException("Too many fields")
        )
        mock_search.return_value = mock_instance

        result = view._apply_search_query(base_queryset, "cvss31>=7 AND cvss31>=8")
        assert result == base_queryset


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_apply_search_query_validation_fails(
    create_organization, create_user, create_project, create_cve
):
    """Test that _apply_search_query returns base_queryset when validation fails"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])
    cve = create_cve("CVE-2023-22490")

    rf = RequestFactory()
    request = rf.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )
    request.user = user
    request.current_organization = org

    view = ProjectVulnerabilitiesView()
    view.request = request
    view.project = project

    base_queryset = Cve.objects.filter(vendors__has_any_keys=["git-scm"])

    # Mock Search to return False for validate_parsing
    with patch("projects.views.Search") as mock_search:
        mock_instance = Mock()
        mock_instance.validate_parsing.return_value = False
        mock_search.return_value = mock_instance

        result = view._apply_search_query(base_queryset, "some query")
        assert result == base_queryset


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_get_context_data_basic_context(
    create_organization, create_user, create_project, auth_client
):
    """Test that get_context_data returns all required context variables"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )

    assert response.status_code == 200
    context = response.context

    # Check basic context variables
    assert "project" in context
    assert context["project"] == project
    assert "filter_form" in context
    assert "organization_members" in context
    assert "status_choices" in context
    assert "views_data" in context
    assert context["status_choices"] == CveTracker.STATUS_CHOICES
    members = list(context["organization_members"])
    assert members == []


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_get_context_data_views_data_public_and_private(
    create_organization, create_user, create_project, create_view, auth_client
):
    """Test that views_data includes both public and user's private views"""
    user1 = create_user(username="user1")
    user2 = create_user(username="user2")
    org = create_organization(name="org1", user=user1)
    Membership.objects.create(
        user=user2,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    project = create_project(name="project1", organization=org)

    # Create public view
    public_view = create_view(
        name="Public View",
        query="cvss31>=7",
        organization=org,
        privacy="public",
    )

    # Create private view for user1
    private_view_user1 = create_view(
        name="Private View User1",
        query="cvss31>=8",
        organization=org,
        privacy="private",
        user=user1,
    )

    # Create private view for user2 (should not appear for user1)
    private_view_user2 = create_view(
        name="Private View User2",
        query="cvss31>=9",
        organization=org,
        privacy="private",
        user=user2,
    )

    client = auth_client(user1)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )

    assert response.status_code == 200
    views_data = response.context["views_data"]
    view_ids = [v["id"] for v in views_data]
    view_names = [v["name"] for v in views_data]

    # Should include public view
    assert str(public_view.id) in view_ids
    assert "Public View" in view_names

    # Should include user1's private view
    assert str(private_view_user1.id) in view_ids
    assert "Private View User1" in view_names

    # Should NOT include user2's private view
    assert str(private_view_user2.id) not in view_ids
    assert "Private View User2" not in view_names


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_get_context_data_filter_form_with_valid_query(
    create_organization, create_user, create_project, auth_client
):
    """Test that filter_form is created correctly with valid query"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"query": "cve:CVE-2023-22490"},
    )

    assert response.status_code == 200
    filter_form = response.context["filter_form"]
    assert filter_form is not None
    # Valid query should not have errors
    assert not filter_form.errors


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_get_context_data_filter_form_with_invalid_query(
    create_organization, create_user, create_project, auth_client
):
    """Test that filter_form has errors with invalid query"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"query": "invalid(syntax"},
    )

    assert response.status_code == 200
    filter_form = response.context["filter_form"]
    assert filter_form is not None
    # Invalid query should have errors
    assert "query" in filter_form.errors
    assert filter_form.errors["query"] == ["Invalid query syntax."]


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_get_context_data_filter_form_with_bad_query_exception(
    create_organization, create_user, create_project, auth_client
):
    """Test that filter_form handles BadQueryException"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])

    client = auth_client(user)
    # Use a query that might trigger BadQueryException
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"query": "invalidField:value"},
    )

    assert response.status_code == 200
    filter_form = response.context["filter_form"]
    assert hasattr(filter_form, "errors")
    assert filter_form.errors["query"][0].startswith(
        "The field 'invalidField' is not valid"
    )


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_get_context_data_filter_form_with_empty_query(
    create_organization, create_user, create_project, auth_client
):
    """Test that filter_form works correctly with empty query"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, vendors=["git-scm"])

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        data={"query": ""},
    )

    assert response.status_code == 200
    filter_form = response.context["filter_form"]
    assert filter_form is not None
    assert not filter_form.errors


@override_settings(ENABLE_ONBOARDING=False)
def test_project_vulnerabilities_get_context_data_views_data_ordered_by_name(
    create_organization, create_user, create_project, create_view, auth_client
):
    """Test that views_data is ordered by name"""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    # Create views in non-alphabetical order
    view_c = create_view(
        name="C View", query="cvss31>=7", organization=org, privacy="public"
    )
    view_a = create_view(
        name="A View", query="cvss31>=8", organization=org, privacy="public"
    )
    view_b = create_view(
        name="B View", query="cvss31>=9", organization=org, privacy="public"
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "project_vulnerabilities",
            kwargs={"org_name": "org1", "project_name": "project1"},
        )
    )

    assert response.status_code == 200
    views_data = response.context["views_data"]
    view_names = [v["name"] for v in views_data]
    assert view_names == ["A View", "B View", "C View"]


@override_settings(ENABLE_ONBOARDING=False)
def test_create_cve_comment_requires_authentication(db, create_user, client):
    """CreateCveCommentView should require authentication (redirect to login)."""
    user = create_user()
    cve = Cve.objects.create(
        cve_id="CVE-2024-00001",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )

    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": "org", "project_name": "project"},
        ),
        data=json.dumps({"cve_id": cve.cve_id, "body": "hello"}),
        content_type="application/json",
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_create_cve_comment_org_membership_enforced(
    db, create_user, create_organization, create_project, auth_client
):
    """Only organization members can create a comment for a project."""
    user1 = create_user()
    create_organization(name="org1", user=user1)
    org2 = create_organization(name="org2", user=None)
    project = create_project(name="project", organization=org2)
    user2 = create_user()
    client = auth_client(user2)

    cve = Cve.objects.create(
        cve_id="CVE-2024-00002",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )

    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org2.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": cve.cve_id, "body": "hello"}),
        content_type="application/json",
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_create_cve_comment_invalid_json(
    db, create_user, create_organization, create_project, auth_client
):
    """Invalid JSON payload should return 400 with an explicit error."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    client = auth_client(user)

    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data="{not-json",
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False
    assert response.json()["error"] == "Invalid JSON payload"


@override_settings(ENABLE_ONBOARDING=False)
def test_create_cve_comment_requires_body_and_cve_id(
    db, create_user, create_organization, create_project, auth_client
):
    """Missing/blank required fields should be rejected (cve_id + body)."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    client = auth_client(user)

    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": "CVE-2024-00003", "body": ""}),
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False
    assert response.json()["error"] == "Comment body is required"

    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"body": "hello"}),
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False
    assert response.json()["error"] == "Comment body is required"


@override_settings(ENABLE_ONBOARDING=False)
def test_create_cve_comment_success_root_and_reply_one_level(
    db, create_user, create_organization, create_project, auth_client
):
    """Comments can be replied to, but only one nesting level is allowed."""
    user = create_user(username="user1")
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    _subscribe_vendor(project, "git-scm")
    client = auth_client(user)

    cve = Cve.objects.create(
        cve_id="CVE-2024-00004",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )

    # Root comment
    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": cve.cve_id, "body": "root"}),
        content_type="application/json",
    )
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    root_id = data["comment"]["id"]
    assert data["comment"]["author"] == "user1"
    assert data["comment"]["body"] == "root"
    assert data["comment"]["edited"] is False
    assert data["comment"]["parent_id"] is None

    root = CveComment.objects.get(id=root_id)
    assert root.parent_id is None

    # Reply to root
    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": cve.cve_id, "body": "reply", "parent_id": root_id}),
        content_type="application/json",
    )
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    reply_id = data["comment"]["id"]
    assert data["comment"]["parent_id"] == root_id

    reply = CveComment.objects.get(id=reply_id)
    assert str(reply.parent_id) == root_id

    # Reply to reply should be rejected (single level)
    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps(
            {"cve_id": cve.cve_id, "body": "nested", "parent_id": reply_id}
        ),
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False
    assert response.json()["error"] == "You can only reply to top-level comments."


@override_settings(ENABLE_ONBOARDING=False)
def test_create_cve_comment_parent_must_match_project_and_cve(
    db, create_user, create_organization, create_project, auth_client
):
    """parent_id must refer to a comment from the same project and same CVE."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project1 = create_project(name="project1", organization=org)
    project2 = create_project(name="project2", organization=org)
    _subscribe_vendor(project1, "git-scm")
    _subscribe_vendor(project2, "git-scm")
    client = auth_client(user)

    cve1 = Cve.objects.create(
        cve_id="CVE-2024-00005",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )
    cve2 = Cve.objects.create(
        cve_id="CVE-2024-00006",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )

    parent_other_project = CveComment.objects.create(
        cve=cve1, project=project2, author=user, body="parent"
    )
    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project1.name},
        ),
        data=json.dumps(
            {
                "cve_id": cve1.cve_id,
                "body": "reply",
                "parent_id": str(parent_other_project.id),
            }
        ),
        content_type="application/json",
    )
    assert response.status_code == 404

    parent_other_cve = CveComment.objects.create(
        cve=cve2, project=project1, author=user, body="parent"
    )
    response = client.post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project1.name},
        ),
        data=json.dumps(
            {
                "cve_id": cve1.cve_id,
                "body": "reply",
                "parent_id": str(parent_other_cve.id),
            }
        ),
        content_type="application/json",
    )
    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_comment_invalid_json(
    db, create_user, create_organization, create_project, auth_client
):
    """Invalid JSON payload should return 400."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    client = auth_client(user)

    response = client.post(
        reverse(
            "update_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data="{not-json",
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_comment_requires_fields(
    db, create_user, create_organization, create_project, auth_client
):
    """Missing/blank required fields should be rejected (cve_id/comment_id/body)."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    client = auth_client(user)

    response = client.post(
        reverse(
            "update_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": "CVE-2024-00007", "comment_id": "x", "body": ""}),
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False
    assert response.json()["error"] == "Comment body is required"


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_comment_org_membership_enforced(
    db, create_user, create_organization, create_project, auth_client
):
    """Only organization members can update a comment (membership enforced)."""
    org = create_organization(name="org", user=None)
    project = create_project(name="project", organization=org)
    user = create_user()
    client = auth_client(user)

    response = client.post(
        reverse(
            "update_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": "CVE-2024-00008", "comment_id": "x", "body": "x"}),
        content_type="application/json",
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_comment_only_author_can_update(
    db, create_user, create_organization, create_project, auth_client
):
    """A member of the org still cannot edit someone else's comment."""
    author = create_user()
    org = create_organization(name="org", user=author)
    project = create_project(name="project", organization=org)
    _subscribe_vendor(project, "git-scm")
    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )
    member_membership = Membership.objects.get(user=member, organization=org)
    ProjectMembership.objects.create(
        project=project,
        membership=member_membership,
        role=ProjectMembership.CONTRIBUTOR,
    )
    client = auth_client(member)

    cve = Cve.objects.create(
        cve_id="CVE-2024-00009",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )
    comment = CveComment.objects.create(
        cve=cve, project=project, author=author, body="original"
    )

    response = client.post(
        reverse(
            "update_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps(
            {"cve_id": cve.cve_id, "comment_id": str(comment.id), "body": "edited"}
        ),
        content_type="application/json",
    )
    assert response.status_code == 403
    assert response.json()["success"] is False
    assert response.json()["error"] == "Forbidden"


@override_settings(ENABLE_ONBOARDING=False)
def test_update_cve_comment_success_sets_edited(
    db, create_user, create_organization, create_project, auth_client
):
    """Successful edit updates body and sets edited=True in DB + response."""
    author = create_user()
    org = create_organization(name="org", user=author)
    project = create_project(name="project", organization=org)
    _subscribe_vendor(project, "git-scm")
    client = auth_client(author)

    cve = Cve.objects.create(
        cve_id="CVE-2024-00010",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )
    comment = CveComment.objects.create(
        cve=cve, project=project, author=author, body="original"
    )
    assert comment.edited is False

    response = client.post(
        reverse(
            "update_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps(
            {"cve_id": cve.cve_id, "comment_id": str(comment.id), "body": "edited"}
        ),
        content_type="application/json",
    )
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["comment"]["id"] == str(comment.id)
    assert data["comment"]["body"] == "edited"
    assert data["comment"]["edited"] is True

    comment.refresh_from_db()
    assert comment.body == "edited"
    assert comment.edited is True


@override_settings(ENABLE_ONBOARDING=False)
def test_delete_cve_comment_invalid_json(
    db, create_user, create_organization, create_project, auth_client
):
    """Invalid JSON payload should return 400."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    client = auth_client(user)

    response = client.post(
        reverse(
            "delete_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data="{not-json",
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False


@override_settings(ENABLE_ONBOARDING=False)
def test_delete_cve_comment_requires_fields(
    db, create_user, create_organization, create_project, auth_client
):
    """Missing required fields should be rejected (cve_id + comment_id)."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    client = auth_client(user)

    response = client.post(
        reverse(
            "delete_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": "CVE-2024-00011"}),
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json()["success"] is False
    assert response.json()["error"] == "Missing comment id"


@override_settings(ENABLE_ONBOARDING=False)
def test_delete_cve_comment_org_membership_enforced(
    db, create_user, create_organization, create_project, auth_client
):
    """Only organization members can delete a comment (membership enforced)."""
    org = create_organization(name="org", user=None)
    project = create_project(name="project", organization=org)
    user = create_user()
    client = auth_client(user)

    response = client.post(
        reverse(
            "delete_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": "CVE-2024-00012", "comment_id": "x"}),
        content_type="application/json",
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_delete_cve_comment_only_author_can_delete(
    db, create_user, create_organization, create_project, auth_client
):
    """A member of the org still cannot delete someone else's comment."""
    author = create_user()
    org = create_organization(name="org", user=author)
    project = create_project(name="project", organization=org)
    _subscribe_vendor(project, "git-scm")
    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )
    member_membership = Membership.objects.get(user=member, organization=org)
    ProjectMembership.objects.create(
        project=project,
        membership=member_membership,
        role=ProjectMembership.CONTRIBUTOR,
    )
    client = auth_client(member)

    cve = Cve.objects.create(
        cve_id="CVE-2024-00013",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )
    comment = CveComment.objects.create(
        cve=cve, project=project, author=author, body="original"
    )

    response = client.post(
        reverse(
            "delete_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": cve.cve_id, "comment_id": str(comment.id)}),
        content_type="application/json",
    )
    assert response.status_code == 403
    assert response.json()["success"] is False
    assert response.json()["error"] == "Forbidden"
    assert CveComment.objects.filter(id=comment.id).exists() is True


@override_settings(ENABLE_ONBOARDING=False)
def test_delete_cve_comment_success_deletes_from_db(
    db, create_user, create_organization, create_project, auth_client
):
    """Successful deletion removes the comment from DB and returns deleted_id."""
    author = create_user()
    org = create_organization(name="org", user=author)
    project = create_project(name="project", organization=org)
    _subscribe_vendor(project, "git-scm")
    client = auth_client(author)

    cve = Cve.objects.create(
        cve_id="CVE-2024-00014",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )
    comment = CveComment.objects.create(
        cve=cve, project=project, author=author, body="original"
    )
    assert CveComment.objects.count() == 1

    response = client.post(
        reverse(
            "delete_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": cve.cve_id, "comment_id": str(comment.id)}),
        content_type="application/json",
    )
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert str(data["deleted_id"]) == str(comment.id)
    assert CveComment.objects.count() == 0


# ---------------------------------------------------------------------------
# AutomationsView (list)
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_view_requires_authentication(client):
    """Redirect anonymous users to login."""
    response = client.get(
        reverse(
            "automations",
            kwargs={"org_name": "test-org", "project_name": "test-project"},
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_view_organization_member_access(
    create_organization, create_user, create_project, auth_client
):
    """Only organization members can access the automations list."""
    user1 = create_user()
    org1 = create_organization(name="org1", user=user1)
    create_project(name="project1", organization=org1)

    user2 = create_user()
    create_organization(name="org2", user=user2)

    client = auth_client(user1)
    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200

    client = auth_client(user2)
    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 302
    assert response.url == reverse("list_organizations")


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_view_displays_automations(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Automations list shows all project automations."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    a1 = create_automation(name="alert1", project=project)
    a2 = create_automation(
        name="report1", project=project, trigger_type=Automation.TRIGGER_REPORT
    )

    client = auth_client(user)
    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200
    names = [a.name for a in response.context["automations"]]
    assert "alert1" in names
    assert "report1" in names


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_view_filter_by_type(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Automations list can be filtered by trigger type."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(
        name="alert1", project=project, trigger_type=Automation.TRIGGER_ALERT
    )
    create_automation(
        name="report1", project=project, trigger_type=Automation.TRIGGER_REPORT
    )

    client = auth_client(user)

    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
        + "?type=alert"
    )
    names = [a.name for a in response.context["automations"]]
    assert "alert1" in names
    assert "report1" not in names

    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
        + "?type=report"
    )
    names = [a.name for a in response.context["automations"]]
    assert "report1" in names
    assert "alert1" not in names


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_view_filter_by_status(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Automations list can be filtered by enabled/disabled status."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="enabled-one", project=project, is_enabled=True)
    create_automation(name="disabled-one", project=project, is_enabled=False)

    client = auth_client(user)

    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
        + "?status=enabled"
    )
    names = [a.name for a in response.context["automations"]]
    assert "enabled-one" in names
    assert "disabled-one" not in names

    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
        + "?status=disabled"
    )
    names = [a.name for a in response.context["automations"]]
    assert "disabled-one" in names
    assert "enabled-one" not in names


# ---------------------------------------------------------------------------
# AutomationCreateView
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_create_view_requires_authentication(client):
    """Redirect anonymous users to login."""
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "trigger_type": "alert",
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_create_view_requires_project_admin(
    create_organization, create_user, create_project, auth_client
):
    """Org owner can create automations; org member without project access cannot."""
    owner = create_user()
    org = create_organization(name="org1", user=owner)
    create_project(name="project1", organization=org)

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    create_url = reverse(
        "create_automation",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "trigger_type": "alert",
        },
    )
    assert auth_client(owner).get(create_url).status_code == 200

    response = auth_client(member).get(create_url)
    assert response.status_code == 302
    assert response.url == reverse("list_projects", kwargs={"org_name": "org1"})


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_create_view_creates_alert(
    create_organization, create_user, create_project, create_notification, auth_client
):
    """POST creates a new alert automation and redirects to its overview."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(name="alerts", project=project)

    client = auth_client(user)
    config = {
        "triggers": ["cve_enters_project"],
        "conditions": {"operator": "OR", "children": []},
        "actions": [
            {
                "type": "send_notification",
                "value": str(notification.id),
            }
        ],
    }
    response = client.post(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        ),
        data={
            "name": "new-alert",
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(config),
        },
    )
    assert response.status_code == 302
    assert response.url == reverse(
        "automation_overview",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "automation": "new-alert",
        },
    )
    assert Automation.objects.filter(name="new-alert", project=project).exists()
    automation = Automation.objects.get(name="new-alert", project=project)
    assert automation.trigger_type == Automation.TRIGGER_ALERT


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_create_view_rejects_alert_without_trigger(
    create_organization, create_user, create_project, auth_client
):
    """POST rejects alert automations with no triggers."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    config = {
        "conditions": {"operator": "OR", "children": []},
        "actions": [
            {
                "type": "send_notification",
                "value": "00000000-0000-0000-0000-000000000001",
            }
        ],
    }
    client = auth_client(user)
    response = client.post(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        ),
        data={
            "name": "no-trigger",
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(config),
        },
    )
    assert response.status_code == 200
    assert not Automation.objects.filter(name="no-trigger", project=project).exists()
    assert "configuration_json" in response.context["form"].errors


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_create_view_rejects_alert_without_action(
    create_organization, create_user, create_project, auth_client
):
    """POST rejects alert automations with no actions."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    config = {
        "triggers": ["cve_enters_project"],
        "conditions": {"operator": "OR", "children": []},
        "actions": [],
    }
    client = auth_client(user)
    response = client.post(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        ),
        data={
            "name": "no-action",
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(config),
        },
    )
    assert response.status_code == 200
    assert not Automation.objects.filter(name="no-action", project=project).exists()
    assert "configuration_json" in response.context["form"].errors


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_create_view_context_trigger_type(
    create_organization, create_user, create_project, auth_client
):
    """GET populates context with the correct trigger_type from URL."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "report",
            },
        )
    )
    assert response.status_code == 200
    assert response.context["trigger_type"] == "report"


MINIMAL_ALERT_CONFIGURATION = {
    "triggers": ["cve_enters_project"],
    "conditions": {"operator": "OR", "children": []},
    "actions": [
        {"type": "send_notification", "value": "00000000-0000-0000-0000-000000000001"}
    ],
}


# ---------------------------------------------------------------------------
# AutomationOverviewView
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_overview_view_requires_authentication(client):
    """Redirect anonymous users to login."""
    response = client.get(
        reverse(
            "automation_overview",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "automation": "my-auto",
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_overview_view_displays_automation(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Overview page displays the automation and activity events."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_overview",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    assert response.context["automation"].name == "my-alert"
    assert "activity_events" in response.context
    assert "automation_flow_graph" in response.context


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_overview_view_read_only(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Overview is read-only: no edit form, displays flow diagram and summary."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(
        name="my-alert",
        project=project,
        configuration={
            "triggers": ["cve_enters_project"],
            "conditions": {"operator": "OR", "children": []},
            "actions": [],
        },
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_overview",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    content = response.content.decode()
    assert response.status_code == 200
    assert 'id="id_name"' not in content
    assert "automation-flow-graph" in content
    assert "automation-flow-graph-data" in content
    assert "dagre.min.js" in content
    assert "Summary" in content
    assert "Delete this automation" not in content
    assert "Edit configuration" in content


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_overview_view_post_not_allowed(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Overview does not accept POST updates."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)

    client = auth_client(user)
    response = client.post(
        reverse(
            "automation_overview",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        ),
        data={"name": "hacked"},
    )
    assert response.status_code == 405
    assert Automation.objects.filter(name="my-alert", project=project).exists()


# ---------------------------------------------------------------------------
# AutomationConfigurationView
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_configuration_view_requires_authentication(client):
    """Redirect anonymous users to login."""
    response = client.get(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "automation": "my-auto",
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_configuration_view_displays_form(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Configuration page renders with automation context."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    assert response.context["automation"].name == "my-alert"
    assert "automation_data_json" in response.context
    assert "notifications" in response.context
    assert "status_choices" in response.context
    content = response.content.decode()
    assert 'id="id_name"' in content
    assert "Automation details" in content
    assert 'id="id_is_enabled"' in content
    assert "Delete this automation" in content


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_configuration_view_update_name(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_notification,
    auth_client,
):
    """POST on configuration renames the automation."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(name="alerts", project=project)
    create_automation(name="old-name", project=project)

    client = auth_client(user)
    response = client.post(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "old-name",
            },
        ),
        data={
            "name": "new-name",
            "is_enabled": True,
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(
                {
                    **MINIMAL_ALERT_CONFIGURATION,
                    "actions": [
                        {"type": "send_notification", "value": str(notification.id)}
                    ],
                }
            ),
        },
        follow=True,
    )
    assert response.status_code == 200
    assert Automation.objects.filter(name="new-name", project=project).exists()
    assert not Automation.objects.filter(name="old-name", project=project).exists()


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_configuration_view_toggle_enabled(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_notification,
    auth_client,
):
    """POST on configuration can disable the automation."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(name="alerts", project=project)
    automation = create_automation(name="my-alert", project=project, is_enabled=True)

    client = auth_client(user)
    client.post(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        ),
        data={
            "name": "my-alert",
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(
                {
                    **MINIMAL_ALERT_CONFIGURATION,
                    "actions": [
                        {"type": "send_notification", "value": str(notification.id)}
                    ],
                }
            ),
        },
        follow=True,
    )
    automation.refresh_from_db()
    assert automation.is_enabled is False


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_configuration_view_invalid_rename_keeps_menu_links(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_notification,
    auth_client,
):
    """Invalid rename keeps persisted automation name in navigation links."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(name="alerts", project=project)
    create_automation(name="Foobar - baz", project=project)

    client = auth_client(user)
    response = client.post(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "Foobar - baz",
            },
        ),
        data={
            "name": "Foobar:baz",
            "is_enabled": True,
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(
                {
                    **MINIMAL_ALERT_CONFIGURATION,
                    "actions": [
                        {"type": "send_notification", "value": str(notification.id)}
                    ],
                }
            ),
        },
    )
    assert response.status_code == 200
    assert response.context["automation_url_name"] == "Foobar - baz"
    config_url = reverse(
        "automation_configuration",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "automation": "Foobar - baz",
        },
    )
    invalid_config_url = reverse(
        "automation_configuration",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "automation": "Foobar:baz",
        },
    )
    content = response.content.decode()
    assert config_url in content
    assert invalid_config_url not in content
    assert Automation.objects.filter(name="Foobar - baz", project=project).exists()


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_configuration_view_update_config(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_notification,
    auth_client,
):
    """POST on configuration saves the new configuration_json."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notification = create_notification(name="alerts", project=project)
    automation = create_automation(name="my-alert", project=project)

    new_config = {
        "triggers": ["kev_added"],
        "conditions": {
            "operator": "OR",
            "children": [
                {
                    "operator": "AND",
                    "children": [{"type": "kev_present", "value": True}],
                }
            ],
        },
        "actions": [
            {
                "type": "send_notification",
                "value": str(notification.id),
            }
        ],
    }
    client = auth_client(user)
    response = client.post(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        ),
        data={
            "name": "my-alert",
            "is_enabled": True,
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(new_config),
        },
        follow=True,
    )
    assert response.status_code == 200
    automation.refresh_from_db()
    assert automation.configuration["actions"] == new_config["actions"]


# ---------------------------------------------------------------------------
# AutomationExecutionsView
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_executions_view_requires_authentication(client):
    """Redirect anonymous users to login."""
    response = client.get(
        reverse(
            "automation_executions",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "automation": "my-auto",
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_executions_view_lists_executions(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Executions page lists executions for the automation."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    create_automation_execution(automation=automation, matched_cves_count=3)
    create_automation_execution(automation=automation, matched_cves_count=5)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_executions",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    assert len(response.context["executions"]) == 2
    assert "page_obj" in response.context


# ---------------------------------------------------------------------------
# AutomationExecutionDetailView
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_execution_detail_view_requires_authentication(client):
    """Redirect anonymous users to login."""
    import uuid

    response = client.get(
        reverse(
            "automation_execution_detail",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "automation": "my-auto",
                "execution_id": uuid.uuid4(),
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_execution_detail_view_displays_execution(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    create_automation_run_result,
    auth_client,
):
    """Detail page renders the execution with its results."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(automation=automation, matched_cves_count=3)
    create_automation_run_result(
        automation_execution=execution, label="Slack #security"
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_detail",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": execution.id,
            },
        )
    )
    assert response.status_code == 200
    assert response.context["execution"] == execution
    assert len(response.context["results"]) == 1


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_execution_detail_view_404_wrong_automation(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Return 404 when execution_id does not belong to the named automation."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    auto1 = create_automation(name="auto1", project=project)
    auto2 = create_automation(name="auto2", project=project)
    execution = create_automation_execution(automation=auto1)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_detail",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "auto2",
                "execution_id": execution.id,
            },
        )
    )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# AutomationExecutionDrawerView
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_execution_drawer_view_returns_html_fragment(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Drawer view returns an HTML fragment with execution data."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(automation=automation, matched_cves_count=2)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_drawer",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": execution.id,
            },
        )
    )
    assert response.status_code == 200


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_execution_drawer_view_404_not_found(
    create_organization,
    create_user,
    create_project,
    create_automation,
    auth_client,
):
    """Drawer view returns 404 for a non-existent execution."""
    import uuid

    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_drawer",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": uuid.uuid4(),
            },
        )
    )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# AutomationDeleteView
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_delete_view_requires_authentication(client):
    """Redirect anonymous users to login."""
    response = client.get(
        reverse(
            "delete_automation",
            kwargs={
                "org_name": "test-org",
                "project_name": "test-project",
                "automation": "my-auto",
            },
        )
    )
    assert response.status_code == 302


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_delete_view_requires_project_admin(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Org owner can delete automations; org member without project access cannot."""
    owner = create_user()
    org = create_organization(name="org1", user=owner)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)

    member = create_user()
    Membership.objects.create(
        user=member,
        organization=org,
        role=Membership.MEMBER,
        date_invited=now(),
        date_joined=now(),
    )

    delete_url = reverse(
        "delete_automation",
        kwargs={
            "org_name": "org1",
            "project_name": "project1",
            "automation": "my-alert",
        },
    )
    assert auth_client(owner).get(delete_url).status_code == 200

    response = auth_client(member).get(delete_url)
    assert response.status_code == 302
    assert response.url == reverse("list_projects", kwargs={"org_name": "org1"})


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_delete_view_deletes_automation(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """POST deletes the automation and shows a success message."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)

    client = auth_client(user)
    response = client.post(
        reverse(
            "delete_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        ),
        follow=True,
    )
    assert response.status_code == 200
    assert not Automation.objects.filter(id=automation.id).exists()

    messages = list(get_messages(response.wsgi_request))
    assert any("removed" in str(m) for m in messages)


# ---------------------------------------------------------------------------
# _populate_automation_form_context (tested through views)
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_populate_context_on_post_with_valid_config_json(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_notification,
    auth_client,
):
    """POST with valid configuration_json sets automation_data_json from the posted value."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)
    create_notification(name="notif1", project=project)

    posted_config = {
        "conditions": {
            "operator": "AND",
            "children": [{"type": "kev_present", "value": True}],
        },
        "actions": [{"type": "send_notification", "value": "xxx"}],
    }
    client = auth_client(user)
    response = client.post(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        ),
        data={
            "name": "my-alert",
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(posted_config),
        },
    )
    assert response.status_code == 302 or response.status_code == 200
    if response.status_code == 200:
        ctx_json = json.loads(response.context["automation_data_json"])
        assert ctx_json["conditions"]["operator"] == "AND"


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_populate_context_on_post_with_invalid_json_uses_default(
    create_organization,
    create_user,
    create_project,
    create_automation,
    auth_client,
):
    """POST with invalid JSON in configuration_json falls back to the automation's saved config."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    saved_config = {
        "conditions": {
            "operator": "OR",
            "children": [{"type": "kev_present", "value": True}],
        },
        "actions": [],
    }
    create_automation(name="my-alert", project=project, configuration=saved_config)

    client = auth_client(user)
    response = client.post(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        ),
        data={
            "name": "my-alert",
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": "not valid json {{",
        },
    )
    assert response.status_code == 200
    ctx_json = json.loads(response.context["automation_data_json"])
    assert ctx_json == saved_config


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_populate_context_includes_notifications_and_members(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_notification,
    auth_client,
):
    """Context includes notifications, organization_members, and status_choices."""
    user = create_user(username="alice")
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)
    notif = create_notification(name="slack-notif", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    assert notif in response.context["notifications"]
    member_usernames = [u.username for u in response.context["organization_members"]]
    assert "alice" in member_usernames
    assert len(response.context["status_choices"]) > 0


# ---------------------------------------------------------------------------
# AutomationCreateView._get_template_config (tested through GET with ?template=)
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_template_recently_published(
    create_organization,
    create_user,
    create_project,
    create_notification,
    auth_client,
):
    """Template 'recently_published' pre-fills triggers and first notification."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notif = create_notification(name="email-notif", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        )
        + "?template=recently_published"
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    assert data["triggers"] == ["cve_enters_project"]
    assert data["actions"][0]["type"] == "send_notification"
    assert data["actions"][0]["value"] == str(notif.id)


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_template_kev_alert(
    create_organization,
    create_user,
    create_project,
    create_notification,
    auth_client,
):
    """Template 'kev_alert' pre-fills KEV condition and triggers."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(name="notif", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        )
        + "?template=kev_alert"
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    assert "kev_added" in data["triggers"]
    conditions = data["conditions"]["children"][0]["children"]
    assert conditions[0]["type"] == "kev_present"


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_template_critical_cve(
    create_organization,
    create_user,
    create_project,
    create_notification,
    auth_client,
):
    """Template 'critical_cve' pre-fills CVSS conditions for v3.1 and v4.0."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_notification(name="notif", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        )
        + "?template=critical_cve"
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    children = data["conditions"]["children"]
    assert len(children) == 2
    assert children[0]["children"][0]["type"] == "cvss_gte"
    assert children[0]["children"][0]["value"]["version"] == "v3.1"
    assert children[1]["children"][0]["value"]["version"] == "v4.0"


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_template_auto_triage(
    create_organization, create_user, create_project, auth_client
):
    """Template 'auto_triage' pre-fills assign_user and change_status actions."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        )
        + "?template=auto_triage"
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    action_types = [a["type"] for a in data["actions"]]
    assert "assign_user" in action_types
    assert "change_status" in action_types
    assert data["actions"][-1]["value"] == "to_evaluate"


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_template_weekly_summary(
    create_organization, create_user, create_project, auth_client
):
    """Template 'weekly_summary' pre-fills generate_report action."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "report",
            },
        )
        + "?template=weekly_summary"
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    assert data["actions"][0]["type"] == "generate_report"


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_template_weekly_kev(
    create_organization,
    create_user,
    create_project,
    create_notification,
    auth_client,
):
    """Template 'weekly_kev' pre-fills KEV condition and send_notification action."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    notif = create_notification(name="notif", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "report",
            },
        )
        + "?template=weekly_kev"
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    assert data["conditions"]["children"][0]["children"][0]["type"] == "kev_present"
    assert data["actions"][0]["type"] == "send_notification"


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_template_unknown_uses_default(
    create_organization, create_user, create_project, auth_client
):
    """Unknown template name leaves default empty config."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        )
        + "?template=nonexistent"
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    assert data == {"conditions": {"operator": "OR", "children": []}, "actions": []}


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_no_template_uses_default(
    create_organization, create_user, create_project, auth_client
):
    """GET without template param uses default empty config."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        )
    )
    assert response.status_code == 200
    data = json.loads(response.context["automation_data_json"])
    assert data == {"conditions": {"operator": "OR", "children": []}, "actions": []}


# ---------------------------------------------------------------------------
# AutomationCreateView.get_initial
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_invalid_trigger_type_defaults_to_alert(
    create_organization, create_user, create_project, auth_client
):
    """Invalid trigger_type in URL defaults to 'alert'."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "invalid",
            },
        )
    )
    assert response.status_code == 200
    assert response.context["trigger_type"] == "alert"


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_report_initial_sets_schedule_defaults(
    create_organization, create_user, create_project, auth_client
):
    """Report trigger sets initial frequency=daily, timezone=UTC, time=09:00, weekday=monday."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "report",
            },
        )
    )
    assert response.status_code == 200
    form = response.context["form"]
    assert form.initial["frequency"] == Automation.FREQUENCY_DAILY
    assert form.initial["schedule_timezone"] == "UTC"
    assert form.initial["schedule_time"] == "09:00"
    assert form.initial["schedule_weekday"] == Automation.WEEKDAY_MONDAY


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_create_view_report_weekly_template_sets_weekly_frequency(
    create_organization, create_user, create_project, auth_client
):
    """Report with weekly_summary template sets frequency=weekly and weekday=monday."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "report",
            },
        )
        + "?template=weekly_summary"
    )
    assert response.status_code == 200
    form = response.context["form"]
    assert form.initial["frequency"] == Automation.FREQUENCY_WEEKLY
    assert form.initial["schedule_weekday"] == Automation.WEEKDAY_MONDAY


# ---------------------------------------------------------------------------
# AutomationConfigurationView - additional context flags
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_configuration_view_report_automation_context_flags(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Configuration context includes is_report_automation=True for report triggers."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(
        name="my-report",
        project=project,
        trigger_type=Automation.TRIGGER_REPORT,
        frequency=Automation.FREQUENCY_DAILY,
        schedule_timezone="UTC",
        schedule_time="09:00",
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-report",
            },
        )
    )
    assert response.status_code == 200
    assert response.context["is_report_automation"] is True
    assert response.context["is_alert_automation"] is False
    assert response.context["trigger_type"] == "report"


@override_settings(ENABLE_ONBOARDING=False)
def test_configuration_view_alert_automation_context_flags(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """Configuration context includes is_alert_automation=True for alert triggers."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(name="my-alert", project=project)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    assert response.context["is_alert_automation"] is True
    assert response.context["is_report_automation"] is False


# ---------------------------------------------------------------------------
# _build_activity_events (tested through Overview context)
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_overview_activity_events_structure(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    create_automation_run_result,
    auth_client,
):
    """Activity events have the expected keys and include result_entries."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(automation=automation, matched_cves_count=3)
    create_automation_run_result(
        automation_execution=execution,
        output_type="notification_sent",
        label="Slack #infra",
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_overview",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    events = response.context["activity_events"]
    assert len(events) == 1
    event = events[0]
    assert event["execution_id"] == execution.id
    assert event["matched_cves_count"] == 3
    assert "execution_slug" in event
    assert "executed_at" in event
    assert "window_start" in event
    assert "window_end" in event
    assert len(event["result_entries"]) == 1
    entry = event["result_entries"][0]
    assert entry["label"] == "Slack #infra"
    assert entry["icon"] == "fa-envelope"
    assert entry["status"] == AutomationRunResult.STATUS_SUCCESS


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_overview_activity_events_ordering_and_limit(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Activity events are ordered most-recent-first and limited to 10."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)

    ts = now()
    for i in range(12):
        create_automation_execution(
            automation=automation,
            executed_at=ts - timedelta(hours=12 - i),
            matched_cves_count=i,
        )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_overview",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    events = response.context["activity_events"]
    assert len(events) == 10
    assert events[0]["matched_cves_count"] == 11
    assert events[-1]["matched_cves_count"] == 2


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_overview_activity_events_result_icon_fallback(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    create_automation_run_result,
    auth_client,
):
    """Unknown output_type uses the fallback icon 'fa-file-o'."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(automation=automation)
    create_automation_run_result(
        automation_execution=execution,
        output_type="unknown_type",
        label="Mystery",
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_overview",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    events = response.context["activity_events"]
    assert events[0]["result_entries"][0]["icon"] == "fa-file-o"


# ---------------------------------------------------------------------------
# AutomationExecutionsView - pagination
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_executions_view_pagination(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Executions are paginated with 20 per page."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)

    ts = now()
    for i in range(25):
        create_automation_execution(
            automation=automation,
            executed_at=ts - timedelta(hours=25 - i),
        )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_executions",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    assert len(response.context["executions"]) == 20
    assert response.context["page_obj"].paginator.num_pages == 2

    response = client.get(
        reverse(
            "automation_executions",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
        + "?page=2"
    )
    assert len(response.context["executions"]) == 5


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_executions_view_execution_dict_structure(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    create_automation_run_result,
    auth_client,
):
    """Each execution dict in context has required keys including result_entries."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(automation=automation, matched_cves_count=7)
    create_automation_run_result(
        automation_execution=execution,
        output_type="report",
        label="Weekly PDF",
        status=AutomationRunResult.STATUS_SUCCESS,
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_executions",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )
    assert response.status_code == 200
    exec_dict = response.context["executions"][0]
    assert exec_dict["execution_id"] == execution.id
    assert exec_dict["matched_cves_count"] == 7
    assert "executed_at" in exec_dict
    assert "window_start" in exec_dict
    assert "window_end" in exec_dict
    assert len(exec_dict["result_entries"]) == 1
    entry = exec_dict["result_entries"][0]
    assert entry["label"] == "Weekly PDF"
    assert entry["icon"] == "fa-file-text-o"
    assert entry["status"] == "success"
    assert entry["status_display"] == "Success"


# ---------------------------------------------------------------------------
# AutomationExecutionDrawerView - impact_summary in context
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_execution_drawer_view_with_impact_summary(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Drawer passes impact_chart_data and cves_table_data to template context."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)

    impact = {"cvss_distribution": {"Critical": 2, "High": 1, "Medium": 0, "Low": 0}}
    cves_table = [{"cve_id": "CVE-2025-0001", "cvss_31": 9.5}]
    execution = create_automation_execution(automation=automation, matched_cves_count=1)
    execution.impact_summary = impact
    execution.cves_table_data = cves_table
    execution.save()

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_drawer",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": execution.id,
            },
        )
    )
    assert response.status_code == 200
    assert response.context["impact_chart_data"] == impact
    assert response.context["cves_table_data"] == cves_table
    assert (
        '<script id="drawer-impact-chart-data" type="application/json">'
        in response.content.decode()
    )


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_execution_drawer_view_null_impact_summary(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Drawer renders correctly when impact_summary is None."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(automation=automation)

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_drawer",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": execution.id,
            },
        )
    )
    assert response.status_code == 200
    assert response.context["impact_chart_data"] is None
    assert "drawer-impact-chart-data" not in response.content.decode()
    assert response.context["cves_table_data"] == []


XSS_PAYLOAD = "</script><script>window.__xss=1</script>"


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_configuration_view_escapes_stored_configuration(
    create_organization, create_user, create_project, create_automation, auth_client
):
    """A stored string cannot close the inline script of the configuration page."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    create_automation(
        name="my-alert",
        project=project,
        configuration={
            "triggers": ["cve_enters_project"],
            "conditions": {
                "operator": "OR",
                "children": [{"type": "vendor_equals", "value": XSS_PAYLOAD}],
            },
            "actions": [],
            "note": XSS_PAYLOAD,
        },
    )

    response = auth_client(user).get(
        reverse(
            "automation_configuration",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
            },
        )
    )

    assert response.status_code == 200
    content = response.content.decode()
    assert XSS_PAYLOAD not in content
    assert "\\u003C/script\\u003E\\u003Cscript\\u003Ewindow.__xss" in content


@override_settings(ENABLE_ONBOARDING=False)
def test_automation_create_view_escapes_posted_configuration(
    create_organization, create_user, create_project, auth_client
):
    """A rejected POST re-renders the posted configuration without breaking out."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)
    config = {
        "triggers": ["cve_enters_project"],
        "conditions": {"operator": "OR", "children": []},
        "actions": [],
        "note": XSS_PAYLOAD,
    }

    response = auth_client(user).post(
        reverse(
            "create_automation",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "trigger_type": "alert",
            },
        ),
        data={
            "name": "my-alert",
            "trigger_type": Automation.TRIGGER_ALERT,
            "configuration_json": json.dumps(config),
        },
    )

    assert response.status_code == 200
    assert XSS_PAYLOAD not in response.content.decode()


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_execution_drawer_view_escapes_impact_summary(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Vendor names from CVE data cannot close the drawer's JSON script."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(
        automation=automation,
        matched_cves_count=1,
        impact_summary={"top_vendors": [{"name": XSS_PAYLOAD, "count": 1}]},
    )

    response = auth_client(user).get(
        reverse(
            "automation_execution_drawer",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": execution.id,
            },
        )
    )

    assert response.status_code == 200
    assert XSS_PAYLOAD not in response.content.decode()


# ---------------------------------------------------------------------------
# AutomationExecutionDetailView - activity_executions
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_execution_detail_view_includes_activity_executions(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Detail page context includes recent activity_executions for the sidebar."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)

    ts = now()
    executions = []
    for i in range(5):
        e = create_automation_execution(
            automation=automation,
            executed_at=ts - timedelta(hours=5 - i),
        )
        executions.append(e)

    target = executions[2]
    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_detail",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": target.id,
            },
        )
    )
    assert response.status_code == 200
    assert response.context["execution"] == target
    assert len(response.context["activity_executions"]) == 5


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_execution_detail_view_result_details_none_becomes_empty_dict(
    create_organization,
    create_user,
    create_project,
    create_automation,
    create_automation_execution,
    auth_client,
):
    """Results with details=None are normalized to empty dict in context."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org)
    automation = create_automation(name="my-alert", project=project)
    execution = create_automation_execution(automation=automation)
    result = AutomationRunResult.objects.create(
        automation_execution=execution,
        output_type="notification_sent",
        label="test",
        details=None,
    )

    client = auth_client(user)
    response = client.get(
        reverse(
            "automation_execution_detail",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "automation": "my-alert",
                "execution_id": execution.id,
            },
        )
    )
    assert response.status_code == 200
    res = response.context["results"][0]
    assert res.details == {}


# ---------------------------------------------------------------------------
# AutomationsView - url_add context
# ---------------------------------------------------------------------------


@override_settings(ENABLE_ONBOARDING=False)
def test_automations_view_provides_add_urls(
    create_organization, create_user, create_project, auth_client
):
    """Context includes url_add_alert and url_add_report."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)

    client = auth_client(user)
    response = client.get(
        reverse("automations", kwargs={"org_name": "org1", "project_name": "project1"})
    )
    assert response.status_code == 200
    assert "/automations/add/alert/" in response.context["url_add_alert"]
    assert "/automations/add/report/" in response.context["url_add_report"]


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_rejects_cve_outside_subscriptions(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Tracker assignment returns 404 when the CVE is outside project subscriptions."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    create_project(name="project1", organization=org)
    create_cve("CVE-2023-22490")

    response = auth_client(user).post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": None}),
    )
    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_assign_cve_user_view_rejects_inactive_project(
    create_organization, create_user, create_project, create_cve, auth_client
):
    """Tracker assignment returns 404 when the project is inactive."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, active=False)
    _subscribe_vendor(project, "git-scm")
    create_cve("CVE-2023-22490")

    response = auth_client(user).post(
        reverse(
            "assign_cve_user",
            kwargs={"org_name": "org1", "project_name": "project1"},
        ),
        content_type="application/json",
        data=json.dumps({"cve_id": "CVE-2023-22490", "assignee_id": None}),
    )
    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_create_cve_comment_rejects_cve_outside_subscriptions(
    db, create_user, create_organization, create_project, auth_client
):
    """Comment creation returns 404 when the CVE is outside project subscriptions."""
    user = create_user()
    org = create_organization(name="org", user=user)
    project = create_project(name="project", organization=org)
    cve = Cve.objects.create(
        cve_id="CVE-2024-00999",
        title="Test CVE",
        description="Test description",
        vendors=["git-scm"],
        weaknesses=[],
        metrics={},
    )

    response = auth_client(user).post(
        reverse(
            "create_cve_comment",
            kwargs={"org_name": org.name, "project_name": project.name},
        ),
        data=json.dumps({"cve_id": cve.cve_id, "body": "hello"}),
        content_type="application/json",
    )
    assert response.status_code == 404


@override_settings(ENABLE_ONBOARDING=False)
def test_project_member_role_update_inactive_project_returns_404(
    create_organization, create_user, create_project, auth_client
):
    """Updating a project member role returns 404 when the project is inactive."""
    user = create_user()
    org = create_organization(name="org1", user=user)
    project = create_project(name="project1", organization=org, active=False)
    membership = Membership.objects.get(user=user, organization=org)
    project_membership = ProjectMembership.objects.create(
        project=project,
        membership=membership,
        role=ProjectMembership.PROJECT_ADMIN,
    )

    response = auth_client(user).post(
        reverse(
            "update_project_member_role",
            kwargs={
                "org_name": "org1",
                "project_name": "project1",
                "member_id": project_membership.id,
            },
        ),
        data={"role": ProjectMembership.CONTRIBUTOR},
    )
    assert response.status_code == 404
