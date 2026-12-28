import json
from datetime import date
from unittest.mock import patch

import pytest
from bs4 import BeautifulSoup
from django.contrib.messages import get_messages
from django.db import IntegrityError
from django.test import override_settings
from django.urls import reverse
from freezegun import freeze_time

from cves.constants import PRODUCT_SEPARATOR
from cves.models import Product, Vendor
from authorization.helpers import assignable_tracker_users
from organizations.models import Membership, Organization
from projects.models import Automation, Notification, Project, ProjectMembership


def test_onboarding_dispatch(client, auth_client, create_user, create_organization):
    url = reverse("onboarding")

    # Unauthenticated user can not access the onboarding
    response = client.get(url, follow=True)
    assert response.redirect_chain == [
        (f"{reverse('account_login')}?next={reverse('onboarding')}", 302)
    ]

    # User without organization can access the onboarding
    user = create_user(username="john")
    client = auth_client(user)

    response = client.get(reverse("onboarding"))
    assert response.status_code == 200
    assert b"Welcome to OpenCVE john" in response.content
    assert b"Finish setup" in response.content

    # User with an organization is redirected to the homepage
    create_organization(name="orga", user=user)
    response = client.get(reverse("onboarding"), follow=True)
    assert response.redirect_chain == [(reverse("home"), 302)]


def test_onboarding_access_settings(auth_client, create_user):
    user = create_user(username="john")
    client = auth_client(user)

    response = client.get(reverse("cves"), follow=True)
    assert response.redirect_chain == [(reverse("onboarding"), 302)]

    response = client.get(reverse("account_logout"))
    assert response.status_code == 200


def test_onboarding_invalid_form(auth_client, create_user):
    user = create_user(username="john")
    client = auth_client(user)
    url = reverse("onboarding")

    response = client.post(url, data={}, follow=False)
    assert response.status_code == 200
    soup = BeautifulSoup(response.content, features="html.parser")
    # Errors are rendered in <p class="text-danger">
    assert "This field is required" in response.content.decode()


def test_onboarding_get_initial_notification_email_prefilled(auth_client, create_user):
    """get_initial() pre-fills notification_email with the current user's email."""
    user = create_user(username="john", email="john@example.com")
    client = auth_client(user)
    url = reverse("onboarding")

    response = client.get(url)
    assert response.status_code == 200
    soup = BeautifulSoup(response.content, features="html.parser")
    email_input = soup.find("input", {"name": "notification_email"})
    assert email_input is not None
    assert email_input.get("value") == "john@example.com"


def test_onboarding_get_initial_project_prefilled(auth_client, create_user):
    """get_initial() pre-fills the project name, the organization stays empty."""
    user = create_user(username="john", email="john@example.com")
    client = auth_client(user)

    response = client.get(reverse("onboarding"))
    soup = BeautifulSoup(response.content, features="html.parser")
    assert soup.find("input", {"name": "project"}).get("value") == "my-stack"
    assert soup.find("input", {"name": "organization"}).get("value") == ""


@freeze_time("2024-01-01")
def test_onboarding_valid_form_minimal(auth_client, create_user):
    """Complete onboarding with only organization and project (no subscriptions, no notification)."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    response = client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": "[]",
            "enable_notification": "",
        },
        follow=True,
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]
    assert b"You're all set!" in response.content
    assert Organization.objects.filter(name="myorga").exists()

    response = client.post(reverse("onboarding_complete"), follow=True)
    assert response.redirect_chain == [(reverse("home"), 302)]

    soup = BeautifulSoup(response.content, features="html.parser")
    assert "Welcome to OpenCVE" in soup.find("div", {"class": "alert-success"}).text

    orga = Organization.objects.first()
    assert orga.name == "myorga"
    assert list(orga.members.all()) == [user]

    membership = Membership.objects.first()
    assert membership.user == user
    assert membership.organization == orga
    assert membership.role == Membership.OWNER
    assert membership.date_invited.date() == date(2024, 1, 1)
    assert membership.date_joined.date() == date(2024, 1, 1)
    assert not membership.key

    project = Project.objects.first()
    assert project.name == "myproject"
    assert project.organization == orga
    assert project.description == ""
    assert project.subscriptions == {"vendors": [], "products": []}

    assert ProjectMembership.objects.filter(
        project=project, membership=membership, role=ProjectMembership.PROJECT_ADMIN
    ).exists()
    assert list(assignable_tracker_users(orga, project)) == [user]

    assert Notification.objects.count() == 0


def test_onboarding_duplicate_organization_name(
    auth_client, create_user, create_organization
):
    """Duplicate org name shows a form error without creating orphan data."""
    create_organization(name="myorga")
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    response = client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": "[]",
            "enable_notification": "",
        },
        follow=False,
    )

    assert response.status_code == 200
    assert b"This organization name is not available." in response.content
    assert Organization.objects.filter(name="myorga").count() == 1
    assert Project.objects.count() == 0
    assert not Membership.objects.filter(user=user).exists()


def test_onboarding_handles_organization_name_integrity_error(auth_client, create_user):
    """Race condition on org name returns a form error instead of a 500."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    with patch(
        "organizations.models.Organization.objects.create",
        side_effect=IntegrityError(
            'duplicate key value violates unique constraint "ix_unique_organization_name"'
        ),
    ):
        response = client.post(
            url,
            data={
                "organization": "myorga",
                "project": "myproject",
                "selected_subscriptions": "[]",
                "enable_notification": "",
            },
            follow=False,
        )

    assert response.status_code == 200
    assert b"This organization name is not available." in response.content
    assert Project.objects.count() == 0
    assert not Membership.objects.filter(user=user).exists()


@freeze_time("2024-01-01")
def test_onboarding_valid_form_with_subscriptions(auth_client, create_user, db):
    """Onboarding with selected vendors/products."""
    vendor = Vendor.objects.create(name="python")
    Product.objects.create(name="django", vendor=vendor)

    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    subscriptions = json.dumps(["python", f"python{PRODUCT_SEPARATOR}django"])
    response = client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": subscriptions,
            "enable_notification": "",
        },
        follow=True,
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    project = Project.objects.first()
    assert project.subscriptions == {
        "vendors": ["python"],
        "products": [f"python{PRODUCT_SEPARATOR}django"],
    }


@freeze_time("2024-01-01")
def test_onboarding_form_valid_subscriptions_only_vendors(auth_client, create_user, db):
    """form_valid: selected_subscriptions with only vendor names → vendors list, empty products."""
    Vendor.objects.create(name="python")
    Vendor.objects.create(name="linux")
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    response = client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": json.dumps(["python", "linux"]),
            "enable_notification": "",
        },
        follow=True,
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    project = Project.objects.first()
    assert project.subscriptions == {"vendors": ["python", "linux"], "products": []}


@freeze_time("2024-01-01")
def test_onboarding_form_valid_subscriptions_only_products(
    auth_client, create_user, db
):
    """form_valid: selected_subscriptions with only product keys → products list, empty vendors."""
    vendor = Vendor.objects.create(name="python")
    Product.objects.create(name="django", vendor=vendor)
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    response = client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": json.dumps([f"python{PRODUCT_SEPARATOR}django"]),
            "enable_notification": "",
        },
        follow=True,
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    project = Project.objects.first()
    assert project.subscriptions == {
        "vendors": [],
        "products": [f"python{PRODUCT_SEPARATOR}django"],
    }


@freeze_time("2024-01-01")
def test_onboarding_form_valid_notification_linked_to_project(auth_client, create_user):
    """form_valid: when enable_notification is True, Notification is created and linked to project."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    response = client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": "[]",
            "enable_notification": "1",
            "notification_type": "email",
            "notification_email": "alerts@example.com",
            "severity": "high",
        },
        follow=True,
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    project = Project.objects.first()
    notification = Notification.objects.first()
    assert notification is not None
    assert notification.project == project
    assert notification.is_enabled is False
    assert notification.configuration["extras"]["email"] == "alerts@example.com"


@freeze_time("2024-01-01")
@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
def test_onboarding_valid_form_with_notification(auth_client, create_user):
    """Onboarding with email notification: created disabled, confirmation email sent."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    from django.core.mail import outbox

    outbox.clear()

    response = client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": "[]",
            "enable_notification": "1",
            "notification_type": "email",
            "notification_email": "alerts@example.com",
            "severity": "high",
        },
        follow=True,
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    notification = Notification.objects.first()
    assert notification is not None
    assert notification.name == "Email notifications"
    assert notification.type == "email"
    assert notification.is_enabled is False
    assert notification.configuration["extras"]["email"] == "alerts@example.com"
    assert notification.configuration["extras"]["created_by_email"] == "john@doe.com"
    assert "confirmation_token" in notification.configuration["extras"]

    assert len(outbox) == 1
    assert outbox[0].to == ["alerts@example.com"]
    assert "confirmation" in outbox[0].subject.lower()

    messages = list(get_messages(response.wsgi_request))
    assert any("confirmation email" in str(m).lower() for m in messages)


@pytest.mark.django_db
def test_onboarding_search_requires_auth(client):
    """Search endpoint requires authenticated user."""
    url = reverse("onboarding_search_vendors_products")
    response = client.get(url, {"q": "test"}, follow=True)
    assert response.redirect_chain
    assert "login" in response.redirect_chain[0][0]


# --- OnboardingMixin (via SearchVendorsProductsView) ---


def test_search_vendors_products_redirect_when_user_has_organization(
    auth_client, create_user, create_organization
):
    """OnboardingMixin: user with current_organization is redirected to home."""
    user = create_user(username="john")
    create_organization("acme", user=user)
    client = auth_client(user)
    url = reverse("onboarding_search_vendors_products")

    response = client.get(url, {"q": "test"}, follow=True)
    assert response.redirect_chain == [(reverse("home"), 302)]


# --- SearchVendorsProductsView ---


def test_search_vendors_products_empty_q_returns_empty_lists(auth_client, create_user):
    """Search with empty or missing q returns empty vendors and products."""
    user = create_user(username="john")
    client = auth_client(user)
    url = reverse("onboarding_search_vendors_products")

    for params in [{"q": ""}, {"q": "   "}, {}]:
        response = client.get(url, params)
        assert response.status_code == 200
        data = response.json()
        assert data == {"vendors": [], "products": []}


def test_search_vendors_products_case_insensitive(auth_client, create_user, db):
    """Search is case-insensitive (q is lowercased)."""
    Vendor.objects.create(name="python")
    user = create_user(username="john")
    client = auth_client(user)
    url = reverse("onboarding_search_vendors_products")

    response = client.get(url, {"q": "PY"})
    assert response.status_code == 200
    data = response.json()
    assert data == {
        "products": [],
        "vendors": [{"human_name": "Python", "name": "python"}],
    }


def test_search_vendors_products_includes_products_by_vendor_name(
    auth_client, create_user, db
):
    """Vendor matching q is returned; product name also matching q is in products."""
    vendor = Vendor.objects.create(name="djangoproject")
    Product.objects.create(name="django", vendor=vendor)
    user = create_user(username="john")
    client = auth_client(user)
    url = reverse("onboarding_search_vendors_products")

    response = client.get(url, {"q": "django"})
    assert response.status_code == 200
    data = response.json()
    assert data == {
        "vendors": [{"name": "djangoproject", "human_name": "Djangoproject"}],
        "products": [
            {
                "name": "django",
                "vendor": "djangoproject",
                "vendored_name": "djangoproject$PRODUCT$django",
                "human_name": "Django",
            }
        ],
    }


# --- Automation creation during onboarding ---


@freeze_time("2024-01-01")
def test_onboarding_no_automation_created_without_notification(
    auth_client, create_user
):
    """No automation is created when email notification is not enabled."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)
    url = reverse("onboarding")

    client.post(
        url,
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": "[]",
            "enable_notification": "",
        },
        follow=True,
    )

    assert Automation.objects.count() == 0
    assert Notification.objects.count() == 0


PUBLIC_URL = "https://93.184.216.34/hook"

ALL_CVES_CONDITIONS = {
    "operator": "OR",
    "children": [{"operator": "AND", "children": []}],
}


def _cvss_conditions(threshold):
    return {
        "operator": "OR",
        "children": [
            {
                "operator": "AND",
                "children": [
                    {
                        "type": "cvss_gte",
                        "value": {"version": "v3.1", "value": threshold},
                    }
                ],
            },
            {
                "operator": "AND",
                "children": [
                    {
                        "type": "cvss_gte",
                        "value": {"version": "v4.0", "value": threshold},
                    }
                ],
            },
        ],
    }


def _post_onboarding(client, **step3):
    return client.post(
        reverse("onboarding"),
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": "[]",
            "enable_notification": "1",
            **step3,
        },
        follow=True,
    )


@freeze_time("2024-01-01")
@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
def test_onboarding_creates_automation_with_notification(auth_client, create_user):
    """An alert automation is created and linked to the notification."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)

    response = _post_onboarding(
        client,
        notification_type="email",
        notification_email="alerts@example.com",
        severity="high",
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    project = Project.objects.first()
    notification = Notification.objects.first()
    automation = Automation.objects.first()
    assert automation.name == "Vulnerability alerts"
    assert automation.trigger_type == Automation.TRIGGER_ALERT
    assert automation.is_enabled is True
    assert automation.project == project
    assert notification.project == project
    assert automation.configuration["triggers"] == ["cve_enters_project"]
    assert automation.configuration["actions"] == [
        {"type": "send_notification", "value": str(notification.id)}
    ]
    assert automation.configuration["conditions"] == _cvss_conditions(7)


@pytest.mark.parametrize(
    "step3,expected",
    [
        ({}, ALL_CVES_CONDITIONS),
        ({"severity": "all"}, ALL_CVES_CONDITIONS),
        ({"severity": "high"}, _cvss_conditions(7)),
        ({"severity": "critical"}, _cvss_conditions(9)),
        ({"severity": "custom", "custom_cvss_min": "5"}, _cvss_conditions(5)),
        ({"severity": "custom", "custom_cvss_min": "0"}, _cvss_conditions(0)),
        # The custom threshold is ignored for predefined severities
        ({"severity": "critical", "custom_cvss_min": "3"}, _cvss_conditions(9)),
    ],
)
@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
def test_onboarding_automation_conditions_by_severity(
    auth_client, create_user, step3, expected
):
    """Each severity choice maps to a CVSS 3.1 OR 4.0 conditions tree."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)

    _post_onboarding(
        client,
        notification_type="email",
        notification_email="alerts@example.com",
        **step3,
    )

    automation = Automation.objects.get()
    assert automation.configuration["conditions"] == expected


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
def test_onboarding_defaults_to_email_channel(auth_client, create_user):
    """Without notification_type, an email notification is created."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)

    _post_onboarding(client, notification_email="alerts@example.com")

    notification = Notification.objects.get()
    assert notification.type == "email"


def test_onboarding_slack_notification(auth_client, create_user):
    """Slack channel: enabled notification, no confirmation email."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)

    from django.core.mail import outbox

    outbox.clear()
    response = _post_onboarding(
        client,
        notification_type="slack",
        slack_webhook_url=PUBLIC_URL,
        notification_email="ignored@example.com",
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    notification = Notification.objects.get()
    assert notification.name == "Slack notifications"
    assert notification.type == "slack"
    assert notification.is_enabled is True
    assert notification.configuration == {"extras": {"webhook_url": PUBLIC_URL}}
    assert len(outbox) == 0

    automation = Automation.objects.get()
    assert automation.configuration["actions"] == [
        {"type": "send_notification", "value": str(notification.id)}
    ]

    messages = [str(m) for m in get_messages(response.wsgi_request)]
    assert any("Slack notification is active" in m for m in messages)


def test_onboarding_webhook_notification(auth_client, create_user):
    """Webhook channel: enabled notification with empty headers."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)

    from django.core.mail import outbox

    outbox.clear()
    response = _post_onboarding(
        client, notification_type="webhook", webhook_url=PUBLIC_URL
    )
    assert response.redirect_chain == [(reverse("onboarding_complete"), 302)]

    notification = Notification.objects.get()
    assert notification.name == "Webhook notifications"
    assert notification.type == "webhook"
    assert notification.is_enabled is True
    assert notification.configuration == {"extras": {"url": PUBLIC_URL, "headers": {}}}
    assert len(outbox) == 0
    assert Automation.objects.count() == 1


@pytest.mark.parametrize(
    "step3,field,error",
    [
        (
            {"notification_type": "email", "notification_email": ""},
            "notification_email",
            "Email is required.",
        ),
        (
            {"notification_type": "slack"},
            "slack_webhook_url",
            "Slack webhook URL is required.",
        ),
        (
            {"notification_type": "webhook"},
            "webhook_url",
            "Webhook URL is required.",
        ),
        (
            {"notification_type": "webhook", "webhook_url": "https://localhost:5000"},
            "webhook_url",
            "This URL is not allowed.",
        ),
        (
            {
                "notification_type": "email",
                "notification_email": "alerts@example.com",
                "severity": "custom",
            },
            "custom_cvss_min",
            "A CVSS threshold is required.",
        ),
    ],
)
def test_onboarding_step3_validation_errors(
    auth_client, create_user, step3, field, error
):
    """Invalid step 3 data re-renders the form and creates nothing."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)

    response = _post_onboarding(client, **step3)
    assert response.status_code == 200
    assert response.context["form"].errors[field] == [error]
    assert Organization.objects.count() == 0
    assert Notification.objects.count() == 0
    assert Automation.objects.count() == 0


@pytest.mark.django_db
def test_onboarding_complete_requires_login(client):
    """Unauthenticated users are redirected to the login page."""
    url = reverse("onboarding_complete")
    response = client.get(url, follow=True)
    assert response.redirect_chain == [(f"{reverse('account_login')}?next={url}", 302)]


def test_onboarding_complete_redirects_without_organization(auth_client, create_user):
    """Users without an organization are sent back to the onboarding wizard."""
    user = create_user(username="john")
    client = auth_client(user)

    response = client.get(reverse("onboarding_complete"), follow=True)
    assert response.redirect_chain == [(reverse("onboarding"), 302)]


def test_onboarding_complete_redirects_without_session_flag(
    auth_client, create_user, create_organization
):
    """Users who already finished onboarding are redirected to the dashboard."""
    user = create_user(username="john")
    create_organization(name="orga", user=user)
    client = auth_client(user)

    response = client.get(reverse("onboarding_complete"), follow=True)
    assert response.redirect_chain == [(reverse("home"), 302)]


def test_onboarding_complete_page_after_setup(auth_client, create_user):
    """Objects are created at the end of step 3, before the confirmation screen."""
    user = create_user(username="john", email="john@doe.com")
    client = auth_client(user)

    response = client.post(
        reverse("onboarding"),
        data={
            "organization": "myorga",
            "project": "myproject",
            "selected_subscriptions": "[]",
            "enable_notification": "",
        },
    )
    assert response.status_code == 302
    assert response.url == reverse("onboarding_complete")
    assert Organization.objects.filter(name="myorga").exists()
    assert Project.objects.filter(name="myproject").exists()

    response = client.get(reverse("onboarding_complete"))
    assert response.status_code == 200
    assert b"You're all set!" in response.content
    assert b"Go to dashboard" in response.content
