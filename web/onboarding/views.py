from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.messages.views import SuccessMessageMixin
from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse_lazy
from django.utils.timezone import now
from django.views import View
from django.views.generic import FormView, TemplateView

import secrets

from cves.constants import PRODUCT_SEPARATOR
from cves.models import Product, Vendor
from onboarding.forms import OnboardingForm
from organizations.models import Membership, Organization
from organizations.utils import is_organization_name_unique_violation
from projects.models import Automation, Notification, Project
from projects.services.automations import validate_automation_configuration
from projects.services.project_memberships import add_project_creator_as_admin
from projects.utils import send_notification_confirmation_email


def _build_conditions(cvss_threshold):
    """
    Build the alert conditions tree. Without threshold, the single empty AND
    group matches every CVE, including those without any CVSS score.
    """
    if cvss_threshold is None:
        return {"operator": "OR", "children": [{"operator": "AND", "children": []}]}

    return {
        "operator": "OR",
        "children": [
            {
                "operator": "AND",
                "children": [
                    {
                        "type": "cvss_gte",
                        "value": {"version": version, "value": cvss_threshold},
                    }
                ],
            }
            for version in ("v3.1", "v4.0")
        ],
    }


class OnboardingMixin:
    """Ensure onboarding views are only available for users without organization."""

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and getattr(
            request, "current_organization", None
        ):
            return redirect("home")
        return super().dispatch(request, *args, **kwargs)


class SearchVendorsProductsView(OnboardingMixin, LoginRequiredMixin, View):
    """JSON endpoint to search vendors and products by name (for onboarding step 2)."""

    def get(self, request):
        q = (request.GET.get("q") or "").strip().lower()
        if not q:
            return JsonResponse({"vendors": [], "products": []})

        vendors_qs = Vendor.objects.filter(name__contains=q).order_by("name")[:50]
        vendors_list = [
            {"name": v.name, "human_name": v.human_name} for v in vendors_qs
        ]

        products_qs = (
            Product.objects.filter(name__contains=q)
            .select_related("vendor")
            .order_by("vendor__name", "name")[:50]
        )
        products_list = [
            {
                "name": p.name,
                "vendor": p.vendor.name,
                "vendored_name": p.vendored_name,
                "human_name": p.human_name,
            }
            for p in products_qs
        ]

        # Also include products whose vendor name matches (if not already in list)
        seen_vendored = {p["vendored_name"] for p in products_list}
        vendors_names = {v["name"] for v in vendors_list}
        products_by_vendor = (
            Product.objects.filter(vendor__name__contains=q)
            .exclude(vendor__name__in=vendors_names)
            .select_related("vendor")
            .order_by("vendor__name", "name")[:50]
        )
        for p in products_by_vendor:
            if len(products_list) >= 50:
                break
            if p.vendored_name not in seen_vendored:
                seen_vendored.add(p.vendored_name)
                products_list.append(
                    {
                        "name": p.name,
                        "vendor": p.vendor.name,
                        "vendored_name": p.vendored_name,
                        "human_name": p.human_name,
                    }
                )

        return JsonResponse({"vendors": vendors_list, "products": products_list})


class OnboardingFormView(
    OnboardingMixin, LoginRequiredMixin, SuccessMessageMixin, FormView
):
    template_name = "onboarding/index.html"
    form_class = OnboardingForm
    success_url = reverse_lazy("onboarding_complete")
    success_message = (
        "Welcome to OpenCVE! You can now subscribe to "
        "vendors or products to start tracking their CVEs "
        "and stay updated on vulnerabilities."
    )

    def get_success_message(self, cleaned_data):
        if not cleaned_data.get("enable_notification"):
            return super().get_success_message(cleaned_data)

        if cleaned_data["notification_type"] == "email":
            return (
                "A confirmation email has been sent to %s. "
                "Click the link in the email to activate notifications."
                % cleaned_data["notification_email"]
            )
        return (
            "Welcome to OpenCVE! Your %s notification is active: "
            "you will be alerted when new CVEs match your subscriptions."
            % cleaned_data["notification_type"].capitalize()
        )

    def get_initial(self):
        initial = super().get_initial()
        initial["project"] = "my-stack"
        initial["notification_email"] = self.request.user.email
        return initial

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        pending_invitations = Membership.objects.filter(
            user=self.request.user, date_joined__isnull=True
        ).select_related("organization")
        context["pending_invitations"] = pending_invitations
        return context

    def form_valid(self, form):
        data = form.cleaned_data
        date_now = now()
        notification = None

        try:
            with transaction.atomic():
                organization = Organization.objects.create(name=data["organization"])

                membership = Membership.objects.create(
                    user=self.request.user,
                    organization=organization,
                    role=Membership.OWNER,
                    date_invited=date_now,
                    date_joined=date_now,
                )

                subscriptions = {"vendors": [], "products": []}
                selected = data.get("selected_subscriptions") or []
                for item in selected:
                    if PRODUCT_SEPARATOR in item:
                        subscriptions["products"].append(item)
                    else:
                        subscriptions["vendors"].append(item)

                project = Project.objects.create(
                    name=data["project"],
                    description="",
                    organization=organization,
                    subscriptions=subscriptions,
                )
                add_project_creator_as_admin(project=project, membership=membership)

                # Create the notification and its alert automation
                if data.get("enable_notification"):
                    notification_type = data["notification_type"]
                    notification = Notification.objects.create(
                        name=f"{notification_type.capitalize()} notifications",
                        type=notification_type,
                        is_enabled=notification_type != "email",
                        project=project,
                        configuration={
                            "extras": self._build_notification_extras(data),
                        },
                    )

                    configuration = validate_automation_configuration(
                        {
                            "triggers": ["cve_enters_project"],
                            "conditions": _build_conditions(form.get_cvss_threshold()),
                            "actions": [
                                {
                                    "type": "send_notification",
                                    "value": str(notification.id),
                                }
                            ],
                        },
                        trigger_type=Automation.TRIGGER_ALERT,
                    )

                    Automation.objects.create(
                        name="Vulnerability alerts",
                        trigger_type=Automation.TRIGGER_ALERT,
                        is_enabled=True,
                        project=project,
                        configuration=configuration,
                    )
        except IntegrityError as exc:
            if is_organization_name_unique_violation(exc):
                form.add_error(
                    "organization", "This organization name is not available."
                )
                return self.form_invalid(form)
            raise

        if notification and notification.type == "email":
            send_notification_confirmation_email(notification, self.request)

        self.request.session["onboarding_completed"] = True
        return super().form_valid(form)

    def _build_notification_extras(self, data):
        notification_type = data["notification_type"]
        if notification_type == "slack":
            return {"webhook_url": data["slack_webhook_url"]}
        if notification_type == "webhook":
            return {"url": data["webhook_url"], "headers": {}}
        return {
            "email": data["notification_email"],
            "created_by_email": self.request.user.email,
            "confirmation_token": secrets.token_urlsafe(32),
        }


class OnboardingCompleteView(LoginRequiredMixin, TemplateView):
    """Confirmation screen shown after the organization has been created."""

    template_name = "onboarding/complete.html"

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated:
            if not getattr(request, "current_organization", None):
                return redirect("onboarding")
            if not request.session.get("onboarding_completed"):
                return redirect("home")
        return super().dispatch(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        request.session.pop("onboarding_completed", None)
        return redirect("home")
