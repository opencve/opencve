from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.messages.views import SuccessMessageMixin
from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse_lazy
from django.utils.timezone import now
from django.views import View
from django.views.generic import FormView

import secrets

from cves.constants import PRODUCT_SEPARATOR
from cves.models import Product, Vendor
from onboarding.forms import OnboardingForm
from organizations.models import Membership, Organization
from organizations.utils import is_organization_name_unique_violation
from projects.models import Automation, Notification, Project
from projects.services.automations import validate_automation_configuration
from projects.utils import send_notification_confirmation_email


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
    success_url = reverse_lazy("home")
    success_message = (
        "Welcome to OpenCVE! You can now subscribe to "
        "vendors or products to start tracking their CVEs "
        "and stay updated on vulnerabilities."
    )

    def get_success_message(self, cleaned_data):
        if cleaned_data.get("enable_email_notification") and cleaned_data.get(
            "notification_email"
        ):
            return (
                "A confirmation email has been sent to %s. "
                "Click the link in the email to activate notifications."
                % cleaned_data["notification_email"]
            )
        return super().get_success_message(cleaned_data)

    def get_initial(self):
        initial = super().get_initial()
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

                Membership.objects.create(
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

                # Create a new automation for the notification
                if data.get("enable_email_notification"):
                    extras = {
                        "email": data["notification_email"],
                        "created_by_email": self.request.user.email,
                        "confirmation_token": secrets.token_urlsafe(32),
                    }
                    notification = Notification.objects.create(
                        name="Email notifications",
                        type="email",
                        is_enabled=False,
                        project=project,
                        configuration={
                            "extras": extras,
                        },
                    )

                    cvss_conditions = [
                        {
                            "type": "cvss_gte",
                            "value": {
                                "version": data.get("cvss_version") or "v3.1",
                                "value": data.get("cvss_min") or 0,
                            },
                        }
                    ]

                    configuration = validate_automation_configuration(
                        {
                            "triggers": ["cve_enters_project"],
                            "conditions": {
                                "operator": "OR",
                                "children": [
                                    {
                                        "operator": "AND",
                                        "children": cvss_conditions,
                                    }
                                ],
                            },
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
                        name="Recently published CVEs",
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

        if notification:
            send_notification_confirmation_email(notification, self.request)

        return super().form_valid(form)
