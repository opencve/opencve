import json

from crispy_forms.bootstrap import FormActions
from crispy_forms.helper import FormHelper
from crispy_forms.layout import HTML, Layout, Submit
from django import forms
from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError

from cves.constants import PRODUCT_SEPARATOR
from cves.models import Product, Vendor
from opencve.validators import slug_regex_validator
from organizations.services.organizations import validate_organization_name
from projects.services.notifications import validate_notification_outbound_url
from projects.services.projects import validate_project_name


MAX_SUBSCRIPTIONS = 5

NOTIFICATION_TYPE_CHOICES = [
    ("email", "Email"),
    ("slack", "Slack"),
    ("webhook", "Webhook"),
]

SEVERITY_CHOICES = [
    ("all", "All matching CVEs"),
    ("high", "High & Critical (CVSS ≥ 7.0)"),
    ("critical", "Critical only (CVSS ≥ 9.0)"),
    ("custom", "Custom CVSS threshold"),
]

SEVERITY_THRESHOLDS = {"high": 7, "critical": 9}


class OnboardingForm(forms.Form):
    # Step 1
    organization = forms.CharField(validators=[slug_regex_validator])
    project = forms.CharField(validators=[slug_regex_validator])

    # Step 2 (hidden, populated by JS)
    selected_subscriptions = forms.CharField(required=False, widget=forms.HiddenInput())

    # Step 3
    enable_notification = forms.BooleanField(required=False, initial=True)
    notification_type = forms.ChoiceField(
        choices=NOTIFICATION_TYPE_CHOICES,
        required=False,
        initial="email",
    )
    notification_email = forms.EmailField(required=False)
    slack_webhook_url = forms.URLField(required=False, assume_scheme="https")
    webhook_url = forms.URLField(
        required=False, assume_scheme="http" if settings.DEBUG else "https"
    )
    severity = forms.ChoiceField(
        choices=SEVERITY_CHOICES,
        required=False,
        initial="all",
    )
    custom_cvss_min = forms.IntegerField(
        required=False,
        initial=5,
        min_value=0,
        max_value=10,
    )

    def __init__(self, *args, **kwargs):
        super(OnboardingForm, self).__init__(*args, **kwargs)
        self.fields["organization"].widget.attrs["placeholder"] = "Acme"
        self.fields["organization"].help_text = (
            "The organization is the main place to manage members and projects. "
            "Tip: if you don't have one, you can use your username instead."
        )
        self.fields["project"].widget.attrs["placeholder"] = "Default"
        self.fields["project"].help_text = (
            "Projects let you organize your subscriptions and notifications "
            "based on your own categories."
        )
        self.helper = FormHelper()
        self.helper.form_tag = True
        self.helper.layout = Layout(
            "organization",
            "project",
            "selected_subscriptions",
            "enable_notification",
            "notification_type",
            "notification_email",
            "slack_webhook_url",
            "webhook_url",
            "severity",
            "custom_cvss_min",
            FormActions(
                HTML(
                    """<a href="{% url 'settings_profile' %}" class="btn btn-default">Settings</a>"""
                ),
                Submit("save", "Go to dashboard", css_class="pull-right"),
            ),
        )

    def clean_organization(self):
        name = self.cleaned_data["organization"]
        try:
            validate_organization_name(name)
        except DjangoValidationError as exc:
            raise forms.ValidationError(list(exc.messages)) from exc
        return name

    def clean_project(self):
        name = self.cleaned_data["project"]
        try:
            validate_project_name(name)
        except DjangoValidationError as exc:
            raise forms.ValidationError(list(exc.messages)) from exc
        return name

    def clean_selected_subscriptions(self):
        raw = self.cleaned_data.get("selected_subscriptions") or ""
        if not raw.strip():
            return []

        try:
            items = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            raise forms.ValidationError("Invalid subscriptions data.")

        if not isinstance(items, list):
            raise forms.ValidationError("Invalid subscriptions data.")

        if len(items) > MAX_SUBSCRIPTIONS:
            raise forms.ValidationError(
                f"You can select at most {MAX_SUBSCRIPTIONS} vendors or products."
            )
        result = []
        for item in items:
            if not isinstance(item, str) or not item.strip():
                continue
            item = item.strip()
            if PRODUCT_SEPARATOR in item:
                parts = item.split(PRODUCT_SEPARATOR, 1)
                if len(parts) != 2:
                    raise forms.ValidationError(f"Invalid product format: {item!r}")
                vendor_name, product_name = parts[0].strip(), parts[1].strip()
                if not Product.objects.filter(
                    vendor__name=vendor_name, name=product_name
                ).exists():
                    raise forms.ValidationError(
                        f"Product does not exist: {vendor_name} / {product_name}"
                    )
                result.append(item)
            else:
                if not Vendor.objects.filter(name=item).exists():
                    raise forms.ValidationError(f"Vendor does not exist: {item!r}")
                result.append(item)

        return result

    def _clean_outbound_url(self, field):
        url = self.cleaned_data.get(field)
        if not url:
            return url
        try:
            return validate_notification_outbound_url(url)
        except DjangoValidationError as exc:
            raise forms.ValidationError(list(exc.messages)) from exc

    def clean_slack_webhook_url(self):
        return self._clean_outbound_url("slack_webhook_url")

    def clean_webhook_url(self):
        return self._clean_outbound_url("webhook_url")

    def clean(self):
        data = super().clean()
        if not data.get("enable_notification"):
            return data

        if not data.get("notification_type"):
            data["notification_type"] = "email"
        if not data.get("severity"):
            data["severity"] = "all"

        required_fields = {
            "email": ("notification_email", "Email is required."),
            "slack": ("slack_webhook_url", "Slack webhook URL is required."),
            "webhook": ("webhook_url", "Webhook URL is required."),
        }
        field, message = required_fields[data["notification_type"]]
        if not data.get(field) and field not in self.errors:
            self.add_error(field, message)

        if (
            data["severity"] == "custom"
            and data.get("custom_cvss_min") is None
            and "custom_cvss_min" not in self.errors
        ):
            self.add_error("custom_cvss_min", "A CVSS threshold is required.")

        return data

    def get_cvss_threshold(self):
        """Return the CVSS threshold for the chosen severity, or None for all CVEs."""
        severity = self.cleaned_data.get("severity") or "all"
        if severity == "custom":
            return self.cleaned_data["custom_cvss_min"]
        return SEVERITY_THRESHOLDS.get(severity)
