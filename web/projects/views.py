import importlib
import json
import secrets
import pyparsing as pp
from datetime import datetime

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.messages.views import SuccessMessageMixin
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Exists, OuterRef, Prefetch, Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.views.generic import (
    CreateView,
    DeleteView,
    DetailView,
    ListView,
    TemplateView,
    UpdateView,
    View,
)

from changes.models import Change, Report
from cves.export import CVE_CSV_EXPORT_MAX_ROWS, build_cve_csv_response
from cves.models import Cve
from cves.search import Search, BadQueryException, MaxFieldsExceededException
from opencve.mixins import RequestViewMixin
from authorization.context import get_authorization_context
from authorization.policies import get_active_membership
from authorization.helpers import assignable_tracker_users
from authorization.mixins import (
    RequiresOrgPermissionMixin,
    RequiresProjectPermissionMixin,
)
from authorization.registry import RoleRegistry
from authorization.permissions import (
    ORG_PROJECTS_CREATE,
    ORG_PROJECTS_DELETE,
    PROJECT_AUTOMATIONS_MANAGE,
    PROJECT_AUTOMATIONS_VIEW,
    PROJECT_CVES_EXPORT,
    PROJECT_EDIT,
    PROJECT_MEMBERS_MANAGE,
    PROJECT_MEMBERS_VIEW,
    PROJECT_NOTIFICATIONS_MANAGE,
    PROJECT_NOTIFICATIONS_VIEW,
    PROJECT_REPORTS_VIEW,
    PROJECT_SUBSCRIPTIONS_MANAGE,
    PROJECT_SUBSCRIPTIONS_VIEW,
    PROJECT_TRACKER_ASSIGN,
    PROJECT_TRACKER_COMMENT,
    PROJECT_TRACKER_UPDATE_STATUS,
    PROJECT_VIEW,
)
from authorization.view_helpers import check_project_permission
from authorization.querysets import accessible_projects
from organizations.mixins import OrganizationIsMemberMixin
from projects.automations import (
    AutomationLookups,
    build_automation_flow_graph,
)
from projects.forms import (
    AutomationForm,
    FORM_MAPPING,
    NOTIFICATION_TYPE_CHOICES,
    ProjectForm,
    ProjectMembershipForm,
    CveTrackerFilterForm,
)
from projects.mixins import (
    ProjectObjectMixin,
    ProjectIsActiveMixin,
    ResourceUrlNameMixin,
)
from projects.models import (
    Automation,
    AutomationExecution,
    AutomationRunResult,
    CveComment,
    CveTracker,
    Notification,
    Project,
    ProjectMembership,
)
from projects.services.project_memberships import (
    add_project_creator_as_admin,
    add_project_member,
    remove_project_member,
    update_project_member_role,
)
from projects.services.subscriptions import (
    get_project_subscribed_cve_or_404,
    project_in_scope_trackers,
    project_subscribed_cves,
)
from projects.notifications import run_notification_try
from projects.utils import (
    RESULT_TYPE_ICONS,
    build_report_listing_summary,
    send_notification_confirmation_email,
)
from organizations.models import Membership
from rest_framework.exceptions import ValidationError as DRFValidationError
from users.models import User
from views.models import View as SavedView

PROJECT_OVERVIEW_STATUS_KEYS = (
    "to_evaluate",
    "pending_review",
    "analysis_in_progress",
    "remediation_in_progress",
    "evaluated",
    "resolved",
)


def _parse_json_object(request):
    try:
        data = json.loads(request.body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _execution_overview_status(execution):
    """Map the latest automation execution to overview status kind and label."""
    if execution is None:
        return None, "Never"
    results = list(execution.results.all())
    if not results:
        return "muted", "No results"
    if any(r.status == AutomationRunResult.STATUS_FAILED for r in results):
        return "failed", "Failed"
    if any(r.status == AutomationRunResult.STATUS_SUCCESS for r in results):
        return "success", "Success"
    return "skipped", "Skipped"


class ProjectsListView(LoginRequiredMixin, OrganizationIsMemberMixin, ListView):
    context_object_name = "projects"
    template_name = "projects/list_projects.html"

    def get_queryset(self):
        memberships_qs = ProjectMembership.objects.select_related(
            "membership__user"
        ).order_by("membership__user__username", "membership__email")
        return accessible_projects(
            self.request.user, self.request.current_organization
        ).prefetch_related(Prefetch("memberships", queryset=memberships_qs))


class ProjectDetailView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    DetailView,
):
    required_project_permission = PROJECT_VIEW
    model = Project
    template_name = "projects/overview.html"

    def _get_status_counters(self):
        """Build overview status cards with counts and filtered vulnerability URLs."""
        status_labels = dict(CveTracker.STATUS_CHOICES)
        raw_counts = {
            row["status"]: row["count"]
            for row in project_in_scope_trackers(self.project)
            .filter(status__in=PROJECT_OVERVIEW_STATUS_KEYS)
            .values("status")
            .annotate(count=Count("id"))
        }
        vuln_url = reverse(
            "project_vulnerabilities",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
            },
        )
        counters = []
        for status_key in PROJECT_OVERVIEW_STATUS_KEYS:
            counters.append(
                {
                    "key": status_key,
                    "label": status_labels.get(status_key, status_key),
                    "count": raw_counts.get(status_key, 0),
                    "filter_url": f"{vuln_url}?status={status_key}",
                }
            )
        return counters

    def _get_assignee_overview(self):
        """Assignee assignment counts and bar widths for the overview panel."""
        stats = list(
            project_in_scope_trackers(self.project)
            .exclude(assignee__isnull=True)
            .values("assignee__username", "assignee__id")
            .annotate(count=Count("id"))
            .order_by("-count")[:8]
        )
        max_count = max((row["count"] for row in stats), default=0)
        vuln_base = reverse(
            "project_vulnerabilities",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
            },
        )
        for row in stats:
            row["bar_percent"] = (
                int(round(100 * row["count"] / max_count)) if max_count else 0
            )
            row["filter_url"] = f"{vuln_base}?assignee={row['assignee__username']}"
        return stats, max_count

    def _get_latest_cves(self, limit=6):
        """Most recently updated CVEs matching this project's subscriptions."""
        return project_subscribed_cves(self.project).order_by("-updated_at")[:limit]

    def _get_overview_automations(self, limit=8):
        """Automations for this project with last run status for the overview panel."""
        automations = list(
            Automation.objects.filter(project=self.project).order_by("name")[:limit]
        )
        overview = []
        for automation in automations:
            last_execution = (
                AutomationExecution.objects.filter(automation=automation)
                .prefetch_related("results")
                .order_by("-executed_at")
                .first()
            )
            status_kind, status_label = _execution_overview_status(last_execution)
            overview.append(
                {
                    "automation": automation,
                    "last_executed_at": (
                        last_execution.executed_at if last_execution else None
                    ),
                    "status_kind": status_kind,
                    "status_label": status_label,
                }
            )
        return overview

    def _get_overview_reports(self, limit=10):
        """Recent reports for this project with listing summaries for the overview table."""
        changes_with_cve_prefetch = Prefetch(
            "changes",
            queryset=Change.objects.select_related("cve"),
        )
        reports = list(
            Report.objects.filter(project=self.project)
            .select_related("automation")
            .prefetch_related(changes_with_cve_prefetch)
            .order_by("-created_at")[:limit]
        )
        for report in reports:
            report.changes_summary = build_report_listing_summary(report.changes.all())
        return reports

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        org_name = self.request.current_organization.name

        context["overview_status_counters"] = self._get_status_counters()
        assignee_stats, assignee_max = self._get_assignee_overview()
        context["overview_assignee_stats"] = assignee_stats
        context["overview_assignee_max"] = assignee_max
        context["overview_latest_cves"] = self._get_latest_cves()
        context["overview_vulnerabilities_url"] = reverse(
            "project_vulnerabilities",
            kwargs={"org_name": org_name, "project_name": self.project.name},
        )

        auth = get_authorization_context(self.request)
        context["can_view_automations"] = auth.has_project_permission(
            self.project, PROJECT_AUTOMATIONS_VIEW
        )
        if context["can_view_automations"]:
            context["overview_automations"] = self._get_overview_automations()
            context["overview_automations_url"] = reverse(
                "automations",
                kwargs={"org_name": org_name, "project_name": self.project.name},
            )

        context["can_view_reports"] = auth.has_project_permission(
            self.project, PROJECT_REPORTS_VIEW
        )
        if context["can_view_reports"]:
            context["overview_reports"] = self._get_overview_reports()
            context["overview_reports_url"] = reverse(
                "reports",
                kwargs={"org_name": org_name, "project_name": self.project.name},
            )

        subs = self.project.subscriptions or {}
        overview_vendors = subs.get("vendors") or []
        overview_products = subs.get("products") or []
        context["overview_has_subscriptions"] = bool(
            overview_vendors or overview_products
        )
        context["overview_subscription_vendors"] = overview_vendors[:5]
        context["overview_subscription_products"] = overview_products[:5]
        context["overview_subscriptions_url"] = reverse(
            "subscriptions",
            kwargs={"org_name": org_name, "project_name": self.project.name},
        )
        context["overview_vendors_url"] = reverse("vendors")
        context["can_manage_subscriptions"] = auth.has_project_permission(
            self.project, PROJECT_SUBSCRIPTIONS_MANAGE
        )
        context["can_manage_automations"] = auth.has_project_permission(
            self.project, PROJECT_AUTOMATIONS_MANAGE
        )

        context["can_view_members"] = auth.has_project_permission(
            self.project, PROJECT_MEMBERS_VIEW
        )
        if context["can_view_members"]:
            context["overview_members"] = (
                ProjectMembership.objects.filter(project=self.project)
                .select_related("membership__user")
                .order_by("membership__user__username", "membership__email")[:6]
            )
            context["overview_members_url"] = reverse(
                "project_members",
                kwargs={"org_name": org_name, "project_name": self.project.name},
            )
            context["can_manage_members"] = auth.has_project_permission(
                self.project, PROJECT_MEMBERS_MANAGE
            )

        return context


class ProjectCreateView(
    LoginRequiredMixin,
    RequiresOrgPermissionMixin,
    SuccessMessageMixin,
    RequestViewMixin,
    CreateView,
):
    required_org_permission = ORG_PROJECTS_CREATE
    model = Project
    form_class = ProjectForm
    template_name = "projects/create_update.html"
    success_message = "The project has been successfully created."

    def form_valid(self, form):
        form.instance.organization = self.request.current_organization
        with transaction.atomic():
            response = super().form_valid(form)
            membership = get_active_membership(
                self.request.user, self.request.current_organization
            )
            add_project_creator_as_admin(project=self.object, membership=membership)
            return response


class ProjectEditView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    RequestViewMixin,
    SuccessMessageMixin,
    UpdateView,
):
    required_project_permission = PROJECT_EDIT
    model = Project
    form_class = ProjectForm
    template_name = "projects/create_update.html"
    success_message = "The project has been successfully updated."

    def get_success_url(self):
        return reverse_lazy(
            "list_projects", kwargs={"org_name": self.request.current_organization}
        )


class ProjectDeleteView(
    LoginRequiredMixin,
    RequiresOrgPermissionMixin,
    ProjectObjectMixin,
    SuccessMessageMixin,
    DeleteView,
):
    required_org_permission = ORG_PROJECTS_DELETE
    model = Project
    template_name = "projects/delete_project.html"
    success_message = "The project has been deleted."

    def get_success_url(self):
        return reverse_lazy(
            "list_projects", kwargs={"org_name": self.request.current_organization}
        )


class ProjectVulnerabilitiesView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ListView,
):
    required_project_permission = PROJECT_VIEW
    model = Cve
    context_object_name = "cves"
    template_name = "projects/vulnerabilities.html"
    paginate_by = 20

    def _apply_search_query(self, base_queryset, query):
        """
        Returns the filtered queryset or base_queryset if query is invalid.
        """
        if not query:
            return base_queryset

        try:
            # Validate the query parsing
            search = Search(query, self.request)
            if not search.validate_parsing():
                return base_queryset

            else:

                # Apply the search query to the base queryset
                search_queryset = search.query
                return base_queryset & search_queryset

        except (BadQueryException, MaxFieldsExceededException):
            return base_queryset
        except pp.ParseException:
            return base_queryset

    def _apply_status_filter(self, queryset, statuses):
        if not statuses:
            return queryset

        include_no_status = CveTrackerFilterForm.NO_STATUS_VALUE in statuses
        selected_statuses = [
            status
            for status in statuses
            if status and status != CveTrackerFilterForm.NO_STATUS_VALUE
        ]

        status_filter = Q()
        if selected_statuses:
            status_filter |= Q(
                trackers__project=self.project,
                trackers__status__in=selected_statuses,
            )
        if include_no_status:
            # "No status" must also match CVEs that do not have a tracker yet
            project_trackers = CveTracker.objects.filter(
                project=self.project, cve=OuterRef("pk")
            )
            project_trackers_with_status = project_trackers.exclude(
                Q(status__isnull=True) | Q(status="")
            )

            queryset = queryset.annotate(
                has_project_tracker=Exists(project_trackers),
                has_project_tracker_with_status=Exists(project_trackers_with_status),
            )
            # Keep CVEs with no tracker, or trackers where every status is empty.
            status_filter |= Q(has_project_tracker=False) | Q(
                has_project_tracker_with_status=False
            )

        if status_filter:
            queryset = queryset.filter(status_filter)

        return queryset

    def get_queryset(self):
        vendors = (
            self.project.subscriptions["vendors"]
            + self.project.subscriptions["products"]
        )
        if not vendors:
            return self.model.objects.none()

        # Base queryset filtered by project vendors
        base_queryset = Cve.objects.prefetch_related(
            Prefetch(
                "trackers",
                queryset=CveTracker.objects.filter(project=self.project).select_related(
                    "assignee"
                ),
                to_attr="project_trackers",
            )
        ).filter(vendors__has_any_keys=vendors)

        # Apply advanced search query if provided
        query = self.request.GET.get("query", "").strip()
        queryset = self._apply_search_query(base_queryset, query)

        # Apply filters
        assignee_username = self.request.GET.get("assignee")
        statuses = self.request.GET.getlist("status")

        if assignee_username:
            queryset = queryset.filter(
                trackers__project=self.project,
                trackers__assignee__username=assignee_username,
            )

        queryset = self._apply_status_filter(queryset, statuses)

        return queryset.order_by("-updated_at")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project

        # Add filter form
        filter_form = CveTrackerFilterForm(
            data=self.request.GET or None,
            organization=self.request.current_organization,
            user=self.request.user,
            project=self.project,
        )

        # Validate query if provided
        query = self.request.GET.get("query", "").strip()
        if query:
            try:
                search = Search(query, self.request)
                _ = search.query
                if not search.validate_parsing():
                    filter_form.add_error("query", search.error)
            except (BadQueryException, MaxFieldsExceededException) as e:
                filter_form.add_error("query", str(e))
            except pp.ParseException as e:
                filter_form.add_error("query", "Invalid query syntax.")

        context["filter_form"] = filter_form

        # Add organization members for dropdowns
        context["organization_members"] = assignable_tracker_users(
            self.request.current_organization, self.project
        )

        # Add status choices
        context["status_choices"] = CveTracker.STATUS_CHOICES

        # Add views with their queries for JavaScript
        views = SavedView.objects.filter(
            Q(privacy="public", organization=self.request.current_organization)
            | Q(
                privacy="private",
                user=self.request.user,
                organization=self.request.current_organization,
            )
        ).order_by("name")

        context["views_data"] = [
            {"id": str(view.id), "name": view.name, "query": view.query}
            for view in views
        ]

        return context


class ProjectVulnerabilitiesCsvExportView(ProjectVulnerabilitiesView):
    """
    Export the current project vulnerabilities list (same queryset as
    ProjectVulnerabilitiesView) as CSV. Redirects with an error message if the
    result set exceeds CVE_CSV_EXPORT_MAX_ROWS.
    """

    required_project_permission = PROJECT_CVES_EXPORT

    def get(self, request, *args, **kwargs):
        self.object_list = self.get_queryset()
        count = self.object_list.count()
        if count > CVE_CSV_EXPORT_MAX_ROWS:
            messages.error(
                request,
                f"Export limit exceeded: {count} CVEs match your query. "
                "Please refine your search to export 10,000 CVEs or fewer.",
            )
            url = reverse(
                "project_vulnerabilities",
                kwargs={
                    "org_name": kwargs["org_name"],
                    "project_name": kwargs["project_name"],
                },
            )
            if request.GET:
                url += "?" + request.GET.urlencode()
            return redirect(url)
        filename = f"project-{self.project.name}-cves-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        return build_cve_csv_response(self.object_list, filename)


class ReportsView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ListView,
):
    required_project_permission = PROJECT_REPORTS_VIEW
    model = Report
    context_object_name = "reports"
    template_name = "projects/reports.html"
    paginate_by = 20

    def get_queryset(self):
        changes_with_cve_prefetch = Prefetch(
            "changes",
            queryset=Change.objects.select_related("cve"),
        )
        query = (
            Report.objects.filter(project=self.project)
            .select_related("automation")
            .prefetch_related(changes_with_cve_prefetch)
        )

        # Apply period filter
        filter_period = self.request.GET.get("period")
        if filter_period == Report.PERIOD_DAILY:
            query = query.filter(period_type=Report.PERIOD_DAILY)
        elif filter_period == Report.PERIOD_WEEKLY:
            query = query.filter(period_type=Report.PERIOD_WEEKLY)

        return query.order_by("-created_at")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        for report in context["reports"]:
            report.changes_summary = build_report_listing_summary(report.changes.all())
        context["project"] = self.project
        context["period_choices"] = Report.PERIOD_CHOICES
        context["can_manage_automations"] = get_authorization_context(
            self.request
        ).has_project_permission(self.project, PROJECT_AUTOMATIONS_MANAGE)
        return context


class ReportView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    DetailView,
):
    required_project_permission = PROJECT_REPORTS_VIEW
    model = Report
    template_name = "projects/report.html"

    @staticmethod
    def get_report_statistics(report):
        changes = {}

        for db_change in report.changes.all():

            # A CVE can have several changes in one day
            if db_change.cve not in changes:
                score, cvss_version = db_change.cve.highest_cvss
                changes[db_change.cve] = {
                    "cve": db_change.cve,
                    "score": score if score is not None else 0,
                    "cvss_score": score,
                    "cvss_version": cvss_version,
                    "kb_changes": [],
                }

            # Parse the KB changes and select the good one
            kb_change = db_change.change_data
            if kb_change:
                changes[db_change.cve]["kb_changes"].append(
                    [db_change.created_at, kb_change]
                )

        return {"report": report, "changes": changes.values()}

    def get_object(self, queryset=None):
        changes_with_cve_prefetch = Prefetch(
            "changes",
            queryset=Change.objects.select_related("cve"),
        )
        queryset = self.model.objects.select_related("automation").prefetch_related(
            changes_with_cve_prefetch
        )
        report = get_object_or_404(
            queryset,
            project=self.project,
            id=self.kwargs["report_id"],
        )
        return self.get_report_statistics(report)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        return context


class SubscriptionsView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    DetailView,
):
    required_project_permission = PROJECT_SUBSCRIPTIONS_VIEW
    model = Project
    template_name = "projects/subscriptions.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        return context


class NotificationFormTryMixin:
    """
    Handle POST action=try: validate form, send test notification, re-render without saving.
    """

    def post(self, request, *args, **kwargs):
        if request.POST.get("action") == "try":
            return self._handle_notification_try(request, *args, **kwargs)
        return super().post(request, *args, **kwargs)

    def _notification_type_for_try(self) -> str:
        raise NotImplementedError

    def _prepare_object_for_try_form(self):
        """Create: no instance yet. Update: load object for ModelForm."""
        if isinstance(self, UpdateView):
            self.object = self.get_object()
        else:
            self.object = None

    def _handle_notification_try(self, request, *args, **kwargs):
        self._prepare_object_for_try_form()

        form = self.get_form()
        if not form.is_valid():
            return self.form_invalid(form)

        ntype = self._notification_type_for_try()
        extras = {
            field: form.cleaned_data[field] for field in FORM_MAPPING.get(ntype, [])
        }

        try_result = run_notification_try(
            ntype,
            extras,
            project_name=self.project.name,
            organization_name=request.current_organization.name,
            notification_name=form.cleaned_data.get("name", "Test notification"),
            project_subscriptions=(
                self.project.subscriptions.get("vendors", [])
                + self.project.subscriptions.get("products", [])
            ),
            triggered_by_email=getattr(request.user, "email", "") or "",
        )

        context = self.get_context_data()
        context["try_result"] = try_result.as_template_dict()
        return self.render_to_response(context)


class NotificationsView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    DetailView,
):
    required_project_permission = PROJECT_NOTIFICATIONS_VIEW
    model = Project
    template_name = "projects/notifications/list.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        queryset = Notification.objects.filter(project=self.project).order_by("name")

        # Apply type filter
        filter_type = self.request.GET.get("type")
        if filter_type in FORM_MAPPING:
            queryset = queryset.filter(type=filter_type)

        context["notifications"] = list(queryset)
        context["notification_types"] = NOTIFICATION_TYPE_CHOICES
        context["can_manage_notifications"] = get_authorization_context(
            self.request
        ).has_project_permission(self.project, PROJECT_NOTIFICATIONS_MANAGE)
        return context


class NotificationCreateView(
    NotificationFormTryMixin,
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    SuccessMessageMixin,
    RequestViewMixin,
    CreateView,
):
    required_project_permission = PROJECT_NOTIFICATIONS_MANAGE
    model = Notification
    template_name = "projects/notifications/save.html"
    success_message = "The notification has been successfully created."

    def get(self, request, *args, **kwargs):
        if request.GET.get("type") not in ["email", "webhook", "slack"]:
            raise Http404()
        return super().get(request, *args, **kwargs)

    def form_valid(self, form):
        # Extra configuration
        extras = {}
        custom_fields = FORM_MAPPING.get(self.request.GET["type"], [])
        for field in custom_fields:
            extras[field] = form.cleaned_data[field]

        notification_type = self.request.GET["type"]
        if notification_type == "email":
            form.instance.is_enabled = False
            extras["created_by_email"] = self.request.user.email
            extras["confirmation_token"] = secrets.token_urlsafe(32)
        else:
            form.instance.is_enabled = True

        # Create the notification
        form.instance.project = self.project
        form.instance.type = notification_type
        form.instance.configuration = {"extras": extras}

        response = super().form_valid(form)
        if notification_type == "email":
            send_notification_confirmation_email(form.instance, self.request)
        return response

    def get_form_class(self):
        return getattr(
            importlib.import_module("projects.forms"),
            f"{self.request.GET['type'].capitalize()}Form",
        )

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["project"] = self.project
        return kwargs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        context["type"] = self.request.GET["type"]
        context.setdefault("try_result", None)
        return context

    def _notification_type_for_try(self) -> str:
        return self.request.GET["type"]


class NotificationUpdateView(
    NotificationFormTryMixin,
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ResourceUrlNameMixin,
    SuccessMessageMixin,
    RequestViewMixin,
    UpdateView,
):
    required_project_permission = PROJECT_NOTIFICATIONS_MANAGE
    model = Notification
    template_name = "projects/notifications/save.html"
    success_message = "The notification has been successfully updated."
    resource_url_kwarg = "notification"

    def get_permission_denied_redirect_url(self, request):
        return reverse(
            "notifications",
            kwargs={
                "org_name": request.current_organization.name,
                "project_name": self.project.name,
            },
        )

    def get_object(self, queryset=None):
        return get_object_or_404(
            Notification,
            project=self.project,
            name=self.kwargs["notification"],
        )

    def form_valid(self, form):
        # Extra configuration
        extras = {}
        custom_fields = FORM_MAPPING.get(form.instance.type, [])
        for field in custom_fields:
            extras[field] = form.cleaned_data[field]

        # Preserve email-specific extras; re-trigger confirmation if email changed
        email_changed_send_confirm = False
        if form.instance.type == "email":
            existing_extras = form.instance.configuration.get("extras") or {}
            # Preserve tokens: confirmation_token (pending) or unsubscribe_token (confirmed)
            for key in ("created_by_email", "confirmation_token", "unsubscribe_token"):
                if key in existing_extras:
                    extras[key] = existing_extras[key]
            new_email = form.cleaned_data.get("email")
            old_email = existing_extras.get("email")
            if new_email and new_email != old_email:
                form.instance.is_enabled = False
                extras["confirmation_token"] = secrets.token_urlsafe(32)
                extras.pop("unsubscribe_token", None)
                email_changed_send_confirm = True

        # Create the notification
        form.instance.project = self.project
        form.instance.configuration = {"extras": extras}

        response = super().form_valid(form)
        if email_changed_send_confirm:
            send_notification_confirmation_email(form.instance, self.request)
        return response

    def get_form_class(self):
        return getattr(
            importlib.import_module("projects.forms"),
            f"{self.object.type.capitalize()}Form",
        )

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["project"] = self.project
        return kwargs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        context["type"] = self.object.type
        extras = self.object.configuration.get("extras") or {}
        context["email_pending_confirmation"] = self.object.type == "email" and bool(
            extras.get("confirmation_token")
        )

        custom_fields = FORM_MAPPING.get(self.object.type, [])
        for field in custom_fields:
            context["form"].initial[field] = extras.get(field)

        context.setdefault("try_result", None)
        return {**context, **{"type": self.object.type}}

    def _notification_type_for_try(self) -> str:
        return self.object.type


class NotificationDeleteView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ResourceUrlNameMixin,
    SuccessMessageMixin,
    DeleteView,
):
    required_project_permission = PROJECT_NOTIFICATIONS_MANAGE
    model = Notification
    template_name = "projects/notifications/delete.html"
    success_message = "The notification has been successfully removed."
    resource_url_kwarg = "notification"

    def get_object(self, queryset=None):
        return get_object_or_404(
            Notification,
            project=self.project,
            name=self.kwargs["notification"],
        )

    def get_success_url(self):
        return reverse(
            "notifications",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
            },
        )


class NotificationResendConfirmationView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_NOTIFICATIONS_MANAGE
    """Resend the confirmation email for an email notification pending validation."""

    def get(self, request, *args, **kwargs):
        notification = get_object_or_404(
            Notification,
            project=self.project,
            name=self.kwargs["notification"],
        )
        if notification.type != "email":
            messages.error(request, "This notification is not an email notification.")
            return redirect(
                "edit_notification",
                org_name=request.current_organization.name,
                project_name=self.project.name,
                notification=notification.name,
            )
        extras = notification.configuration.get("extras") or {}
        if not extras.get("confirmation_token"):
            messages.info(
                request,
                "This notification is already confirmed or does not require confirmation.",
            )
            return redirect(
                "edit_notification",
                org_name=request.current_organization.name,
                project_name=self.project.name,
                notification=notification.name,
            )
        send_notification_confirmation_email(notification, request)
        messages.success(
            request,
            "A new confirmation email has been sent to %s."
            % extras.get("email", "the configured address"),
        )
        return redirect(
            "edit_notification",
            org_name=request.current_organization.name,
            project_name=self.project.name,
            notification=notification.name,
        )


class NotificationConfirmView(TemplateView):
    """
    Public view to confirm an email notification subscription (no auth required).
    """

    template_name = "projects/notifications/confirm_success.html"

    def get(self, request, *args, **kwargs):
        token = kwargs.get("token")
        notification = Notification.objects.filter(
            type="email",
            configuration__extras__confirmation_token=token,
        ).first()

        if not notification:
            return render(
                request,
                "projects/notifications/confirm_error.html",
                status=404,
            )

        notification.is_enabled = True
        config = dict(notification.configuration)
        extras = dict(config.get("extras", {}))
        extras.pop("confirmation_token", None)
        extras["unsubscribe_token"] = secrets.token_urlsafe(32)
        config["extras"] = extras
        notification.configuration = config
        notification.save(update_fields=["is_enabled", "configuration"])

        return render(
            request,
            self.template_name,
            {"notification": notification},
        )


class NotificationUnsubscribeView(TemplateView):
    """
    Public view to unsubscribe from an email notification (no auth required).
    First shows a confirmation page, then processes the unsubscribe on POST.
    """

    template_name = "projects/notifications/unsubscribe_confirm.html"

    def get_notification(self, token):
        return Notification.objects.filter(
            configuration__extras__unsubscribe_token=token,
        ).first()

    def get(self, request, *args, **kwargs):
        token = kwargs.get("token")
        notification = self.get_notification(token)

        if not notification:
            return render(
                request,
                "projects/notifications/unsubscribe_error.html",
                status=404,
            )

        # Show confirmation page; actual unsubscribe happens on POST
        return render(
            request,
            self.template_name,
            {"notification": notification},
        )

    def post(self, request, *args, **kwargs):
        token = kwargs.get("token")
        notification = self.get_notification(token)

        if not notification:
            return render(
                request,
                "projects/notifications/unsubscribe_error.html",
                status=404,
            )

        notification.is_enabled = False
        config = dict(notification.configuration)
        extras = dict(config.get("extras", {}))
        extras.pop("unsubscribe_token", None)
        extras["confirmation_token"] = secrets.token_urlsafe(32)
        config["extras"] = extras
        notification.configuration = config
        notification.save(update_fields=["is_enabled", "configuration"])

        return render(
            request,
            "projects/notifications/unsubscribe_success.html",
            {"notification": notification},
        )


class AssignCveUserView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_TRACKER_ASSIGN
    """AJAX endpoint to assign a user to a CVE"""

    def post(self, request, *args, **kwargs):
        data = _parse_json_object(request)
        if data is None:
            return JsonResponse(
                {"success": False, "error": "Invalid JSON payload"}, status=400
            )

        cve_id = data.get("cve_id")
        assignee_id = data.get("assignee_id")

        # Get the CVE
        cve = get_project_subscribed_cve_or_404(self.project, cve_id)

        # Get assignee if provided
        assignee = None
        if assignee_id:
            assignee = get_object_or_404(
                User,
                id=assignee_id,
                membership__organization=self.request.current_organization,
                membership__date_joined__isnull=False,
            )
            assignable_ids = set(
                assignable_tracker_users(
                    self.request.current_organization, self.project
                ).values_list("id", flat=True)
            )
            if assignee.id not in assignable_ids:
                return JsonResponse(
                    {"success": False, "error": "Invalid assignee"}, status=400
                )

        # Update tracker (will delete if no status and no assignee)
        tracker = CveTracker.update_tracker(
            project=self.project, cve=cve, assignee=assignee
        )

        if tracker is None:
            return JsonResponse(
                {
                    "success": True,
                    "assignee_username": None,
                    "status": None,
                }
            )

        return JsonResponse(
            {
                "success": True,
                "assignee_username": (
                    tracker.assignee.username if tracker.assignee else None
                ),
                "status": tracker.get_status_display() if tracker.status else None,
            }
        )


class UpdateCveStatusView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_TRACKER_UPDATE_STATUS
    """AJAX endpoint to update CVE status"""

    def post(self, request, *args, **kwargs):
        data = _parse_json_object(request)
        if data is None:
            return JsonResponse(
                {"success": False, "error": "Invalid JSON payload"}, status=400
            )

        cve_id = data.get("cve_id")
        status = data.get("status")

        # Validate status (allow None/empty to clear status)
        if status:
            valid_statuses = [choice[0] for choice in CveTracker.STATUS_CHOICES]
            if status not in valid_statuses:
                return JsonResponse(
                    {"success": False, "error": "Invalid status"}, status=400
                )

        # Get the CVE
        cve = get_project_subscribed_cve_or_404(self.project, cve_id)

        # Update tracker (will delete if no status and no assignee)
        tracker = CveTracker.update_tracker(
            project=self.project, cve=cve, status=status
        )

        if tracker is None:
            return JsonResponse(
                {
                    "success": True,
                    "status": None,
                }
            )

        return JsonResponse(
            {
                "success": True,
                "status": tracker.get_status_display() if tracker.status else None,
            }
        )


class CreateCveCommentView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_TRACKER_COMMENT
    """AJAX endpoint to create a comment for a CVE within a project"""

    def post(self, request, *args, **kwargs):
        data = _parse_json_object(request)
        if data is None:
            return JsonResponse(
                {"success": False, "error": "Invalid JSON payload"}, status=400
            )

        cve_id = data.get("cve_id")
        body = (data.get("body") or "").strip()
        parent_id = data.get("parent_id")

        # Check if the comment body is empty
        if not cve_id or not body:
            return JsonResponse(
                {"success": False, "error": "Comment body is required"}, status=400
            )

        cve = get_project_subscribed_cve_or_404(self.project, cve_id)

        # Get the parent comment if provided
        parent = None
        if parent_id:
            parent = get_object_or_404(
                CveComment,
                id=parent_id,
                project=self.project,
                cve=cve,
            )
            # Only allow one level of replies
            if parent.parent_id:
                return JsonResponse(
                    {
                        "success": False,
                        "error": "You can only reply to top-level comments.",
                    },
                    status=400,
                )

        comment = CveComment.objects.create(
            cve=cve,
            project=self.project,
            author=request.user,
            body=body,
            parent=parent,
        )

        return JsonResponse(
            {
                "success": True,
                "comment": {
                    "id": str(comment.id),
                    "author": comment.author.username,
                    "created_at": comment.created_at.strftime("%Y-%m-%d %H:%M"),
                    "edited": False,
                    "body": comment.body,
                    "parent_id": str(parent.id) if parent else None,
                },
            }
        )


class UpdateCveCommentView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_TRACKER_COMMENT
    """AJAX endpoint to update an existing CVE comment/reply"""

    def post(self, request, *args, **kwargs):
        data = _parse_json_object(request)
        if data is None:
            return JsonResponse(
                {"success": False, "error": "Invalid JSON payload"}, status=400
            )

        cve_id = data.get("cve_id")
        comment_id = data.get("comment_id")
        body = (data.get("body") or "").strip()

        # Check if the comment body is empty
        if not cve_id or not comment_id or not body:
            return JsonResponse(
                {"success": False, "error": "Comment body is required"}, status=400
            )

        cve = get_project_subscribed_cve_or_404(self.project, cve_id)
        comment = get_object_or_404(
            CveComment,
            id=comment_id,
            project=self.project,
            cve=cve,
        )

        # Check if the user is the author of the comment
        if comment.author_id != request.user.id:
            return JsonResponse({"success": False, "error": "Forbidden"}, status=403)

        comment.body = body
        comment.edited = True
        comment.save(update_fields=["body", "edited", "updated_at"])

        return JsonResponse(
            {
                "success": True,
                "comment": {
                    "id": str(comment.id),
                    "body": comment.body,
                    "display_at": comment.updated_at.strftime("%Y-%m-%d %H:%M"),
                    "edited": True,
                },
            }
        )


class DeleteCveCommentView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_TRACKER_COMMENT
    """AJAX endpoint to delete an existing CVE comment/reply"""

    def post(self, request, *args, **kwargs):
        data = _parse_json_object(request)
        if data is None:
            return JsonResponse(
                {"success": False, "error": "Invalid JSON payload"}, status=400
            )

        cve_id = data.get("cve_id")
        comment_id = data.get("comment_id")

        # Check if the comment id is provided
        if not cve_id or not comment_id:
            return JsonResponse(
                {"success": False, "error": "Missing comment id"}, status=400
            )

        cve = get_project_subscribed_cve_or_404(self.project, cve_id)
        comment = get_object_or_404(
            CveComment,
            id=comment_id,
            project=self.project,
            cve=cve,
        )

        # Check if the user is the author of the comment
        if comment.author_id != request.user.id:
            return JsonResponse({"success": False, "error": "Forbidden"}, status=403)

        comment.delete()
        return JsonResponse({"success": True, "deleted_id": comment_id})


class AutomationsView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    DetailView,
):
    required_project_permission = PROJECT_AUTOMATIONS_VIEW
    model = Project
    template_name = "projects/automations/list.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        queryset = Automation.objects.filter(project=self.project).order_by("name")
        filter_type = self.request.GET.get("type")
        if filter_type == "alert":
            queryset = queryset.filter(trigger_type=Automation.TRIGGER_ALERT)
        elif filter_type == "report":
            queryset = queryset.filter(trigger_type=Automation.TRIGGER_REPORT)
        filter_status = self.request.GET.get("status")
        if filter_status == "enabled":
            queryset = queryset.filter(is_enabled=True)
        elif filter_status == "disabled":
            queryset = queryset.filter(is_enabled=False)
        context["automations"] = list(queryset)
        org_name = self.request.current_organization.name
        context["url_add_alert"] = reverse(
            "create_automation",
            kwargs={
                "org_name": org_name,
                "project_name": self.project.name,
                "trigger_type": "alert",
            },
        )
        context["url_add_report"] = reverse(
            "create_automation",
            kwargs={
                "org_name": org_name,
                "project_name": self.project.name,
                "trigger_type": "report",
            },
        )
        context["can_manage_automations"] = get_authorization_context(
            self.request
        ).has_project_permission(self.project, PROJECT_AUTOMATIONS_MANAGE)
        return context


def _populate_automation_form_context(view, context, default_config):
    """
    Populate shared context keys required by the automation configuration form
    (notifications, org members, status choices, and automation_data_json).

    Returns True if the context is fully ready for an early return (valid POST config),
    or False if the caller must set automation_data_json to the serialized default_config.
    """
    context["notifications"] = (
        Notification.objects.filter(project=view.project).order_by("name").all()
    )
    context["organization_members"] = (
        User.objects.filter(
            membership__organization=view.request.current_organization,
            membership__date_joined__isnull=False,
        )
        .distinct()
        .order_by("username")
    )
    context["status_choices"] = CveTracker.STATUS_CHOICES

    if view.request.method == "POST":
        raw = view.request.POST.get("configuration_json")
        if raw:
            try:
                data = json.loads(raw)
                if (
                    isinstance(data, dict)
                    and "conditions" in data
                    and "actions" in data
                ):
                    context["automation_data_json"] = json.dumps(data)
                    return True
            except (json.JSONDecodeError, TypeError):
                pass

    context["automation_data_json"] = json.dumps(default_config)
    return False


class AutomationCreateView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    SuccessMessageMixin,
    RequestViewMixin,
    CreateView,
):
    required_project_permission = PROJECT_AUTOMATIONS_MANAGE
    model = Automation
    form_class = AutomationForm
    template_name = "projects/automations/save.html"
    success_message = "The automation has been successfully created."

    def get_initial(self):
        initial = super().get_initial()
        trigger_type = self.kwargs.get("trigger_type", "alert")
        if trigger_type not in (
            Automation.TRIGGER_ALERT,
            Automation.TRIGGER_REPORT,
        ):
            trigger_type = Automation.TRIGGER_ALERT
        initial["trigger_type"] = trigger_type
        if trigger_type == Automation.TRIGGER_REPORT:
            template = self.request.GET.get("template") or ""
            if template in ("weekly_summary", "weekly_kev"):
                initial["frequency"] = Automation.FREQUENCY_WEEKLY
            else:
                initial["frequency"] = Automation.FREQUENCY_DAILY
            initial["schedule_timezone"] = "UTC"
            initial["schedule_time"] = "09:00"
            initial["schedule_weekday"] = Automation.WEEKDAY_MONDAY
        else:
            initial["frequency"] = None
        return initial

    def form_valid(self, form):
        form.instance.project = self.project
        return super().form_valid(form)

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["project"] = self.project
        return kwargs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        trigger_type = self.kwargs.get("trigger_type", "alert")
        if trigger_type not in (
            Automation.TRIGGER_ALERT,
            Automation.TRIGGER_REPORT,
        ):
            trigger_type = Automation.TRIGGER_ALERT
        context["trigger_type"] = trigger_type

        default_config = {
            "conditions": {"operator": "OR", "children": []},
            "actions": [],
        }
        early_return = _populate_automation_form_context(self, context, default_config)
        if early_return:
            return context

        # Pre-fill from template on GET (overrides the default set by the helper)
        if self.request.method == "GET":
            template_config = self._get_template_config()
            if template_config:
                context["automation_data_json"] = json.dumps(template_config)
        return context

    def _get_template_config(self):
        """Build configuration JSON for automation templates."""
        template = self.request.GET.get("template") or ""

        notifications = list(
            Notification.objects.filter(project=self.project).order_by("name")[:1]
        )
        members = list(
            User.objects.filter(
                membership__organization=self.request.current_organization,
                membership__date_joined__isnull=False,
            )
            .distinct()
            .order_by("username")[:1]
        )
        first_notification_id = str(notifications[0].id) if notifications else ""
        first_user_id = str(members[0].id) if members else ""

        # One AND group with no conditions
        empty_and_group = {"operator": "AND", "children": []}

        if template == "recently_published":
            return {
                "triggers": ["cve_enters_project"],
                "conditions": {"operator": "OR", "children": [empty_and_group]},
                "actions": [
                    {"type": "send_notification", "value": first_notification_id}
                ],
            }
        if template == "kev_alert":
            return {
                "triggers": ["cve_enters_project", "kev_added"],
                "conditions": {
                    "operator": "OR",
                    "children": [
                        {
                            "operator": "AND",
                            "children": [
                                {"type": "kev_present", "value": True},
                            ],
                        }
                    ],
                },
                "actions": [
                    {"type": "send_notification", "value": first_notification_id}
                ],
            }
        if template == "critical_cve":
            return {
                "triggers": ["cve_enters_project"],
                "conditions": {
                    "operator": "OR",
                    "children": [
                        {
                            "operator": "AND",
                            "children": [
                                {
                                    "type": "cvss_gte",
                                    "value": {"version": "v3.1", "value": 7},
                                },
                            ],
                        },
                        {
                            "operator": "AND",
                            "children": [
                                {
                                    "type": "cvss_gte",
                                    "value": {"version": "v4.0", "value": 7},
                                },
                            ],
                        },
                    ],
                },
                "actions": [
                    {"type": "send_notification", "value": first_notification_id}
                ],
            }
        if template == "auto_triage":
            actions = []
            if first_user_id:
                actions.append({"type": "assign_user", "value": first_user_id})
            actions.append({"type": "change_status", "value": "to_evaluate"})
            return {
                "triggers": ["cve_enters_project"],
                "conditions": {"operator": "OR", "children": [empty_and_group]},
                "actions": actions,
            }

        if template == "weekly_summary":
            return {
                "conditions": {"operator": "OR", "children": [empty_and_group]},
                "actions": [{"type": "generate_report", "value": True}],
            }
        if template == "weekly_kev":
            return {
                "conditions": {
                    "operator": "OR",
                    "children": [
                        {
                            "operator": "AND",
                            "children": [
                                {"type": "kev_present", "value": True},
                            ],
                        }
                    ],
                },
                "actions": [
                    {"type": "send_notification", "value": first_notification_id}
                ],
            }
        return None

    def get_success_url(self):
        return reverse(
            "automation_overview",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
                "automation": self.object.name,
            },
        )


def _build_activity_events(automation, limit=10):
    """Build activity_events list for an automation (for Overview or context)."""
    activity_executions = (
        AutomationExecution.objects.filter(automation=automation)
        .prefetch_related("results")
        .order_by("-executed_at")[:limit]
    )
    return [
        {
            "execution_id": execution.id,
            "execution_slug": execution.slug,
            "executed_at": execution.executed_at,
            "window_start": execution.window_start,
            "window_end": execution.window_end,
            "matched_cves_count": execution.matched_cves_count,
            "result_entries": [
                {
                    "label": r.label,
                    "icon": RESULT_TYPE_ICONS.get(r.output_type, "fa-file-o"),
                    "status": r.status,
                    "status_display": r.get_status_display(),
                }
                for r in execution.results.all()
            ],
        }
        for execution in activity_executions
    ]


def _get_automation_lookups(view) -> AutomationLookups:
    organization_members = (
        User.objects.filter(
            membership__organization=view.request.current_organization,
            membership__date_joined__isnull=False,
        )
        .distinct()
        .order_by("username")
    )
    notifications = Notification.objects.filter(project=view.project).order_by("name")
    return AutomationLookups.from_context(
        organization_members, notifications, CveTracker.STATUS_CHOICES
    )


class AutomationOverviewView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ResourceUrlNameMixin,
    RequestViewMixin,
    DetailView,
):
    required_project_permission = PROJECT_AUTOMATIONS_VIEW
    """Overview page for an automation: read-only summary, flow diagram, recent executions."""

    model = Automation
    template_name = "projects/automations/overview.html"
    context_object_name = "automation"
    resource_url_kwarg = "automation"

    def get_object(self, queryset=None):
        return get_object_or_404(
            Automation,
            project=self.project,
            name=self.kwargs["automation"],
        )

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        context["automation"] = self.object
        lookups = _get_automation_lookups(self)
        context["automation_flow_graph"] = build_automation_flow_graph(
            self.object, lookups
        )
        context["activity_events"] = _build_activity_events(self.object, limit=10)
        context["url_back"] = reverse(
            "automations",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
            },
        )
        context["url_executions"] = reverse(
            "automation_executions",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
                "automation": self.kwargs["automation"],
            },
        )
        context["url_configuration"] = reverse(
            "automation_configuration",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
                "automation": self.kwargs["automation"],
            },
        )
        context["can_manage_automations"] = get_authorization_context(
            self.request
        ).has_project_permission(self.project, PROJECT_AUTOMATIONS_MANAGE)
        return context


class AutomationConfigurationView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ResourceUrlNameMixin,
    SuccessMessageMixin,
    RequestViewMixin,
    UpdateView,
):
    required_project_permission = PROJECT_AUTOMATIONS_MANAGE
    model = Automation
    form_class = AutomationForm
    template_name = "projects/automations/configuration.html"
    success_message = "The automation has been successfully updated."
    resource_url_kwarg = "automation"

    def get_permission_denied_redirect_url(self, request):
        return reverse(
            "automation_overview",
            kwargs={
                "org_name": request.current_organization.name,
                "project_name": self.project.name,
                "automation": self.kwargs["automation"],
            },
        )

    def get_object(self, queryset=None):
        return get_object_or_404(
            Automation,
            project=self.project,
            name=self.kwargs["automation"],
        )

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["project"] = self.project
        return kwargs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        context["automation"] = self.object
        context["trigger_type"] = self.object.trigger_type
        context["is_report_automation"] = (
            self.object.trigger_type == Automation.TRIGGER_REPORT
        )
        context["is_alert_automation"] = (
            self.object.trigger_type == Automation.TRIGGER_ALERT
        )
        context["url_back"] = reverse(
            "automations",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
            },
        )
        default_config = (
            self.object.configuration
            if self.object and self.object.pk
            else {"conditions": {"operator": "OR", "children": []}, "actions": []}
        )
        _populate_automation_form_context(self, context, default_config)
        context["can_manage_automations"] = True
        return context

    def get_success_url(self):
        return reverse(
            "automation_configuration",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
                "automation": self.object.name,
            },
        )


class AutomationExecutionsView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ResourceUrlNameMixin,
    DetailView,
):
    required_project_permission = PROJECT_AUTOMATIONS_VIEW
    """Executions page: full paginated list of all executions for an automation."""

    model = Automation
    template_name = "projects/automations/executions.html"
    context_object_name = "automation"
    resource_url_kwarg = "automation"

    def get_object(self, queryset=None):
        return get_object_or_404(
            Automation,
            project=self.project,
            name=self.kwargs["automation"],
        )

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        context["automation"] = self.object

        queryset = (
            AutomationExecution.objects.filter(automation=self.object)
            .prefetch_related("results")
            .order_by("-executed_at")
        )

        paginator = Paginator(queryset, 20)
        page_number = self.request.GET.get("page", 1)
        page = paginator.get_page(page_number)
        context["page_obj"] = page
        context["executions"] = [
            {
                "execution_id": execution.id,
                "executed_at": execution.executed_at,
                "window_start": execution.window_start,
                "window_end": execution.window_end,
                "matched_cves_count": execution.matched_cves_count,
                "result_entries": [
                    {
                        "label": r.label,
                        "icon": RESULT_TYPE_ICONS.get(r.output_type, "fa-file-o"),
                        "status": r.status,
                        "status_display": r.get_status_display(),
                    }
                    for r in execution.results.all()
                ],
            }
            for execution in page.object_list
        ]
        context["can_manage_automations"] = get_authorization_context(
            self.request
        ).has_project_permission(self.project, PROJECT_AUTOMATIONS_MANAGE)
        return context


class AutomationExecutionDrawerView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_AUTOMATIONS_VIEW
    """Returns HTML fragment for the execution detail drawer (execution info, CVEs, results in cards)."""

    def get(self, request, *args, **kwargs):
        execution = _get_automation_execution_by_id(
            self.project,
            kwargs["automation"],
            kwargs["execution_id"],
        )
        if execution is None:
            raise Http404("No execution found.")
        results = list(
            AutomationRunResult.objects.filter(automation_execution=execution)
        )
        for res in results:
            if res.details is None:
                res.details = {}
        cves_table_data = (
            execution.cves_table_data if execution.cves_table_data is not None else []
        )
        impact_chart_data = execution.impact_summary
        return render(
            request,
            "projects/automations/execution_drawer.html",
            {
                "project": self.project,
                "automation": execution.automation,
                "execution": execution,
                "results": results,
                "cves_table_data": cves_table_data,
                "impact_chart_data": impact_chart_data,
            },
        )


class AutomationExecutionDetailView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_AUTOMATIONS_VIEW
    """Full-page detail view for a single automation execution."""

    def get(self, request, *args, **kwargs):
        execution = _get_automation_execution_by_id(
            self.project,
            kwargs["automation"],
            kwargs["execution_id"],
        )
        if execution is None:
            raise Http404("No execution found.")

        automation = execution.automation
        activity_executions = (
            AutomationExecution.objects.filter(automation=automation)
            .prefetch_related("results")
            .order_by("-executed_at")[:20]
        )
        results = list(
            AutomationRunResult.objects.filter(automation_execution=execution)
        )
        for res in results:
            if res.details is None:
                res.details = {}

        url_back = reverse(
            "automation_executions",
            kwargs={
                "org_name": request.current_organization.name,
                "project_name": self.project.name,
                "automation": kwargs["automation"],
            },
        )
        return render(
            request,
            "projects/automations/execution_detail.html",
            {
                "project": self.project,
                "automation": automation,
                "automation_url_name": kwargs["automation"],
                "execution": execution,
                "results": results,
                "activity_executions": activity_executions,
                "url_back": url_back,
            },
        )


def _get_automation_execution_by_id(project, automation_name, execution_id):
    """Resolve an AutomationExecution by primary key (unique per execution)."""
    return (
        AutomationExecution.objects.filter(
            pk=execution_id,
            automation__project=project,
            automation__name=automation_name,
        )
        .prefetch_related("results")
        .select_related("automation", "automation__project")
        .first()
    )


class AutomationDeleteView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    ResourceUrlNameMixin,
    SuccessMessageMixin,
    DeleteView,
):
    required_project_permission = PROJECT_AUTOMATIONS_MANAGE
    model = Automation
    template_name = "projects/automations/delete.html"
    success_message = "The automation has been successfully removed."
    resource_url_kwarg = "automation"

    def get_object(self, queryset=None):
        return get_object_or_404(
            Automation,
            project=self.project,
            name=self.kwargs["automation"],
        )

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        return context

    def get_success_url(self):
        return reverse(
            "automations",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
            },
        )


class ProjectMembersView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    TemplateView,
):
    required_project_permission = PROJECT_MEMBERS_VIEW
    template_name = "projects/project_members.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        context["project_members"] = (
            ProjectMembership.objects.filter(project=self.project)
            .select_related("membership__user")
            .order_by("membership__user__username")
        )
        context["project_role_choices"] = RoleRegistry.get_project_role_choices()
        context["can_manage_members"] = get_authorization_context(
            self.request
        ).has_project_permission(self.project, PROJECT_MEMBERS_MANAGE)
        if context["can_manage_members"]:
            context["members_form"] = kwargs.get(
                "members_form"
            ) or ProjectMembershipForm(project=self.project)
        return context

    def post(self, request, *args, **kwargs):
        check_project_permission(request, self.project, PROJECT_MEMBERS_MANAGE)
        form = ProjectMembershipForm(request.POST, project=self.project)
        if not form.is_valid():
            messages.error(request, "Error in the form")
            context = self.get_context_data(members_form=form)
            return self.render_to_response(context)

        membership = get_object_or_404(
            Membership,
            pk=form.cleaned_data["membership_id"],
            organization=request.current_organization,
            date_joined__isnull=False,
        )

        try:
            add_project_member(
                project=self.project,
                membership=membership,
                role=form.cleaned_data["role"],
                actor_user=request.user,
                actor_organization=request.current_organization,
            )
        except DRFValidationError as exc:
            detail = exc.detail
            if isinstance(detail, dict):
                message = next(iter(detail.values()))
                if isinstance(message, (list, tuple)):
                    message = message[0]
            else:
                message = detail[0] if isinstance(detail, list) else str(detail)
            messages.error(request, str(message))
            context = self.get_context_data(members_form=form)
            return self.render_to_response(context)

        messages.success(request, "The member has been added to the project.")
        return redirect(
            reverse(
                "project_members",
                kwargs={
                    "org_name": request.current_organization.name,
                    "project_name": self.project.name,
                },
            )
        )


class ProjectMemberRoleUpdateView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    View,
):
    required_project_permission = PROJECT_MEMBERS_MANAGE
    http_method_names = ["post"]

    def post(self, request, *args, **kwargs):
        project_membership = get_object_or_404(
            ProjectMembership,
            pk=self.kwargs["member_id"],
            project=self.project,
        )
        role = request.POST.get("role")

        try:
            update_project_member_role(
                project_membership=project_membership,
                role=role,
                actor_user=request.user,
                actor_organization=request.current_organization,
            )
        except DRFValidationError as exc:
            detail = exc.detail
            message = detail[0] if isinstance(detail, list) else str(detail)
            return JsonResponse(
                {"status": "error", "message": message},
                status=400,
            )

        return JsonResponse(
            {"status": "ok", "message": "Project role has been updated successfully."}
        )


class ProjectMemberDeleteView(
    LoginRequiredMixin,
    OrganizationIsMemberMixin,
    ProjectObjectMixin,
    RequiresProjectPermissionMixin,
    ProjectIsActiveMixin,
    SuccessMessageMixin,
    DeleteView,
):
    required_project_permission = PROJECT_MEMBERS_MANAGE
    model = ProjectMembership
    template_name = "projects/delete_project_member.html"
    success_message = "The member has been removed from the project."

    def get_object(self, queryset=None):
        return get_object_or_404(
            ProjectMembership,
            pk=self.kwargs["member_id"],
            project=self.project,
        )

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["project"] = self.project
        return context

    def form_valid(self, form):
        try:
            remove_project_member(
                project_membership=self.object,
                actor_user=self.request.user,
                actor_organization=self.request.current_organization,
            )
        except DRFValidationError as exc:
            detail = exc.detail
            message = detail[0] if isinstance(detail, list) else str(detail)
            messages.error(self.request, str(message))
            return redirect(self.get_success_url())

        messages.success(self.request, self.success_message)
        return redirect(self.get_success_url())

    def get_success_url(self):
        return reverse(
            "project_members",
            kwargs={
                "org_name": self.request.current_organization.name,
                "project_name": self.project.name,
            },
        )
