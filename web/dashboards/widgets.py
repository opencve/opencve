from django.db import models
from django.db.models import Exists, OuterRef, Prefetch
from django.template.loader import render_to_string
from django.urls import reverse

from changes.models import Change, Report
from cves.models import Cve
from cves.search import Search
from views.models import View
from opencve.utils import is_valid_uuid
from authorization.querysets import accessible_projects
from projects.models import Automation, Project, CveTracker
from projects.services.subscriptions import (
    project_subscription_vendor_keys,
    trackers_in_subscription_scope_for_projects,
)
from projects.utils import build_report_listing_summary
from users.models import User
from dashboards.chart_data import (
    ALL_TIME,
    BREAKDOWN_DEFAULT_LEGEND,
    BREAKDOWN_DEFAULT_PERIOD,
    BREAKDOWN_PERIODS,
    EMPTY_SUBSCRIPTIONS,
    GROUP_BY,
    GROUP_BY_LABELS,
    INTERVAL_HINTS,
    LEGEND_LABELS,
    LEGENDS,
    LIMITS,
    PERIOD_LABELS,
    PERIODS,
    SOURCE_CHOICES,
    TREND_DEFAULT_LEGEND,
    accessible_active_projects,
    accessible_views,
    build_breakdown,
    build_trend,
    chart_json,
    legend_form_value,
    period_interval,
    series_form_rows,
    source_form_values,
    validate_breakdown_config,
    validate_trend_config,
    resolve_source,
)


def _explore_project_cves_url(request, project_id=""):
    """Vulnerabilities page of the only matching project, or the projects list."""
    organization = request.current_organization
    projects = accessible_projects(request.user, organization).filter(active=True)
    if project_id:
        projects = projects.filter(id=project_id)

    names = list(projects.values_list("name", flat=True)[:2])
    if len(names) == 1:
        return reverse(
            "project_vulnerabilities",
            kwargs={"org_name": organization.name, "project_name": names[0]},
        )
    return reverse("list_projects", kwargs={"org_name": organization.name})


def list_widgets():
    return {
        w.id: {
            "type": w.id,
            "name": w.name,
            "description": w.description,
            "class": w,
        }
        for w in Widget.__subclasses__()
    }


class Widget:
    allowed_config_keys = []
    default_config_values = {}

    def __init__(self, request, data, validate_config=True):
        self.request = request
        self.id = self.validate_id(data["id"])
        self.type = self.validate_type(data["type"])
        self.title = data["title"]
        self.raw_config = data.get("config", {})

        self.configuration = (
            self.validate_config(self.raw_config)
            if validate_config
            else self.raw_config
        )

    @staticmethod
    def validate_id(id):
        if id and not is_valid_uuid(id):
            raise ValueError(f"Invalid widget ID ({id})")
        return id

    @staticmethod
    def validate_type(type):
        allowed_types = [t["type"] for t in list_widgets().values()]
        if type not in allowed_types:
            raise ValueError(f"Invalid widget type ({type})")
        return type

    def validate_config(self, config):
        # Filter config to only include allowed keys
        config = {k: v for k, v in config.items() if k in self.allowed_config_keys}

        # Inject default values for missing keys
        for key in self.allowed_config_keys:
            if key not in config and key in self.default_config_values:
                config[key] = self.default_config_values[key]

        # Ensure all required keys are present
        required_keys = set(self.allowed_config_keys)
        provided_keys = set(config.keys())

        if not required_keys.issubset(provided_keys):
            missing_keys = required_keys - provided_keys
            raise ValueError(
                f"Missing required configuration keys: {', '.join(sorted(missing_keys))}"
            )

        return config

    def index(self):
        return self.render_index()

    def config(self):
        return self.render_config()

    def render_index(self, **kwargs):
        return render_to_string(
            f"dashboards/widgets/{self.type}/index.html",
            {
                "widget_id": self.id,
                "widget_type": self.type,
                "title": self.title,
                "config": self.configuration,
                "request": self.request,
                **kwargs,
            },
        )

    def render_config(self, **kwargs):
        return render_to_string(
            f"dashboards/widgets/{self.type}/config.html",
            {
                "widget_id": self.id,
                "widget_type": self.type,
                "title": self.title,
                "config": self.configuration,
                "request": self.request,
                **kwargs,
            },
        )


class ActivityWidget(Widget):
    id = "activity"
    name = "CVEs Activity"
    description = "Displays the most recent CVE changes across all projects."
    allowed_config_keys = ["activities_view"]
    default_config_values = {
        "activities_view": "all",
    }

    def validate_config(self, config):
        cleaned = super().validate_config(config)

        # Ensure the activities_view is supported
        if not cleaned.get("activities_view") in ["all", "subscriptions"]:
            raise ValueError(
                f"Invalid activities view ({cleaned.get('activities_view')})"
            )

        return cleaned

    def index(self):
        query = Change.objects.select_related("cve")

        # Filter on user subscriptions if needed
        activities_view = self.configuration.get("activities_view", "all")
        if activities_view == "subscriptions":
            vendors = self.request.current_organization.get_projects_vendors(
                self.request.user
            )
            if vendors:
                query = query.filter(cve__vendors__has_any_keys=vendors)

        # Get the last 20 changes
        changes = query.order_by("-created_at")[:20]

        return self.render_index(changes=changes)


class ViewsWidget(Widget):
    id = "views"
    name = "Views"
    description = (
        "Shows the list of your private views and your organization’s public views."
    )

    def index(self):
        views = View.objects.filter(
            models.Q(privacy="public", organization=self.request.current_organization)
            | models.Q(
                privacy="private",
                user=self.request.user,
                organization=self.request.current_organization,
            )
        ).order_by("privacy")
        return self.render_index(views=views)


class ViewCvesWidget(Widget):
    id = "view_cves"
    name = "CVEs by View"
    description = "Displays CVEs associated with a selected saved view."
    allowed_config_keys = ["view_id", "show_view_info"]
    default_config_values = {
        "show_view_info": 0,
    }

    def validate_config(self, config):
        cleaned = super().validate_config(config)

        # Ensures the view is correctly formatted
        view_id = cleaned.get("view_id", "")
        if not is_valid_uuid(view_id):
            raise ValueError(f"Invalid view ID ({view_id})")

        # Ensure the view exists
        view = View.objects.filter(
            id=view_id, organization=self.request.current_organization
        ).first()
        if not view:
            raise ValueError(f"View not found ({view_id})")

        # If the view is private, it must be owned by the user
        if view.privacy == "private" and view.user != self.request.user:
            raise ValueError(f"View not found ({view_id})")

        # By default, show_view_info is True
        cleaned["show_view_info"] = 1 if cleaned.get("show_view_info") else 0

        return cleaned

    def config(self):
        views = View.objects.filter(
            models.Q(privacy="public", organization=self.request.current_organization)
            | models.Q(
                privacy="private",
                user=self.request.user,
                organization=self.request.current_organization,
            )
        )
        return self.render_config(views=views)

    def index(self):
        view = View.objects.filter(
            id=self.configuration["view_id"],
            organization=self.request.current_organization,
        ).first()
        cves = Search(view.query, self.request).query.all()[:20]
        return self.render_index(view=view, cves=cves)


class ProjectCvesWidget(Widget):
    id = "project_cves"
    name = "CVEs by Project"
    description = "Displays CVEs associated with a selected project."
    allowed_config_keys = ["project_id", "show_project_info"]
    default_config_values = {
        "show_project_info": 0,
    }

    def validate_config(self, config):
        cleaned = super().validate_config(config)

        # Ensures the project is correctly formatted
        project_id = cleaned.get("project_id", "")
        if not is_valid_uuid(project_id):
            raise ValueError(f"Invalid project ID ({project_id})")

        # Ensure the project is owned by the current organization
        project = (
            accessible_projects(self.request.user, self.request.current_organization)
            .filter(id=project_id)
            .only("active")
            .first()
        )
        if not project:
            raise ValueError(f"Project not found ({project_id})")

        # Ensure the project is active
        if not project.active:
            raise ValueError(f"Inactive project ({project_id})")

        # By default, show_project_info is True
        cleaned["show_project_info"] = 1 if cleaned.get("show_project_info") else 0

        return cleaned

    def config(self):
        projects = accessible_projects(
            self.request.user, self.request.current_organization
        ).filter(active=True)
        return self.render_config(projects=projects)

    def index(self):
        project = (
            accessible_projects(self.request.user, self.request.current_organization)
            .filter(id=self.configuration["project_id"])
            .first()
        )

        vendors = project.subscriptions["vendors"] + project.subscriptions["products"]
        if not vendors:
            return self.render_index(project=project, cves=[], no_subscriptions=True)

        cves = (
            Cve.objects.order_by("-updated_at")
            .filter(vendors__has_any_keys=vendors)
            .all()[:20]
        )

        return self.render_index(project=project, cves=cves)


class TagsWidget(Widget):
    id = "tags"
    name = "Tags"
    description = "Shows the list of tags you created to categorize CVEs."

    def index(self):
        tags = self.request.user.tags.all()
        return self.render_index(tags=tags)


class ProjectsWidget(Widget):
    id = "projects"
    name = "Projects"
    description = "Displays the list of projects within your organization."

    def index(self):
        organization = self.request.current_organization
        projects = accessible_projects(self.request.user, organization)
        return self.render_index(
            organization=organization, projects=projects.order_by("name")
        )


class LastReportsWidget(Widget):
    id = "last_reports"
    name = "Last Reports"
    description = (
        "Displays the latest CVE reports generated for your organization's projects."
    )
    allowed_config_keys = ["automation_ids"]
    default_config_values = {
        "automation_ids": [],
    }

    def _normalize_automation_ids(self, value):
        if isinstance(value, str):
            return [value] if value else []
        if isinstance(value, (tuple, set)):
            return [v for v in value if v]
        if isinstance(value, list):
            return [v for v in value if v]
        return []

    def validate_config(self, config):
        cleaned = super().validate_config(config)

        automation_ids = self._normalize_automation_ids(
            cleaned.get("automation_ids", [])
        )
        organization = self.request.current_organization

        # Ensure the automation IDs are valid and belong to the current organization
        for automation_id in automation_ids:
            if not is_valid_uuid(automation_id):
                raise ValueError(f"Invalid automation ID ({automation_id})")

            automation = Automation.objects.filter(
                id=automation_id,
                project__organization=organization,
                project__active=True,
                trigger_type=Automation.TRIGGER_REPORT,
            ).first()
            if not automation:
                raise ValueError(f"Automation not found ({automation_id})")

        cleaned["automation_ids"] = automation_ids
        return cleaned

    def config(self):
        organization = self.request.current_organization
        automations = (
            Automation.objects.filter(
                project__organization=organization,
                project__active=True,
                trigger_type=Automation.TRIGGER_REPORT,
            )
            .select_related("project")
            .order_by("project__name", "name")
        )
        return self.render_config(automations=automations)

    def index(self):
        organization = self.request.current_organization
        accessible_ids = accessible_projects(
            self.request.user, organization
        ).values_list("pk", flat=True)

        changes_with_cve_prefetch = Prefetch(
            "changes",
            queryset=Change.objects.select_related("cve"),
        )
        reports = (
            Report.objects.filter(project_id__in=accessible_ids)
            .select_related("project", "automation")
            .prefetch_related(changes_with_cve_prefetch)
            .order_by("-created_at")
        )

        # Apply automation filter if provided
        automation_ids = self.configuration.get("automation_ids", [])
        if automation_ids:
            reports = reports.filter(automation_id__in=automation_ids)

        # Limit the number of reports to 10
        reports = reports[:10]
        for report in reports:
            report.changes_summary = build_report_listing_summary(report.changes.all())

        return self.render_index(organization=organization, reports=reports)


class MyAssignedCvesWidget(Widget):
    id = "my_assignment_cves"
    name = "My Assigned CVEs"
    description = "Displays the most recent CVEs assigned to you."

    def index(self):
        projects_qs = accessible_projects(
            self.request.user, self.request.current_organization
        )
        trackers = (
            trackers_in_subscription_scope_for_projects(
                projects_qs, assignee=self.request.user
            )
            .select_related("cve", "project", "assignee")
            .order_by("-cve__updated_at")[:20]
        )
        explore_url = None if trackers else _explore_project_cves_url(self.request)
        return self.render_index(trackers=trackers, explore_url=explore_url)


class AssignmentCvesWidget(Widget):
    id = "assignment_cves"
    name = "CVEs by Assignment"
    description = "Displays CVEs filtered by project, assignee and status."
    NO_STATUS_VALUE = "__no_status__"
    allowed_config_keys = ["assignee_id", "status", "project_id"]
    default_config_values = {
        "assignee_id": "",
        "status": [],
        "project_id": "",
    }

    def _normalize_statuses(self, value):
        # Backward compatibility: older dashboards store a single string.
        if isinstance(value, str):
            return [value] if value else []
        if isinstance(value, (tuple, set)):
            return [v for v in value if v]
        if isinstance(value, list):
            return [v for v in value if v]
        return []

    def validate_config(self, config):
        cleaned = super().validate_config(config)

        # Validate assignee_id if provided
        assignee_id = cleaned.get("assignee_id", "")
        if assignee_id:
            if not is_valid_uuid(assignee_id):
                raise ValueError(f"Invalid assignee ID ({assignee_id})")

            # Verify user exists and is organization member
            user = User.objects.filter(
                id=assignee_id,
                membership__organization=self.request.current_organization,
                membership__date_joined__isnull=False,
            ).first()
            if not user:
                raise ValueError(f"Assignee not found ({assignee_id})")

        # Validate status values if provided
        statuses = self._normalize_statuses(cleaned.get("status", []))
        valid_statuses = {choice[0] for choice in CveTracker.STATUS_CHOICES}
        valid_statuses.add(self.NO_STATUS_VALUE)
        invalid_statuses = [s for s in statuses if s not in valid_statuses]
        if invalid_statuses:
            raise ValueError(f"Invalid status ({', '.join(invalid_statuses)})")
        cleaned["status"] = statuses

        # Validate project_id if provided
        project_id = cleaned.get("project_id", "")
        if project_id:
            if not is_valid_uuid(project_id):
                raise ValueError(f"Invalid project ID ({project_id})")

            # Verify project exists and belongs to organization
            project = (
                accessible_projects(
                    self.request.user, self.request.current_organization
                )
                .filter(id=project_id)
                .only("active")
                .first()
            )
            if not project:
                raise ValueError(f"Project not found ({project_id})")

            # Ensure the project is active
            if not project.active:
                raise ValueError(f"Inactive project ({project_id})")

        return cleaned

    def config(self):
        members = (
            User.objects.filter(
                membership__organization=self.request.current_organization,
                membership__date_joined__isnull=False,
            )
            .distinct()
            .order_by("username")
        )

        projects = (
            accessible_projects(self.request.user, self.request.current_organization)
            .filter(active=True)
            .order_by("name")
        )

        return self.render_config(
            members=members,
            status_choices=CveTracker.STATUS_CHOICES,
            no_status_value=self.NO_STATUS_VALUE,
            projects=projects,
        )

    def index(self):
        accessible_ids = list(
            accessible_projects(
                self.request.user, self.request.current_organization
            ).values_list("pk", flat=True)
        )
        project_id = self.configuration.get("project_id", "")
        if project_id:
            if project_id not in {str(pk) for pk in accessible_ids}:
                return self._render_trackers([])
            projects_qs = accessible_projects(
                self.request.user, self.request.current_organization
            ).filter(id=project_id)
        else:
            projects_qs = accessible_projects(
                self.request.user, self.request.current_organization
            ).filter(id__in=accessible_ids)

        scope_filters = {}
        assignee_id = self.configuration.get("assignee_id", "")
        if assignee_id:
            scope_filters["assignee_id"] = assignee_id

        # Apply status filters if provided
        statuses = self._normalize_statuses(self.configuration.get("status", []))
        include_no_status = self.NO_STATUS_VALUE in statuses
        selected_statuses = [s for s in statuses if s != self.NO_STATUS_VALUE]

        if selected_statuses and include_no_status:
            trackers_status_filter = (
                models.Q(status__in=selected_statuses)
                | models.Q(status__isnull=True)
                | models.Q(status="")
            )
        elif selected_statuses:
            trackers_status_filter = models.Q(status__in=selected_statuses)
        elif include_no_status:
            trackers_status_filter = models.Q(status__isnull=True) | models.Q(status="")
        else:
            trackers_status_filter = None

        trackers_query = trackers_in_subscription_scope_for_projects(
            projects_qs, **scope_filters
        )
        if trackers_status_filter is not None:
            trackers_query = trackers_query.filter(trackers_status_filter)

        trackers = list(
            trackers_query.select_related("cve", "project", "assignee").order_by(
                "-cve__updated_at"
            )[:20]
        )

        if include_no_status and not assignee_id:
            # Scope to one project when selected, otherwise all active projects.
            if project_id:
                projects = accessible_projects(
                    self.request.user, self.request.current_organization
                ).filter(id=project_id, active=True)
            else:
                projects = accessible_projects(
                    self.request.user, self.request.current_organization
                ).filter(active=True)

            # Avoid duplicates when mixing real trackers and synthetic no-status rows.
            existing_pairs = {
                (tracker.project_id, tracker.cve_id) for tracker in trackers
            }
            for project in projects:
                # Use the same vendor/product scope as the project vulnerabilities page.
                vendors = project_subscription_vendor_keys(project)
                if not vendors:
                    continue

                # "No status" includes CVEs that do not have any tracker for this project.
                project_trackers = CveTracker.objects.filter(
                    project=project, cve=OuterRef("pk")
                )
                no_tracker_cves = (
                    Cve.objects.filter(vendors__has_any_keys=vendors)
                    .annotate(has_project_tracker=Exists(project_trackers))
                    .filter(has_project_tracker=False)
                    .order_by("-updated_at")
                )

                for cve in no_tracker_cves:
                    pair = (project.id, cve.id)
                    if pair in existing_pairs:
                        continue

                    # Build a lightweight synthetic tracker for rendering.
                    trackers.append(
                        CveTracker(
                            cve=cve,
                            project=project,
                            assignee=None,
                            status=None,
                        )
                    )
                    existing_pairs.add(pair)

        trackers = sorted(
            trackers, key=lambda tracker: tracker.cve.updated_at, reverse=True
        )[:20]

        return self._render_trackers(trackers)

    def _render_trackers(self, trackers):
        explore_url = (
            None
            if trackers
            else _explore_project_cves_url(
                self.request, self.configuration.get("project_id", "")
            )
        )
        return self.render_index(trackers=trackers, explore_url=explore_url)


BREAKDOWN_EMPTY_ICONS = {
    "donut": "pie",
    "vertical_bar": "bar",
    "horizontal_bar": "ranking",
}
BREAKDOWN_EMPTY_CAPTIONS = {
    "severity_highest": "Severity distribution",
    "cvss31": "Severity distribution",
    "cvss40": "Severity distribution",
    "kev": "KEV distribution",
    "vendor": "Top vendors",
    "product": "Top products",
    "cwe": "Top weaknesses",
}


def _empty_period_hint(config):
    if config["period"] == ALL_TIME:
        return "No CVEs match this source yet."
    return f"Nothing published in the {PERIOD_LABELS[config['period']].lower()}."


def _legend_choices():
    return [{"value": item, "label": LEGEND_LABELS[item]} for item in LEGENDS]


class CveTrendWidget(Widget):
    id = "cve_trend"
    name = "CVE trend"
    description = (
        "Counts published CVEs over time for up to four saved views, projects, "
        "or the organization subscriptions."
    )

    def validate_config(self, config):
        cleaned = validate_trend_config(config)
        for item in cleaned["series"]:
            resolve_source(self.request, item, cleaned["period"])
        return cleaned

    def _form_config(self):
        return self.raw_config if isinstance(self.raw_config, dict) else {}

    def _form_period(self):
        period = self._form_config().get("period") or "90d"
        if period not in PERIODS:
            return "90d"
        return period

    def config(self):
        period = self._form_period()
        return self.render_config(
            views=accessible_views(self.request),
            projects=accessible_active_projects(self.request),
            source_choices=SOURCE_CHOICES,
            series_rows=series_form_rows(self.raw_config),
            period_choices=[
                {"value": item, "label": PERIOD_LABELS[item]} for item in PERIODS
            ],
            selected_period=period,
            interval_hint=INTERVAL_HINTS[period_interval(period)],
            compare_previous=bool(self._form_config().get("compare_previous")),
            legend_choices=_legend_choices(),
            selected_legend=legend_form_value(self.raw_config, TREND_DEFAULT_LEGEND),
        )

    def index(self):
        payload = build_trend(self.request, self.configuration)
        return self.render_index(
            empty_message=payload["empty_message"],
            no_subscriptions=payload["empty_message"] == EMPTY_SUBSCRIPTIONS,
            empty_icon="trend",
            empty_caption="Vulnerability trends",
            empty_hint=_empty_period_hint(self.configuration),
            subtitle=payload["subtitle"],
            chart_json=chart_json(payload["chart"]),
            links=payload["links"],
            multi_match_note=payload["multi_match_note"],
        )


class CveBreakdownWidget(Widget):
    id = "cve_breakdown"
    name = "CVE breakdown"
    description = (
        "Splits one saved view, one project, or the organization subscriptions "
        "into a donut or a bar chart."
    )

    def validate_config(self, config):
        cleaned = validate_breakdown_config(config)
        resolve_source(self.request, cleaned["source"], cleaned["period"])
        return cleaned

    def _form_config(self):
        return self.raw_config if isinstance(self.raw_config, dict) else {}

    def _form_period(self):
        period = self._form_config().get("period") or BREAKDOWN_DEFAULT_PERIOD
        if period not in BREAKDOWN_PERIODS:
            return BREAKDOWN_DEFAULT_PERIOD
        return period

    def config(self):
        raw = self._form_config()
        period = self._form_period()
        group_by = raw.get("group_by") or "severity_highest"
        if group_by not in GROUP_BY:
            group_by = "severity_highest"
        chart = raw.get("chart") or (
            "horizontal_bar" if group_by in ("vendor", "product", "cwe") else "donut"
        )
        try:
            limit = int(raw.get("limit", 5))
        except (TypeError, ValueError):
            limit = 5
        if limit not in LIMITS:
            limit = 5
        return self.render_config(
            views=accessible_views(self.request),
            projects=accessible_active_projects(self.request),
            source_choices=SOURCE_CHOICES,
            source=source_form_values(raw),
            period_choices=[
                {"value": item, "label": PERIOD_LABELS[item]}
                for item in BREAKDOWN_PERIODS
            ],
            selected_period=period,
            group_choices=[
                {"value": item, "label": GROUP_BY_LABELS[item]} for item in GROUP_BY
            ],
            selected_group_by=group_by,
            selected_chart=chart,
            limits=LIMITS,
            selected_limit=limit,
            legend_choices=_legend_choices(),
            selected_legend=legend_form_value(raw, BREAKDOWN_DEFAULT_LEGEND),
        )

    def index(self):
        payload = build_breakdown(self.request, self.configuration)
        return self.render_index(
            empty_message=payload["empty_message"],
            no_subscriptions=payload["empty_message"] == EMPTY_SUBSCRIPTIONS,
            empty_icon=BREAKDOWN_EMPTY_ICONS[self.configuration["chart"]],
            empty_caption=BREAKDOWN_EMPTY_CAPTIONS[self.configuration["group_by"]],
            empty_hint=_empty_period_hint(self.configuration),
            subtitle=payload["subtitle"],
            chart_json=chart_json(payload["chart"]),
            links=payload["links"],
            multi_match_note=payload["multi_match_note"],
        )
