import uuid

from django.db import models

from authorization.querysets import accessible_projects
from opencve.models import BaseModel
from organizations.models import Organization
from users.models import User


class Dashboard(BaseModel):
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="dashboards"
    )
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="dashboards")
    name = models.CharField(max_length=255, default="Default Dashboard")
    config = models.JSONField(default=dict)
    is_default = models.BooleanField(default=False)

    class Meta:
        db_table = "opencve_dashboards"
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "user", "name"],
                name="ix_unique_dashboard_organization_user_name",
            ),
            models.UniqueConstraint(
                fields=["organization", "user"],
                condition=models.Q(is_default=True),
                name="ix_unique_dashboard_organization_user_default",
            ),
        ]

    @staticmethod
    def get_default_config(request):
        project = (
            accessible_projects(request.user, request.current_organization)
            .filter(active=True)
            .first()
        )

        widgets = [
            {
                "h": 3,
                "w": 6,
                "x": 0,
                "y": 0,
                "id": str(uuid.uuid4()),
                "type": "cve_trend",
                "title": "Published CVEs",
                "config": {
                    "legend": "auto",
                    "period": "90d",
                    "series": [{"type": "organization"}],
                    "compare_previous": True,
                },
            },
            {
                "h": 3,
                "w": 3,
                "x": 6,
                "y": 0,
                "id": str(uuid.uuid4()),
                "type": "cve_breakdown",
                "title": "CVEs by Severity",
                "config": {
                    "chart": "vertical_bar",
                    "limit": 5,
                    "legend": "right",
                    "period": "90d",
                    "source": {"type": "organization"},
                    "group_by": "severity_highest",
                },
            },
            {
                "h": 3,
                "w": 3,
                "x": 9,
                "y": 0,
                "id": str(uuid.uuid4()),
                "type": "cve_breakdown",
                "title": "Known Exploited Vulnerabilities",
                "config": {
                    "chart": "donut",
                    "limit": 5,
                    "legend": "auto",
                    "period": "90d",
                    "source": {"type": "organization"},
                    "group_by": "kev",
                },
            },
        ]

        if project:
            widgets.append(
                {
                    "h": 5,
                    "w": 7,
                    "x": 0,
                    "y": 3,
                    "id": str(uuid.uuid4()),
                    "type": "project_cves",
                    "title": "CVEs by Project",
                    "config": {"project_id": str(project.id), "show_project_info": 0},
                }
            )

        widgets.extend(
            [
                {
                    "h": 5,
                    "w": 5 if project else 12,
                    "x": 7 if project else 0,
                    "y": 3,
                    "id": str(uuid.uuid4()),
                    "type": "cve_breakdown",
                    "title": "CVEs by Product",
                    "config": {
                        "chart": "horizontal_bar",
                        "limit": 10,
                        "legend": "right",
                        "period": "90d",
                        "source": {"type": "organization"},
                        "group_by": "product",
                    },
                },
                {
                    "h": 4,
                    "w": 12,
                    "x": 0,
                    "y": 8,
                    "id": str(uuid.uuid4()),
                    "type": "assignment_cves",
                    "title": "CVEs by Assignment",
                    "config": {"status": [], "project_id": "", "assignee_id": ""},
                },
            ]
        )
        return {"widgets": widgets}
