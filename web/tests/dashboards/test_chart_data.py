from datetime import datetime, timedelta, timezone as dt_timezone
from unittest.mock import MagicMock, patch
from urllib.parse import unquote

import pytest

from cves.models import Cve
from dashboards import chart_data
from dashboards.chart_data import (
    DONUT_PALETTE,
    EMPTY_PERIOD,
    EMPTY_SUBSCRIPTIONS,
    KEV_COLORS,
    RANKED_BAR_COLOR,
    SEVERITY_COLORS,
    SEVERITY_LABELS,
    SOURCE_CHOICES,
    accessible_active_projects,
    accessible_views,
    bucket_starts,
    build_breakdown,
    build_trend,
    chart_json,
    default_chart,
    legend_form_value,
    normalize_series,
    normalize_source,
    period_interval,
    resolve_source,
    series_form_rows,
    source_form_values,
    validate_breakdown_config,
    validate_trend_config,
)

NOW = datetime(2026, 6, 15, 12, 0, tzinfo=dt_timezone.utc)
UNKNOWN_UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _request(user, organization):
    """Fake request carrying the user and the current organization."""
    request = MagicMock()
    request.user = user
    request.current_organization = organization
    return request


def _cve(cve_id, created_at=None, vendors=None, weaknesses=None, metrics=None):
    """Create a CVE published at a given date, without loading a fixture file."""
    return Cve.objects.create(
        cve_id=cve_id,
        created_at=created_at or datetime(2026, 6, 10, tzinfo=dt_timezone.utc),
        vendors=vendors or [],
        weaknesses=weaknesses or [],
        metrics=metrics or {},
    )


def _cvss31(score):
    """Metrics holding only a CVSS 3.1 score."""
    return {"cvssV3_1": {"data": {"score": score}}}


# Periods and defaults


def test_period_interval():
    """Each period maps to its bucket size, and unknown periods are refused."""
    assert period_interval("7d") == "day"
    assert period_interval("15d") == "day"
    assert period_interval("30d") == "week"
    assert period_interval("90d") == "week"
    assert period_interval("365d") == "month"
    with pytest.raises(ValueError, match="Invalid period"):
        period_interval("2d")


def test_default_chart():
    """Ranked groups default to horizontal bars, the others to a donut."""
    for group_by in ("vendor", "product", "cwe"):
        assert default_chart(group_by) == "horizontal_bar"
    for group_by in ("severity_highest", "cvss31", "cvss40", "kev"):
        assert default_chart(group_by) == "donut"


def test_form_value_helpers():
    """Form values become lists and booleans the same way JSON values do."""
    assert chart_data._as_list(None) == []
    assert chart_data._as_list("view") == ["view"]
    assert chart_data._as_list(["view", "project"]) == ["view", "project"]
    for value in (True, 1, "1", "true", "True", "on"):
        assert chart_data._as_bool(value) is True
    for value in (False, 0, "0", "", None, "off"):
        assert chart_data._as_bool(value) is False


def test_clean_period_and_window():
    """Missing periods default to 90 days, and the previous window ends where the current starts."""
    assert chart_data._clean_period(None) == "90d"
    assert chart_data._clean_period("") == "90d"
    with pytest.raises(ValueError, match="Invalid period"):
        chart_data._clean_period("1y")
    with pytest.raises(ValueError, match="Invalid period"):
        chart_data._clean_period("all")
    assert chart_data._clean_period("all", chart_data.BREAKDOWN_PERIODS) == "all"
    assert chart_data._clean_period(None, chart_data.BREAKDOWN_PERIODS, "all") == "all"

    start, end, previous_start, previous_end = chart_data._window("7d", NOW)
    assert end == NOW
    assert start == NOW - timedelta(days=7)
    assert previous_end == start
    assert previous_start == NOW - timedelta(days=14)


# Config parsing


def test_normalize_series_from_single_form_row():
    """jQuery sends one form row as plain strings instead of lists."""
    config = {"series_type": "view", "series_view_id": "v1", "series_project_id": ""}
    assert normalize_series(config) == [{"type": "view", "id": "v1"}]


def test_normalize_series_from_parallel_form_rows():
    """Form rows are read by index, and only the select matching the type is used."""
    config = {
        "series_type": ["view", "organization", "project", ""],
        "series_view_id": ["v1", "v2", "v3", "v4"],
        "series_project_id": ["p1", "p2", "p3", "p4"],
    }
    assert normalize_series(config) == [
        {"type": "view", "id": "v1"},
        {"type": "organization"},
        {"type": "project", "id": "p3"},
    ]
    with pytest.raises(ValueError, match="Invalid source type"):
        normalize_series({"series_type": "query"})


def test_normalize_series_from_stored_config():
    """Stored series keep their ids, and organization never carries one."""
    config = {
        "series": [
            {"type": "project", "id": "p1"},
            {"type": "organization", "id": "ignored"},
            {"type": "view"},
        ]
    }
    assert normalize_series(config) == [
        {"type": "project", "id": "p1"},
        {"type": "organization"},
        {"type": "view", "id": ""},
    ]
    assert normalize_series({}) == []


def test_series_form_rows():
    """The trend form shows one organization row for a new widget and the stored rows otherwise."""
    empty_row = [{"type": "organization", "view_id": "", "project_id": ""}]
    assert series_form_rows({}) == empty_row
    assert series_form_rows(None) == empty_row
    assert series_form_rows({"series": "broken"}) == empty_row

    rows = series_form_rows(
        {"series": [{"type": "project", "id": "p1"}, {"type": "organization"}]}
    )
    assert rows == [
        {"type": "project", "view_id": "", "project_id": "p1"},
        {"type": "organization", "view_id": "", "project_id": ""},
    ]


def test_normalize_source():
    """The breakdown source is read from the form fields or from the stored source."""
    assert normalize_source(
        {"source_type": "project", "source_project_id": "p1", "source_view_id": "v1"}
    ) == {"type": "project", "id": "p1"}
    assert normalize_source(
        {"source_type": "view", "source_view_id": "v1", "source_project_id": "p1"}
    ) == {"type": "view", "id": "v1"}
    assert normalize_source({"source_type": "organization"}) == {"type": "organization"}
    assert normalize_source({"source": {"type": "view", "id": "v1"}}) == {
        "type": "view",
        "id": "v1",
    }
    with pytest.raises(ValueError, match="Invalid source type"):
        normalize_source({"source_type": "query"})
    with pytest.raises(ValueError, match="Invalid source type"):
        normalize_source({})


def test_source_choices():
    """Sources are offered as Organization, Project then View, each with its help text."""
    assert [choice["value"] for choice in SOURCE_CHOICES] == [
        "organization",
        "project",
        "view",
    ]
    assert [choice["label"] for choice in SOURCE_CHOICES] == [
        "Organization",
        "Project",
        "View",
    ]
    assert all(choice["help"].startswith("Include CVEs") for choice in SOURCE_CHOICES)


def test_source_form_values():
    """The breakdown form preselects the stored source, or organization for a new widget."""
    empty = {"type": "organization", "view_id": "", "project_id": ""}
    assert source_form_values({}) == empty
    assert source_form_values(None) == empty
    assert source_form_values({"source": {"type": "query"}}) == empty
    assert source_form_values({"source": {"type": "project", "id": "p1"}}) == {
        "type": "project",
        "view_id": "",
        "project_id": "p1",
    }


def test_validate_trend_config_from_form_fields():
    """A trend saved from the form keeps compare_previous only with one series."""
    single = validate_trend_config(
        {"series_type": "organization", "compare_previous": "1"}
    )
    assert single == {
        "series": [{"type": "organization"}],
        "period": "90d",
        "compare_previous": True,
        "legend": "auto",
    }

    several = validate_trend_config(
        {
            "series_type": ["organization", "project"],
            "series_project_id": ["", "p1"],
            "period": "30d",
            "compare_previous": "1",
        }
    )
    assert several["compare_previous"] is False
    assert several["period"] == "30d"

    with pytest.raises(ValueError, match="at least one series"):
        validate_trend_config({})
    with pytest.raises(ValueError, match="Invalid period"):
        validate_trend_config({"series_type": "organization", "period": "all"})


def test_validate_breakdown_config_period():
    """Breakdowns accept every trend period plus All time, and default to All time."""
    base = {"source_type": "organization", "group_by": "kev"}
    assert validate_breakdown_config(base)["period"] == "all"
    for period in ("7d", "15d", "30d", "90d", "365d", "all"):
        assert validate_breakdown_config({**base, "period": period})["period"] == period
    with pytest.raises(ValueError, match="Invalid period"):
        validate_breakdown_config({**base, "period": "2y"})


def test_validate_breakdown_config_chart_and_limit():
    """Chart defaults follow group_by, and limit is only checked for ranked groups."""
    base = {"source_type": "organization", "period": "7d"}

    severity = validate_breakdown_config({**base, "group_by": "cvss40"})
    assert severity["chart"] == "donut"
    assert severity["limit"] == 5

    vendors = validate_breakdown_config({**base, "group_by": "vendor", "limit": "10"})
    assert vendors["chart"] == "horizontal_bar"
    assert vendors["limit"] == 10

    kev = validate_breakdown_config(
        {**base, "group_by": "kev", "chart": "vertical_bar", "limit": "7"}
    )
    assert kev["chart"] == "vertical_bar"
    assert kev["limit"] == 5

    with pytest.raises(ValueError, match="Invalid limit"):
        validate_breakdown_config({**base, "group_by": "cwe", "limit": "7"})
    with pytest.raises(ValueError, match="Invalid limit"):
        validate_breakdown_config({**base, "group_by": "product", "limit": "many"})
    with pytest.raises(ValueError, match="Invalid group by"):
        validate_breakdown_config({**base})


def test_validate_configs_legend():
    """Both widgets default to an auto legend, and unknown positions are refused."""
    trend = {"series_type": "organization"}
    breakdown = {"source_type": "organization", "group_by": "cvss31"}

    assert validate_trend_config(trend)["legend"] == "auto"
    assert validate_breakdown_config(breakdown)["legend"] == "auto"
    for legend in ("auto", "top", "bottom", "left", "right", "hidden"):
        assert validate_trend_config({**trend, "legend": legend})["legend"] == legend
        assert (
            validate_breakdown_config({**breakdown, "legend": legend})["legend"]
            == legend
        )

    with pytest.raises(ValueError, match="Invalid legend"):
        validate_trend_config({**trend, "legend": "center"})
    with pytest.raises(ValueError, match="Invalid legend"):
        validate_breakdown_config({**breakdown, "legend": "center"})


def test_legend_form_value():
    """The config forms preselect the stored legend, or the widget default."""
    assert legend_form_value({}, "bottom") == "bottom"
    assert legend_form_value(None, "right") == "right"
    assert legend_form_value({"legend": "center"}, "right") == "right"
    assert legend_form_value({"legend": "top"}, "right") == "top"


def test_matching_query():
    """Search links add the period to the view query, or search the project."""
    assert (
        chart_data._matching_query("view", "My view", "vendor:a OR vendor:b", "30d")
        == "(vendor:a OR vendor:b) AND created<=30d"
    )
    assert (
        chart_data._matching_query("project", "opencve-app", "", "7d")
        == "project:opencve-app AND created<=7d"
    )
    assert chart_data._matching_query("organization", "Org", "", "7d") is None


def test_matching_query_all_time():
    """All time search links keep the source filter without any date filter."""
    assert (
        chart_data._matching_query("view", "My view", "vendor:a OR vendor:b", "all")
        == "(vendor:a OR vendor:b)"
    )
    assert (
        chart_data._matching_query("project", "opencve-app", "", "all")
        == "project:opencve-app"
    )
    assert chart_data._matching_query("organization", "Org", "", "all") is None


# Buckets


def test_floor_bucket():
    """Buckets start at UTC midnight, on Monday for weeks and on the 1st for months."""
    wednesday = datetime(2026, 6, 17, 15, 30, tzinfo=dt_timezone.utc)
    assert chart_data._floor_bucket(wednesday, "day") == datetime(
        2026, 6, 17, tzinfo=dt_timezone.utc
    )
    assert chart_data._floor_bucket(wednesday, "week") == datetime(
        2026, 6, 15, tzinfo=dt_timezone.utc
    )
    assert chart_data._floor_bucket(wednesday, "month") == datetime(
        2026, 6, 1, tzinfo=dt_timezone.utc
    )

    paris = dt_timezone(timedelta(hours=2))
    just_after_midnight = datetime(2026, 6, 15, 0, 30, tzinfo=paris)
    assert chart_data._floor_bucket(just_after_midnight, "day") == datetime(
        2026, 6, 14, tzinfo=dt_timezone.utc
    )


def test_advance_bucket():
    """Months roll over to January of the next year."""
    december = datetime(2025, 12, 1, tzinfo=dt_timezone.utc)
    assert chart_data._advance_bucket(december, "month") == datetime(
        2026, 1, 1, tzinfo=dt_timezone.utc
    )
    monday = datetime(2026, 6, 15, tzinfo=dt_timezone.utc)
    assert chart_data._advance_bucket(monday, "week") == monday + timedelta(days=7)
    assert chart_data._advance_bucket(monday, "day") == monday + timedelta(days=1)


def test_bucket_starts():
    """Bucket lists include the partial buckets at both ends of the window."""
    assert bucket_starts(NOW, NOW, "day") == []

    days = bucket_starts(NOW - timedelta(days=7), NOW, "day")
    assert len(days) == 8
    assert days[0] == datetime(2026, 6, 8, tzinfo=dt_timezone.utc)
    assert days[-1] == datetime(2026, 6, 15, tzinfo=dt_timezone.utc)

    weeks = bucket_starts(NOW - timedelta(days=30), NOW, "week")
    assert weeks[0] == datetime(2026, 5, 11, tzinfo=dt_timezone.utc)
    assert weeks[-1] == datetime(2026, 6, 15, tzinfo=dt_timezone.utc)
    assert all(week.weekday() == 0 for week in weeks)
    assert len(weeks) == 6

    months = bucket_starts(NOW - timedelta(days=365), NOW, "month")
    assert len(months) == 13
    assert months[0] == datetime(2025, 6, 1, tzinfo=dt_timezone.utc)
    assert months[-1] == datetime(2026, 6, 1, tzinfo=dt_timezone.utc)


def test_bucket_label_and_alignment():
    """Labels are English whatever the locale, and missing buckets count as 0."""
    moment = datetime(2026, 6, 14, tzinfo=dt_timezone.utc)
    assert chart_data._bucket_label(moment, "day") == "Jun 14"
    assert chart_data._bucket_label(moment, "week") == "Jun 14"
    assert chart_data._bucket_label(moment, "month") == "Jun 2026"

    first = datetime(2026, 6, 1, tzinfo=dt_timezone.utc)
    second = datetime(2026, 6, 2, tzinfo=dt_timezone.utc)
    assert chart_data._aligned_counts({second: 4}, [first, second]) == [0, 4]


# Payload helpers


def test_bucket_colors():
    """Severity and KEV keep fixed colors, ranked donuts cycle through the palette."""
    labels = ["a", "b", "c"]
    assert chart_data._bucket_colors("cvss31", "vertical_bar", labels) == list(
        SEVERITY_COLORS
    )
    assert chart_data._bucket_colors("kev", "donut", labels) == list(KEV_COLORS)
    assert chart_data._bucket_colors("vendor", "donut", labels) == list(
        DONUT_PALETTE[:3]
    )
    assert (
        chart_data._bucket_colors("vendor", "horizontal_bar", labels)
        == [RANKED_BAR_COLOR] * 3
    )


def test_empty_payload_and_chart_json():
    """Empty widgets carry no chart, and their JSON payload is an empty object."""
    payload = chart_data._empty_payload(EMPTY_PERIOD, "Subtitle")
    assert payload["empty_message"] == EMPTY_PERIOD
    assert payload["chart"] is None
    assert payload["links"] == []
    assert chart_json(None) == "{}"
    assert chart_json({"chart": "donut"}) == '{"chart": "donut"}'


# Sources and access


@pytest.mark.django_db
def test_accessible_views_and_projects(
    create_user, create_organization, create_project, create_view
):
    """Only public views, the user's own private views and active projects are offered."""
    user = create_user(username="owner")
    other = create_user(username="other")
    org = create_organization("chart-access-org", user=user)
    other_org = create_organization("chart-other-org", user=other)
    public = create_view(name="Public", query="vendor:a", organization=org)
    mine = create_view(
        name="Mine", query="vendor:a", organization=org, privacy="private", user=user
    )
    create_view(
        name="Theirs", query="vendor:a", organization=org, privacy="private", user=other
    )
    create_view(name="Elsewhere", query="vendor:a", organization=other_org)
    active = create_project(name="active", organization=org)
    create_project(name="inactive", organization=org, active=False)
    request = _request(user, org)

    assert set(accessible_views(request)) == {public, mine}
    assert list(accessible_active_projects(request)) == [active]


@pytest.mark.django_db
def test_resolve_source(create_user, create_organization, create_project, create_view):
    """Sources check access, build their search link, and never fall back to every CVE."""
    user = create_user()
    org = create_organization("chart-source-org", user=user)
    view = create_view(name="Apache", query="vendor:apache", organization=org)
    subscribed = create_project(name="infra", organization=org, vendors=["apache"])
    bare = create_project(name="bare", organization=org)
    request = _request(user, org)

    from_view = resolve_source(request, {"type": "view", "id": str(view.id)}, "30d")
    assert from_view.label == "Apache"
    assert unquote(from_view.link).endswith("?q=(vendor:apache) AND created<=30d")
    assert from_view.no_subscriptions is False

    from_project = resolve_source(
        request, {"type": "project", "id": str(subscribed.id)}, "7d"
    )
    assert unquote(from_project.link).endswith("?q=project:infra AND created<=7d")
    assert from_project.queryset is not None

    empty_project = resolve_source(
        request, {"type": "project", "id": str(bare.id)}, "7d"
    )
    assert empty_project.no_subscriptions is True
    assert empty_project.queryset is None
    assert empty_project.link is not None

    organization = resolve_source(request, {"type": "organization"}, "7d")
    assert organization.link is None
    assert organization.queryset is not None

    with pytest.raises(ValueError, match="Project not found"):
        resolve_source(request, {"type": "project", "id": UNKNOWN_UUID}, "7d")
    with pytest.raises(ValueError, match="View not found"):
        resolve_source(request, {"type": "view", "id": UNKNOWN_UUID}, "7d")
    with pytest.raises(ValueError, match="Invalid source type"):
        resolve_source(request, {"type": "query"}, "7d")


@pytest.mark.django_db
def test_resolve_source_organization_without_subscriptions(
    create_user, create_organization, create_project
):
    """An organization whose projects subscribe to nothing has no queryset."""
    user = create_user()
    org = create_organization("chart-empty-org", user=user)
    create_project(name="bare", organization=org)
    source = resolve_source(_request(user, org), {"type": "organization"}, "7d")
    assert source.no_subscriptions is True
    assert source.queryset is None


# Aggregations


@pytest.mark.django_db
def test_severity_counts_band_limits():
    """Scores on band limits land in the right band, and CVEs without a score in No score."""
    for index, score in enumerate((10.0, 9.0, 8.9, 7.0, 6.9, 4.0, 3.9, 0.0)):
        _cve(f"CVE-2026-50{index:02d}", metrics=_cvss31(score))
    _cve("CVE-2026-5099", metrics={"cvssV4_0": {"data": {"score": 9.5}}})

    labels, data = chart_data._severity_counts(Cve.objects.all(), "cvss31")
    assert labels == list(SEVERITY_LABELS)
    assert data == [2, 2, 2, 2, 1]

    _labels, cvss40 = chart_data._severity_counts(Cve.objects.all(), "cvss40")
    assert cvss40 == [1, 0, 0, 0, 8]


@pytest.mark.django_db
def test_severity_counts_highest_ignores_missing_versions():
    """The highest score skips versions the CVE does not have."""
    _cve(
        "CVE-2026-5101",
        metrics={
            "cvssV2_0": {"data": {"score": 9.3}},
            "cvssV3_1": {"data": {"score": 5.0}},
        },
    )
    _cve("CVE-2026-5102", metrics={"cvssV3_0": {"data": {"score": 7.5}}})
    _cve("CVE-2026-5103")

    _labels, data = chart_data._severity_counts(Cve.objects.all(), "severity_highest")
    assert data == [1, 1, 0, 0, 1]


@pytest.mark.django_db
def test_kev_counts_treat_null_date_as_not_in_kev():
    """A KEV entry without a date does not count as being in KEV."""
    _cve("CVE-2026-5201", metrics={"kev": {"data": {"dateAdded": "2026-06-01"}}})
    _cve("CVE-2026-5202", metrics={"kev": {"data": {"dateAdded": None}}})
    _cve("CVE-2026-5203")

    labels, data = chart_data._kev_counts(Cve.objects.all())
    assert labels == ["In KEV", "Not in KEV"]
    assert data == [1, 2]


@pytest.mark.django_db
def test_ranked_counts_split_vendors_products_and_cwes():
    """Vendors exclude product keys, products drop the vendor prefix, a value counts once per CVE."""
    _cve(
        "CVE-2026-5301",
        vendors=["apache", "apache$PRODUCT$httpd"],
        weaknesses=["CWE-79", "CWE-79", "CWE-89"],
    )
    _cve(
        "CVE-2026-5302",
        vendors=["apache", "nginx", "nginx$PRODUCT$nginx"],
        weaknesses=["CWE-79"],
    )
    queryset = Cve.objects.all()

    assert chart_data._ranked_counts(queryset, "vendor", 5) == (
        ["apache", "nginx"],
        [2, 1],
    )
    assert chart_data._ranked_counts(queryset, "product", 5) == (
        ["httpd", "nginx"],
        [1, 1],
    )
    assert chart_data._ranked_counts(queryset, "cwe", 5) == (
        ["CWE-79", "CWE-89"],
        [2, 1],
    )
    assert chart_data._ranked_counts(queryset, "cwe", 1) == (["CWE-79"], [2])


@pytest.mark.django_db
def test_counts_by_bucket_groups_in_the_database():
    """CVEs are grouped per bucket start and outside dates are left out."""
    _cve("CVE-2026-5401", datetime(2026, 6, 10, 1, tzinfo=dt_timezone.utc))
    _cve("CVE-2026-5402", datetime(2026, 6, 10, 23, tzinfo=dt_timezone.utc))
    _cve("CVE-2026-5403", datetime(2026, 6, 12, 8, tzinfo=dt_timezone.utc))
    _cve("CVE-2026-5404", datetime(2026, 5, 1, tzinfo=dt_timezone.utc))

    counts = chart_data._counts_by_bucket(
        Cve.objects.all(),
        datetime(2026, 6, 8, tzinfo=dt_timezone.utc),
        NOW,
        "day",
    )
    assert counts == {
        datetime(2026, 6, 10, tzinfo=dt_timezone.utc): 2,
        datetime(2026, 6, 12, tzinfo=dt_timezone.utc): 1,
    }


# Payloads


@pytest.mark.django_db
def test_build_trend_empty_states(create_user, create_organization, create_project):
    """Trends show a message when nothing is subscribed or nothing was published."""
    user = create_user()
    org = create_organization("chart-trend-empty", user=user)
    bare = create_project(name="bare", organization=org)
    quiet = create_project(name="quiet", organization=org, vendors=["missing"])
    request = _request(user, org)

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        no_subscriptions = build_trend(
            request,
            {"series": [{"type": "project", "id": str(bare.id)}], "period": "7d"},
        )
        no_cves = build_trend(
            request,
            {"series": [{"type": "project", "id": str(quiet.id)}], "period": "7d"},
        )
    assert no_subscriptions["empty_message"] == EMPTY_SUBSCRIPTIONS
    assert no_cves["empty_message"] == EMPTY_PERIOD
    assert no_cves["subtitle"] == "Published CVEs · daily"


@pytest.mark.django_db
def test_build_trend_keeps_series_without_subscriptions(
    create_user, create_organization, create_project
):
    """A series without subscriptions stays as a flat line next to the others."""
    user = create_user()
    org = create_organization("chart-trend-mixed", user=user)
    bare = create_project(name="bare", organization=org)
    linux = create_project(name="linux", organization=org, vendors=["linux"])
    _cve(
        "CVE-2026-5501",
        datetime(2026, 6, 14, tzinfo=dt_timezone.utc),
        vendors=["linux"],
    )
    request = _request(user, org)

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        payload = build_trend(
            request,
            {
                "series": [
                    {"type": "project", "id": str(bare.id)},
                    {"type": "project", "id": str(linux.id)},
                ],
                "period": "7d",
            },
        )
    datasets = payload["chart"]["datasets"]
    assert [dataset["label"] for dataset in datasets] == ["bare", "linux"]
    assert sum(datasets[0]["data"]) == 0
    assert sum(datasets[1]["data"]) == 1
    assert [dataset["fill"] for dataset in datasets] == [False, False]
    assert len(payload["links"]) == 2


@pytest.mark.django_db
def test_build_trend_single_organization_series(
    create_user, create_organization, create_project
):
    """A single organization series is a filled area without a search link."""
    user = create_user()
    org = create_organization("chart-trend-org", user=user)
    create_project(name="linux", organization=org, vendors=["linux"])
    _cve(
        "CVE-2026-5601",
        datetime(2026, 6, 14, tzinfo=dt_timezone.utc),
        vendors=["linux"],
    )

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        payload = build_trend(
            _request(user, org), {"series": [{"type": "organization"}], "period": "7d"}
        )
    assert payload["chart"]["chart"] == "area"
    assert payload["chart"]["datasets"][0]["fill"] is True
    assert payload["chart"]["datasets"][0]["label"] == "Organization subscriptions"
    assert payload["chart"]["legend"] == "auto"
    assert payload["links"] == []


@pytest.mark.django_db
def test_build_breakdown_chart_options(
    create_user, create_organization, create_project
):
    """Bars have no donut total, ranked donuts get distinct colors, subtitles name the period."""
    user = create_user()
    org = create_organization("chart-breakdown-org", user=user)
    project = create_project(
        name="infra", organization=org, vendors=["apache", "nginx"]
    )
    _cve("CVE-2026-5701", vendors=["apache"], metrics=_cvss31(9.8))
    _cve("CVE-2026-5702", vendors=["nginx"], metrics=_cvss31(5.0))
    request = _request(user, org)
    source = {"type": "project", "id": str(project.id)}

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        bars = build_breakdown(
            request,
            {
                "source": source,
                "period": "30d",
                "group_by": "cvss31",
                "chart": "vertical_bar",
            },
        )
        donut = build_breakdown(
            request,
            {
                "source": source,
                "period": "30d",
                "group_by": "vendor",
                "chart": "donut",
                "legend": "top",
            },
        )

    assert bars["subtitle"] == "infra · Last 30 days · CVSS 3.1"
    assert bars["chart"]["center_total"] is None
    assert bars["chart"]["datasets"][0]["data"] == [1, 0, 1, 0, 0]
    assert bars["multi_match_note"] is None

    assert donut["chart"]["labels"] == ["apache", "nginx"]
    assert donut["chart"]["center_total"] == 2
    assert donut["chart"]["datasets"][0]["colors"] == list(DONUT_PALETTE[:2])
    assert donut["chart"]["legend"] == "top"
    assert donut["multi_match_note"]


@pytest.mark.django_db
def test_build_breakdown_all_time(create_user, create_organization, create_project):
    """All time counts every CVE of the source, however old, and links without a date."""
    user = create_user()
    org = create_organization("chart-breakdown-all", user=user)
    project = create_project(name="infra", organization=org, vendors=["apache"])
    _cve(
        "CVE-2018-5801",
        datetime(2018, 3, 1, tzinfo=dt_timezone.utc),
        vendors=["apache"],
        metrics=_cvss31(9.8),
    )
    _cve("CVE-2026-5802", vendors=["apache"], metrics=_cvss31(5.0))
    _cve("CVE-2026-5803", vendors=["nginx"], metrics=_cvss31(7.5))
    request = _request(user, org)
    config = {
        "source": {"type": "project", "id": str(project.id)},
        "group_by": "cvss31",
        "chart": "vertical_bar",
    }

    with patch("dashboards.chart_data.timezone.now", return_value=NOW):
        all_time = build_breakdown(request, {**config, "period": "all"})
        last_year = build_breakdown(request, {**config, "period": "365d"})

    assert all_time["subtitle"] == "infra · All time · CVSS 3.1"
    assert all_time["chart"]["datasets"][0]["data"] == [1, 0, 1, 0, 0]
    assert all_time["interval"] is None
    assert unquote(all_time["links"][0]["url"]).endswith("?q=project:infra")
    assert last_year["chart"]["datasets"][0]["data"] == [0, 0, 1, 0, 0]


@pytest.mark.django_db
def test_build_breakdown_all_time_empty_states(
    create_user, create_organization, create_project
):
    """All time still reports missing subscriptions and sources without any CVE."""
    user = create_user()
    org = create_organization("chart-breakdown-all-empty", user=user)
    bare = create_project(name="bare", organization=org)
    quiet = create_project(name="quiet", organization=org, vendors=["missing"])
    request = _request(user, org)

    def breakdown(project):
        return build_breakdown(
            request,
            {
                "source": {"type": "project", "id": str(project.id)},
                "period": "all",
                "group_by": "kev",
            },
        )

    assert breakdown(bare)["empty_message"] == EMPTY_SUBSCRIPTIONS
    assert breakdown(quiet)["empty_message"] == EMPTY_PERIOD
