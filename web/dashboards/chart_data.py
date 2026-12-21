import json
from datetime import timedelta, timezone as dt_timezone
from urllib.parse import quote

from django.db import connection
from django.db.models import Case, CharField, Count, FloatField, Q, Value, When
from django.db.models.fields.json import KT
from django.db.models.functions import Cast, Greatest, TruncDay, TruncMonth, TruncWeek
from django.urls import reverse
from django.utils import timezone

from authorization.querysets import accessible_projects
from cves.constants import PRODUCT_SEPARATOR
from cves.models import Cve
from cves.search import BadQueryException, MaxFieldsExceededException, Search
from opencve.utils import is_valid_uuid
from projects.services.subscriptions import project_subscription_vendor_keys
from views.models import View

SOURCE_CHOICES = (
    {
        "value": "organization",
        "label": "Organization",
        "help": "Include CVEs matching subscriptions across your organization.",
    },
    {
        "value": "project",
        "label": "Project",
        "help": "Include CVEs matching subscriptions in a specific project.",
    },
    {
        "value": "view",
        "label": "View",
        "help": "Include CVEs matching the filters of a saved view.",
    },
)

PERIODS = ("7d", "15d", "30d", "90d", "365d")
ALL_TIME = "all"
# Only breakdowns accept all time: a trend has no window to bucket or compare.
BREAKDOWN_PERIODS = (*PERIODS, ALL_TIME)
TREND_DEFAULT_PERIOD = "90d"
BREAKDOWN_DEFAULT_PERIOD = ALL_TIME
PERIOD_DELTAS = {
    "7d": timedelta(days=7),
    "15d": timedelta(days=15),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
    "365d": timedelta(days=365),
}
PERIOD_INTERVALS = {
    "7d": "day",
    "15d": "day",
    "30d": "week",
    "90d": "week",
    "365d": "month",
}
PERIOD_LABELS = {
    "7d": "Last 7 days",
    "15d": "Last 15 days",
    "30d": "Last 30 days",
    "90d": "Last 90 days",
    "365d": "Last 12 months",
    ALL_TIME: "All time",
}
INTERVAL_HINTS = {
    "day": "Grouped by day",
    "week": "Grouped by week",
    "month": "Grouped by month",
}
TREND_SUBTITLES = {
    "day": "Published CVEs · daily",
    "week": "Published CVEs · weekly",
    "month": "Published CVEs · monthly",
}

GROUP_BY = (
    "severity_highest",
    "cvss31",
    "cvss40",
    "kev",
    "vendor",
    "product",
    "cwe",
)
GROUP_BY_LABELS = {
    "severity_highest": "Highest CVSS",
    "cvss31": "CVSS 3.1",
    "cvss40": "CVSS 4.0",
    "kev": "KEV",
    "vendor": "Vendor",
    "product": "Product",
    "cwe": "CWE",
}
RANKED_GROUPS = ("vendor", "product", "cwe")
SEVERITY_GROUPS = ("severity_highest", "cvss31", "cvss40")
CHARTS = ("donut", "horizontal_bar", "vertical_bar")
LIMITS = (3, 5, 10)
LEGENDS = ("auto", "top", "bottom", "left", "right", "hidden")
LEGEND_LABELS = {
    "auto": "Auto",
    "top": "Top",
    "bottom": "Bottom",
    "left": "Left",
    "right": "Right",
    "hidden": "Hidden",
}
TREND_DEFAULT_LEGEND = "auto"
BREAKDOWN_DEFAULT_LEGEND = "auto"
SEVERITY_LABELS = ("Critical", "High", "Medium", "Low", "No score")
# Same mapping as the statistics CVSS bars: critical, high, medium, low.
SEVERITY_COLORS = ("#05032d", "#322797", "#3875cb", "#10caf9", "#c5c9d6")
KEV_LABELS = ("In KEV", "Not in KEV")
KEV_COLORS = ("#322797", "#e5e7eb")
SERIES_COLORS = ("#6E56E8", "#3875cb", "#10caf9", "#322797")
RANKED_BAR_COLOR = "#382ca3"
PREVIOUS_COLOR = "#9aa3b2"
DONUT_PALETTE = (
    "#382ca3",
    "#05032d",
    "#322797",
    "#3875cb",
    "#10caf9",
    "#090031",
    "#5a4ec4",
    "#7aa3dc",
    "#1a1460",
    "#8fdffb",
)

CVSS_METRIC = {
    "cvss31": "cvssV3_1",
    "cvss40": "cvssV4_0",
}
HIGHEST_CVSS_METRICS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")

EMPTY_PERIOD = "No CVEs in this period"
EMPTY_SUBSCRIPTIONS = "No subscriptions in this source."
MULTI_MATCH_NOTE = "A CVE can match more than one row."


def period_interval(period):
    """Return the bucket size (day, week or month) used for a period."""
    if period not in PERIOD_INTERVALS:
        raise ValueError(f"Invalid period ({period})")
    return PERIOD_INTERVALS[period]


def default_chart(group_by):
    """Return the chart type used when the breakdown config has none."""
    if group_by in RANKED_GROUPS:
        return "horizontal_bar"
    return "donut"


def accessible_views(request):
    """Saved views the user can chart: public ones and their own private ones."""
    organization = request.current_organization
    return View.objects.filter(
        Q(privacy="public", organization=organization)
        | Q(privacy="private", user=request.user, organization=organization)
    ).order_by("name")


def accessible_active_projects(request):
    """Active projects of the current organization the user can access."""
    return accessible_projects(request.user, request.current_organization).filter(
        active=True
    )


def _as_list(value):
    """Wrap a form value in a list (jQuery serializes a single row as a string)."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _as_bool(value):
    """Read a checkbox value sent either as JSON or by the HTML form."""
    return value in (True, 1, "1", "true", "True", "on")


def _clean_period(value, choices=PERIODS, default=TREND_DEFAULT_PERIOD):
    """Validate the period, using the widget default when it is missing."""
    period = value or default
    if period not in choices:
        raise ValueError(f"Invalid period ({period})")
    return period


def _clean_legend(value, default):
    """Validate the legend position, using the widget default when it is missing."""
    legend = value or default
    if legend not in LEGENDS:
        raise ValueError(f"Invalid legend ({legend})")
    return legend


def legend_form_value(config, default):
    """Legend position preselected in a config form, ignoring invalid values."""
    config = config if isinstance(config, dict) else {}
    legend = config.get("legend") or default
    return legend if legend in LEGENDS else default


def _window(period, now=None):
    """Return (start, end, previous_start, previous_end) for a period ending now."""
    now = now or timezone.now()
    delta = PERIOD_DELTAS[period]
    end = now
    start = end - delta
    return start, end, start - delta, start


def _load_view(request, view_id):
    """Return a saved view the user can read, with a non-empty valid query."""
    if not is_valid_uuid(view_id or ""):
        raise ValueError(f"Invalid view ID ({view_id})")
    view = View.objects.filter(
        id=view_id, organization=request.current_organization
    ).first()
    if not view or (view.privacy == "private" and view.user != request.user):
        raise ValueError(f"View not found ({view_id})")
    if not (view.query or "").strip():
        raise ValueError(f"View query is empty ({view_id})")
    search = Search(view.query, request)
    if not search.validate_parsing():
        raise ValueError(f"Invalid view query ({view_id})")
    return view


def _load_project(request, project_id):
    """Return an active project the user can access."""
    if not is_valid_uuid(project_id or ""):
        raise ValueError(f"Invalid project ID ({project_id})")
    project = (
        accessible_projects(request.user, request.current_organization)
        .filter(id=project_id)
        .first()
    )
    if not project:
        raise ValueError(f"Project not found ({project_id})")
    if not project.active:
        raise ValueError(f"Inactive project ({project_id})")
    return project


def _normalize_series_item(item):
    """Turn one stored source into {"type": ..., "id": ...}, without an id for organization."""
    source_type = item.get("type")
    if source_type == "organization":
        return {"type": "organization"}
    if source_type == "view":
        return {"type": "view", "id": str(item.get("id") or "")}
    if source_type == "project":
        return {"type": "project", "id": str(item.get("id") or "")}
    raise ValueError(f"Invalid source type ({source_type})")


def _require_dict(config):
    if not isinstance(config, dict):
        raise ValueError("Invalid configuration")
    return config


def normalize_series(config):
    """Read the trend series from the form fields or from the stored "series" list."""
    _require_dict(config)
    if config.get("series_type") is not None or "series" not in config:
        types = _as_list(config.get("series_type"))
        view_ids = _as_list(config.get("series_view_id"))
        project_ids = _as_list(config.get("series_project_id"))
        width = max(len(types), len(view_ids), len(project_ids))
        series = []
        for index in range(width):
            source_type = types[index] if index < len(types) else ""
            view_id = view_ids[index] if index < len(view_ids) else ""
            project_id = project_ids[index] if index < len(project_ids) else ""
            if source_type == "view":
                series.append({"type": "view", "id": view_id})
            elif source_type == "project":
                series.append({"type": "project", "id": project_id})
            elif source_type == "organization":
                series.append({"type": "organization"})
            elif source_type:
                raise ValueError(f"Invalid source type ({source_type})")
        return series

    raw_series = config.get("series") or []
    if not isinstance(raw_series, list):
        raise ValueError("Invalid series")
    if not all(isinstance(item, dict) for item in raw_series):
        raise ValueError("Invalid series")
    return [_normalize_series_item(item) for item in raw_series]


def series_form_rows(config):
    """Rows of the trend form, with one organization row for a new widget."""
    try:
        series = normalize_series(config if isinstance(config, dict) else {})
    except ValueError:
        series = []
    if not series:
        return [{"type": "organization", "view_id": "", "project_id": ""}]
    rows = []
    for item in series:
        rows.append(
            {
                "type": item["type"],
                "view_id": item.get("id", "") if item["type"] == "view" else "",
                "project_id": item.get("id", "") if item["type"] == "project" else "",
            }
        )
    return rows


def source_form_values(config):
    """Values preselected in the breakdown source fields, organization for a new widget."""
    config = config if isinstance(config, dict) else {}
    try:
        source = (
            normalize_source(config)
            if (config.get("source") or config.get("source_type"))
            else {"type": "organization"}
        )
    except ValueError:
        source = {"type": "organization"}
    return {
        "type": source.get("type") or "organization",
        "view_id": source.get("id", "") if source.get("type") == "view" else "",
        "project_id": source.get("id", "") if source.get("type") == "project" else "",
    }


def validate_trend_config(config):
    """Check the trend config shape and return the cleaned config to store."""
    series = normalize_series(config)
    if not series:
        raise ValueError("Select at least one series.")
    if len(series) > 4:
        raise ValueError("A trend supports at most 4 series.")
    if sum(1 for item in series if item["type"] == "organization") > 1:
        raise ValueError("Organization subscriptions can only be selected once.")
    period = _clean_period(config.get("period"))
    compare_previous = _as_bool(config.get("compare_previous")) and len(series) == 1
    return {
        "series": series,
        "period": period,
        "compare_previous": compare_previous,
        "legend": _clean_legend(config.get("legend"), TREND_DEFAULT_LEGEND),
    }


def normalize_source(config):
    """Read the breakdown source from the form fields or from the stored "source"."""
    _require_dict(config)
    if config.get("source_type"):
        source_type = config.get("source_type")
        if source_type == "view":
            return {"type": "view", "id": str(config.get("source_view_id") or "")}
        if source_type == "project":
            return {"type": "project", "id": str(config.get("source_project_id") or "")}
        if source_type == "organization":
            return {"type": "organization"}
        raise ValueError(f"Invalid source type ({source_type})")
    source = config.get("source") or {}
    if not isinstance(source, dict):
        raise ValueError("Invalid source")
    return _normalize_series_item(source)


def validate_breakdown_config(config):
    """Check the breakdown config shape and return the cleaned config to store."""
    source = normalize_source(config)
    period = _clean_period(
        config.get("period"), BREAKDOWN_PERIODS, BREAKDOWN_DEFAULT_PERIOD
    )
    group_by = config.get("group_by") or ""
    if group_by not in GROUP_BY:
        raise ValueError(f"Invalid group by ({group_by})")
    chart = config.get("chart") or default_chart(group_by)
    if chart not in CHARTS:
        raise ValueError(f"Invalid chart ({chart})")
    raw_limit = config.get("limit", 5)
    try:
        limit = int(raw_limit)
    except (TypeError, ValueError):
        raise ValueError(f"Invalid limit ({raw_limit})")
    if group_by in RANKED_GROUPS and limit not in LIMITS:
        raise ValueError(f"Invalid limit ({raw_limit})")
    if group_by not in RANKED_GROUPS:
        limit = 5
    return {
        "source": source,
        "period": period,
        "group_by": group_by,
        "chart": chart,
        "limit": limit,
        "legend": _clean_legend(config.get("legend"), BREAKDOWN_DEFAULT_LEGEND),
    }


def _matching_query(source_type, label, query, period):
    """CVE search query behind "View matching CVEs", or None for organization."""
    if source_type == "view":
        base = f"({query})"
    elif source_type == "project":
        base = f"project:{label}"
    else:
        return None
    if period == ALL_TIME:
        return base
    return f"{base} AND created<={period}"


def _search_url(query):
    return f"{reverse('cves')}?q={quote(query)}"


class ResolvedSource:
    """A chart source: its label, its CVE queryset and its search link."""

    def __init__(self, label, queryset, link, no_subscriptions):
        self.label = label
        self.queryset = queryset
        self.link = link
        self.no_subscriptions = no_subscriptions


def resolve_source(request, source, period):
    """Check access to a source and return the CVEs it covers.

    A source without subscriptions gets no queryset, so it never falls back to
    the whole CVE table.
    """
    source_type = source["type"]
    if source_type == "view":
        view = _load_view(request, source.get("id"))
        try:
            queryset = Search(view.query, request).query
        except (BadQueryException, MaxFieldsExceededException) as exc:
            raise ValueError(str(exc)) from exc
        link = _search_url(_matching_query("view", view.name, view.query, period))
        return ResolvedSource(view.name, queryset, link, False)

    if source_type == "project":
        project = _load_project(request, source.get("id"))
        keys = project_subscription_vendor_keys(project)
        link = _search_url(_matching_query("project", project.name, "", period))
        if not keys:
            return ResolvedSource(project.name, None, link, True)
        return ResolvedSource(
            project.name,
            Cve.objects.filter(vendors__has_any_keys=keys),
            link,
            False,
        )

    if source_type == "organization":
        keys = request.current_organization.get_projects_vendors(request.user)
        if not keys:
            return ResolvedSource("Organization subscriptions", None, None, True)
        return ResolvedSource(
            "Organization subscriptions",
            Cve.objects.filter(vendors__has_any_keys=keys),
            None,
            False,
        )

    raise ValueError(f"Invalid source type ({source_type})")


def _floor_bucket(moment, interval):
    """Return the UTC start of the day, week (Monday) or month holding a moment."""
    moment = moment.astimezone(dt_timezone.utc)
    midnight = moment.replace(hour=0, minute=0, second=0, microsecond=0)
    if interval == "day":
        return midnight
    if interval == "week":
        return midnight - timedelta(days=midnight.weekday())
    return midnight.replace(day=1)


def _advance_bucket(moment, interval):
    """Return the start of the next bucket."""
    if interval == "day":
        return moment + timedelta(days=1)
    if interval == "week":
        return moment + timedelta(days=7)
    if moment.month == 12:
        return moment.replace(year=moment.year + 1, month=1)
    return moment.replace(month=moment.month + 1)


def bucket_starts(start, end, interval):
    """Every bucket start between start and end, including the partial ones at both ends."""
    if start >= end:
        return []
    cursor = _floor_bucket(start, interval)
    last = _floor_bucket(end - timedelta(microseconds=1), interval)
    buckets = []
    while cursor <= last:
        buckets.append(cursor)
        cursor = _advance_bucket(cursor, interval)
    return buckets


def _truncate(interval):
    """Database expression grouping created_at by day, week or month in UTC."""
    if interval == "day":
        return TruncDay("created_at", tzinfo=dt_timezone.utc)
    if interval == "week":
        return TruncWeek("created_at", tzinfo=dt_timezone.utc)
    return TruncMonth("created_at", tzinfo=dt_timezone.utc)


def _bucket_label(moment, interval):
    """English axis label ("Jun 14" or "Jun 2026"), whatever the server locale."""
    moment = moment.astimezone(dt_timezone.utc)
    month = (
        "Jan",
        "Feb",
        "Mar",
        "Apr",
        "May",
        "Jun",
        "Jul",
        "Aug",
        "Sep",
        "Oct",
        "Nov",
        "Dec",
    )[moment.month - 1]
    if interval == "month":
        return f"{month} {moment.year}"
    return f"{month} {moment.day}"


def _counts_by_bucket(queryset, start, end, interval):
    """Count CVEs published per bucket, in the database, keyed by bucket start."""
    rows = (
        queryset.filter(created_at__gte=start, created_at__lt=end)
        .annotate(bucket=_truncate(interval))
        .values("bucket")
        .annotate(total=Count("id"))
        .order_by("bucket")
    )
    counts = {}
    for row in rows:
        bucket = row["bucket"]
        if bucket is None:
            continue
        if timezone.is_naive(bucket):
            bucket = timezone.make_aware(bucket, dt_timezone.utc)
        counts[_floor_bucket(bucket, interval)] = row["total"]
    return counts


def _aligned_counts(counts, buckets):
    """One count per bucket, with 0 for the buckets that have no CVE."""
    return [counts.get(bucket, 0) for bucket in buckets]


def build_trend(request, config, now=None):
    """Build the CVE trend payload: subtitle, chart data, links or an empty message."""
    cleaned = validate_trend_config(config)
    period = cleaned["period"]
    interval = period_interval(period)
    start, end, previous_start, previous_end = _window(period, now)
    current_buckets = bucket_starts(start, end, interval)
    previous_buckets = bucket_starts(previous_start, previous_end, interval)

    resolved = [resolve_source(request, item, period) for item in cleaned["series"]]
    if resolved and all(item.no_subscriptions for item in resolved):
        return _empty_payload(EMPTY_SUBSCRIPTIONS, TREND_SUBTITLES[interval])

    datasets = []
    links = []
    any_current = 0
    any_previous = 0
    single = len(resolved) == 1
    for index, source in enumerate(resolved):
        if source.no_subscriptions or source.queryset is None:
            current = [0] * len(current_buckets)
            previous = [0] * len(previous_buckets)
        else:
            current_counts = _counts_by_bucket(source.queryset, start, end, interval)
            current = _aligned_counts(current_counts, current_buckets)
            previous_counts = _counts_by_bucket(
                source.queryset, previous_start, previous_end, interval
            )
            previous = _aligned_counts(previous_counts, previous_buckets)
        any_current += sum(current)
        any_previous += sum(previous)
        datasets.append(
            {
                "label": (
                    "Current period" if cleaned["compare_previous"] else source.label
                ),
                "data": current,
                "color": SERIES_COLORS[index % len(SERIES_COLORS)],
                "fill": single,
                "dashed": False,
            }
        )
        if cleaned["compare_previous"]:
            width = len(current)
            if len(previous) < width:
                previous = previous + [0] * (width - len(previous))
            else:
                previous = previous[:width]
            datasets.append(
                {
                    "label": "Previous period",
                    "data": previous,
                    "color": PREVIOUS_COLOR,
                    "fill": False,
                    "dashed": True,
                }
            )
        if source.link:
            links.append({"label": source.label, "url": source.link})

    show_previous = cleaned["compare_previous"]
    if any_current == 0 and (not show_previous or any_previous == 0):
        return _empty_payload(EMPTY_PERIOD, TREND_SUBTITLES[interval])

    return {
        "empty_message": None,
        "subtitle": TREND_SUBTITLES[interval],
        "interval": interval,
        "chart": {
            "chart": "area" if single else "line",
            "labels": [_bucket_label(bucket, interval) for bucket in current_buckets],
            "datasets": datasets,
            "center_total": None,
            "legend": cleaned["legend"],
        },
        "links": links if not (single and resolved[0].link is None) else [],
        "multi_match_note": None,
    }


def _id_subquery(queryset):
    """SQL and parameters selecting the ids of a queryset, for the ranked raw query."""
    return queryset.order_by().values("id").query.sql_with_params()


def _cvss_score(metric):
    """Numeric CVSS score of one metric version, NULL when the CVE has none."""
    return Cast(KT(f"metrics__{metric}__data__score"), FloatField())


def _severity_counts(queryset, group_by):
    """Count CVEs per severity band, always returning the five bands in order."""
    if group_by == "severity_highest":
        # PostgreSQL GREATEST skips NULLs, like get_highest_cvss.
        score = Greatest(*[_cvss_score(metric) for metric in HIGHEST_CVSS_METRICS])
    else:
        score = _cvss_score(CVSS_METRIC[group_by])
    rows = (
        queryset.order_by()
        .annotate(chart_score=score)
        .annotate(
            chart_band=Case(
                When(chart_score__gte=9, then=Value("Critical")),
                When(chart_score__gte=7, then=Value("High")),
                When(chart_score__gte=4, then=Value("Medium")),
                When(chart_score__gte=0, then=Value("Low")),
                default=Value("No score"),
                output_field=CharField(),
            )
        )
        .values("chart_band")
        .annotate(total=Count("id", distinct=True))
    )
    counts = {row["chart_band"]: row["total"] for row in rows}
    return list(SEVERITY_LABELS), [counts.get(label, 0) for label in SEVERITY_LABELS]


def _kev_counts(queryset):
    """Count CVEs listed in CISA KEV and the others."""
    totals = (
        queryset.order_by()
        .annotate(kev_date=KT("metrics__kev__data__dateAdded"))
        .aggregate(
            total=Count("id", distinct=True),
            in_kev=Count("id", distinct=True, filter=Q(kev_date__isnull=False)),
        )
    )
    return list(KEV_LABELS), [totals["in_kev"], totals["total"] - totals["in_kev"]]


def _ranked_counts(queryset, kind, limit):
    """Top vendors, products or CWEs, counting a CVE once per distinct value."""
    # Raw SQL: each CVE stores its vendors, products and CWEs in a JSON array.
    # Counting per element needs jsonb_array_elements_text in a LATERAL join,
    # then a filter and GROUP BY on the element, which the ORM cannot express.
    id_sql, id_params = _id_subquery(queryset)
    prefix_params = []
    suffix_params = []
    if kind == "cwe":
        value_sql = "item"
        extra_where = ""
        column = "c.weaknesses"
    elif kind == "product":
        value_sql = "SPLIT_PART(item, %s, 2)"
        extra_where = "AND item LIKE %s"
        prefix_params = [PRODUCT_SEPARATOR]
        suffix_params = [f"%{PRODUCT_SEPARATOR}%"]
        column = "c.vendors"
    else:
        value_sql = "item"
        extra_where = "AND item NOT LIKE %s"
        suffix_params = [f"%{PRODUCT_SEPARATOR}%"]
        column = "c.vendors"

    query = f"""
        SELECT label, COUNT(*)::int AS n
        FROM (
            SELECT DISTINCT c.id, {value_sql} AS label
            FROM opencve_cves c
            CROSS JOIN LATERAL jsonb_array_elements_text({column}) AS item
            WHERE c.id IN ({id_sql})
            {extra_where}
        ) expanded
        WHERE label <> ''
        GROUP BY label
        ORDER BY n DESC, label ASC
        LIMIT %s
    """
    params = [*prefix_params, *id_params, *suffix_params, limit]
    with connection.cursor() as cursor:
        cursor.execute(query, params)
        rows = cursor.fetchall()
    return [row[0] for row in rows], [row[1] for row in rows]


def _bucket_colors(group_by, chart, labels):
    """Colors of the breakdown bars or slices, matching the statistics page."""
    if group_by in SEVERITY_GROUPS:
        return list(SEVERITY_COLORS)
    if group_by == "kev":
        return list(KEV_COLORS)
    if chart == "donut":
        return [
            DONUT_PALETTE[index % len(DONUT_PALETTE)] for index in range(len(labels))
        ]
    return [RANKED_BAR_COLOR] * len(labels)


def _empty_payload(message, subtitle):
    """Payload of a widget that shows a message instead of a chart."""
    return {
        "empty_message": message,
        "subtitle": subtitle,
        "interval": None,
        "chart": None,
        "links": [],
        "multi_match_note": None,
    }


def build_breakdown(request, config, now=None):
    """Build the CVE breakdown payload: subtitle, chart data, links or an empty message."""
    cleaned = validate_breakdown_config(config)
    period = cleaned["period"]
    source = resolve_source(request, cleaned["source"], period)
    group_label = GROUP_BY_LABELS[cleaned["group_by"]]
    subtitle = f"{source.label} · {PERIOD_LABELS[period]} · {group_label}"
    if source.no_subscriptions or source.queryset is None:
        return _empty_payload(EMPTY_SUBSCRIPTIONS, subtitle)

    queryset = source.queryset
    if period != ALL_TIME:
        start, end, _previous_start, _previous_end = _window(period, now)
        queryset = queryset.filter(created_at__gte=start, created_at__lt=end)
    if not queryset.exists():
        return _empty_payload(EMPTY_PERIOD, subtitle)

    group_by = cleaned["group_by"]
    if group_by in SEVERITY_GROUPS:
        labels, data = _severity_counts(queryset, group_by)
    elif group_by == "kev":
        labels, data = _kev_counts(queryset)
    else:
        labels, data = _ranked_counts(queryset, group_by, cleaned["limit"])
        if not labels:
            return _empty_payload(EMPTY_PERIOD, subtitle)

    chart = cleaned["chart"]
    center_total = sum(data) if chart == "donut" else None
    links = []
    if source.link:
        links.append({"label": source.label, "url": source.link})
    return {
        "empty_message": None,
        "subtitle": subtitle,
        "interval": PERIOD_INTERVALS.get(period),
        "chart": {
            "chart": chart,
            "labels": labels,
            "datasets": [
                {
                    "label": "CVEs",
                    "data": data,
                    "color": RANKED_BAR_COLOR,
                    "colors": _bucket_colors(group_by, chart, labels),
                    "fill": False,
                    "dashed": False,
                }
            ],
            "center_total": center_total,
            "legend": cleaned["legend"],
        },
        "links": links,
        "multi_match_note": MULTI_MATCH_NOTE if group_by in RANKED_GROUPS else None,
    }


def chart_json(chart):
    return json.dumps(chart or {})
