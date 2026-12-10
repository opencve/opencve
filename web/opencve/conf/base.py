"""
Use the `opencve/conf/.env` file to customize the required settings
and the `opencve/conf/settings.py` file to override the other ones.
"""

import environ

from pathlib import Path

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env()
env.prefix = "OPENCVE_"
environ.Env.read_env(BASE_DIR / "opencve/conf/.env")

SECRET_KEY = env.str("SECRET_KEY", default="change_me")
DEBUG = False

ALLOWED_HOSTS = ["*"]


# Application definition
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.humanize",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.postgres",
    "django_extensions",
    "django_prometheus",
    "allauth",
    "allauth.account",
    "allauth.mfa",
    "allauth.socialaccount",
    "auditlog",
    "crispy_forms",
    "crispy_bootstrap3",
    "debug_toolbar",
    "hijack",
    "hijack.contrib.admin",
    "rest_framework",
    "drf_spectacular",
    "dashboards",
    "changes",
    "cves",
    "onboarding",
    "authorization",
    "organizations",
    "projects",
    "users",
    "views",
]

MIDDLEWARE = [
    "django_prometheus.middleware.PrometheusBeforeMiddleware",
    "debug_toolbar.middleware.DebugToolbarMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "hijack.middleware.HijackUserMiddleware",
    "cves.middlewares.SanitizeInputMiddleware",
    "onboarding.middlewares.OnboardingMiddleware",
    "organizations.middlewares.OrganizationMiddleware",
    "auditlog.middleware.AuditlogMiddleware",
    "django_prometheus.middleware.PrometheusAfterMiddleware",
]

ROOT_URLCONF = "opencve.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "opencve.context_processors.canonical_url_context",
                "opencve.context_processors.feature_flags",
                "opencve.context_processors.opencve_version",
                "authorization.context_processors.accessible_projects_for_request",
            ],
        },
    },
]

WSGI_APPLICATION = "opencve.wsgi.application"

AUTHENTICATION_BACKENDS = [
    "django.contrib.auth.backends.ModelBackend",
    "allauth.account.auth_backends.AuthenticationBackend",
]

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "DEBUG",
    },
    "loggers": {
        "xmlschema": {"level": "WARNING"},
        "elementpath": {"level": "WARNING"},
    },
}

# Database
DATABASES = {
    "default": env.db(
        "DATABASE_URL",
        default="postgresql://username:password@example.com:5432/opencve_web",
    )
}
DATABASES["default"]["ENGINE"] = "django_prometheus.db.backends.postgresql"

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]

# Password hashers
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
    "django.contrib.auth.hashers.ScryptPasswordHasher",
    "django.contrib.auth.hashers.BCryptPasswordHasher",
]

# Internationalization
LANGUAGE_CODE = "en-us"

TIME_ZONE = "UTC"

USE_I18N = True

USE_TZ = True


# Static files (CSS, JavaScript, Images)
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = "/app/static/"

# Default primary key field type
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Template used by Django-Crispy
CRISPY_TEMPLATE_PACK = "bootstrap3"

# Redirection page for authentication
LOGIN_REDIRECT_URL = "home"
LOGOUT_REDIRECT_URL = "cves"
LOGIN_URL = "account_login"

# User settings
AUTH_USER_MODEL = "users.User"
ACCOUNT_CHANGE_EMAIL = True
ACCOUNT_SIGNUP_FIELDS = ["email*", "username*", "password1*", "password2*"]
ACCOUNT_EMAIL_VERIFICATION = "mandatory"
ACCOUNT_EMAIL_SUBJECT_PREFIX = "[OpenCVE] "
ACCOUNT_LOGOUT_REDIRECT_URL = "account_login"
ACCOUNT_LOGIN_METHODS = {"username", "email"}
ACCOUNT_FORMS = {
    "login": "users.forms.LoginForm",
    "signup": "users.forms.RegisterForm",
    "reset_password": "users.forms.PasswordResetForm",
    "reset_password_from_key": "users.forms.SetPasswordForm",
}
SOCIALACCOUNT_FORMS = {"signup": "users.forms.CustomSocialSignupForm"}
SOCIALACCOUNT_AUTO_SIGNUP = False
SOCIALACCOUNT_EMAIL_REQUIRED = False
SOCIALACCOUNT_EMAIL_AUTHENTICATION = True
SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT = True
ACCOUNT_ADAPTER = "users.adapters.AccountAdapter"
SOCIALACCOUNT_ADAPTER = "users.adapters.SocialAccountAdapter"

# Number of reverse proxies in front of Gunicorn that append to X-Forwarded-For.
# Allauth uses it to find the client IP for rate limiting.
ALLAUTH_TRUSTED_PROXY_COUNT = env.int("TRUSTED_PROXY_COUNT", default=1)

# Audit Logs
# serialize_data=True (with serialize_auditlog_fields_only=True) for org-scoped models
# so DELETE entries store serialized_data and can be included in organization audit log view
AUDITLOG_INCLUDE_TRACKING_MODELS = (
    {"model": "dashboards.Dashboard", "exclude_fields": ["updated_at"]},
    {"model": "organizations.Organization", "exclude_fields": ["updated_at"]},
    {
        "model": "organizations.Membership",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.CveTracker",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "organizations.OrganizationAPIToken",
        "mask_fields": ["token_hash"],
        "exclude_fields": ["last_used_at", "updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.Project",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.ProjectMembership",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.Notification",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.Automation",
        "exclude_fields": ["updated_at", "last_execution_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.CveComment",
        "exclude_fields": ["updated_at", "edited"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {"model": "users.UserTag", "exclude_fields": ["updated_at"]},
    {"model": "users.CveTag", "exclude_fields": ["updated_at"]},
    {
        "model": "views.View",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "users.User",
        "mask_fields": ["password"],
        "exclude_fields": ["updated_at"],
    },
)

# Email backend
EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"

# Internal IPs
INTERNAL_IPS = ["127.0.0.1"]
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.BasicAuthentication",
        "rest_framework.authentication.SessionAuthentication",
        "opencve.api.v1.authentication.OrganizationTokenAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "opencve.api.v1.permissions.IsAuthenticatedOrOrganizationToken"
    ],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 10,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "EXCEPTION_HANDLER": "opencve.api.exceptions.api_exception_handler",
}

SPECTACULAR_SETTINGS = {
    "TITLE": "OpenCVE API v2",
    "DESCRIPTION": "OpenCVE REST API v2.",
    "VERSION": "2.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "SWAGGER_UI_SETTINGS": {
        "persistAuthorization": True,
        "tryItOutEnabled": True,
    },
    "ENUM_NAME_OVERRIDES": {},
    "COMPONENT_SPLIT_REQUEST": True,
}

# Enforce per-endpoint scopes on tokens
API_SCOPES_ENABLED = env.bool("API_SCOPES_ENABLED", default=False)

# Paths to the form class used on the organization tokens page
ORGANIZATION_TOKEN_FORM_CLASS = "organizations.forms.OrganizationAPITokenForm"

# Paths to the view class used on the organization tokens page
ORGANIZATION_TOKENS_VIEW_CLASS = "organizations.views.OrganizationEditTokensView"

# Authorization (ACL)
AUTHORIZATION_PROJECT_PERMISSION_SOURCES = [
    "authorization.resolvers.sources.OrgImplicitPermissionSource",
    "authorization.resolvers.sources.DirectProjectMembershipSource",
]
AUTHORIZATION_ACCESSIBLE_PROJECTS_QUERYSET_EXTENSIONS = []

# Number of days to keep the activation link active
ACCOUNT_EMAIL_CONFIRMATION_EXPIRE_DAYS = 7

# The default protocol used for when generating accounts URLs
ACCOUNT_DEFAULT_HTTP_PROTOCOL = "http"

# Number of vendors and products to display the CVE listing
COUNT_EXCERPT = 3

# The local folder where the repository `opencve-kb` is cloned
KB_REPO_PATH = env.str("KB_REPO_PATH", default="/path/to/kb")

# The local folder where the repository `cvelistV5` is cloned
MITRE_REPO_PATH = env.str("MITRE_REPO_PATH", default="/path/to/mitre")

# The local folder where the repository `opencve-nvd` is cloned
NVD_REPO_PATH = env.str("NVD_REPO_PATH", default="/path/to/nvd")

# The local folder where the repository `opencve-redhat` is cloned
REDHAT_REPO_PATH = env.str("REDHAT_REPO_PATH", default="/path/to/redhat")

# The local folder where the repository `vulnrichment` is cloned
VULNRICHMENT_REPO_PATH = env.str(
    "VULNRICHMENT_REPO_PATH", default="/path/to/vulnrichment"
)

# OpenCVE v1 database URI, used to migrate data from v1 to v2
V1_DATABASE = env.db(
    "V1_DATABASE",
    default="postgresql://username:password@example.com:5432/opencve_v1",
)

# Redirect user to onboarding view if they do not belong to an organization
ENABLE_ONBOARDING = True

# Allow new account registration (regular signup and social signup)
ENABLE_REGISTER = True

# Maximum number of fields to allow in a CVE Advanced Search query
CVES_ADVANCED_SEARCH_MAX_FIELDS = 5

# Seconds for webhook/Slack "Try notification" HTTP requests
NOTIFICATION_TRY_TIMEOUT = 30

# Internal networks (CIDR notation) that webhook and Slack notifications can target.
# Private and reserved addresses are rejected by default to prevent SSRF, so only
# list the networks that the users allowed to manage notifications can safely reach.
NOTIFICATION_ALLOWED_INTERNAL_NETWORKS = env.list(
    "NOTIFICATION_ALLOWED_INTERNAL_NETWORKS", default=[]
)

# Base URL
WEB_BASE_URL = env.str("WEB_BASE_URL", default="https://app.opencve.io")

# OpenCVE version displayed to logged in users in the footer of the web interface.
# The Docker images provide it with the `OPENCVE_VERSION` variable, other
# installations read it from the `VERSION` file at the root of the repository.
_version_file = BASE_DIR.parent / "VERSION"
OPENCVE_VERSION = env.str("VERSION", default="") or (
    _version_file.read_text().strip() if _version_file.is_file() else ""
)
