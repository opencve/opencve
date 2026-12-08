import logging
import asyncio
import datetime

import aiosmtplib
from airflow.configuration import conf
from airflow.sdk import task

from includes.utils import get_smtp_conf, get_smtp_message


logger = logging.getLogger(__name__)

# Keys copied into the log
LOGGED_SMTP_CONF_KEYS = (
    "hostname",
    "port",
    "use_tls",
    "validate_certs",
    "timeout",
    "username",
    "start_tls",
)


async def send_email(smtp_conf, email):
    logger.info("Sending test email to %s", email)

    message = await get_smtp_message(
        email_to=email,
        subject="SMTP Configuration Test for OpenCVE Scheduler",
        template="email_test",
        context={
            "web_url": conf.get("opencve", "web_base_url"),
            "year": datetime.datetime.now().year,
        },
    )

    await aiosmtplib.send(message, **smtp_conf)


@task
def run(params: dict, **context):
    email_to = params["email"]
    smtp_conf = get_smtp_conf()

    logger.info("Sending an email to %s", email_to)
    logger.info(
        "Current configuration: %s",
        {key: smtp_conf[key] for key in LOGGED_SMTP_CONF_KEYS if key in smtp_conf},
    )

    asyncio.run(send_email(smtp_conf, email_to))

    logger.info("Email sent")
