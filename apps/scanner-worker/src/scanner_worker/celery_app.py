from __future__ import annotations

from celery import Celery

from scanner_core.settings import load_platform_config

RUNTIME = load_platform_config()["config"]

celery_app = Celery(
    "scanner_worker",
    broker=str(RUNTIME["redis_url"]),
    backend=str(RUNTIME["redis_url"]),
    include=["scanner_worker.tasks"],
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)
