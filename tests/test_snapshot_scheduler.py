import cti.scheduler as scheduler_module
from cti.config import Settings


def test_snapshot_job_calls_function_with_same_settings(monkeypatch):
    settings = Settings()
    calls = []

    def fake_snapshot(received_settings):
        calls.append(received_settings)
        return "snapshots/test.db"

    monkeypatch.setattr(scheduler_module, "snapshot_sqlite", fake_snapshot)
    scheduler = scheduler_module.build_scheduler(settings)
    job = scheduler.get_job("snapshot")

    assert job is not None
    assert job.func() == "snapshots/test.db"
    assert calls == [settings]


def test_snapshot_job_uses_custom_cron_schedule():
    settings = Settings(snapshot_schedule="15 4 * * 1-5")
    scheduler = scheduler_module.build_scheduler(settings)
    job = scheduler.get_job("snapshot")

    assert job is not None
    fields = {field.name: str(field) for field in job.trigger.fields}
    assert fields["minute"] == "15"
    assert fields["hour"] == "4"
    assert fields["day"] == "*"
    assert fields["month"] == "*"
    assert fields["day_of_week"] == "1-5"
    assert str(job.trigger.timezone) == "UTC"
    assert job.max_instances == 1
    assert job.coalesce is True


def test_snapshot_job_can_be_disabled():
    settings = Settings(snapshot_enabled=False)
    scheduler = scheduler_module.build_scheduler(settings)

    assert scheduler.get_job("snapshot") is None
