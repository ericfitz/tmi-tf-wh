"""Tests for the async worker pool."""

import asyncio
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import ANY, MagicMock, patch

import pytest  # pyright: ignore[reportMissingImports] # ty:ignore[unresolved-import]
from test_invocation import FakeTMI

from tmi_tf import invocation as inv
from tmi_tf.analyzer import AnalysisResult, FanoutTarget
from tmi_tf.config import Config
from tmi_tf.invocation import InvocationState
from tmi_tf.job import Job, child_job_id
from tmi_tf.llm_profiles import LLMProfile
from tmi_tf.providers.memory import MemoryQueueProvider
from tmi_tf.tmi_client_wrapper import STATUS_NOTE_NAME, AnalysisAborted
from tmi_tf.worker import WorkerPool, _is_message_expired


class TestMessageExpiry:
    def test_fresh_message_not_expired(self):
        enqueued = datetime.now(UTC) - timedelta(hours=1)
        assert _is_message_expired(enqueued.isoformat(), max_age_hours=24) is False

    def test_old_message_expired(self):
        enqueued = datetime.now(UTC) - timedelta(hours=25)
        assert _is_message_expired(enqueued.isoformat(), max_age_hours=24) is True

    def test_exactly_at_boundary(self):
        enqueued = datetime.now(UTC) - timedelta(hours=24)
        assert _is_message_expired(enqueued.isoformat(), max_age_hours=24) is True


class TestWorkerPool:
    def test_init(self):
        pool = WorkerPool(
            queue_client=MagicMock(),
            config=MagicMock(
                max_concurrent_jobs=3, job_timeout=3600, max_message_age_hours=24
            ),
        )
        assert pool.max_concurrent == 3

    def test_get_status_empty(self):
        pool = WorkerPool(
            queue_client=MagicMock(),
            config=MagicMock(
                max_concurrent_jobs=3, job_timeout=3600, max_message_age_hours=24
            ),
        )
        status = pool.get_status()
        assert status["active_count"] == 0
        assert status["max_concurrent"] == 3

    def test_consume_uses_job_timeout_as_visibility(self):
        """Visibility must cover the whole job or SQS/OCI redeliver it mid-run."""
        import asyncio

        queue = MagicMock()
        queue.consume.return_value = []
        pool = WorkerPool(
            queue_client=queue,
            config=MagicMock(
                max_concurrent_jobs=3, job_timeout=1234, max_message_age_hours=24
            ),
        )
        asyncio.run(pool._poll_and_dispatch())
        queue.consume.assert_called_once_with(max_messages=3, visibility_timeout=1234)


def _pool():
    config = Config()
    config.webhook_secret = "s"
    config.llm_profiles = {
        "test": LLMProfile("test", "oci", "m", "oci"),
        "other": LLMProfile("other", "oci", "m2", "oci"),
    }
    config.llm_profile = "test"
    queue = MemoryQueueProvider()
    return WorkerPool(queue, config), queue


def _job(**kw):
    defaults = {
        "job_id": "p1",
        "threat_model_id": "tm1",
        "event_type": "addon.invoked",
        "enqueued_at": datetime.now(UTC),
        "callback_url": "https://cb",
    }
    defaults.update(kw)
    return Job(**defaults)


def _child(job_id, siblings, **kw):
    return _job(
        job_id=job_id,
        environment=job_id.split(":")[1],
        siblings=siblings,
        deadline=datetime.now(UTC) + timedelta(hours=1),
        **kw,
    )


AWS_ID = child_job_id("p1", "r1", "aws")
AWS_PUBLIC_ID = child_job_id("p1", "r1", "aws-public")
GCP_PUBLIC_ID = child_job_id("p1", "r1", "gcp-public")


class TestFanout:
    def test_parent_enqueues_children_and_completes(self):
        pool, queue = _pool()
        queue.delete = MagicMock(wraps=queue.delete)
        targets = [
            FanoutTarget("r1", "u", "aws-public"),
            FanoutTarget("r1", "u", "gcp-public"),
        ]
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.resolve_fanout_targets", return_value=targets),
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
            patch("tmi_tf.worker.open_invocation") as open_inv,
            patch("tmi_tf.worker.mark_child") as mark,
        ):
            asyncio.run(
                pool._run_job(
                    _job(
                        scope="all",
                        invocation_id="inv1",
                        event_type="addon.invoked",
                        threat_model_id="tm1",
                    ),
                    receipt="rc",
                )
            )
        bodies = [m.body for m in queue.consume(max_messages=10)]
        assert sorted(b["environment"] for b in bodies) == ["aws-public", "gcp-public"]
        assert all(
            b["job_id"].startswith("p1:") and b["repo_id"] == "r1" for b in bodies
        )
        assert all(b["callback_url"] == "https://cb" for b in bodies)
        assert all(
            sorted(b["siblings"]) == [AWS_PUBLIC_ID, GCP_PUBLIC_ID] for b in bodies
        )
        assert all(b["deadline"] for b in bodies)
        assert all(b["invocation_id"] == "inv1" for b in bodies)
        assert all(b["event_type"] == "addon.invoked" for b in bodies)
        assert all(b["threat_model_id"] == "tm1" for b in bodies)
        cb_cls.return_value.send_status.assert_any_call(
            "in_progress", "enqueued 2 of 2 environment jobs"
        )
        queue.delete.assert_called_once_with("rc")
        open_inv.assert_called_once()
        args = open_inv.call_args.args
        assert args[1:3] == ("tm1", "p1")
        assert sorted(args[3]) == [AWS_PUBLIC_ID, GCP_PUBLIC_ID]
        mark.assert_not_called()

    @pytest.mark.parametrize(
        "targets",
        [
            [FanoutTarget("r1", "u", ""), FanoutTarget("r2", "u", "")],
            [FanoutTarget("r1", "u", "prod"), FanoutTarget("r2", "u", "prod")],
            [FanoutTarget("r1", "u", "a/prod"), FanoutTarget("r1", "u", "a_prod")],
        ],
        ids=["no-environments", "same-name", "same-key"],
    )
    def test_invocation_stays_open_until_every_child_reports(self, targets):
        """#116: siblings must not share a job id or a status-note key."""
        pool, queue = _pool()
        tmi = FakeTMI()
        tmi.update_status_note = MagicMock()  # pyright: ignore[reportAttributeAccessIssue]
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch("tmi_tf.worker.resolve_fanout_targets", return_value=targets),
            patch("tmi_tf.worker.AddonCallback"),
        ):
            asyncio.run(pool._run_job(_job(scope="all"), receipt="rc"))
            jobs = [
                Job.from_queue_message(m.body) for m in queue.consume(max_messages=10)
            ]
            assert len(jobs) == 2
            assert all(j.invocation_key == "p1" for j in jobs)
            # Job ids name temporary directories, so a path must not leak in.
            assert not any("/" in j.job_id for j in jobs)
            asyncio.run(pool._finish_child(jobs[0], "success"))
            assert inv.read_state(tmi, "tm1").open
            asyncio.run(pool._finish_child(jobs[1], "success"))
            assert not inv.read_state(tmi, "tm1").open

    def test_parent_publish_failure_continues_and_completes(self):
        pool, queue = _pool()
        targets = [
            FanoutTarget("r1", "u", "aws-public"),
            FanoutTarget("r1", "u", "gcp-public"),
        ]
        real_publish = queue.publish
        calls = {"n": 0}

        def flaky_publish(message):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("boom")
            return real_publish(message)

        queue.publish = MagicMock(side_effect=flaky_publish)
        tmi = MagicMock()
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch("tmi_tf.worker.resolve_fanout_targets", return_value=targets),
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
            patch("tmi_tf.worker.open_invocation") as open_inv,
            patch("tmi_tf.worker.mark_child") as mark,
        ):
            asyncio.run(pool._run_job(_job(scope="all"), receipt="rc"))
        bodies = [m.body for m in queue.consume(max_messages=10)]
        assert len(bodies) == 1
        assert bodies[0]["environment"] == "gcp-public"
        assert tmi.update_status_note.call_args.args[0] == "tm1"
        assert "aws-public" in tmi.update_status_note.call_args.args[1]
        cb_cls.return_value.send_status.assert_any_call(
            "in_progress", "enqueued 1 of 2 environment jobs"
        )
        open_inv.assert_called_once()
        mark.assert_any_call(ANY, "tm1", AWS_PUBLIC_ID, "failed")

    def test_parent_closes_invocation_when_all_enqueues_fail(self):
        pool, queue = _pool()
        targets = [
            FanoutTarget("r1", "u", "aws-public"),
            FanoutTarget("r1", "u", "gcp-public"),
        ]
        queue.publish = MagicMock(side_effect=RuntimeError("boom"))
        tmi = MagicMock()
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch("tmi_tf.worker.resolve_fanout_targets", return_value=targets),
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
            patch("tmi_tf.worker.open_invocation") as open_inv,
            patch("tmi_tf.worker.mark_child") as mark,
            patch("tmi_tf.worker.close_invocation") as close,
        ):
            asyncio.run(pool._run_job(_job(scope="all"), receipt="rc"))
        open_inv.assert_called_once()
        assert mark.call_count == 2
        close.assert_called_once_with(
            ANY,
            "tm1",
            f"Invocation complete: 0 succeeded, 2 failed ({AWS_PUBLIC_ID}, {GCP_PUBLIC_ID})",
        )
        cb_cls.return_value.send_status.assert_any_call(
            "failed", f"0 succeeded, 2 failed ({AWS_PUBLIC_ID}, {GCP_PUBLIC_ID})"
        )
        assert "tm1" not in pool._watchdogs

    def test_parent_with_no_targets_completes_without_enqueue(self):
        pool, queue = _pool()
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.resolve_fanout_targets", return_value=[]),
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
            patch("tmi_tf.worker.open_invocation") as open_inv,
            patch("tmi_tf.worker.mark_child"),
        ):
            asyncio.run(pool._run_job(_job(scope="zzz"), receipt="rc"))
        assert queue.consume(max_messages=10) == []
        cb_cls.return_value.send_status.assert_any_call(
            "completed", "no environments matched"
        )
        open_inv.assert_not_called()

    def test_child_runs_analysis_with_environment_and_note_name(self):
        pool, _ = _pool()
        tmi = MagicMock()
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ) as ra,
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {}),
            ),
        ):
            asyncio.run(
                pool._run_job(
                    _job(
                        job_id="p1:aws-public",
                        repo_id="r1",
                        environment="aws-public",
                        repo_name="o_r",
                    ),
                    receipt="rc",
                )
            )
        assert ra.call_args.kwargs["environment"] == "aws-public"
        assert ra.call_args.kwargs["repo_id"] == "r1"
        assert tmi.status_note_name == f"{STATUS_NOTE_NAME} - o_r - aws-public"

    def test_child_whole_repo_note_named_after_repo(self):
        pool, _ = _pool()
        tmi = MagicMock(status_note_name="Analysis Status")
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ),
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {}),
            ),
        ):
            asyncio.run(
                pool._run_job(_job(environment="", repo_name="o_r"), receipt="rc")
            )
        assert tmi.status_note_name == f"{STATUS_NOTE_NAME} - o_r"


class TestCompletion:
    def _run_child(self, pool, job, result_success=True, raise_exc=None, gaps=None):
        tmi = MagicMock()
        result = AnalysisResult(
            success=result_success,
            errors=["boom"] if not result_success else [],
            gaps=gaps or [],
        )
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch(
                "tmi_tf.worker.run_analysis", return_value=result, side_effect=raise_exc
            ),
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            asyncio.run(pool._run_job(job, receipt="rc"))
        return cb_cls.return_value

    def test_all_children_succeed_sends_completed_once(self):
        pool, _queue = _pool()
        sibs = ["p1:aws", "p1:gcp"]
        states = iter(
            [
                InvocationState("p1", True, None, {"p1_aws": "success"}),
                InvocationState(
                    "p1", True, None, {"p1_aws": "success", "p1_gcp": "success"}
                ),
            ]
        )
        with (
            patch(
                "tmi_tf.worker.mark_child", side_effect=lambda *a: next(states)
            ) as mark,
            patch("tmi_tf.worker.close_invocation") as close,
        ):
            cb1 = self._run_child(pool, _child("p1:aws", sibs))
            cb2 = self._run_child(pool, _child("p1:gcp", sibs))
        mark.assert_any_call(ANY, "tm1", "p1:aws", "success")
        mark.assert_any_call(ANY, "tm1", "p1:gcp", "success")
        close.assert_called_once_with(
            ANY, "tm1", "Invocation complete: 2 succeeded, 0 failed"
        )
        cb1.send_status.assert_not_called()  # first child: not complete yet
        cb2.send_status.assert_called_once_with("completed", "2 succeeded, 0 failed")

    def test_one_child_fails_sends_failed_with_environment(self):
        pool, _queue = _pool()
        sibs = ["p1:aws", "p1:gcp"]
        states = iter(
            [
                InvocationState("p1", True, None, {"p1_aws": "failed"}),
                InvocationState(
                    "p1", True, None, {"p1_aws": "failed", "p1_gcp": "success"}
                ),
            ]
        )
        with (
            patch("tmi_tf.worker.mark_child", side_effect=lambda *a: next(states)),
            patch("tmi_tf.worker.close_invocation") as close,
        ):
            self._run_child(pool, _child("p1:aws", sibs), result_success=False)
            cb = self._run_child(pool, _child("p1:gcp", sibs))
        close.assert_called_once_with(
            ANY, "tm1", "Invocation complete: 1 succeeded, 1 failed (p1:aws)"
        )
        cb.send_status.assert_called_once_with(
            "failed", "1 succeeded, 1 failed (p1:aws)"
        )

    def test_child_with_gaps_is_marked_gaps_and_callback_says_completed_with_gaps(
        self,
    ):
        pool, _queue = _pool()
        gaps = [
            "25 of 28 threats not analyzed (HTTP 429 rate_limit_error)",
            "DFD not generated (HTTP 429 rate_limit_error)",
        ]
        text = "; ".join(gaps)
        state = InvocationState("p1", True, None, {"p1_aws": "gaps"}, {"p1_aws": text})
        with (
            patch("tmi_tf.worker.mark_child", return_value=state) as mark,
            patch("tmi_tf.worker.close_invocation") as close,
        ):
            cb = self._run_child(pool, _child("p1:aws", ["p1:aws"]), gaps=gaps)
        mark.assert_called_once_with(ANY, "tm1", "p1:aws", "gaps", text)
        cb.send_status.assert_called_once_with(
            "completed",
            "completed with gaps: p1:aws: 25 of 28 threats not analyzed "
            "(HTTP 429 rate_limit_error); DFD not generated (HTTP 429 rate_limit_error) "
            "(1 succeeded, 0 failed)",
        )
        close.assert_called_once()
        assert close.call_args.args[2].startswith(
            "Invocation complete: completed with gaps: "
        )

    def test_clean_child_still_calls_mark_child_with_four_arguments(self):
        pool, _queue = _pool()
        state = InvocationState("p1", True, None, {"p1_aws": "success"})
        with (
            patch("tmi_tf.worker.mark_child", return_value=state) as mark,
            patch("tmi_tf.worker.close_invocation"),
        ):
            self._run_child(pool, _child("p1:aws", ["p1:aws"]))
        mark.assert_called_once_with(ANY, "tm1", "p1:aws", "success")

    def test_late_mark_after_close_sends_nothing(self):
        pool, _queue = _pool()
        sibs = ["p1:aws"]
        closed = InvocationState("p1", False, None, {"p1_aws": "success"})
        with (
            patch("tmi_tf.worker.mark_child", return_value=closed),
            patch("tmi_tf.worker.close_invocation") as close,
        ):
            cb = self._run_child(pool, _child("p1:aws", sibs))
        close.assert_not_called()
        cb.send_status.assert_not_called()

    def test_exception_marks_failed_and_keeps_message(self):
        pool, queue = _pool()
        queue.delete = MagicMock()
        state = InvocationState("p1", True, None, {"p1_aws": "failed"})
        with (
            patch("tmi_tf.worker.mark_child", return_value=state) as mark,
            patch("tmi_tf.worker.close_invocation"),
        ):
            self._run_child(
                pool,
                _child("p1:aws", ["p1:aws", "p1:gcp"]),
                raise_exc=RuntimeError("x"),
            )
        mark.assert_called_once_with(ANY, "tm1", "p1:aws", "failed")
        queue.delete.assert_not_called()

    def test_stale_child_mark_does_not_close_newer_invocation(self):
        """A retried child from a superseded invocation must not close (or
        send a callback for) whatever invocation happens to be open now."""
        pool, _queue = _pool()
        fake = FakeTMI()
        future = datetime.now(UTC) + timedelta(hours=1)
        inv.open_invocation(fake, "tm1", "p2", ["p2:aws"], future)

        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=fake),
            patch(
                "tmi_tf.worker.run_analysis",
                return_value=AnalysisResult(success=True),
            ),
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            asyncio.run(pool._run_job(_child("p1:aws", ["p1:aws"]), receipt="rc"))
        assert fake.metadata["tf_open"] == "true"
        assert fake.metadata["tf_child_p1_aws"] == "success"
        cb_cls.return_value.send_status.assert_not_called()

        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=fake),
            patch(
                "tmi_tf.worker.run_analysis",
                return_value=AnalysisResult(success=True),
            ),
            patch("tmi_tf.worker.AddonCallback") as cb_cls2,
        ):
            asyncio.run(pool._run_job(_child("p2:aws", ["p2:aws"]), receipt="rc"))
        assert fake.metadata["tf_open"] == "false"
        cb_cls2.return_value.send_status.assert_called_once_with(
            "completed", "1 succeeded, 0 failed"
        )

    def test_timeout_marks_failed(self):
        pool, queue = _pool()
        pool.config.job_timeout = 0.01  # type: ignore[assignment]
        job = _child("p1:aws", ["p1:aws"])

        async def slow(*a, **k):
            await asyncio.sleep(1)

        with (
            patch.object(pool, "_run_job", side_effect=slow),
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {"p1_aws": "failed"}),
            ) as mark,
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback"),
        ):
            queue.publish(job.to_queue_message())
            msg = queue.consume(max_messages=1)[0]
            asyncio.run(pool._handle_message(msg))
        mark.assert_called_once_with(ANY, "tm1", "p1:aws", "failed")
        close.assert_called_once()


class TestWatchdog:
    def test_watchdog_marks_missing_children_failed_and_closes(self):
        pool, _ = _pool()
        state = InvocationState("p1", True, None, {"p1_aws": "success"})
        after = InvocationState(
            "p1", True, None, {"p1_aws": "success", "p1_gcp": "failed"}
        )
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.read_state", return_value=state),
            patch("tmi_tf.worker.mark_child", return_value=after) as mark,
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):

            async def go():
                pool._arm_watchdog(
                    "tm1",
                    "p1",
                    ["p1:aws", "p1:gcp"],
                    datetime.now(UTC) + timedelta(milliseconds=20),
                    "https://cb",
                )
                await asyncio.sleep(0.2)

            asyncio.run(go())
        mark.assert_called_once_with(ANY, "tm1", "p1:gcp", "failed")
        close.assert_called_once_with(
            ANY, "tm1", "Invocation timed out: 1 succeeded, 1 failed (p1:gcp)"
        )
        cb_cls.return_value.send_status.assert_called_once_with(
            "failed", "1 succeeded, 1 failed (p1:gcp)"
        )

    def test_watchdog_closes_and_calls_back_when_mark_fails(self):
        pool, _ = _pool()
        state = InvocationState("p1", True, None, {"p1_aws": "success"})
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.read_state", return_value=state),
            patch("tmi_tf.worker.mark_child", side_effect=Exception("(500)")),
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):

            async def go():
                pool._arm_watchdog(
                    "tm1",
                    "p1",
                    ["p1:aws", "p1:gcp"],
                    datetime.now(UTC) + timedelta(milliseconds=20),
                    "https://cb",
                )
                await asyncio.sleep(0.2)

            asyncio.run(go())
        close.assert_called_once_with(
            ANY, "tm1", "Invocation timed out: 1 succeeded, 1 failed (p1:gcp)"
        )
        cb_cls.return_value.send_status.assert_called_once_with(
            "failed", "1 succeeded, 1 failed (p1:gcp)"
        )

    def test_watchdog_sends_completed_when_all_succeeded(self):
        """A close attempt that failed earlier (all children already succeeded,
        note still open) should report completed, not failed, on timeout."""
        pool, _ = _pool()
        state = InvocationState(
            "p1", True, None, {"p1_aws": "success", "p1_gcp": "success"}
        )
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.read_state", return_value=state),
            patch("tmi_tf.worker.mark_child") as mark,
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):

            async def go():
                pool._arm_watchdog(
                    "tm1",
                    "p1",
                    ["p1:aws", "p1:gcp"],
                    datetime.now(UTC) + timedelta(milliseconds=20),
                    "https://cb",
                )
                await asyncio.sleep(0.2)

            asyncio.run(go())
        mark.assert_not_called()
        close.assert_called_once_with(
            ANY, "tm1", "Invocation timed out: 2 succeeded, 0 failed"
        )
        cb_cls.return_value.send_status.assert_called_once_with(
            "completed", "2 succeeded, 0 failed"
        )

    def test_watchdog_reports_gaps_from_stored_state(self):
        pool, _ = _pool()
        state = InvocationState(
            "p1",
            True,
            None,
            {"p1_aws": "gaps", "p1_gcp": "success"},
            {"p1_aws": "A"},
        )
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.read_state", return_value=state),
            patch("tmi_tf.worker.mark_child") as mark,
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):

            async def go():
                # deadline already passed: no sleep inside the watchdog
                pool._arm_watchdog(
                    "tm1",
                    "p1",
                    ["p1:aws", "p1:gcp"],
                    datetime.now(UTC) - timedelta(seconds=1),
                    "https://cb",
                )
                await asyncio.wait_for(pool._watchdogs["tm1"], 5)

            asyncio.run(go())
        mark.assert_not_called()
        close.assert_called_once_with(
            ANY,
            "tm1",
            "Invocation timed out: completed with gaps: p1:aws: A (2 succeeded, 0 failed)",
        )
        cb_cls.return_value.send_status.assert_called_once_with(
            "completed", "completed with gaps: p1:aws: A (2 succeeded, 0 failed)"
        )

    def test_watchdog_does_nothing_if_already_closed(self):
        pool, _ = _pool()
        closed = InvocationState("p1", False, None, {"p1_aws": "success"})
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.read_state", return_value=closed),
            patch("tmi_tf.worker.close_invocation") as close,
        ):

            async def go():
                pool._arm_watchdog("tm1", "p1", ["p1:aws"], datetime.now(UTC), None)
                await asyncio.sleep(0.05)

            asyncio.run(go())
        close.assert_not_called()

    def test_child_dequeue_rearms_watchdog(self):
        pool, queue = _pool()
        job = _child("p1:aws", ["p1:aws"])
        with (
            patch.object(pool, "_run_job", return_value=None),
            patch.object(pool, "_arm_watchdog") as arm,
        ):
            queue.publish(job.to_queue_message())
            msg = queue.consume(max_messages=1)[0]
            asyncio.run(pool._handle_message(msg))
        arm.assert_called_once_with("tm1", "p1", ["p1:aws"], job.deadline, "https://cb")

    def test_parent_arms_watchdog(self):
        pool, _queue = _pool()
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch(
                "tmi_tf.worker.resolve_fanout_targets",
                return_value=[FanoutTarget("r1", "u", "aws")],
            ),
            patch("tmi_tf.worker.open_invocation"),
            patch("tmi_tf.worker.AddonCallback"),
            patch.object(pool, "_arm_watchdog") as arm,
        ):
            asyncio.run(pool._run_job(_job(scope="all"), receipt="rc"))
        arm.assert_called_once()
        assert arm.call_args.args[:3] == ("tm1", "p1", [AWS_ID])


class TestAbort:
    def test_abort_running_child(self):
        pool, queue = _pool()
        queue.delete = MagicMock()
        started = threading.Event()
        tmi = MagicMock()

        def fake_run_analysis(**kw):
            started.set()
            kw["tmi_client"].cancel_event.wait(5)
            raise AnalysisAborted("x")

        state_after = InvocationState("p1", True, None, {"p1:aws": "aborted"})
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch("tmi_tf.worker.run_analysis", side_effect=fake_run_analysis),
            patch("tmi_tf.worker.mark_child", return_value=state_after) as mark,
            patch(
                "tmi_tf.worker.read_state",
                return_value=InvocationState("p1", True, None, {}),
            ),
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            job = _child("p1:aws", ["p1:aws"])

            async def go():
                queue.publish(job.to_queue_message())
                msg = queue.consume(max_messages=1)[0]
                t = asyncio.create_task(pool._handle_message(msg))
                await asyncio.to_thread(started.wait, 5)
                n = await pool.abort("p1", "operator")
                await t
                return n, t

            n, _ = asyncio.run(go())
        assert n == 1
        assert tmi.cancel_event.is_set()
        queue.delete.assert_called_once()
        mark.assert_any_call(ANY, "tm1", "p1:aws", "aborted")
        close.assert_called_once_with(ANY, "tm1", "Aborted: operator")
        cb_cls.return_value.send_status.assert_called_with(
            "failed", "aborted: operator"
        )
        assert not job.temp_dir or not job.temp_dir.exists()

    def test_cancel_seen_in_tmi_aborts_whole_invocation(self):
        """The delivery poll raises AnalysisAborted without abort() having run:
        the worker must abort the invocation itself."""
        pool, queue = _pool()
        tmi = MagicMock()
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch("tmi_tf.worker.run_analysis", side_effect=AnalysisAborted("x")),
            patch.object(pool, "abort") as abort,
        ):
            job = _child("p1:aws", ["p1:aws", "p1:gcp"])
            queue.publish(job.to_queue_message())
            msg = queue.consume(max_messages=1)[0]
            asyncio.run(pool._handle_message(msg))
        assert tmi.delivery_id == "p1"
        abort.assert_called_once_with("p1", "cancelled in TMI")

    def test_cancel_seen_in_tmi_stops_running_sibling(self):
        """End to end with the real abort(), run from inside the job's task."""
        pool, queue = _pool()
        queue.delete = MagicMock()
        gcp_started = threading.Event()

        def fake_run_analysis(**kw):
            if kw["environment"] == "gcp":
                gcp_started.set()
                kw["tmi_client"].cancel_event.wait(5)
                raise AnalysisAborted("x")
            gcp_started.wait(5)
            raise AnalysisAborted("delivery cancelled")

        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated",
                side_effect=lambda *_a, **_k: MagicMock(),
            ),
            patch("tmi_tf.worker.run_analysis", side_effect=fake_run_analysis),
            patch("tmi_tf.worker.mark_child") as mark,
            patch(
                "tmi_tf.worker.read_state",
                return_value=InvocationState("p1", True, None, {}),
            ),
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            siblings = ["p1:aws", "p1:gcp"]

            async def go():
                for j in siblings:
                    queue.publish(_child(j, siblings).to_queue_message())
                msgs = queue.consume(max_messages=2)
                await asyncio.gather(*(pool._handle_message(m) for m in msgs))

            asyncio.run(go())
        assert "p1" in pool._cancelled
        assert queue.delete.call_count == 2
        close.assert_called_once_with(ANY, "tm1", "Aborted: cancelled in TMI")
        assert {c.args[2] for c in mark.call_args_list} == set(siblings)
        cb_cls.return_value.send_status.assert_called_once_with(
            "failed", "aborted: cancelled in TMI"
        )
        assert not pool._active_jobs and not pool._tasks

    def test_child_checkpoints_send_in_progress_heartbeat(self):
        """TMI fails in_progress deliveries after 15 min without a status POST."""
        pool, _ = _pool()
        tmi = MagicMock()

        def fake_run_analysis(**kw):
            kw["tmi_client"].status_heartbeat("Phase 1 started")
            return AnalysisResult(success=True)

        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch("tmi_tf.worker.run_analysis", side_effect=fake_run_analysis),
            patch.object(pool, "_finish_child"),
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            asyncio.run(pool._run_job(_child("p1:aws", ["p1:aws"]), receipt="r"))
        cb_cls.return_value.send_status.assert_called_once_with(
            "in_progress", "Phase 1 started"
        )

    def test_abort_after_invocation_closed_sends_no_failed_callback(self):
        """Last child already closed the invocation (and sent "completed")
        when abort() lands: no second, contradictory "failed" callback."""
        pool, queue = _pool()
        queue.delete = MagicMock()
        started = threading.Event()

        def fake_run_analysis(**kw):
            started.set()
            kw["tmi_client"].cancel_event.wait(5)
            raise AnalysisAborted("x")

        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.run_analysis", side_effect=fake_run_analysis),
            patch(
                "tmi_tf.worker.read_state",
                return_value=InvocationState("p1", False, None, {}),
            ),
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            job = _child("p1:aws", ["p1:aws"])

            async def go():
                queue.publish(job.to_queue_message())
                msg = queue.consume(max_messages=1)[0]
                t = asyncio.create_task(pool._handle_message(msg))
                await asyncio.to_thread(started.wait, 5)
                await pool.abort("p1", "operator")
                await t

            asyncio.run(go())
        close.assert_not_called()
        cb_cls.return_value.send_status.assert_not_called()

    def test_queued_child_of_aborted_invocation_is_dropped(self):
        pool, queue = _pool()
        queue.delete = MagicMock(wraps=queue.delete)
        pool._cancelled.add("p1")
        state = InvocationState("p1", False, None, {"p1:aws": "aborted"})
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.run_analysis") as run,
            patch("tmi_tf.worker.mark_child", return_value=state) as mark,
            patch("tmi_tf.worker.close_invocation"),
        ):
            job = _child("p1:aws", ["p1:aws", "p1:gcp"])
            queue.publish(job.to_queue_message())
            msg = queue.consume(max_messages=1)[0]
            asyncio.run(pool._handle_message(msg))
        run.assert_not_called()
        queue.delete.assert_called_once_with(msg.receipt)
        mark.assert_called_once_with(ANY, "tm1", "p1:aws", "aborted")

    def test_abort_unknown_invocation_returns_zero(self):
        pool, _ = _pool()
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ) as auth,
            patch(
                "tmi_tf.worker.read_state",
                return_value=InvocationState(None, False, None),
            ),
            patch("tmi_tf.worker.close_invocation") as close,
        ):
            assert asyncio.run(pool.abort("nope", "r")) == 0
        close.assert_not_called()
        auth.assert_not_called()

    def test_abort_closes_idle_invocation_with_no_running_job(self):
        """Parent already opened the invocation and enqueued children, but no
        child has been dequeued yet: abort() must still find the threat model
        id (from the in-memory record made when the parent opened it) and
        close the invocation. Then dequeuing the queued child must drop it
        without a second close."""
        pool, queue = _pool()
        targets = [FanoutTarget("r1", "u", "aws")]
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.resolve_fanout_targets", return_value=targets),
            patch("tmi_tf.worker.AddonCallback"),
            patch("tmi_tf.worker.open_invocation"),
        ):
            asyncio.run(pool._run_job(_job(scope="all"), receipt="rc"))
        assert pool._invocations["p1"] == ("tm1", "https://cb")

        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch(
                "tmi_tf.worker.read_state",
                return_value=InvocationState("p1", True, None, {}),
            ),
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            n = asyncio.run(pool.abort("p1", "operator"))
        assert n == 0
        close.assert_called_once_with(ANY, "tm1", "Aborted: operator")
        cb_cls.return_value.send_status.assert_called_once_with(
            "failed", "aborted: operator"
        )

        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.run_analysis") as run,
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", False, None, {AWS_ID: "aborted"}),
            ) as mark,
            patch("tmi_tf.worker.close_invocation") as close2,
        ):
            msg = queue.consume(max_messages=1)[0]
            asyncio.run(pool._handle_message(msg))
        run.assert_not_called()
        mark.assert_called_once_with(ANY, "tm1", AWS_ID, "aborted")
        close2.assert_not_called()

    def test_dropped_if_cancelled_while_waiting_for_semaphore(self):
        """A job already past the first _cancelled check (queued before the
        abort) must be re-checked once it clears the semaphore, not just
        dropped from _active_jobs after running."""
        pool, queue = _pool()
        pool._semaphore = asyncio.Semaphore(1)

        async def go():
            await pool._semaphore.acquire()  # occupy the only slot
            job = _child("p1:aws", ["p1:aws"])
            queue.publish(job.to_queue_message())
            msg = queue.consume(max_messages=1)[0]
            t = asyncio.create_task(pool._handle_message(msg))
            await asyncio.sleep(0.05)  # let it block waiting for the semaphore
            pool._cancelled.add("p1")
            pool._semaphore.release()
            await t

        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.run_analysis") as run,
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", False, None, {"p1:aws": "aborted"}),
            ) as mark,
            patch("tmi_tf.worker.close_invocation"),
        ):
            asyncio.run(go())
        run.assert_not_called()
        mark.assert_called_once_with(ANY, "tm1", "p1:aws", "aborted")
        assert pool._active_jobs == {}
        # The invocation was already aborted before the job cleared the
        # semaphore, so it must never have recorded _invocations or armed a
        # watchdog for it.
        assert "p1" not in pool._invocations
        assert "tm1" not in pool._watchdogs

    def test_abort_running_parent_sends_failed_callback(self):
        """A parent still in resolve_fanout_targets (invocation not opened
        yet) must still get its "aborted" callback when cancelled, even
        though there is nothing to mark or close."""
        pool, queue = _pool()
        queue.delete = MagicMock()
        started = threading.Event()
        release = threading.Event()

        def blocking_resolve(*a, **kw):
            started.set()
            release.wait(5)
            return []

        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.resolve_fanout_targets", side_effect=blocking_resolve),
            patch(
                "tmi_tf.worker.read_state",
                return_value=InvocationState(None, False, None),
            ),
            patch("tmi_tf.worker.close_invocation") as close,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            job = _job(scope="all")

            async def go():
                queue.publish(job.to_queue_message())
                msg = queue.consume(max_messages=1)[0]
                t = asyncio.create_task(pool._handle_message(msg))
                await asyncio.to_thread(started.wait, 5)
                n = await pool.abort("p1", "operator")
                release.set()
                await t
                return n

            n = asyncio.run(go())
        assert n == 1
        close.assert_not_called()
        queue.delete.assert_called_once()
        cb_cls.return_value.send_status.assert_called_with(
            "failed", "aborted: operator"
        )

    def test_abort_of_stale_invocation_leaves_current_watchdog_armed(self):
        """_watchdogs is keyed by threat_model_id; abort() of a superseded
        invocation id on that threat model must not cancel the watchdog for
        whatever invocation is actually open there."""
        pool, _ = _pool()

        async def go():
            pool._arm_watchdog(
                "tm1",
                "p2",
                ["p2:aws"],
                datetime.now(UTC) + timedelta(hours=1),
                None,
            )
            wd = pool._watchdogs["tm1"]
            pool._invocations["p1"] = ("tm1", None)
            with (
                patch(
                    "tmi_tf.worker.TMIClient.create_authenticated",
                    return_value=MagicMock(),
                ),
                patch(
                    "tmi_tf.worker.read_state",
                    return_value=InvocationState("p2", True, None, {}),
                ),
                patch("tmi_tf.worker.close_invocation") as close,
            ):
                n = await pool.abort("p1", "stale")
            assert n == 0
            close.assert_not_called()
            assert not wd.cancelled()
            assert pool._watchdogs.get("tm1") is wd
            wd.cancel()  # cleanup so the loop doesn't complain on teardown

        asyncio.run(go())


class TestProfiles:
    def _run_parent(self, job):
        pool, queue = _pool()
        targets = [FanoutTarget("r1", "u", "aws-public")]
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.resolve_fanout_targets", return_value=targets) as rft,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
            patch("tmi_tf.worker.open_invocation"),
            patch("tmi_tf.worker.mark_child"),
        ):
            asyncio.run(pool._run_job(job, receipt="rc"))
        return queue, rft, cb_cls.return_value

    def test_children_inherit_requested_profile(self):
        queue, _, _ = self._run_parent(_job(profile="other"))
        bodies = [m.body for m in queue.consume(max_messages=10)]
        assert [b["profile"] for b in bodies] == ["other"]

    def test_children_get_default_when_none_requested(self):
        queue, _, _ = self._run_parent(_job())
        assert queue.consume(max_messages=10)[0].body["profile"] == "test"

    def test_unknown_profile_fails_before_fanout(self):
        queue, rft, cb = self._run_parent(_job(profile="nope"))
        rft.assert_not_called()
        assert queue.consume(max_messages=10) == []
        cb.send_status.assert_any_call(
            "failed", 'unknown LLM profile "nope" (available: other, test)'
        )

    def test_missing_key_fails_before_fanout(self):
        pool, _ = _pool()
        pool.config.llm_profiles["keyed"] = LLMProfile(
            "keyed", "anthropic", "m", "api_key", "T_WORKER_ABSENT_KEY"
        )
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch("tmi_tf.worker.resolve_fanout_targets") as rft,
            patch("tmi_tf.worker.AddonCallback") as cb_cls,
        ):
            asyncio.run(pool._run_job(_job(profile="keyed"), receipt="rc"))
        rft.assert_not_called()
        cb_cls.return_value.send_status.assert_any_call(
            "failed",
            'LLM profile "keyed" needs T_WORKER_ABSENT_KEY, which is not set',
        )

    def test_child_passes_profile_to_run_analysis(self):
        pool, _ = _pool()
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ) as ra,
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {}),
            ),
        ):
            asyncio.run(
                pool._run_job(
                    _job(
                        job_id="p1:aws-public",
                        environment="aws-public",
                        profile="other",
                    ),
                    receipt="rc",
                )
            )
        assert ra.call_args.kwargs["profile"].name == "other"


class TestJobDeadline:
    def test_child_passes_a_deadline_within_job_timeout(self):
        pool, _ = _pool()
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated", return_value=MagicMock()
            ),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ) as ra,
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {}),
            ),
        ):
            asyncio.run(
                pool._run_job(
                    _job(job_id="p1:aws-public", environment="aws-public"),
                    receipt="rc",
                )
            )
        deadline = ra.call_args.kwargs["deadline"]
        assert isinstance(deadline, float)
        assert 0 < deadline - time.monotonic() <= pool.config.job_timeout


class TestRunId:
    """Each child job gets its own run id, recorded on the status note (#115)."""

    def _run_child(self, job_id, rec_return=None):
        pool, _ = _pool()
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated",
                return_value=MagicMock(),
            ),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ) as ra,
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {}),
            ),
            patch(
                "tmi_tf.worker.record_run_id",
                side_effect=lambda tmi, tm, jid, rid, repo: rec_return or rid,
            ) as rec,
        ):
            asyncio.run(
                pool._run_job(
                    _job(job_id=job_id, environment=job_id.split(":")[1]),
                    receipt="rc",
                )
            )
        return ra, rec

    def test_child_gets_a_fresh_uuid_recorded_before_it_runs(self):
        ra, rec = self._run_child("p1:aws-public")
        rid = ra.call_args.kwargs["run_id"]
        assert str(uuid.UUID(rid)) == rid
        assert rec.call_args.args[2:4] == ("p1:aws-public", rid)

    def test_sibling_children_get_different_ids(self):
        ra1, _ = self._run_child("p1:aws-public")
        ra2, _ = self._run_child("p1:gcp-public")
        assert ra1.call_args.kwargs["run_id"] != ra2.call_args.kwargs["run_id"]

    def test_a_duplicate_start_reuses_the_recorded_id(self):
        existing = str(uuid.uuid4())
        ra, _ = self._run_child("p1:aws-public", rec_return=existing)
        assert ra.call_args.kwargs["run_id"] == existing

    def test_recording_failure_does_not_stop_the_job(self):
        pool, _ = _pool()
        with (
            patch(
                "tmi_tf.worker.TMIClient.create_authenticated",
                return_value=MagicMock(),
            ),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ) as ra,
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {}),
            ),
            patch("tmi_tf.worker.record_run_id", side_effect=RuntimeError("boom")),
        ):
            asyncio.run(
                pool._run_job(
                    _job(job_id="p1:aws-public", environment="aws-public"),
                    receipt="rc",
                )
            )
        assert ra.call_args.kwargs["run_id"]

    def test_corrupt_recorded_id_is_replaced_by_a_fresh_uuid(self):
        ra, _ = self._run_child("p1:aws-public", rec_return="garbage")
        rid = ra.call_args.kwargs["run_id"]
        assert rid != "garbage" and str(uuid.UUID(rid)) == rid

    def test_real_record_path_reaches_run_analysis_and_status_note(self):
        pool, _ = _pool()
        tmi = FakeTMI()
        inv.open_invocation(tmi, "tm1", "p1", ["p1:aws-public"], datetime.now(UTC))
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ) as ra,
            patch("tmi_tf.worker.AddonCallback"),
        ):
            tmi.update_status_note = MagicMock()  # pyright: ignore[reportAttributeAccessIssue]
            asyncio.run(
                pool._run_job(
                    _job(job_id="p1:aws-public", environment="aws-public"),
                    receipt="rc",
                )
            )
        rid = ra.call_args.kwargs["run_id"]
        assert tmi.metadata["run_ids"] == rid
        assert tmi.metadata[inv.run_key("p1:aws-public")] == rid
        assert sum(rid in ln for ln in tmi.lines) == 1

    def test_two_repos_with_the_same_job_id_get_different_run_ids(self):
        pool, _ = _pool()
        tmi = FakeTMI()
        inv.open_invocation(tmi, "tm1", "p1", ["p1:all", "p1:all"], datetime.now(UTC))
        with (
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch(
                "tmi_tf.worker.run_analysis", return_value=AnalysisResult(success=True)
            ) as ra,
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.mark_child",
                return_value=InvocationState("p1", True, None, {}),
            ),
        ):
            tmi.update_status_note = MagicMock()  # pyright: ignore[reportAttributeAccessIssue]
            for repo in ("r1", "r2"):
                asyncio.run(
                    pool._run_job(
                        _job(job_id="p1:all", environment="", repo_id=repo),
                        receipt="rc",
                    )
                )
        ids = [c.kwargs["run_id"] for c in ra.call_args_list]
        assert len(set(ids)) == 2
        assert set(tmi.metadata["run_ids"].split(",")) == set(ids)
        assert all("\n".join(tmi.lines).count(i) == 1 for i in ids)


class TestParentWithoutJobs:
    """An invocation that ends with no jobs must not show the previous one's ids."""

    def _stale(self):
        tmi = FakeTMI()
        inv.open_invocation(tmi, "tm1", "old", ["old:a"], datetime.now(UTC))
        inv.record_run_id(tmi, "tm1", "old:a", "11111111-1111-4111-8111-111111111111")
        return tmi

    def _run_parent(self, tmi, targets=None, error=None, profile_error=False):
        pool, _ = _pool()
        patches = [
            patch("tmi_tf.worker.TMIClient.create_authenticated", return_value=tmi),
            patch("tmi_tf.worker.AddonCallback"),
            patch(
                "tmi_tf.worker.resolve_fanout_targets",
                side_effect=error,
                return_value=targets or [],
            ),
        ]
        if profile_error:
            from tmi_tf.llm_profiles import ProfileError

            patches.append(
                patch("tmi_tf.worker.select_profile", side_effect=ProfileError("x"))
            )
        from contextlib import ExitStack

        with ExitStack() as st:
            for p in patches:
                st.enter_context(p)
            asyncio.run(
                pool._run_job(
                    _job(job_id="new", scope="all", event_type="addon.invoked"),
                    receipt="rc",
                )
            )

    def _assert_fresh(self, tmi):
        assert tmi.metadata["invocation_id"] == "new"
        assert "run_ids" not in tmi.metadata
        assert not any(k.startswith("tf_run_") for k in tmi.metadata)
        assert "11111111-1111-4111-8111-111111111111" not in "\n".join(tmi.lines[-1:])
        assert "new" in tmi.lines[-1]

    def test_no_environments_matched(self):
        tmi = self._stale()
        self._run_parent(tmi, targets=[])
        self._assert_fresh(tmi)

    def test_profile_error(self):
        tmi = self._stale()
        self._run_parent(tmi, profile_error=True)
        self._assert_fresh(tmi)

    def test_target_resolution_raises(self):
        tmi = self._stale()
        self._run_parent(tmi, error=RuntimeError("boom"))
        self._assert_fresh(tmi)
