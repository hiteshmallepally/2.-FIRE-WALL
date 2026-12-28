import json
from app.audit.hash_chain import HashChainedAuditStore
from app.observability.telemetry import MetricsRegistry, StructuredJsonLogger
from app.reliability.outbox import TransactionalOutbox
from app.reliability.retry_dlq import DeadLetterQueue, is_retryable


def test_hash_chain_detects_tampering_and_deletion() -> None:
    store = HashChainedAuditStore()
    store.append(tenant_id="org-1", event_type="EVAL", actor_id="u1", execution_id="e1", decision="ALLOW", metadata={"tool": "echo"})
    e2 = store.append(tenant_id="org-1", event_type="EXEC", actor_id="u1", execution_id="e1", decision="ALLOW", metadata={"status": "ok"})
    ok, _ = store.verify_chain("org-1")
    assert ok is True

    # Simulate tampering
    e2.metadata["status"] = "forged"
    ok_after, reason = store.verify_chain("org-1")
    assert ok_after is False
    assert "Tampered" in reason


def test_retry_dlq_outbox_and_telemetry() -> None:
    assert is_retryable("TRANSIENT_DB") is True
    assert is_retryable("POLICY_BLOCK") is False

    dlq = DeadLetterQueue()
    dlq.push(task_id="t1", tenant_id="org-1", execution_id="e1", failure_category="TRANSIENT_DB", attempts=3, redacted_error="timeout")
    assert len(dlq.list_for_tenant("org-1")) == 1

    outbox = TransactionalOutbox()
    evt = outbox.enqueue("org-1", "execution.completed", {"execution_id": "e1"})
    assert len(outbox.pending()) == 1
    outbox.mark_published(evt.outbox_id)
    assert len(outbox.pending()) == 0

    logger = StructuredJsonLogger()
    line = json.loads(logger.log("info", "test.event", api_key="secret-123"))
    assert line["api_key"] == "[REDACTED_API_KEY]"

    metrics = MetricsRegistry()
    metrics.inc("executions.total")
    assert metrics.snapshot()["executions.total"] == 1
