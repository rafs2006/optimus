"""Smoke tests for the detection throughput load harness (``benchmarks.load``).

Runs the harness end to end on a tiny corpus through the real detection worker
and asserts the structural invariants it guarantees, so the harness stays
runnable without depending on a full-size load run. Kept fast (a handful of
images at low concurrency); the real baseline sweep lives in
``docs/performance-notes.md``.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from benchmarks.corpus import build_corpus
from benchmarks.load.__main__ import main
from benchmarks.load.report import build_json, render_report
from benchmarks.load.runner import build_events, run_load

from optimus.contracts.events import ImageFetchedEvent
from optimus.services.detection.worker import DetectionWorker


def _tiny_corpus():
    # Two campaigns + a few negatives keeps each smoke run well under a second of
    # CPU beyond the decode subprocesses.
    return build_corpus(campaigns=2, clean_count=4)


def test_build_events_count_and_unique_keys() -> None:
    corpus = _tiny_corpus()
    events = build_events(corpus, 10)
    assert len(events) == 10
    # Unique idempotency keys so none is skipped as a duplicate.
    assert len({e.idempotency_key for e in events}) == 10
    # Payloads are non-empty base64-inlined PNGs.
    assert all(e.data_b64 and e.content_type == "image/png" for e in events)


async def test_run_load_reports_well_formed_metrics() -> None:
    corpus = _tiny_corpus()
    result = await run_load(corpus, concurrency=2, images=6)
    assert result.images == 6
    assert result.concurrency == 2
    assert result.wall_seconds > 0
    assert result.images_per_sec > 0
    # Percentiles are ordered and bounded by the observed max.
    assert 0.0 < result.p50_ms <= result.p95_ms <= result.p99_ms <= result.max_ms
    assert result.peak_rss_mb > 0
    # Every corpus image decodes cleanly -> no non-decisions.
    assert result.non_decisions == 0
    assert result.latencies_ok


async def test_concurrency_overlaps_work(monkeypatch: pytest.MonkeyPatch) -> None:
    corpus = _tiny_corpus()
    images = 6
    active = peak = 0
    seen: set[str] = set()

    async def observe_handle(_worker: DetectionWorker, event: ImageFetchedEvent) -> None:
        nonlocal active, peak
        assert event.idempotency_key not in seen
        seen.add(event.idempotency_key)
        active += 1
        peak = max(peak, active)
        # Yield one event-loop turn so overlap does not depend on decode speed or CPU count.
        await asyncio.sleep(0)
        active -= 1

    monkeypatch.setattr(DetectionWorker, "handle", observe_handle)
    for concurrency in (1, 3):
        peak = 0
        seen.clear()
        await run_load(corpus, concurrency=concurrency, images=images)
        assert seen == {f"load-{i}" for i in range(images)}
        assert peak == concurrency
        assert active == 0


def test_render_and_json_round_trip() -> None:
    corpus = _tiny_corpus()
    results = [asyncio.run(run_load(corpus, concurrency=c, images=4)) for c in (1, 2)]
    report = render_report(results, corpus_images=6)
    assert "Detection throughput load test" in report
    assert "Images/s" in report

    payload = build_json(results, corpus_images=6)
    reloaded = json.loads(json.dumps(payload))
    assert len(reloaded["levels"]) == 2
    assert reloaded["levels"][0]["concurrency"] == 1


def test_cli_writes_artifacts(tmp_path, capsys) -> None:
    md_path = tmp_path / "out" / "load.md"
    json_path = tmp_path / "out" / "load.json"
    main(
        [
            "--campaigns",
            "2",
            "--clean-count",
            "4",
            "--concurrency",
            "1",
            "2",
            "--images",
            "4",
            "--markdown",
            str(md_path),
            "--json",
            str(json_path),
        ]
    )
    out = capsys.readouterr().out
    assert "Detection throughput load test" in out
    assert md_path.exists()
    payload = json.loads(json_path.read_text())
    assert len(payload["levels"]) == 2
    assert payload["levels"][0]["images"] == 4
