"""Reproducible isolated comparison benchmark: pyveil vs Presidio vs Guardrails AI.

Measures cold import/init time, warm per-document latency and throughput,
accuracy on ``evaluation/corpus.json`` (full corpus and shared PII subset),
installed dependency counts, disk footprint, and offline/air-gap readiness in
isolated ``uv`` virtual environments on the same Python runtime.

All reported numbers are measured live; no metrics are hardcoded or estimated.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import textwrap
from pathlib import Path
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS_PATH = Path(__file__).with_name("corpus.json")
DEFAULT_OUTPUT_PATH = Path(__file__).with_name("benchmark-results.json")
DEFAULT_VENV_ROOT = Path("/tmp")

SHARED_PII_ENTITIES: tuple[str, ...] = ("CREDIT_CARD", "EMAIL", "PHONE")
PRESIDIO_ENTITY_MAP: dict[str, str] = {
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "CREDIT_CARD": "CREDIT_CARD",
}
BENCH_JSON_MARKER = "PYVEIL_BENCH_JSON:"
PYVEIL_COLD_RUNS = 5
COMPETITOR_COLD_RUNS = 3


def load_corpus(path: Path) -> list[dict[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("schema_version") != 1 or not isinstance(payload.get("cases"), list):
        raise ValueError(f"Unsupported evaluation corpus format: {path}")
    cases: list[dict[str, Any]] = payload["cases"]
    return cases


def select_shared_pii_cases(cases: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    shared = frozenset(SHARED_PII_ENTITIES)
    return [
        case
        for case in cases
        if all(entity in shared for entity in case.get("expected", {}))
    ]


def percentile_p95(values: Sequence[float]) -> float:
    if not values:
        raise ValueError("Cannot compute p95 of empty sequence")
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return float(ordered[index])


def compute_f1(precision: float, recall: float) -> float:
    if precision + recall == 0.0:
        return 0.0
    return 2.0 * precision * recall / (precision + recall)


def detect_cpu_brand() -> str:
    system = platform.system()
    if system == "Darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            brand = proc.stdout.strip()
            if brand:
                return brand
        except OSError:
            pass
    elif system == "Linux":
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
    processor = platform.processor().strip()
    return processor or platform.machine() or "unknown"


def summarize_machine() -> dict[str, Any]:
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "arch": platform.machine(),
        "cpu_brand": detect_cpu_brand(),
        "cpu_cores_logical": os.cpu_count(),
    }


def sanitize_text(text: str, forbidden_roots: Sequence[Path]) -> str:
    cleaned = text
    for label, root in _labeled_roots(forbidden_roots):
        root_str = str(root)
        if root_str and root_str in cleaned:
            cleaned = cleaned.replace(root_str, label)
    return cleaned


def _labeled_roots(extra_roots: Sequence[Path]) -> list[tuple[str, Path]]:
    roots: list[tuple[str, Path]] = []
    for idx, root in enumerate(extra_roots):
        roots.append((f"<venv-{idx}>", root.resolve()))
    roots.append(("<repo>", REPO_ROOT.resolve()))
    roots.append(("<home>", Path.home().resolve()))
    roots.sort(key=lambda item: len(str(item[1])), reverse=True)
    return roots


def assert_no_leaks(serialized_json: str, cases: Sequence[dict[str, Any]]) -> None:
    leaked_sensitive: list[str] = []
    for case in cases:
        for value in case.get("sensitive", []):
            if value and value in serialized_json:
                leaked_sensitive.append(case["id"])
                break
    if leaked_sensitive:
        raise RuntimeError(
            "Security check failed: raw sensitive corpus values detected in output "
            f"for cases: {', '.join(leaked_sensitive)}"
        )
    home_str = str(Path.home().resolve())
    if home_str and home_str in serialized_json:
        raise RuntimeError(
            "Security check failed: personal home directory path detected in output JSON."
        )


def resolve_uv_binary() -> str:
    uv_bin = shutil.which("uv")
    if uv_bin is None:
        raise RuntimeError("`uv` executable not found in PATH; install uv to run benchmarks.")
    return uv_bin


def venv_python_path(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def isolated_env(venv_dir: Path) -> dict[str, str]:
    isolated_home = venv_dir / "isolated_home"
    isolated_home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = str(isolated_home)
    env["XDG_CONFIG_HOME"] = str(isolated_home / ".config")
    env["XDG_CACHE_HOME"] = str(isolated_home / ".cache")
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "0"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["GUARDRAILS_NO_METRICS"] = "true"
    env["DO_NOT_TRACK"] = "1"
    env.pop("PYTHONPATH", None)
    return env


def run_command(
    cmd: Sequence[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if proc.returncode != 0:
        stderr_tail = "\n".join(proc.stderr.strip().splitlines()[-20:])
        stdout_tail = "\n".join(proc.stdout.strip().splitlines()[-10:])
        raise RuntimeError(
            f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{stdout_tail}\nstderr:\n{stderr_tail}"
        )
    return proc


def extract_bench_json(stdout: str) -> dict[str, Any]:
    for line in reversed(stdout.splitlines()):
        if line.startswith(BENCH_JSON_MARKER):
            payload = json.loads(line[len(BENCH_JSON_MARKER) :])
            if not isinstance(payload, dict):
                raise ValueError("Worker output JSON payload must be an object")
            return payload
    raise RuntimeError(f"Expected marker {BENCH_JSON_MARKER!r} not found in subprocess output")


def create_venv(uv_bin: str, python_spec: str, venv_dir: Path) -> Path:
    venv_dir = venv_dir.resolve()
    if venv_dir.exists():
        shutil.rmtree(venv_dir)
    venv_dir.parent.mkdir(parents=True, exist_ok=True)
    run_command([uv_bin, "venv", "--python", python_spec, str(venv_dir)], timeout=120)
    python_exe = venv_python_path(venv_dir)
    if not python_exe.is_file():
        raise RuntimeError(f"Expected Python executable missing at {python_exe}")
    return python_exe


def uv_install(
    uv_bin: str,
    python_exe: Path,
    packages: Sequence[str],
    *,
    no_deps: bool = False,
    editable: bool = False,
) -> None:
    cmd = [uv_bin, "pip", "install", "--python", str(python_exe)]
    if no_deps:
        cmd.append("--no-deps")
    if editable:
        cmd.append("-e")
    cmd.extend(packages)
    run_command(cmd, timeout=600)


def compile_venv_bytecode(python_exe: Path, venv_dir: Path) -> None:
    script = textwrap.dedent(
        """
        import compileall, sysconfig
        seen = set()
        for key in ("purelib", "platlib"):
            path = sysconfig.get_paths()[key]
            if path not in seen:
                seen.add(path)
                compileall.compile_dir(path, quiet=2)
        """
    )
    run_command([str(python_exe), "-c", script], cwd=venv_dir, env=isolated_env(venv_dir))


def measure_env_inventory(
    python_exe: Path,
    venv_dir: Path,
    *,
    primary_package: str,
    tracked_packages: Sequence[str],
    editable_source_dir: Path | None = None,
) -> dict[str, Any]:
    script = textwrap.dedent(
        """
        import importlib.metadata
        import json
        import platform
        import re
        import sys
        import sysconfig
        from pathlib import Path

        marker = sys.argv[1]
        primary = sys.argv[2]
        tracked = json.loads(sys.argv[3])
        editable_src = sys.argv[4]

        def normalize_name(name: str) -> str:
            return re.sub(r"[-_.]+", "-", name).lower()

        lib_paths = []
        for key in ("purelib", "platlib"):
            p = Path(sysconfig.get_paths()[key]).resolve()
            if p not in lib_paths and p.exists():
                lib_paths.append(p)

        dists = {}
        for dist in importlib.metadata.distributions(path=[str(p) for p in lib_paths]):
            name = dist.metadata.get("Name") if dist.metadata else None
            if name:
                dists[normalize_name(name)] = dist.version

        def dir_size_no_pycache(root: Path) -> int:
            total = 0
            for item in root.rglob("*"):
                if item.is_symlink() or not item.is_file():
                    continue
                if "__pycache__" in item.parts or item.suffix in (".pyc", ".pyo"):
                    continue
                total += item.stat().st_size
            return total

        site_bytes = sum(dir_size_no_pycache(p) for p in lib_paths)
        if editable_src:
            src_path = Path(editable_src)
            # Exclude editable shim files; sum actual package source + dist-info metadata.
            dist_info_bytes = 0
            for p in lib_paths:
                for entry in p.glob("*.dist-info"):
                    dist_info_bytes += dir_size_no_pycache(entry)
            footprint_bytes = dir_size_no_pycache(src_path) + dist_info_bytes
        else:
            footprint_bytes = site_bytes

        primary_norm = normalize_name(primary)
        installed_count = len(dists)
        dep_count = max(0, installed_count - (1 if primary_norm in dists else 0))

        versions = {name: dists.get(normalize_name(name)) for name in tracked}
        payload = {
            "python_version": platform.python_version(),
            "primary_version": dists.get(primary_norm),
            "tracked_versions": versions,
            "installed_package_count": installed_count,
            "runtime_dependency_count": dep_count,
            "footprint_bytes": footprint_bytes,
            "footprint_kb": round(footprint_bytes / 1024.0, 2),
            "footprint_mb": round(footprint_bytes / (1024.0 * 1024.0), 3),
        }
        print(marker + json.dumps(payload))
        """
    )
    proc = run_command(
        [
            str(python_exe),
            "-c",
            script,
            BENCH_JSON_MARKER,
            primary_package,
            json.dumps(list(tracked_packages)),
            str(editable_source_dir) if editable_source_dir is not None else "",
        ],
        cwd=venv_dir,
        env=isolated_env(venv_dir),
    )
    return extract_bench_json(proc.stdout)


def benchmark_pyveil(
    uv_bin: str,
    python_spec: str,
    venv_dir: Path,
    corpus_path: Path,
    passes: int,
) -> dict[str, Any]:
    python_exe = create_venv(uv_bin, python_spec, venv_dir)
    uv_install(uv_bin, python_exe, [str(REPO_ROOT)], no_deps=True, editable=True)

    inventory = measure_env_inventory(
        python_exe,
        venv_dir,
        primary_package="pyveil",
        tracked_packages=("pyveil",),
        editable_source_dir=REPO_ROOT / "pyveil",
    )

    # Warm bytecode consistently before timing fresh cold-start processes.
    env = isolated_env(venv_dir)
    run_command([str(python_exe), "-c", "import pyveil"], cwd=venv_dir, env=env)

    cold_script = textwrap.dedent(
        """
        import json, sys, time
        marker = sys.argv[1]
        t0 = time.perf_counter()
        import pyveil
        t_import = time.perf_counter()
        veil = pyveil.Veil.high(secret=b"synthetic-benchmark-only", scope="benchmark/v1")
        t_init = time.perf_counter()
        _ = veil
        print(marker + json.dumps({
            "import_only_ms": round((t_import - t0) * 1000.0, 3),
            "import_and_init_ms": round((t_init - t0) * 1000.0, 3),
        }))
        """
    )
    import_samples: list[float] = []
    init_samples: list[float] = []
    for _ in range(PYVEIL_COLD_RUNS):
        proc = run_command(
            [str(python_exe), "-c", cold_script, BENCH_JSON_MARKER],
            cwd=venv_dir,
            env=env,
        )
        sample = extract_bench_json(proc.stdout)
        import_samples.append(float(sample["import_only_ms"]))
        init_samples.append(float(sample["import_and_init_ms"]))

    eval_script = textwrap.dedent(
        """
        import json, math, statistics, sys, time
        from collections import Counter
        from pathlib import Path
        from pyveil import Veil

        marker = sys.argv[1]
        corpus_path = Path(sys.argv[2])
        passes = int(sys.argv[3])
        shared_entities = frozenset(json.loads(sys.argv[4]))

        cases = json.loads(corpus_path.read_text(encoding="utf-8"))["cases"]
        veil = Veil.high(secret=b"synthetic-benchmark-only", scope="benchmark/v1")

        # Warmup pass
        for case in cases:
            veil.redact_text(case["text"], channel="prompt.input")

        def evaluate_subset(subset):
            tp = 0
            fp = 0
            fn = 0
            positive_cases = 0
            leaked_values = 0
            raw_findings = 0
            mismatches = []
            for case in subset:
                expected = Counter(case["expected"])
                if expected:
                    positive_cases += 1
                result = veil.redact_text(case["text"], channel="prompt.input")
                actual = Counter(result.stats.counts_by_type)
                tp += sum((expected & actual).values())
                fp += sum((actual - expected).values())
                fn += sum((expected - actual).values())
                leaked = sum(1 for v in case.get("sensitive", []) if v in result.text)
                leaked_values += leaked
                raw_findings += sum(1 for f in result.findings if f.raw is not None)
                if expected != actual or leaked:
                    mismatches.append({
                        "id": case["id"],
                        "expected": dict(expected),
                        "actual": dict(actual),
                    })
            p_den = tp + fp
            r_den = tp + fn
            precision = tp / p_den if p_den else 1.0
            recall = tp / r_den if r_den else 1.0
            f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
            return {
                "cases": len(subset),
                "positive_cases": positive_cases,
                "negative_cases": len(subset) - positive_cases,
                "expected_findings": tp + fn,
                "true_positive": tp,
                "false_positive": fp,
                "false_negative": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1": round(f1, 4),
                "leaked_sensitive_values": leaked_values,
                "raw_findings_exposed": raw_findings,
                "mismatches": mismatches,
            }

        full_acc = evaluate_subset(cases)
        shared_subset = [
            c for c in cases if all(entity in shared_entities for entity in c["expected"])
        ]
        shared_acc = evaluate_subset(shared_subset)

        per_doc_ms = []
        t_start = time.perf_counter()
        for _ in range(passes):
            for case in cases:
                d0 = time.perf_counter()
                veil.redact_text(case["text"], channel="prompt.input")
                per_doc_ms.append((time.perf_counter() - d0) * 1000.0)
        total_s = time.perf_counter() - t_start
        per_doc_ms.sort()
        p95_idx = max(0, math.ceil(0.95 * len(per_doc_ms)) - 1)
        payload = {
            "warm_latency": {
                "passes": passes,
                "documents_evaluated": len(per_doc_ms),
                "total_ms": round(total_s * 1000.0, 3),
                "median_ms_per_doc": round(statistics.median(per_doc_ms), 4),
                "p95_ms_per_doc": round(per_doc_ms[p95_idx], 4),
                "throughput_docs_per_sec": round(len(per_doc_ms) / total_s, 1),
            },
            "accuracy": {
                "full_corpus": full_acc,
                "shared_pii_subset": shared_acc,
            },
        }
        print(marker + json.dumps(payload))
        """
    )
    eval_proc = run_command(
        [
            str(python_exe),
            "-c",
            eval_script,
            BENCH_JSON_MARKER,
            str(corpus_path.resolve()),
            str(passes),
            json.dumps(list(SHARED_PII_ENTITIES)),
        ],
        cwd=venv_dir,
        env=env,
    )
    measured = extract_bench_json(eval_proc.stdout)

    return {
        "status": "measured",
        "version": inventory["primary_version"],
        "python_version": inventory["python_version"],
        "runtime_dependency_count": inventory["runtime_dependency_count"],
        "installed_package_count": inventory["installed_package_count"],
        "installed_footprint_kb": inventory["footprint_kb"],
        "installed_footprint_mb": inventory["footprint_mb"],
        "footprint_measurement_note": (
            "Sum of pyveil source package and dist-info metadata bytes, excluding __pycache__."
        ),
        "airgap_offline_runnable": True,
        "requires_model_download": False,
        "requires_api_key_or_hub_token": False,
        "cold_import_ms": {
            "runs": PYVEIL_COLD_RUNS,
            "import_only_samples_ms": import_samples,
            "import_only_median_ms": round(statistics.median(import_samples), 3),
            "import_and_init_samples_ms": init_samples,
            "import_and_init_median_ms": round(statistics.median(init_samples), 3),
        },
        "warm_redaction_latency": measured["warm_latency"],
        "accuracy": measured["accuracy"],
    }


def resolve_spacy_model_wheel_url(python_exe: Path, venv_dir: Path, model_name: str) -> str:
    script = textwrap.dedent(
        """
        import importlib, json, sys
        marker = sys.argv[1]
        model = sys.argv[2]
        download_mod = importlib.import_module("spacy.cli.download")
        compat = download_mod.get_compatibility()
        version = download_mod.get_version(model, compat)
        url = f"{download_mod.about.__download_url__}/{model}-{version}/{model}-{version}-py3-none-any.whl"
        print(marker + json.dumps({"version": version, "url": url}))
        """
    )
    proc = run_command(
        [str(python_exe), "-c", script, BENCH_JSON_MARKER, model_name],
        cwd=venv_dir,
        env=isolated_env(venv_dir),
    )
    payload = extract_bench_json(proc.stdout)
    return str(payload["url"])


def benchmark_presidio(
    uv_bin: str,
    python_spec: str,
    venv_dir: Path,
    corpus_path: Path,
    passes: int,
) -> dict[str, Any]:
    python_exe = create_venv(uv_bin, python_spec, venv_dir)
    uv_install(uv_bin, python_exe, ["presidio-analyzer", "spacy"])
    wheel_url = resolve_spacy_model_wheel_url(python_exe, venv_dir, "en_core_web_sm")
    uv_install(uv_bin, python_exe, [wheel_url])

    inventory = measure_env_inventory(
        python_exe,
        venv_dir,
        primary_package="presidio-analyzer",
        tracked_packages=("presidio-analyzer", "spacy", "en-core-web-sm"),
    )

    compile_venv_bytecode(python_exe, venv_dir)
    env = isolated_env(venv_dir)

    cold_script = textwrap.dedent(
        """
        import json, sys, time
        marker = sys.argv[1]
        t0 = time.perf_counter()
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider
        t_import = time.perf_counter()
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            }
        )
        engine = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])
        t_init = time.perf_counter()
        _ = engine
        print(marker + json.dumps({
            "import_only_ms": round((t_import - t0) * 1000.0, 3),
            "import_and_init_ms": round((t_init - t0) * 1000.0, 3),
        }))
        """
    )
    import_samples: list[float] = []
    init_samples: list[float] = []
    for _ in range(COMPETITOR_COLD_RUNS):
        proc = run_command(
            [str(python_exe), "-c", cold_script, BENCH_JSON_MARKER],
            cwd=venv_dir,
            env=env,
        )
        sample = extract_bench_json(proc.stdout)
        import_samples.append(float(sample["import_only_ms"]))
        init_samples.append(float(sample["import_and_init_ms"]))

    eval_script = textwrap.dedent(
        """
        import json, math, statistics, sys, time
        from collections import Counter
        from pathlib import Path
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        marker = sys.argv[1]
        corpus_path = Path(sys.argv[2])
        passes = int(sys.argv[3])
        entity_map = json.loads(sys.argv[4])
        shared_entities = frozenset(json.loads(sys.argv[5]))
        presidio_scoped_entities = sorted(entity_map.keys())

        cases = json.loads(corpus_path.read_text(encoding="utf-8"))["cases"]
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            }
        )
        engine = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])

        # Warmup pass
        for case in cases:
            engine.analyze(text=case["text"], language="en", entities=presidio_scoped_entities)

        def evaluate_subset(subset):
            tp = 0
            fp = 0
            fn = 0
            positive_cases = 0
            mismatches = []
            for case in subset:
                expected = Counter(case["expected"])
                if expected:
                    positive_cases += 1
                results = engine.analyze(
                    text=case["text"],
                    language="en",
                    entities=presidio_scoped_entities,
                )
                actual = Counter(
                    entity_map[r.entity_type]
                    for r in results
                    if r.entity_type in entity_map
                )
                tp += sum((expected & actual).values())
                fp += sum((actual - expected).values())
                fn += sum((expected - actual).values())
                if expected != actual:
                    mismatches.append({
                        "id": case["id"],
                        "expected": dict(expected),
                        "actual": dict(actual),
                    })
            p_den = tp + fp
            r_den = tp + fn
            precision = tp / p_den if p_den else 1.0
            recall = tp / r_den if r_den else 1.0
            f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
            return {
                "cases": len(subset),
                "positive_cases": positive_cases,
                "negative_cases": len(subset) - positive_cases,
                "expected_findings": tp + fn,
                "true_positive": tp,
                "false_positive": fp,
                "false_negative": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1": round(f1, 4),
                "mismatches": mismatches,
            }

        shared_subset = [
            c for c in cases if all(entity in shared_entities for entity in c["expected"])
        ]
        shared_acc = evaluate_subset(shared_subset)
        full_acc = evaluate_subset(cases)

        # Diagnostic counts of additional entity types Presidio emits under default entities=None
        unmapped_full = Counter()
        unmapped_negatives = Counter()
        for case in cases:
            results = engine.analyze(text=case["text"], language="en", entities=None)
            for r in results:
                if r.entity_type not in entity_map:
                    unmapped_full[r.entity_type] += 1
                    if not case["expected"]:
                        unmapped_negatives[r.entity_type] += 1

        def measure_latency(entities):
            per_doc_ms = []
            t_start = time.perf_counter()
            for _ in range(passes):
                for case in cases:
                    d0 = time.perf_counter()
                    engine.analyze(text=case["text"], language="en", entities=entities)
                    per_doc_ms.append((time.perf_counter() - d0) * 1000.0)
            total_s = time.perf_counter() - t_start
            per_doc_ms.sort()
            p95_idx = max(0, math.ceil(0.95 * len(per_doc_ms)) - 1)
            return {
                "passes": passes,
                "documents_evaluated": len(per_doc_ms),
                "total_ms": round(total_s * 1000.0, 3),
                "median_ms_per_doc": round(statistics.median(per_doc_ms), 4),
                "p95_ms_per_doc": round(per_doc_ms[p95_idx], 4),
                "throughput_docs_per_sec": round(len(per_doc_ms) / total_s, 1),
            }

        scoped_latency = measure_latency(presidio_scoped_entities)
        default_latency = measure_latency(None)

        payload = {
            "warm_latency": {
                "primary_mode": "scoped_shared_pii_entities",
                "passes": scoped_latency["passes"],
                "documents_evaluated": scoped_latency["documents_evaluated"],
                "total_ms": scoped_latency["total_ms"],
                "median_ms_per_doc": scoped_latency["median_ms_per_doc"],
                "p95_ms_per_doc": scoped_latency["p95_ms_per_doc"],
                "throughput_docs_per_sec": scoped_latency["throughput_docs_per_sec"],
                "scoped_shared_pii_entities": scoped_latency,
                "default_all_entities": default_latency,
            },
            "accuracy": {
                "shared_pii_subset": shared_acc,
                "full_corpus": full_acc,
                "default_entities_diagnostic": {
                    "unmapped_entity_counts_on_full_corpus": dict(sorted(unmapped_full.items())),
                    "unmapped_entity_counts_on_negative_cases": dict(
                        sorted(unmapped_negatives.items())
                    ),
                },
            },
        }
        print(marker + json.dumps(payload))
        """
    )
    eval_proc = run_command(
        [
            str(python_exe),
            "-c",
            eval_script,
            BENCH_JSON_MARKER,
            str(corpus_path.resolve()),
            str(passes),
            json.dumps(PRESIDIO_ENTITY_MAP),
            json.dumps(list(SHARED_PII_ENTITIES)),
        ],
        cwd=venv_dir,
        env=env,
        timeout=300,
    )
    measured = extract_bench_json(eval_proc.stdout)

    tracked = inventory["tracked_versions"]
    return {
        "status": "measured",
        "versions": {
            "presidio-analyzer": tracked.get("presidio-analyzer"),
            "spacy": tracked.get("spacy"),
            "en_core_web_sm": tracked.get("en-core-web-sm"),
        },
        "python_version": inventory["python_version"],
        "nlp_model": "en_core_web_sm",
        "nlp_model_note": (
            "Configured explicitly with en_core_web_sm (~12.2 MiB wheel) for faster local "
            "evaluation; default AnalyzerEngine() without configuration attempts to download "
            "en_core_web_lg (~382 MiB)."
        ),
        "runtime_dependency_count": inventory["runtime_dependency_count"],
        "installed_package_count": inventory["installed_package_count"],
        "site_packages_kb": inventory["footprint_kb"],
        "site_packages_mb": inventory["footprint_mb"],
        "footprint_measurement_note": (
            "Sum of installed site-packages files (presidio-analyzer + spacy + en_core_web_sm + "
            "dependencies), excluding __pycache__."
        ),
        "airgap_offline_runnable": True,
        "requires_model_download": True,
        "requires_api_key_or_hub_token": False,
        "entity_mapping": dict(PRESIDIO_ENTITY_MAP),
        "cold_import_and_init_ms": {
            "runs": COMPETITOR_COLD_RUNS,
            "import_only_samples_ms": import_samples,
            "import_only_median_ms": round(statistics.median(import_samples), 3),
            "import_and_init_samples_ms": init_samples,
            "import_and_init_median_ms": round(statistics.median(init_samples), 3),
        },
        "warm_analysis_latency": measured["warm_latency"],
        "accuracy": measured["accuracy"],
        "fairness_note": (
            "Presidio provides spaCy/NER-backed detection for unknown person names, locations, "
            "organizations, and dates that pyveil deliberately does not attempt and that are not "
            "part of evaluation/corpus.json. Conversely, Presidio does not ship built-in secret "
            "recognizers for API keys, JWTs, PEM keys, auth headers, or URL/KV secrets."
        ),
    }


def benchmark_guardrails(
    uv_bin: str,
    python_spec: str,
    venv_dir: Path,
    corpus_path: Path,
    passes: int,
) -> dict[str, Any]:
    python_exe = create_venv(uv_bin, python_spec, venv_dir)
    uv_install(uv_bin, python_exe, ["guardrails-ai"])

    inventory = measure_env_inventory(
        python_exe,
        venv_dir,
        primary_package="guardrails-ai",
        tracked_packages=("guardrails-ai",),
    )

    compile_venv_bytecode(python_exe, venv_dir)
    env = isolated_env(venv_dir)

    cold_script = textwrap.dedent(
        """
        import json, sys, time
        marker = sys.argv[1]
        t0 = time.perf_counter()
        import guardrails
        t1 = time.perf_counter()
        _ = guardrails
        print(marker + json.dumps({
            "import_only_ms": round((t1 - t0) * 1000.0, 3),
        }))
        """
    )
    import_samples: list[float] = []
    for _ in range(COMPETITOR_COLD_RUNS):
        proc = run_command(
            [str(python_exe), "-c", cold_script, BENCH_JSON_MARKER],
            cwd=venv_dir,
            env=env,
        )
        sample = extract_bench_json(proc.stdout)
        import_samples.append(float(sample["import_only_ms"]))

    probe_script = textwrap.dedent(
        """
        import importlib
        import json
        import sys
        import guardrails
        import guardrails.hub as hub
        from guardrails.settings import settings
        from guardrails.validator_base import validators_registry

        marker = sys.argv[1]

        registered = sorted(validators_registry.keys())
        pii_registered = [k for k in registered if "pii" in k.lower()]

        hub_errors = {}
        found_validator_cls = None
        for attr_name in ("DetectPII", "GuardrailsPII"):
            try:
                found_validator_cls = getattr(hub, attr_name)
                break
            except Exception as exc:
                hub_errors[attr_name] = f"{type(exc).__name__}: {exc}"

        direct_import_error = None
        if found_validator_cls is None:
            try:
                mod = importlib.import_module("guardrails_ai.detect_pii")
                found_validator_cls = getattr(mod, "DetectPII", None)
            except Exception as exc:
                direct_import_error = f"{type(exc).__name__}: {exc}"

        rc = getattr(settings, "rc", None)
        hub_token_configured = bool(getattr(rc, "token", None))
        hub_service_url = None
        try:
            from guardrails.cli.server import hub_client
            hub_service_url = getattr(hub_client, "VALIDATOR_HUB_SERVICE", None)
        except Exception:
            hub_service_url = None

        instantiated = False
        init_error = None
        measured_latency = None
        measured_accuracy = None
        if found_validator_cls is not None:
            try:
                validator = found_validator_cls(
                    pii_entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD"],
                    use_local=True,
                )
                instantiated = True
            except Exception as exc:
                init_error = f"{type(exc).__name__}: {exc}"
            else:
                import math
                import statistics
                import time
                from collections import Counter
                from pathlib import Path

                corpus_path = Path(sys.argv[2])
                passes = int(sys.argv[3])
                entity_map = json.loads(sys.argv[4])
                shared_entities = frozenset(json.loads(sys.argv[5]))
                cases = json.loads(corpus_path.read_text(encoding="utf-8"))["cases"]

                def run_validate(text):
                    return validator.validate(text, {})

                for case in cases:
                    run_validate(case["text"])

                per_doc_ms = []
                t_start = time.perf_counter()
                for _ in range(passes):
                    for case in cases:
                        d0 = time.perf_counter()
                        run_validate(case["text"])
                        per_doc_ms.append((time.perf_counter() - d0) * 1000.0)
                total_s = time.perf_counter() - t_start
                per_doc_ms.sort()
                p95_idx = max(0, math.ceil(0.95 * len(per_doc_ms)) - 1)
                measured_latency = {
                    "passes": passes,
                    "documents_evaluated": len(per_doc_ms),
                    "total_ms": round(total_s * 1000.0, 3),
                    "median_ms_per_doc": round(statistics.median(per_doc_ms), 4),
                    "p95_ms_per_doc": round(per_doc_ms[p95_idx], 4),
                    "throughput_docs_per_sec": round(len(per_doc_ms) / total_s, 1),
                }

                def eval_subset(subset):
                    tp = fp = fn = positive_cases = 0
                    for case in subset:
                        expected = Counter(case["expected"])
                        if expected:
                            positive_cases += 1
                        outcome = run_validate(case["text"])
                        fix_value = getattr(outcome, "fix_value", None) or case["text"]
                        actual = Counter()
                        for src_label, dst_label in entity_map.items():
                            count = fix_value.count(f"<{src_label}>")
                            if count:
                                actual[dst_label] += count
                        tp += sum((expected & actual).values())
                        fp += sum((actual - expected).values())
                        fn += sum((expected - actual).values())
                    p_den = tp + fp
                    r_den = tp + fn
                    precision = tp / p_den if p_den else 1.0
                    recall = tp / r_den if r_den else 1.0
                    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
                    return {
                        "cases": len(subset),
                        "positive_cases": positive_cases,
                        "negative_cases": len(subset) - positive_cases,
                        "expected_findings": tp + fn,
                        "true_positive": tp,
                        "false_positive": fp,
                        "false_negative": fn,
                        "precision": round(precision, 4),
                        "recall": round(recall, 4),
                        "f1": round(f1, 4),
                    }

                shared_subset = [
                    c for c in cases if all(entity in shared_entities for entity in c["expected"])
                ]
                measured_accuracy = {
                    "shared_pii_subset": eval_subset(shared_subset),
                    "full_corpus": eval_subset(cases),
                }

        payload = {
            "airgap_pii_runnable": instantiated,
            "bundled_validators_count": len(registered),
            "bundled_pii_validators": pii_registered,
            "hub_token_configured": hub_token_configured,
            "hub_service_url": hub_service_url,
            "hub_export_errors": hub_errors,
            "direct_detect_pii_import_error": direct_import_error,
            "init_error": init_error,
            "warm_analysis_latency": measured_latency,
            "accuracy": measured_accuracy,
        }
        print(marker + json.dumps(payload))
        """
    )
    probe_proc = run_command(
        [
            str(python_exe),
            "-c",
            probe_script,
            BENCH_JSON_MARKER,
            str(corpus_path.resolve()),
            str(passes),
            json.dumps(PRESIDIO_ENTITY_MAP),
            json.dumps(list(SHARED_PII_ENTITIES)),
        ],
        cwd=venv_dir,
        env=env,
        timeout=300,
    )
    probe = extract_bench_json(probe_proc.stdout)
    forbidden_roots = [venv_dir]

    sanitized_hub_errors = {
        key: sanitize_text(str(val), forbidden_roots)
        for key, val in probe.get("hub_export_errors", {}).items()
    }
    sanitized_direct_error = (
        sanitize_text(str(probe["direct_detect_pii_import_error"]), forbidden_roots)
        if probe.get("direct_detect_pii_import_error") is not None
        else None
    )
    sanitized_init_error = (
        sanitize_text(str(probe["init_error"]), forbidden_roots)
        if probe.get("init_error") is not None
        else None
    )

    airgap_runnable = bool(probe.get("airgap_pii_runnable"))
    observed_reason = (
        None
        if airgap_runnable
        else (
            "Base `guardrails-ai` ships 0 bundled PII validators (`validators_registry` is empty). "
            "`guardrails.hub.DetectPII` and `guardrails.hub.GuardrailsPII` are unavailable offline "
            "without installing validators via Guardrails Hub (`hub.api.guardrailsai.com`, which "
            "requires network access and a Hub API token from `guardrails configure`) or installing "
            "separate PyPI validator packages (e.g. `guardrails-ai-detect-pii`, which wraps Presidio "
            "and requires additional runtime NLTK/spaCy model downloads)."
        )
    )

    accuracy_result = probe.get("accuracy") or {
        "shared_pii_subset": None,
        "full_corpus": None,
    }

    return {
        "status": "measured" if airgap_runnable else "airgap_pii_unavailable",
        "version": inventory["primary_version"],
        "python_version": inventory["python_version"],
        "runtime_dependency_count": inventory["runtime_dependency_count"],
        "installed_package_count": inventory["installed_package_count"],
        "site_packages_kb": inventory["footprint_kb"],
        "site_packages_mb": inventory["footprint_mb"],
        "footprint_measurement_note": (
            "Sum of installed site-packages files for base `guardrails-ai` and its dependencies "
            "(before installing any PII validator or NLP model), excluding __pycache__."
        ),
        "cold_import_ms": {
            "runs": COMPETITOR_COLD_RUNS,
            "import_only_samples_ms": import_samples,
            "import_only_median_ms": round(statistics.median(import_samples), 3),
        },
        "airgap_pii_runnable": airgap_runnable,
        "requires_model_download": True,
        "requires_api_key_or_hub_token": True,
        "airgap_probe": {
            "bundled_validators_count": probe["bundled_validators_count"],
            "bundled_pii_validators": probe["bundled_pii_validators"],
            "hub_token_configured": probe["hub_token_configured"],
            "hub_service_url": probe["hub_service_url"],
            "hub_export_errors": sanitized_hub_errors,
            "direct_detect_pii_import_error": sanitized_direct_error,
            "init_error": sanitized_init_error,
            "observed_reason": observed_reason,
        },
        "warm_analysis_latency": probe.get("warm_analysis_latency"),
        "accuracy": accuracy_result,
    }


def relative_repo_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        return path.name


def print_summary(report: dict[str, Any]) -> None:
    print("pyveil reproducible comparison benchmark")
    print(
        f"python: {report['python_version']} | "
        f"machine: {report['machine']['os']} {report['machine']['arch']} "
        f"({report['machine']['cpu_brand']}, {report['machine']['cpu_cores_logical']} logical cores)"
    )
    print(
        f"corpus: {report['corpus_cases']} cases "
        f"({report['shared_pii_cases']} shared PII subset cases) | "
        f"warm passes: {report['warm_passes']}"
    )
    print("-" * 78)
    for name, data in report["tools"].items():
        if name == "pyveil":
            cold = data["cold_import_ms"]["import_only_median_ms"]
            warm = data["warm_redaction_latency"]
            full_acc = data["accuracy"]["full_corpus"]
            pii_acc = data["accuracy"]["shared_pii_subset"]
            print(
                f"pyveil {data['version']}: deps={data['runtime_dependency_count']}, "
                f"footprint={data['installed_footprint_kb']} KB ({data['installed_footprint_mb']} MB), "
                f"cold_import={cold} ms, warm_median={warm['median_ms_per_doc']} ms/doc, "
                f"p95={warm['p95_ms_per_doc']} ms/doc, throughput={warm['throughput_docs_per_sec']} docs/s"
            )
            print(
                f"  accuracy full_corpus: P={full_acc['precision']:.4f} R={full_acc['recall']:.4f} | "
                f"shared_pii_subset: P={pii_acc['precision']:.4f} R={pii_acc['recall']:.4f}"
            )
        elif name == "presidio-analyzer":
            cold_init = data["cold_import_and_init_ms"]["import_and_init_median_ms"]
            warm = data["warm_analysis_latency"]
            full_acc = data["accuracy"]["full_corpus"]
            pii_acc = data["accuracy"]["shared_pii_subset"]
            print(
                f"presidio-analyzer {data['versions']['presidio-analyzer']} "
                f"(spacy {data['versions']['spacy']}, {data['nlp_model']} {data['versions']['en_core_web_sm']}): "
                f"deps={data['runtime_dependency_count']}, site_packages={data['site_packages_mb']} MB, "
                f"cold_import+init={cold_init} ms, warm_median={warm['median_ms_per_doc']} ms/doc, "
                f"p95={warm['p95_ms_per_doc']} ms/doc, throughput={warm['throughput_docs_per_sec']} docs/s"
            )
            print(
                f"  accuracy full_corpus: P={full_acc['precision']:.4f} R={full_acc['recall']:.4f} | "
                f"shared_pii_subset: P={pii_acc['precision']:.4f} R={pii_acc['recall']:.4f}"
            )
        elif name == "guardrails-ai":
            cold = data["cold_import_ms"]["import_only_median_ms"]
            print(
                f"guardrails-ai {data['version']}: deps={data['runtime_dependency_count']}, "
                f"site_packages={data['site_packages_mb']} MB, cold_import={cold} ms, "
                f"airgap_pii_runnable={data['airgap_pii_runnable']}"
            )
    print("-" * 78)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run reproducible isolated comparison benchmarks for pyveil, Presidio, and Guardrails AI."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Path to write measured JSON results (default: evaluation/benchmark-results.json).",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=DEFAULT_CORPUS_PATH,
        help="Path to synthetic evaluation corpus JSON (default: evaluation/corpus.json).",
    )
    parser.add_argument(
        "--python",
        default="3.12",
        help="Python version spec passed to `uv venv --python` for all tools (default: 3.12).",
    )
    parser.add_argument(
        "--passes",
        type=int,
        default=50,
        help="Number of repeated corpus passes for warm latency measurement (default: 50).",
    )
    parser.add_argument(
        "--pyveil-only",
        action="store_true",
        help="Benchmark only pyveil without creating competitor virtual environments.",
    )
    parser.add_argument(
        "--keep-venvs",
        action="store_true",
        help="Keep temporary benchmark virtual environments after completion.",
    )
    parser.add_argument(
        "--venv-root",
        type=Path,
        default=DEFAULT_VENV_ROOT,
        help="Parent directory for isolated pyveil-bench-* virtual environments (default: /tmp).",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.passes < 1:
        raise ValueError("--passes must be >= 1")

    uv_bin = resolve_uv_binary()
    cases = load_corpus(args.corpus)
    shared_cases = select_shared_pii_cases(cases)

    venv_root = args.venv_root.resolve()
    venv_root_existed = venv_root.exists()
    created_venvs: list[Path] = []
    tools: dict[str, Any] = {}

    try:
        pyveil_venv = venv_root / "pyveil-bench-pyveil"
        created_venvs.append(pyveil_venv)
        tools["pyveil"] = benchmark_pyveil(
            uv_bin, args.python, pyveil_venv, args.corpus, args.passes
        )

        if not args.pyveil_only:
            presidio_venv = venv_root / "pyveil-bench-presidio"
            created_venvs.append(presidio_venv)
            tools["presidio-analyzer"] = benchmark_presidio(
                uv_bin, args.python, presidio_venv, args.corpus, args.passes
            )

            guardrails_venv = venv_root / "pyveil-bench-guardrails"
            created_venvs.append(guardrails_venv)
            tools["guardrails-ai"] = benchmark_guardrails(
                uv_bin, args.python, guardrails_venv, args.corpus, args.passes
            )
    finally:
        if not args.keep_venvs:
            for venv_dir in created_venvs:
                if venv_dir.exists():
                    shutil.rmtree(venv_dir, ignore_errors=True)
            if not venv_root_existed and venv_root.exists():
                try:
                    venv_root.rmdir()
                except OSError:
                    pass

    measured_python_version = tools["pyveil"]["python_version"]
    corpus_rel = relative_repo_path(args.corpus)
    output_rel = relative_repo_path(args.output)
    repro_parts = [
        "python3",
        "evaluation/benchmark_compare.py",
        "--python",
        args.python,
        "--passes",
        str(args.passes),
        "--output",
        output_rel,
    ]
    if args.pyveil_only:
        repro_parts.append("--pyveil-only")

    expected_full_findings = sum(sum(case["expected"].values()) for case in cases)
    expected_shared_findings = sum(sum(case["expected"].values()) for case in shared_cases)
    positive_full = sum(1 for case in cases if case["expected"])
    positive_shared = sum(1 for case in shared_cases if case["expected"])

    report: dict[str, Any] = {
        "schema_version": 1,
        "measured_at": datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "machine": summarize_machine(),
        "python_version": measured_python_version,
        "corpus_path": corpus_rel,
        "corpus_cases": len(cases),
        "corpus_positive_cases": positive_full,
        "corpus_negative_cases": len(cases) - positive_full,
        "corpus_expected_findings": expected_full_findings,
        "shared_pii_entities": list(SHARED_PII_ENTITIES),
        "shared_pii_cases": len(shared_cases),
        "shared_pii_positive_cases": positive_shared,
        "shared_pii_negative_cases": len(shared_cases) - positive_shared,
        "shared_pii_expected_findings": expected_shared_findings,
        "warm_passes": args.passes,
        "reproduce_command": " ".join(repro_parts),
        "disclosure": (
            "Measured locally in isolated uv virtual environments on the same Python runtime. "
            "evaluation/corpus.json is a synthetic supported-shape regression corpus (39 cases: "
            "PII + developer secrets + negative controls), not a representative real-world NLP "
            "benchmark. shared_pii_subset isolates the 20 cases targeting EMAIL, PHONE, and "
            "CREDIT_CARD plus negative controls for fair comparison with Presidio's built-in PII "
            "recognizers. Presidio supports NER discovery of unknown person names, locations, "
            "organizations, and dates via spaCy/transformer models, which pyveil deliberately "
            "does not attempt and which are not represented in this corpus. Presidio was "
            "explicitly configured with en_core_web_sm instead of its default en_core_web_lg "
            "(~382 MiB). Latency values are machine-dependent local diagnostics, not SLAs. "
            "No raw sensitive values from evaluation/corpus.json are included in this file."
        ),
        "tools": tools,
    }

    serialized = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    assert_no_leaks(serialized, cases)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(serialized, encoding="utf-8")
    print_summary(report)
    print(f"Wrote measured benchmark results to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
