"""
Hybrid concrete fuzzing + AFL++/LibAFL seed bridge for graph_z3.

Provides three integration paths in priority order:
1. External AFL++ / LibAFL output directories (``queue/`` or ``corpus/`` + ``crashes/``)
   passed via ``fuzz_dir`` or ``NSF_FUZZ_DIR``.
2. Native ``afl-fuzz`` execution when installed on a supported target platform.
3. Bounded dictionary + mutation native pre-fuzzing (< 0.5s default) for same-OS
   executables, verified differentially via ``verify_live_crash``.
"""

from dataclasses import dataclass, field
import hashlib
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple


_CRASH_SIGNALS = {4, 5, 6, 7, 8, 10, 11}  # SIGILL, SIGTRAP, SIGABRT, SIGEMT, SIGFPE, SIGBUS, SIGSEGV


@dataclass
class HybridFuzzResult:
    backend: str = "skipped"
    elapsed_ms: float = 0.0
    execs: int = 0
    exec_per_sec: float = 0.0
    crashes: List[Dict[str, Any]] = field(default_factory=list)
    interesting_seeds: List[bytes] = field(default_factory=list)
    queue_seeds_loaded: int = 0
    notes: List[str] = field(default_factory=list)

    def to_telemetry(self) -> Dict[str, Any]:
        verified = sum(1 for c in self.crashes if c.get("verification", {}).get("expected_vuln_crash"))
        return {
            "backend": self.backend,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "execs": int(self.execs),
            "exec_per_sec": round(self.exec_per_sec, 1),
            "queue_seeds_loaded": int(self.queue_seeds_loaded),
            "interesting_seeds_count": len(self.interesting_seeds),
            "native_crashes_found": len(self.crashes),
            "crashes_verified": verified,
        }


def _is_native_executable(binary_path: str) -> Tuple[bool, str]:
    """Verify binary magic matches the host OS so foreign ELFs/Mach-Os are never executed directly."""
    try:
        with open(binary_path, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        return False, f"unreadable binary: {exc}"

    host = platform.system().lower()
    if host == "darwin":
        if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
            return True, "macho"
        return False, f"non-Mach-O target on macOS ({magic.hex()})"
    if host == "linux":
        if magic == b"\x7fELF":
            return True, "elf"
        return False, f"non-ELF target on Linux ({magic.hex()})"
    return False, f"native pre-fuzz unsupported on {host}"


def extract_binary_tokens(binary_path: str, max_tokens: int = 24) -> List[bytes]:
    """Extract compact printable string tokens from the binary as mutation dictionary seeds."""
    tokens: List[bytes] = []
    seen = set()
    try:
        with open(binary_path, "rb") as fh:
            blob = fh.read(2 * 1024 * 1024)
        for m in re.findall(rb"[\x20-\x7e]{1,24}\x00", blob):
            tok = m[:-1].strip()
            if tok and tok not in seen and not tok.startswith(b"/") and b"clang" not in tok.lower():
                seen.add(tok)
                tokens.append(tok)
                if len(tok) > 1 and tok[:1].isalpha():
                    first = tok[:1]
                    if first not in seen:
                        seen.add(first)
                        tokens.append(first)
                if len(tokens) >= max_tokens:
                    break
    except OSError:
        pass
    return tokens


def _read_seed_files(folder: str, limit: int = 32, max_bytes: int = 4096) -> List[bytes]:
    seeds: List[bytes] = []
    if not folder or not os.path.isdir(folder):
        return seeds
    for name in sorted(os.listdir(folder)):
        if name.startswith(".") or name == "README.txt":
            continue
        fpath = os.path.join(folder, name)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "rb") as fh:
                data = fh.read(max_bytes)
            if data:
                seeds.append(data)
                if len(seeds) >= limit:
                    break
        except OSError:
            continue
    return seeds


def load_fuzzer_dir(fuzz_dir: str) -> Tuple[List[bytes], List[bytes], str]:
    """Load queue/corpus seeds and crash artifacts from an AFL++ or LibAFL output directory."""
    candidates = [fuzz_dir, os.path.join(fuzz_dir, "default")]
    for base in candidates:
        q_dir = os.path.join(base, "queue")
        c_dir = os.path.join(base, "crashes")
        if os.path.isdir(q_dir) or os.path.isdir(c_dir):
            return _read_seed_files(q_dir), _read_seed_files(c_dir), "afl++_queue"

        corpus_dir = os.path.join(base, "corpus")
        if os.path.isdir(corpus_dir):
            return _read_seed_files(corpus_dir), _read_seed_files(c_dir), "libafl_queue"

    return _read_seed_files(fuzz_dir), [], "seed_dir"


def _infer_native_vuln_type(payload: bytes, signal_name: Optional[str]) -> str:
    if b"%" in payload and any(spec in payload for spec in (b"%n", b"%s", b"%x")):
        return "TAINT_CONTROLLED_FORMAT_STRING"
    if signal_name in ("SIGSEGV", "SIGBUS", "SIGABRT", "SIGTRAP"):
        return "STACK_OVERFLOW"
    return "OOB_WRITE"


def _verify_and_pack_crashes(
    binary_path: str,
    raw_crashes: List[Tuple[bytes, str, int, str]],
    verify_fn: Any,
    seed_source: str,
    max_verify: int = 3,
) -> List[Dict[str, Any]]:
    packed: List[Dict[str, Any]] = []
    seen_sigs: set = set()
    for payload, channel, rc, sig_name in raw_crashes:
        if (channel, sig_name) in seen_sigs and len(packed) >= 1:
            continue
        vuln_type = _infer_native_vuln_type(payload, sig_name)
        verification = verify_fn(
            binary_path,
            payload,
            vuln_type=vuln_type,
            timeout_s=1.0,
            input_channel=channel,
        )
        if verification.get("crashed") or verification.get("expected_vuln_crash"):
            seen_sigs.add((channel, sig_name))
            packed.append({
                "payload": bytes(payload),
                "channel": channel,
                "returncode": rc,
                "signal": verification.get("terminating_signal") or sig_name,
                "vuln_type": vuln_type,
                "verification": verification,
                "seed_source": seed_source,
            })
            if len(packed) >= max_verify:
                break
    return packed


def _try_run_afl_fuzz(
    binary_path: str,
    afl_bin: str,
    budget_seconds: float,
    tokens: List[bytes],
    verify_fn: Any,
) -> Optional[HybridFuzzResult]:
    """Run afl-fuzz in QEMU/Frida/non-instrumented mode when installed and OS-compatible."""
    ok_exec, fmt = _is_native_executable(binary_path)
    if not ok_exec:
        return None
    if platform.system().lower() == "darwin" and not os.environ.get("AFL_USE_FRIDA"):
        return None

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="graph_z3_afl_") as workdir:
        in_dir = os.path.join(workdir, "in")
        out_dir = os.path.join(workdir, "out")
        os.makedirs(in_dir, exist_ok=True)
        seed_samples = [b"test\n", b"A" * 16 + b"\n"] + [t[:16] + b"\n" for t in tokens[:4]]
        for idx, s in enumerate(seed_samples):
            with open(os.path.join(in_dir, f"seed_{idx}"), "wb") as fh:
                fh.write(s)

        mode_flag = "-O" if fmt == "macho" else "-Q"
        secs = max(1, int(round(budget_seconds)))
        cmd = [afl_bin, mode_flag, "-i", in_dir, "-o", out_dir, "-V", str(secs), "--", binary_path]
        env = dict(os.environ, AFL_NO_UI="1", AFL_SKIP_CPUFREQ="1", AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1")
        try:
            subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=secs + 3.0)
        except Exception:
            return None

        q_seeds, c_files, backend = load_fuzzer_dir(out_dir)
        if not q_seeds and not c_files:
            return None
        crashes = _verify_and_pack_crashes(
            binary_path,
            [(c, "stdin", -11, "SIGSEGV") for c in c_files],
            verify_fn,
            seed_source="afl++",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return HybridFuzzResult(
            backend="afl++",
            elapsed_ms=elapsed_ms,
            execs=max(len(q_seeds), len(c_files)),
            exec_per_sec=0.0,
            crashes=crashes,
            interesting_seeds=q_seeds[:8],
            queue_seeds_loaded=len(q_seeds),
            notes=[f"Executed {afl_bin} ({mode_flag}) for {secs}s."],
        )


def _run_native_micro_fuzz(
    binary_path: str,
    budget_seconds: float,
    tokens: List[bytes],
    verify_fn: Any,
) -> HybridFuzzResult:
    """
    Bounded native concrete pre-fuzzer driven by binary-extracted tokens.

    # shortcut: without AFL++/LibAFL installed on macOS arm64, uses dictionary+mutation native pre-fuzz; upgrade when afl-fuzz/Docker is active
    """
    t0 = time.perf_counter()
    ok_exec, reason = _is_native_executable(binary_path)
    if not ok_exec:
        return HybridFuzzResult(backend="skipped", notes=[f"Native pre-fuzz skipped: {reason}."])
    if not os.access(binary_path, os.X_OK):
        return HybridFuzzResult(backend="skipped", notes=["Binary lacks executable bit (+x)."])

    # Baseline benign check: allow 1.0s on cold first-exec (macOS AMFI/dyld verification on newly uploaded binaries)
    try:
        base = subprocess.run([binary_path], input=b"test\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1.0)
    except subprocess.TimeoutExpired:
        return HybridFuzzResult(backend="skipped", notes=["Native pre-fuzz skipped: baseline stdin execution timed out."])
    except OSError as exc:
        return HybridFuzzResult(backend="skipped", notes=[f"Native pre-fuzz skipped: {exc}"])

    if base.returncode < 0 and (-base.returncode) in _CRASH_SIGNALS:
        return HybridFuzzResult(backend="skipped", notes=["Native pre-fuzz skipped: baseline input already crashed."])

    candidates: List[bytes] = [
        b"B" + b"A" * 64,
        b"A" * 64,
        b"A" * 128,
        b"%s%s%s%n\n",
        b"-1\n",
        b"0\n",
    ]
    for tok in tokens[:16]:
        candidates.append(tok)
        candidates.append(tok + b"A" * 48)
        candidates.append(tok + b"%s%s%s%n")
        candidates.append(tok + b" " + b"A" * 48)

    # Deduplicate while preserving deterministic priority order
    ordered: List[bytes] = []
    seen_cands = set()
    for c in candidates:
        if c not in seen_cands:
            seen_cands.add(c)
            ordered.append(c)

    deadline = time.perf_counter() + max(0.05, float(budget_seconds))
    execs = 1  # counts baseline
    seen_behaviors: set = {(base.returncode, bool(base.stdout), hashlib.md5(base.stdout[:64]).hexdigest())}
    interesting: List[bytes] = []
    raw_crashes: List[Tuple[bytes, str, int, str]] = []

    idx = 0
    while time.perf_counter() < deadline:
        if idx < len(ordered):
            payload = ordered[idx]
            idx += 1
        elif interesting:
            seed = interesting[execs % len(interesting)]
            step_k = execs % 4
            if step_k == 0:
                payload = seed + b"A" * 64
            elif step_k == 1:
                payload = seed + b"%s%n%s%n"
            elif step_k == 2:
                payload = seed[:1] + b"A" * 96
            else:
                payload = bytes([seed[0] ^ 0x01]) + seed[1:]
        else:
            break

        try:
            proc = subprocess.run([binary_path], input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=0.25)
            execs += 1
        except (subprocess.TimeoutExpired, OSError):
            execs += 1
            continue

        rc = proc.returncode
        if rc < 0 and (-rc) in _CRASH_SIGNALS:
            sig = (-rc)
            sig_name = {4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGEMT", 8: "SIGFPE", 10: "SIGBUS", 11: "SIGSEGV"}.get(sig, f"SIG{sig}")
            raw_crashes.append((payload, "stdin", rc, sig_name))
            # Keep mutating remaining high-value tokens up to 2 crash discoveries so multi-bug binaries surface both
            if len(raw_crashes) >= 3 and idx >= len(tokens):
                break
            continue

        sig_beh = (rc, bool(proc.stdout), hashlib.md5(proc.stdout[:64]).hexdigest())
        if sig_beh not in seen_behaviors and len(interesting) < 8:
            seen_behaviors.add(sig_beh)
            interesting.append(payload)

    elapsed_ms = max(0.01, (time.perf_counter() - t0) * 1000.0)
    verified_crashes = _verify_and_pack_crashes(binary_path, raw_crashes, verify_fn, seed_source="native_pre_fuzz") if raw_crashes else []
    return HybridFuzzResult(
        backend="native_pre_fuzz",
        elapsed_ms=elapsed_ms,
        execs=execs,
        exec_per_sec=execs / (elapsed_ms / 1000.0),
        crashes=verified_crashes,
        interesting_seeds=interesting,
        queue_seeds_loaded=len(interesting),
    )


def run_hybrid_fuzz(
    binary_path: str,
    verify_fn: Any,
    fuzz_dir: Optional[str] = None,
    budget_seconds: float = 0.45,
) -> HybridFuzzResult:
    """
    Execute the fastest available hybrid fuzzing backend for ``binary_path``:
    external AFL++/LibAFL directory -> native ``afl-fuzz`` -> bounded native pre-fuzzer.
    """
    t0 = time.perf_counter()
    eff_dir = fuzz_dir or os.environ.get("NSF_FUZZ_DIR")
    if eff_dir and os.path.isdir(eff_dir):
        q_seeds, c_files, backend = load_fuzzer_dir(eff_dir)
        crashes = _verify_and_pack_crashes(
            binary_path,
            [(c, "stdin", -11, "SIGSEGV") for c in c_files],
            verify_fn,
            seed_source=backend,
        )
        elapsed_ms = max(0.01, (time.perf_counter() - t0) * 1000.0)
        return HybridFuzzResult(
            backend=backend,
            elapsed_ms=elapsed_ms,
            execs=len(q_seeds) + len(c_files),
            exec_per_sec=(len(q_seeds) + len(c_files)) / (elapsed_ms / 1000.0),
            crashes=crashes,
            interesting_seeds=q_seeds[:8],
            queue_seeds_loaded=len(q_seeds),
            notes=[f"Loaded {len(q_seeds)} queue seed(s) and {len(c_files)} crash artifact(s) from {eff_dir}."],
        )

    tokens = extract_binary_tokens(binary_path)
    afl_bin = shutil.which("afl-fuzz")
    if afl_bin and budget_seconds >= 1.0:
        afl_res = _try_run_afl_fuzz(binary_path, afl_bin, budget_seconds, tokens, verify_fn)
        if afl_res is not None:
            return afl_res

    return _run_native_micro_fuzz(binary_path, budget_seconds, tokens, verify_fn)
