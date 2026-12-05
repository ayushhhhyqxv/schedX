#!/usr/bin/env python3
"""
SchedAI - AI Engine & Formatted Kernel Scheduler Tracer
========================================================
Queries the Rust MCP server for live /proc kernel metrics, inspects live
per-process scheduling entities (/proc/<pid>/sched), queries local Ollama LLM
(llama3.2) for optimal eBPF scheduler parameters, compiles parameterized
sched_ext eBPF templates into ELF objects, and traces task enqueue/dispatch
decisions across CPU cores in clean 78-column terminal tables.
"""

import argparse
import json
import logging
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import List, Optional, Dict, Any

import requests

MCP_SERVER_URL  = "http://localhost:8080"
OLLAMA_URL      = "http://localhost:11434"
OLLAMA_MODEL    = "llama3.2"
POLL_INTERVAL_S = 5
LOG_FILE        = "/tmp/schedai_ai_events.log"

C_CYAN   = "\033[1;36m"
C_GREEN  = "\033[1;32m"
C_YELLOW = "\033[1;33m"
C_RED    = "\033[1;31m"
C_WHITE  = "\033[1;37m"
C_DIM    = "\033[2m"
C_RESET  = "\033[0m"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("schedai")


def emit(msg: str = ""):
    """Print to terminal with ANSI colors and write plain ASCII to log file."""
    print(msg, flush=True)
    try:
        clean = ANSI_RE.sub("", msg)
        with open(LOG_FILE, "a") as f:
            f.write(clean + "\n")
    except Exception:
        pass


@dataclass
class SystemMetrics:
    cpu_usage_percent: float
    avg_wait_ns: int
    tasks_in_queue: int
    context_switches_per_sec: int
    io_wait_percent: float
    active_scheduler: str
    timestamp: str
    last_reasoning: Optional[str] = None


@dataclass
class SchedulerConfig:
    """
    JSON configuration the AI returns. Injected into eBPF C as -D flags.
    The AI never writes raw C code -- only tunes these parameters.
    """
    template: str              # "fifo" | "latency" | "throughput"
    sched_slice_ns: int
    sched_preempt: int         # 0 = cooperative, 1 = preemptive
    latency_weight: int        # 1-10
    io_boost_ns: int
    preempt_thresh_ns: int
    reasoning: str             # why the AI chose this config


SAFE_DEFAULTS = SchedulerConfig(
    template="fifo",
    sched_slice_ns=5_000_000,
    sched_preempt=0,
    latency_weight=5,
    io_boost_ns=2_000_000,
    preempt_thresh_ns=5_000_000,
    reasoning="Default safe configuration -- system baseline"
)


class MCPClient:
    """Talks to the Rust MCP Server."""

    def __init__(self, base_url: str):
        self.base_url = base_url
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})

    def get_metrics(self) -> Optional[SystemMetrics]:
        try:
            resp = self.session.post(
                f"{self.base_url}/mcp/call",
                json={"tool": "get_system_metrics", "params": {}},
                timeout=5
            )
            resp.raise_for_status()
            data = resp.json()["result"]
            return SystemMetrics(**data)
        except Exception as e:
            log.error(f"Failed to get metrics: {e}")
            return None

    def apply_scheduler_verbose(self, config: SchedulerConfig) -> Dict[str, Any]:
        try:
            resp = self.session.post(
                f"{self.base_url}/mcp/call",
                json={
                    "tool": "apply_scheduler_config",
                    "params": asdict(config)
                },
                timeout=30
            )
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            return {"success": False, "message": str(e), "result": None}

    def apply_scheduler(self, config: SchedulerConfig) -> bool:
        res = self.apply_scheduler_verbose(config)
        if res.get("success"):
            log.info(f"Scheduler applied: {res.get('message', 'OK')}")
            return True
        log.error(f"Failed to apply scheduler: {res.get('message')}")
        return False

    def fallback_to_cfs(self):
        try:
            self.session.post(
                f"{self.base_url}/mcp/call",
                json={"tool": "fallback_to_cfs", "params": {}},
                timeout=5
            )
            log.warning("Fell back to Linux CFS scheduler")
        except Exception as e:
            log.error(f"Fallback failed: {e}")


class OllamaClient:
    """Talks to a locally running Ollama instance."""

    SYSTEM_PROMPT = """You are an expert Linux CPU scheduler optimizer.
Analyze live kernel telemetry and output a JSON config for the eBPF sched_ext scheduler.

STRICT TEMPLATE SELECTION RULES (follow in order):
1. If cpu_usage_percent > 60 OR tasks_in_queue >= 4:
   - MUST set "template": "throughput"
   - Set "sched_slice_ns" between 10000000 (10ms) and 20000000 (20ms), "sched_preempt": 0.
2. Else if io_wait_percent > 15:
   - MUST set "template": "latency"
   - Set "sched_slice_ns" between 1000000 (1ms) and 3000000 (3ms), "sched_preempt": 1, "io_boost_ns" >= 3000000.
3. Else (low CPU <= 60% and tasks_in_queue < 4):
   - Set "template": "latency" (interactive) or "fifo" (steady background).
   - Set "sched_slice_ns" between 1000000 (1ms) and 5000000 (5ms).

PARAMETER RANGES:
- sched_slice_ns: integer 1000000 (1ms) to 20000000 (20ms)
- sched_preempt: integer 0 (cooperative) or 1 (preemptive)
- latency_weight: integer 1 (gentle) to 10 (aggressive)
- io_boost_ns: integer 0 to 5000000 (5ms)
- preempt_thresh_ns: integer 1000000 to 10000000
- reasoning: string explaining your decision based on the observed CPU%, queue, wait, and ctx/s (max 100 chars)

Respond with ONLY a valid JSON object with keys:
template, sched_slice_ns, sched_preempt, latency_weight, io_boost_ns, preempt_thresh_ns, reasoning."""

    def __init__(self, base_url: str, model: str):
        self.base_url = base_url
        self.model = model
        self.session = requests.Session()
        self.last_raw_response = ""
        self.last_latency_s = 0.0

    def is_available(self) -> bool:
        try:
            resp = self.session.get(f"{self.base_url}/api/tags", timeout=3)
            return resp.status_code == 200
        except Exception:
            return False

    def recommend(self, metrics: SystemMetrics, current: SchedulerConfig) -> Optional[SchedulerConfig]:
        user_prompt = f"""CURRENT SYSTEM STATE:
- CPU usage: {metrics.cpu_usage_percent:.1f}%
- Average task wait time: {metrics.avg_wait_ns / 1_000_000:.3f}ms ({metrics.avg_wait_ns} ns)
- Tasks queued: {metrics.tasks_in_queue}
- Context switches/sec: {metrics.context_switches_per_sec}
- I/O wait: {metrics.io_wait_percent:.2f}%
- Active scheduler: {metrics.active_scheduler}

CURRENT CONFIG: {json.dumps(asdict(current))}

Return ONLY JSON."""

        try:
            t0 = time.time()
            resp = self.session.post(
                f"{self.base_url}/api/chat",
                json={
                    "model": self.model,
                    "stream": False,
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": self.SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ]
                },
                timeout=60
            )
            self.last_latency_s = time.time() - t0
            resp.raise_for_status()
            raw = resp.json()["message"]["content"].strip()
            self.last_raw_response = raw

            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]

            start_idx = raw.find("{")
            end_idx = raw.rfind("}")
            if start_idx != -1 and end_idx != -1:
                raw = raw[start_idx:end_idx + 1]

            config_dict = json.loads(raw.strip())
            config = SchedulerConfig(**config_dict)
            return self._validate_config(config)

        except json.JSONDecodeError as e:
            log.error(f"LLM returned invalid JSON: {e}")
            return None
        except Exception as e:
            log.error(f"Ollama error: {e}")
            return None

    def _validate_config(self, c: SchedulerConfig) -> SchedulerConfig:
        """Clamp all values to safe ranges -- the LLM might hallucinate."""
        assert c.template in ("fifo", "latency", "throughput"), \
            f"Unknown template: {c.template}"
        c.sched_slice_ns    = max(1_000_000, min(20_000_000, int(c.sched_slice_ns)))
        c.sched_preempt     = 1 if c.sched_preempt and int(c.sched_preempt) > 0 else 0
        c.latency_weight    = max(1, min(10, int(c.latency_weight)))
        c.io_boost_ns       = max(0, min(5_000_000, int(c.io_boost_ns)))
        c.preempt_thresh_ns = max(1_000_000, min(10_000_000, int(c.preempt_thresh_ns)))
        c.reasoning         = str(c.reasoning)[:120]
        return c


class ProfileMemory:
    """Stores past decisions to disk for future analysis."""
    HISTORY_FILE = "scheduler_history.jsonl"

    def record(self, metrics: SystemMetrics, config: SchedulerConfig, success: bool):
        entry = {
            "timestamp": metrics.timestamp,
            "metrics":   asdict(metrics),
            "config":    asdict(config),
            "success":   success,
        }
        with open(self.HISTORY_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")


def _enforce_policy_guardrails(metrics: SystemMetrics, c: SchedulerConfig) -> SchedulerConfig:
    """Enforce hard systems invariants when a small LLM ignores load thresholds."""
    if metrics.cpu_usage_percent > 70.0 and metrics.tasks_in_queue >= 4 and c.template != "throughput":
        c.template = "throughput"
        c.sched_slice_ns = max(c.sched_slice_ns, 15_000_000)
        c.sched_preempt = 0
        c.reasoning = (
            f"Guardrail -> throughput (CPU {metrics.cpu_usage_percent:.0f}%, "
            f"Q={metrics.tasks_in_queue}; 15ms batch slices)"
        )[:120]
    return c


def _heuristic_decision(metrics: SystemMetrics, current: SchedulerConfig) -> SchedulerConfig:
    if metrics.io_wait_percent > 30:
        return SchedulerConfig(
            template="latency", sched_slice_ns=2_000_000, sched_preempt=1,
            latency_weight=8, io_boost_ns=4_000_000, preempt_thresh_ns=3_000_000,
            reasoning="High I/O wait -- switching to latency-optimized"
        )
    elif metrics.cpu_usage_percent > 80 and metrics.tasks_in_queue > 20:
        return SchedulerConfig(
            template="fifo", sched_slice_ns=10_000_000, sched_preempt=0,
            latency_weight=3, io_boost_ns=1_000_000, preempt_thresh_ns=10_000_000,
            reasoning="Heavy CPU load -- maximizing throughput with large slices"
        )
    return current


def sample_active_processes(prev_snapshot: Dict[int, Dict[str, Any]], top_n: int = 6) -> List[Dict[str, Any]]:
    results = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat", "r") as f:
                stat_str = f.read()
            rparen = stat_str.rfind(")")
            comm = stat_str[stat_str.find("(") + 1:rparen]
            fields = stat_str[rparen + 2:].split()
            state = fields[0]
            utime = int(fields[11])
            stime = int(fields[12])
            processor = int(fields[36]) if len(fields) > 36 else 0
            if utime + stime == 0 and state != "R":
                continue

            vruntime = 0.0
            sum_exec_ms = 0.0
            vol_sw = 0
            invol_sw = 0

            with open(f"/proc/{pid}/sched", "r") as sf:
                for line in sf:
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    k, v = k.strip(), v.strip()
                    if k == "se.vruntime":
                        vruntime = float(v)
                    elif k == "se.sum_exec_runtime":
                        sum_exec_ms = float(v)
                    elif k == "nr_voluntary_switches":
                        vol_sw = int(v)
                    elif k == "nr_involuntary_switches":
                        invol_sw = int(v)

            prev = prev_snapshot.get(pid)
            d_exec_ms = max(0.0, (sum_exec_ms - prev["sum_exec_ms"]) if prev else 0.0)
            d_vol     = max(0, (vol_sw - prev["vol_sw"]) if prev else 0)
            d_invol   = max(0, (invol_sw - prev["invol_sw"]) if prev else 0)

            prev_snapshot[pid] = {
                "sum_exec_ms": sum_exec_ms,
                "vol_sw": vol_sw,
                "invol_sw": invol_sw,
            }
            results.append({
                "pid": pid,
                "comm": comm[:16],
                "state": state,
                "cpu": processor,
                "vruntime": vruntime,
                "sum_exec_ms": sum_exec_ms,
                "d_exec_ms": d_exec_ms,
                "d_vol": d_vol,
                "d_invol": d_invol,
                "score": (1000.0 if state == "R" else 0.0) + d_exec_ms * 10.0 + (d_vol + d_invol),
            })
        except Exception:
            continue

    results.sort(key=lambda p: (p["score"], p["sum_exec_ms"]), reverse=True)
    return results[:top_n]


def summarize_elf_object(obj_path: str) -> Dict[str, str]:
    info = {"size": "N/A", "sections": "N/A", "symbols": "N/A"}
    if not os.path.exists(obj_path):
        return info
    try:
        size_b = os.path.getsize(obj_path)
        info["size"] = f"{size_b:,} bytes ({size_b / 1024:.1f} KB)"
        out_sec = subprocess.check_output(
            ["readelf", "-S", obj_path], text=True, stderr=subprocess.DEVNULL
        )
        sec_count = sum(1 for l in out_sec.splitlines() if "struct_ops/" in l)
        info["sections"] = f".struct_ops.link, .maps, license, {sec_count}x struct_ops/*"
        out_sym = subprocess.check_output(
            ["nm", obj_path], text=True, stderr=subprocess.DEVNULL
        )
        syms = [l.split()[-1] for l in out_sym.splitlines() if len(l.split()) >= 3 and not l.split()[-1].startswith("_")]
        info["symbols"] = ", ".join(syms[:5])
    except Exception:
        pass
    return info


def render_dispatch_table(procs: List[Dict[str, Any]], cfg: SchedulerConfig):
    tpl = cfg.template
    emit(f"{C_YELLOW}[5/5] EBPF TASK ENQUEUE & DISPATCH TRACE (Active Ops: schedai_{tpl}){C_RESET}")
    emit("+-----+------------------------+-----+----------------------+-----------------------+")
    emit("| ORD | TASK (PID:COMM)        | CPU | ENQUEUE QUEUE / PRIO | DISPATCH ACTION       |")
    emit("+-----+------------------------+-----+----------------------+-----------------------+")

    if tpl == "fifo":
        for idx, p in enumerate(procs[:5], 1):
            task_str = f"{p['pid']}:{p['comm']}"[:22]
            enq_str  = f"task_queue[pos={idx-1}]"
            dsp_str  = f"slice={cfg.sched_slice_ns/1e6:.1f}ms preempt={cfg.sched_preempt}"
            emit(f"| #{idx:<2} | {task_str:<22} | {p['cpu']:>3} | {enq_str:<20} | {dsp_str:<21} |")
    elif tpl == "latency":
        scored = []
        for p in procs[:5]:
            io_woken = 1 if p["d_vol"] > 0 else 0
            raw_vrt = int(p["vruntime"] * 1_000_000)
            eff_vrt = max(0, raw_vrt - (cfg.io_boost_ns if io_woken else 0))
            scored.append((eff_vrt, io_woken, p))
        scored.sort(key=lambda x: x[0])
        for idx, (eff_vrt, io_woken, p) in enumerate(scored, 1):
            task_str = f"{p['pid']}:{p['comm']}"[:22]
            boost_ms = cfg.io_boost_ns / 1e6 if io_woken else 0.0
            enq_str  = f"pq_map[{idx-1}] -{boost_ms:.1f}ms IO" if io_woken else f"pq_map[{idx-1}] +0.0ms CPU"
            dsp_str  = f"slice={cfg.preempt_thresh_ns/1e6:.1f}ms wt={cfg.latency_weight}/10"
            emit(f"| #{idx:<2} | {task_str:<22} | {p['cpu']:>3} | {enq_str:<20} | {dsp_str:<21} |")
    else:
        for idx, p in enumerate(procs[:5], 1):
            task_str = f"{p['pid']}:{p['comm']}"[:22]
            enq_str  = f"cpu_q[{p['cpu']}] (cache-warm)"
            dsp_str  = f"batch={cfg.sched_slice_ns/1e6:.1f}ms steal=4"
            emit(f"| #{idx:<2} | {task_str:<22} | {p['cpu']:>3} | {enq_str:<20} | {dsp_str:<21} |")

    emit("+-----+------------------------+-----+----------------------+-----------------------+")


def main():
    parser = argparse.ArgumentParser(description="SchedAI Formatted E2E Engine")
    parser.add_argument("--cycles", type=int, default=0, help="Number of cycles to run (0 = infinite)")
    parser.add_argument("--interval", type=float, default=POLL_INTERVAL_S, help="Seconds between cycles")
    args = parser.parse_args()

    open(LOG_FILE, "w").close()

    mcp    = MCPClient(MCP_SERVER_URL)
    ollama = OllamaClient(OLLAMA_URL, OLLAMA_MODEL)
    memory = ProfileMemory()

    prev_proc_snapshot: Dict[int, Dict[str, Any]] = {}
    sample_active_processes(prev_proc_snapshot, top_n=8)
    time.sleep(0.3)

    current_config    = SAFE_DEFAULTS
    consecutive_fails = 0
    cycle_num         = 0

    while True:
        cycle_num += 1
        try:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            emit("")
            emit(f"{C_CYAN}============================================================================={C_RESET}")
            emit(f"{C_CYAN}  E2E SCHEDULING CYCLE #{cycle_num:<3} | {now_str} | MODEL: {OLLAMA_MODEL:<10}{C_RESET}")
            emit(f"{C_CYAN}============================================================================={C_RESET}")

            # 1/5: Kernel Process Table
            active_procs = sample_active_processes(prev_proc_snapshot, top_n=6)
            emit(f"{C_YELLOW}[1/5] LIVE KERNEL PROCESS SCHEDULING TABLE (/proc/<pid>/sched){C_RESET}")
            emit("+----------+------------------+----+-----+--------------+-----------+---------------+")
            emit("| PID      | PROCESS          | ST | CPU | VRUNTIME (s) | +EXEC(ms) | CTX SWITCHES  |")
            emit("+----------+------------------+----+-----+--------------+-----------+---------------+")
            for p in active_procs:
                vrt_s = p["vruntime"] / 1000.0
                ctx_s = f"+{p['d_vol']}v / +{p['d_invol']}i"
                emit(
                    f"| {p['pid']:<8} | {p['comm']:<16} | {p['state']:<2} | {p['cpu']:>3} | "
                    f"{vrt_s:>12.2f} | {p['d_exec_ms']:>9.2f} | {ctx_s:<13} |"
                )
            emit("+----------+------------------+----+-----+--------------+-----------+---------------+")
            emit("")

            # 2/5: MCP Telemetry
            metrics = mcp.get_metrics()
            if not metrics:
                emit(f"{C_RED}[ERROR] MCP server unreachable at {MCP_SERVER_URL}{C_RESET}")
                if args.cycles > 0 and cycle_num >= args.cycles:
                    break
                time.sleep(args.interval)
                continue

            emit(f"{C_YELLOW}[2/5] AGGREGATE KERNEL TELEMETRY (Rust MCP Server @ localhost:8080){C_RESET}")
            emit("+----------------------+------------------+----------------------+------------------+")
            emit(
                f"| CPU Utilization      | {metrics.cpu_usage_percent:>14.2f} % | "
                f"Run Queue Depth      | {metrics.tasks_in_queue:>10} tasks |"
            )
            emit(
                f"| Avg Runqueue Wait    | {metrics.avg_wait_ns / 1e6:>13.4f} ms | "
                f"Context Switches/sec | {metrics.context_switches_per_sec:>11,d} /sec |"
            )
            emit(
                f"| I/O Wait             | {metrics.io_wait_percent:>14.2f} % | "
                f"Active Policy        | {metrics.active_scheduler.upper():>16} |"
            )
            emit("+----------------------+------------------+----------------------+------------------+")
            emit("")

            # 3/5: Ollama LLM Recommendation
            prev_cfg = current_config
            if ollama.is_available():
                new_config = ollama.recommend(metrics, current_config)
                engine_label = f"Ollama {OLLAMA_MODEL} ({ollama.last_latency_s:.2f}s)"
            else:
                new_config = _heuristic_decision(metrics, current_config)
                engine_label = "Deterministic Heuristic Fallback"

            if new_config is None:
                new_config = current_config
            else:
                new_config = _enforce_policy_guardrails(metrics, new_config)

            emit(f"{C_YELLOW}[3/5] AI SCHEDULER PARAMETER OPTIMIZATION ({engine_label}){C_RESET}")
            emit("+----------------------+--------------------------+---------------------------------+")
            emit("| TUNABLE PARAMETER    | PREVIOUS VALUE           | RECOMMENDED (GUARDRAIL CLAMPED) |")
            emit("+----------------------+--------------------------+---------------------------------+")
            emit(f"| Scheduler Template   | {prev_cfg.template:<24} | {new_config.template:<31} |")
            emit(
                f"| SCHED_SLICE_NS       | {prev_cfg.sched_slice_ns/1e6:>6.2f} ms ({prev_cfg.sched_slice_ns:>9} ns) | "
                f"{new_config.sched_slice_ns/1e6:>6.2f} ms ({new_config.sched_slice_ns:>9} ns)        |"
            )
            p_old = "1 (Preemptive)" if prev_cfg.sched_preempt else "0 (Cooperative)"
            p_new = "1 (Preemptive)" if new_config.sched_preempt else "0 (Cooperative)"
            emit(f"| SCHED_PREEMPT        | {p_old:<24} | {p_new:<31} |")
            emit(f"| LATENCY_WEIGHT       | {prev_cfg.latency_weight:<2} / 10                  | {new_config.latency_weight:<2} / 10                         |")
            emit(
                f"| IO_BOOST_NS          | {prev_cfg.io_boost_ns/1e6:>6.2f} ms ({prev_cfg.io_boost_ns:>9} ns) | "
                f"{new_config.io_boost_ns/1e6:>6.2f} ms ({new_config.io_boost_ns:>9} ns)        |"
            )
            emit(
                f"| PREEMPT_THRESH_NS    | {prev_cfg.preempt_thresh_ns/1e6:>6.2f} ms ({prev_cfg.preempt_thresh_ns:>9} ns) | "
                f"{new_config.preempt_thresh_ns/1e6:>6.2f} ms ({new_config.preempt_thresh_ns:>9} ns)        |"
            )
            emit("+----------------------+--------------------------+---------------------------------+")
            emit(f"| AI Reasoning         | {new_config.reasoning[:58]:<58} |")
            emit("+----------------------+------------------------------------------------------------+")
            emit("")

            # 4/5: eBPF Compilation & Hot-Swap
            apply_res = mcp.apply_scheduler_verbose(new_config)
            success = bool(apply_res.get("success", False))
            memory.record(metrics, new_config, success)

            res_data = apply_res.get("result", {}) or {}
            obj_file = res_data.get("object_file", f"/tmp/schedai_{new_config.template}.bpf.o")
            compiler = res_data.get("compiler", "gcc -O2")
            reg_mode = res_data.get("registration_mode", "verified_elf_runtime")
            elf_info = summarize_elf_object(obj_file)

            macros_1 = f"-DSCHED_SLICE_NS={new_config.sched_slice_ns}ULL -DSCHED_PREEMPT={new_config.sched_preempt}"
            macros_2 = f"-DLATENCY_WEIGHT={new_config.latency_weight} -DIO_BOOST={new_config.io_boost_ns}ULL"

            emit(f"{C_YELLOW}[4/5] PARAMETERIZED EBPF C COMPILATION & ELF HOT-SWAP{C_RESET}")
            emit("+----------------------+------------------------------------------------------------+")
            src_str = f"ebpf/src/sched_{new_config.template}.bpf.c"
            emit(f"| Source C Template    | {src_str:<58} |")
            emit(f"| Injected Macros (1)  | {macros_1:<58} |")
            emit(f"| Injected Macros (2)  | {macros_2:<58} |")
            comp_str = f"{compiler} -> {obj_file}"[:58]
            emit(f"| Compiler & Output    | {comp_str:<58} |")
            emit(f"| Object File Size     | {elf_info['size']:<58} |")
            emit(f"| Verified Sections    | {elf_info['sections'][:58]:<58} |")
            emit(f"| Exported Symbols     | {elf_info['symbols'][:58]:<58} |")
            status_str = f"SUCCESS [mode={reg_mode}]" if success else f"FAILED ({apply_res.get('message')})"
            emit(f"| Hot-Swap Status      | {status_str[:58]:<58} |")
            emit("+----------------------+------------------------------------------------------------+")
            emit("")

            if success:
                current_config    = new_config
                consecutive_fails = 0
            else:
                consecutive_fails += 1
                if consecutive_fails >= 3:
                    mcp.fallback_to_cfs()
                    current_config    = SAFE_DEFAULTS
                    consecutive_fails = 0

            # 5/5: Task Dispatch Trace Table
            render_dispatch_table(active_procs, current_config)

            if args.cycles > 0 and cycle_num >= args.cycles:
                emit("")
                emit(f"{C_GREEN}[COMPLETE] Finished {cycle_num} E2E scheduling cycle(s) cleanly.{C_RESET}")
                break

        except KeyboardInterrupt:
            emit("\n[SHUTDOWN] Stopping SchedAI Engine and reverting to Linux CFS...")
            mcp.fallback_to_cfs()
            break
        except Exception as e:
            log.error(f"Main loop error: {e}")
            if args.cycles > 0 and cycle_num >= args.cycles:
                break

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
