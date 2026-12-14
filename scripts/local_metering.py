"""R1.1 — Metered inference on a self-hosted open-weight model (calibration of the E1/E2 estimators).

Runs the SAME alerts, prompts, max_tokens and architectures as the notebook against an OpenAI-compatible
server (vLLM recommended) on a local GPU, and reads the GPU energy of every call from the NVML cumulative
energy counter (nvmlDeviceGetTotalEnergyConsumption, mJ, Volta or newer). Optional CPU package energy is read
from Linux RAPL (/sys/class/powercap). Start/end timestamps are logged so that a wall-socket power meter
log (wall_meter.csv: timestamp_utc, watts) can be integrated over each call in the notebook.

Outputs (default outputs/run_local_metering/):
  calls.jsonl    one line per LLM call (concurrency 1): tokens, latency, gpu_energy_j, gpu_energy_net_j, ...
  windows.jsonl  one line per batch window (concurrency > 1): summed tokens and energy over the window
  meta.json      GPU names, driver, idle power, model, server, settings

Typical use (single 24 GB GPU):
  pip install vllm nvidia-ml-py openai pandas
  vllm serve meta-llama/Llama-3.1-8B-Instruct --max-model-len 16384 --seed 42 &
  python scripts/local_metering.py --model meta-llama/Llama-3.1-8B-Instruct --repeats 3 \
      --concurrency 1 8 32 --include-verbose
Test without GPU or server:  python scripts/local_metering.py --simulate --repeats 1
"""
import argparse, json, os, random, re, sys, threading, time, uuid
import datetime as dt
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


# ---------------------------------------------------------------------------------------------- energy meters
class GPUMeter:
    """Cumulative energy of the selected GPUs (J) via NVML."""

    def __init__(self, indices):
        import pynvml  # pip install nvidia-ml-py
        self.nv = pynvml
        pynvml.nvmlInit()
        self.handles = [pynvml.nvmlDeviceGetHandleByIndex(i) for i in indices]
        self.names = [pynvml.nvmlDeviceGetName(h) for h in self.handles]
        self.names = [n.decode() if isinstance(n, bytes) else n for n in self.names]
        self.driver = pynvml.nvmlSystemGetDriverVersion()
        self.driver = self.driver.decode() if isinstance(self.driver, bytes) else self.driver

    def energy_j(self):
        return sum(self.nv.nvmlDeviceGetTotalEnergyConsumption(h) for h in self.handles) / 1000.0

    def power_w(self):
        return sum(self.nv.nvmlDeviceGetPowerUsage(h) for h in self.handles) / 1000.0


class RAPLMeter:
    """CPU package energy (J) from Linux RAPL, if readable (often needs root). Handles counter wrap-around."""

    def __init__(self):
        self.zones = []
        base = Path("/sys/class/powercap")
        for z in sorted(base.glob("intel-rapl:*")) if base.exists() else []:
            if (z / "energy_uj").exists() and z.name.count(":") == 1:
                try:
                    int((z / "energy_uj").read_text())
                    self.zones.append((z / "energy_uj", int((z / "max_energy_range_uj").read_text())))
                except Exception:
                    pass

    def read(self):
        return [int(p.read_text()) for p, _ in self.zones]

    def delta_j(self, a, b):
        return sum(((y - x) % m) / 1e6 for (x, y, (_, m)) in zip(a, b, self.zones))


class SimMeter:
    """--simulate: plausible fake energy, ~3 J per output token, for testing the pipeline and the notebook."""

    def __init__(self):
        self.e, self.names, self.driver = 0.0, ["SIMULATED"], "n/a"
        self.lock = threading.Lock()

    def add(self, tin, tout):
        with self.lock:
            self.e += 0.4 * tin + 3.0 * tout + 60 + random.gauss(0, 5)

    def energy_j(self):
        return self.e

    def power_w(self):
        return 60.0


# ---------------------------------------------------------------------------------------------- LLM client
class SimClient:
    def __init__(self, meter):
        self.meter = meter

    def call(self, model, messages, max_tokens, json_mode):
        tin = int(len(json.dumps(messages).split()) * 1.3)
        tout = min(max_tokens, random.randint(60, 450))
        time.sleep(0.001)
        self.meter.add(tin, tout)
        content = json.dumps({"verdict": "malicious", "techniques": []}) if json_mode else "lorem " * tout
        return content, tin, tout, "stop"


class OAIClient:
    def __init__(self, base_url, api_key, seed, no_json):
        from openai import OpenAI
        self.c = OpenAI(base_url=base_url, api_key=api_key)
        self.seed, self.no_json = seed, no_json

    def call(self, model, messages, max_tokens, json_mode):
        kw = dict(model=model, messages=messages, temperature=0.0, top_p=1.0, seed=self.seed, max_tokens=max_tokens)
        if json_mode and not self.no_json:
            kw["response_format"] = {"type": "json_object"}
        r = self.c.chat.completions.create(**kw)
        return (r.choices[0].message.content or ""), r.usage.prompt_tokens, r.usage.completion_tokens, r.choices[0].finish_reason


# ---------------------------------------------------------------------------------------------- pipelines (identical to the notebook)
def build_context(alert, **sections):
    parts = [f"### ALERT\n{alert}"] + [f"### {k.upper()}\n{v}" for k, v in sections.items()]
    return "\n\n".join(parts)


class Runner:
    def __init__(self, client, meter, rapl, prompts, max_tokens, model, out_dir):
        self.client, self.meter, self.rapl = client, meter, rapl
        self.prompts, self.max_tokens, self.model = prompts, max_tokens, model
        self.calls_log = out_dir / "calls.jsonl"
        self.lock = threading.Lock()
        self.idle_w = 0.0

    def llm(self, agent, user, meta, per_call_energy):
        msgs = [{"role": "system", "content": self.prompts[agent]}, {"role": "user", "content": user}]
        json_mode = agent in ("triage", "mitre", "single")
        start, e0 = now(), self.meter.energy_j()
        r0 = self.rapl.read() if self.rapl and self.rapl.zones else None
        t0 = time.perf_counter()
        content, tin, tout, fin = self.client.call(self.model, msgs, self.max_tokens[agent], json_mode)
        lat = time.perf_counter() - t0
        rec = {**meta, "agent": agent, "prompt_tokens": tin, "completion_tokens": tout, "finish_reason": fin,
               "latency_s": lat, "start_utc": start, "end_utc": now()}
        if per_call_energy:   # only meaningful when calls do not overlap (concurrency 1)
            e = self.meter.energy_j() - e0
            rec.update(gpu_energy_j=e, gpu_energy_net_j=max(0.0, e - self.idle_w * lat))
            if r0 is not None:
                rec["cpu_energy_j"] = self.rapl.delta_j(r0, self.rapl.read())
            with self.lock, open(self.calls_log, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        return content, rec

    def pipeline(self, arch, alert, meta, per_call_energy):
        recs = []
        if arch == "single_agent":
            _, r = self.llm("single", build_context(alert), meta, per_call_energy); recs.append(r)
            return recs
        tri, r = self.llm("triage", build_context(alert), meta, per_call_energy); recs.append(r)
        mit, r = self.llm("mitre", build_context(alert, triage=tri), meta, per_call_energy); recs.append(r)
        inv, r = self.llm("investigation", build_context(alert, triage=tri, mitre_mapping=mit), meta, per_call_energy); recs.append(r)
        _, r = self.llm("reporting", build_context(alert, triage=tri, mitre_mapping=mit, investigation=inv), meta, per_call_energy); recs.append(r)
        return recs


def measure_idle(meter, seconds):
    if seconds <= 0:
        return 0.0
    vals, t_end = [], time.time() + seconds
    while time.time() < t_end:
        vals.append(meter.power_w()); time.sleep(0.5)
    return sum(vals) / len(vals)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default="http://localhost:8000/v1")
    ap.add_argument("--api-key", default=os.environ.get("LOCAL_API_KEY", "EMPTY"))
    ap.add_argument("--model", default="meta-llama/Llama-3.1-8B-Instruct")
    ap.add_argument("--alerts", default=str(ROOT / "alerts_v2.csv"))
    ap.add_argument("--verbose-alerts", default=str(ROOT / "alerts_verbose.csv"))
    ap.add_argument("--include-verbose", action="store_true", help="also run the 25 verbose alerts + 8 controls")
    ap.add_argument("--prompts", default=str(ROOT / "outputs" / "run_final" / "prompts.json"))
    ap.add_argument("--archs", nargs="+", default=["multi_agent", "single_agent"])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--concurrency", type=int, nargs="+", default=[1, 8])
    ap.add_argument("--gpus", type=int, nargs="+", default=[0])
    ap.add_argument("--idle-seconds", type=float, default=60)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-json-mode", action="store_true", help="if the server rejects response_format")
    ap.add_argument("--out", default=str(ROOT / "outputs" / "run_local_metering"))
    ap.add_argument("--simulate", action="store_true", help="no GPU, no server: fake energy for testing")
    a = ap.parse_args()

    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    P = json.loads(Path(a.prompts).read_text(encoding="utf-8"))
    prompts, max_tokens = P["prompts"], P["max_tokens"]

    if a.simulate:
        meter, rapl = SimMeter(), None
        client = SimClient(meter)
        model = a.model + " (SIMULATED)"
    else:
        meter, rapl = GPUMeter(a.gpus), RAPLMeter()
        client = OAIClient(a.base_url, a.api_key, a.seed, a.no_json_mode)
        model = a.model
    run = Runner(client, meter, rapl, prompts, max_tokens, model, out)

    alerts = pd.read_csv(a.alerts)
    alerts["alert_id"] = alerts["alert_id"].astype(str)
    alerts["variant"] = "short"
    if a.include_verbose:
        v = pd.read_csv(a.verbose_alerts)
        alerts = pd.concat([alerts, v[["alert_id", "alert", "variant"]]], ignore_index=True)

    print("Warm-up (excluded) …")
    for arch in a.archs:
        run.pipeline(arch, alerts["alert"].iloc[0], {"warmup": True}, per_call_energy=False)
    run.idle_w = measure_idle(meter, 0 if a.simulate else a.idle_seconds)
    meta = {"model": model, "server": a.base_url, "gpus": meter.names, "driver": meter.driver, "idle_w": run.idle_w,
            "rapl_zones": len(rapl.zones) if rapl else 0, "prompt_version": P.get("prompt_version"),
            "max_tokens": max_tokens, "seed": a.seed, "repeats": a.repeats, "concurrency": a.concurrency,
            "started_utc": now(), "simulated": a.simulate}
    (out / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"GPU : {meter.names} | puissance au repos = {run.idle_w:.1f} W")

    rng = random.Random(a.seed)
    for conc in a.concurrency:
        for rep in range(1, a.repeats + 1):
            jobs = [(arch, row) for arch in a.archs for _, row in alerts.iterrows()]
            rng.shuffle(jobs)
            if conc == 1:   # per-call energy attribution
                for i, (arch, row) in enumerate(jobs, 1):
                    m = {"model": model, "arch": arch, "repeat": rep, "concurrency": 1, "alert_id": row["alert_id"],
                         "variant": row["variant"], "attempt_id": uuid.uuid4().hex}
                    run.pipeline(arch, row["alert"], m, per_call_energy=True)
                    if i % 25 == 0:
                        print(f"  c=1 rep {rep}: {i}/{len(jobs)}")
            else:           # batching: energy per window of `conc` concurrent pipelines
                for k in range(0, len(jobs), conc):
                    batch = jobs[k:k + conc]
                    e0, t0, start = meter.energy_j(), time.perf_counter(), now()
                    with ThreadPoolExecutor(max_workers=conc) as ex:
                        res = list(ex.map(lambda j: run.pipeline(
                            j[0], j[1]["alert"], {"model": model, "arch": j[0], "repeat": rep, "concurrency": conc,
                                                  "alert_id": j[1]["alert_id"], "variant": j[1]["variant"]}, False), batch))
                    dur, e = time.perf_counter() - t0, meter.energy_j() - e0
                    recs = [r for rr in res for r in rr]
                    w = {"model": model, "repeat": rep, "concurrency": conc, "n_pipelines": len(batch), "n_calls": len(recs),
                         "archs": sorted({j[0] for j in batch}),
                         "prompt_tokens": sum(r["prompt_tokens"] for r in recs),
                         "completion_tokens": sum(r["completion_tokens"] for r in recs),
                         "duration_s": dur, "gpu_energy_j": e, "gpu_energy_net_j": max(0.0, e - run.idle_w * dur),
                         "start_utc": start, "end_utc": now()}
                    with open(out / "windows.jsonl", "a", encoding="utf-8") as f:
                        f.write(json.dumps(w) + "\n")
                print(f"  c={conc} rep {rep}: {len(jobs)} pipelines")
    print("Terminé →", out)


if __name__ == "__main__":
    sys.exit(main())
