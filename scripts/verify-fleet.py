#!/usr/bin/env python3
"""Run a disposable offline fleet and validate the bundle and per-port answers.

Run python3 scripts/verify-fleet.py from a checkout with cached Go modules.
No device credentials, external packages, sibling scripts or live sessions.
Timings include process startup. Peak RSS is per CLI process, excluding the
Go build and Python's independent check of the published JSON.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
PORTS = {f"GigabitEthernet1/0/{n}" for n in range(1, 49)}
LAB = "LAB1-10-SW01"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def device(index):
    return f"LAB1-10-SW{index:04d}"


def seed(root, count):
    home = root / "gatework"
    home.mkdir(mode=0o700)
    config = home / "environments/lab/config"
    config.mkdir(parents=True, mode=0o700)
    settings = home / "gatework.yml"
    settings.write_text("layout_version: 3\ndefault_environment: lab\n")
    settings.chmod(0o600)
    (config / "environment.yml").write_text("inventory: devices.yml\n")
    (config / "baseline.yml").write_text("policy: policy.yml\n")
    (config / "policy.yml").write_text(
        "layers:\n  - name: lab\n    checks:\n"
        "      ntp.servers: {params: {servers: [198.51.100.50], order: any}}\n")
    template = (ROOT / f"testdata/backup/{LAB}-192.0.2.11.txt").read_text()
    existing = re.findall(r"^interface (GigabitEthernet\S+)$", template, re.MULTILINE)
    require(len(existing) == len(set(existing)) and set(existing) <= PORTS,
            "unexpected physical ports in the source fixture")
    extra = "".join(f"interface {name}\n port link-type access\n port access vlan 10\n#\n"
                    for name in sorted(PORTS - set(existing)))
    template = template.replace("\nreturn", "\n" + extra + "return", 1)
    fleet = root / "fleet"
    fleet.mkdir()
    digests = {}
    with (config / "devices.yml").open("w") as inventory:
        inventory.write("devices:\n")
        for index in range(1, count + 1):
            host, ip = device(index), f"2001:db8::{index:x}"
            inventory.write(f"  - {{id: {host}, name: {host}, mgmt: '{ip}', "
                            "platform: h3c, vendor: h3c, site: LAB1}\n")
            backup = fleet / f"{host}-{ip}.txt"
            text = template.replace(LAB, host).encode()
            backup.write_bytes(text)
            digests[host] = hashlib.sha256(text).hexdigest()
            os.utime(backup, (1768000600, 1768000600))
    return fleet, digests


def run(root, *args):
    env = {"HOME": str(root), "PATH": os.environ["PATH"], "GOMAXPROCS": "3",
           "GATEWORK_HOME": str(root / "gatework"), "GATEWORK_ENVIRONMENT": "lab"}
    # BSD time reports bytes and GNU time reports KiB. Neither includes
    # earlier children, unlike getrusage(RUSAGE_CHILDREN).
    timer = []
    if Path("/usr/bin/time").is_file():
        if sys.platform == "darwin":
            timer = ["/usr/bin/time", "-l"]
        elif sys.platform.startswith("linux"):
            timer = ["/usr/bin/time", "-f", "%M maximum resident set size"]
    start = time.perf_counter()
    proc = subprocess.run([*timer, root / "baseline", *args, "--json"], cwd=root, env=env,
                          capture_output=True, timeout=600 if args[0] == "cache" else 240)
    elapsed = time.perf_counter() - start
    errors = proc.stderr.decode("utf-8", "replace")
    require(proc.returncode in (0, 1, 3) and proc.stdout,
            f"{args[0]}: exit {proc.returncode}, output {proc.stdout[:450]}, stderr {errors[:250]}")
    doc = json.loads(proc.stdout)
    require(doc["schema"] == "gatework.operation.v2" and doc["request_id"]
            and doc["status"] in ("ok", "findings", "partial") and doc.get("result"),
            f"{args[0]}: {doc.get('status')}, issues {str(doc.get('issues'))[:250]}")
    stats = {"seconds": round(elapsed, 4), "status": doc["status"], "stdout_bytes": len(proc.stdout)}
    peak = re.search(r"(\d+)\s+maximum resident set size", errors)
    if peak:
        scale = 1 if sys.platform == "darwin" else 1024
        stats["peak_rss_mib"] = round(int(peak[1]) * scale / (1 << 20), 2)
    return doc["result"], stats


def verify_bundle(directory, receipt, snapshot, digests):
    raw = (directory / "manifest.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == receipt["manifest_sha256"], "manifest digest")
    manifest = json.loads(raw)
    require(manifest["schema"] == "baseline.bundle.v1" and
            len(manifest["parts"]) == receipt["parts"] > 0, "manifest schema or part count")
    data = bytearray()
    for index, meta in enumerate(manifest["parts"]):
        part = (directory / f"report-{index:05d}.part").read_bytes()
        require(0 < len(part) == meta["bytes"] <= 8 << 20 and
                hashlib.sha256(part).hexdigest() == meta["sha256"], f"part {index}")
        data.extend(part)
    size = len(data)
    doc = json.loads(data)
    del data
    require(doc["operation"] == "baseline.report" and doc["schema"] == "gatework.operation.v2"
            and doc["status"] in ("ok", "findings"), f"report status {doc['status']}")
    report = doc["result"]
    # Imported snapshots can have no live collection retention hold.
    require(report.get("report_id") == receipt.get("report_id") and
            len(report["devices"]) == receipt["devices"] == len(digests), "report binding or count")
    expected = set(digests)
    for row in report["devices"]:
        host = row["device"]["id"]
        expected.remove(host)
        require(row["source"]["snapshot_id"] == snapshot and row["source"]["sha256"] == digests[host],
                f"wrong source for {host}")
        ports = row["port_access"]["ports"]
        require(row["verification"]["complete"] and len(ports) == len(PORTS)
                and {p["name"] for p in ports} == PORTS, f"incomplete device {host}")
    require(not expected, "missing devices")
    return {"bytes": size, "parts": receipt["parts"], "checks": len(report["checks"])}


def verify(root, count, concurrency):
    fleet, digests = seed(root, count)
    imported, load = run(root, "cache", "import", fleet)
    require(imported["updated"] == count and imported["snapshot"], "incomplete import")
    source = ("--offline", "--snapshot", imported["snapshot"])
    scoped, check = run(root, "check", *source, "--parallel", "3", "--check", "clock.timezone,ntp.servers")
    require(len(scoped["devices"]) == count and len(scoped["checks"]) == 2 and
            all(row["verification"]["complete"] and len(row["rules"]) == 2 for row in scoped["devices"]),
            "incomplete scoped check")
    del scoped
    bundle = root / "report"
    receipt, write = run(root, "report", *source, "--parallel", "3", "--bundle", bundle)
    write.update(verify_bundle(bundle, receipt, imported["snapshot"], digests))

    def explain(index, origin=source):
        host = device((index % count) + 1)
        port = "GigabitEthernet1/0/2"
        row, stats = run(root, "explain", "nac.ports", "--interface", port,
                         "--device", host, *origin)
        require(row["device"]["id"] == host and row["source"]["sha256"] == digests[host]
                and row["port"]["name"] == port
                and row["status"] == "fail" and row["complete"], f"wrong answer for {host}")
        return stats

    replay = explain(count - 1, ("--report", bundle))
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        calls = list(pool.map(explain, range(concurrency)))
    queries = {"count": len(calls), "wall_seconds": round(time.perf_counter() - start, 4),
               "median_seconds": round(statistics.median(c["seconds"] for c in calls), 4),
               "max_seconds": max(c["seconds"] for c in calls)}
    if all("peak_rss_mib" in c for c in calls):
        queries["max_process_rss_mib"] = max(c["peak_rss_mib"] for c in calls)
    return {"devices": count, "physical_ports": count * len(PORTS), "gomaxprocs": 3,
            "import": load, "scoped_check": check, "report_bundle": write, "explain_bundle": replay,
            "concurrent_snapshot_explains": queries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--devices", type=int, default=1000)
    parser.add_argument("--concurrency", type=int, default=8)
    args = parser.parse_args()
    if not 1 <= args.devices <= 65535 or args.concurrency < 1:
        parser.error("choose 1..65535 devices and positive concurrency")
    with tempfile.TemporaryDirectory(prefix="baseline-fleet-") as tmp:
        root = Path(tmp).resolve()
        subprocess.run(["go", "build", "-mod=readonly", "-o", root / "baseline", "./cmd/baseline"],
                       cwd=ROOT, env=dict(os.environ, GOPROXY="off", GOMAXPROCS="3"), check=True)
        print(json.dumps(verify(root, args.devices, args.concurrency), indent=2))


if __name__ == "__main__":
    main()
