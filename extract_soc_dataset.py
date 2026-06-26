import json
import csv
import time
import argparse
from datetime import datetime
from collections import defaultdict, deque

EVE_FILE = "/var/log/suricata/eve.json"
ALERT_FILE = "/var/ossec/logs/alerts/alerts.json"
OUTPUT_CSV = "/home/tai/soc_ai/soc_dataset_BRUTE_FORCE_43.csv"

COLUMNS = [
    "source_type",
    "rule_id",
    "rule_level",
    "src_port",
    "dest_port",
    "proto_tcp",
    "proto_udp",
    "pkts_toserver",
    "pkts_toclient",
    "bytes_toserver",
    "bytes_toclient",
    "syn_flag",
    "ack_flag",
    "rst_flag",
    "suricata_alert",
    "alert_severity",
    "signature_id",
    "is_rdp",
    "is_windows_logon",
    "is_auth_failed",
    "flow_duration",
    "total_pkts",
    "total_bytes",
    "bytes_per_packet",
    "packets_per_second",
    "bytes_per_second",
    "syn_ack_ratio",
    "rst_ack_ratio",
    "is_ssh",
    "is_http",
    "is_https",
    "is_dns",
    "same_src_ip_count_10s",
    "same_src_ip_count_60s",
    "unique_dst_port_count_60s",
    "same_dst_port_count_60s",
    "syn_count_10s",
    "failed_login_count_60s",
    "same_src_dest_count_60s",
    "alert_count_60s",
    "label"
]

parser = argparse.ArgumentParser()
parser.add_argument(
    "--label",
    required=True,
    choices=["NORMAL", "PORT_SCAN", "SYN_FLOOD", "BRUTE_FORCE"],
    help="Ground-truth label of the current test scenario"
)
args = parser.parse_args()
GROUND_TRUTH_LABEL = args.label


def safe_int(v, default=0):
    try:
        return int(float(v))
    except Exception:
        return default


def parse_time(ts):
    try:
        if not ts:
            return time.time()
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except Exception:
        return time.time()


def get_flow_duration_seconds(flow):
    start = parse_time(flow.get("start", ""))
    end = parse_time(flow.get("end", ""))

    if start > 0 and end > start:
        return max(end - start, 0.000001)

    return 0.000001


def clean_old(q, now_ts, window):
    while q and now_ts - q[0] > window:
        q.popleft()


def clean_old_pairs(q, now_ts, window):
    while q and now_ts - q[0][0] > window:
        q.popleft()


state = {
    "src_ip_times": defaultdict(deque),
    "src_ports": defaultdict(deque),
    "src_dst_times": defaultdict(deque),
    "src_dport_times": defaultdict(deque),
    "src_syn_times": defaultdict(deque),
    "src_alert_times": defaultdict(deque),
    "failed_login_times": defaultdict(deque),
}


def extract_suricata(event):
    flow = event.get("flow", {})
    alert = event.get("alert", {})
    tcp = event.get("tcp", {})

    event_ts = parse_time(event.get("timestamp", ""))

    proto = str(event.get("proto", "")).upper()
    flags = str(tcp.get("tcp_flags_ts", "")) + str(tcp.get("tcp_flags_tc", ""))

    src_ip = event.get("src_ip", "unknown")
    dest_ip = event.get("dest_ip", "unknown")

    src_port = safe_int(event.get("src_port", 0))
    dport = safe_int(event.get("dest_port", 0))

    pkts_toserver = safe_int(flow.get("pkts_toserver", 0))
    pkts_toclient = safe_int(flow.get("pkts_toclient", 0))
    bytes_toserver = safe_int(flow.get("bytes_toserver", 0))
    bytes_toclient = safe_int(flow.get("bytes_toclient", 0))

    total_pkts = pkts_toserver + pkts_toclient
    total_bytes = bytes_toserver + bytes_toclient

    flow_duration_sec = get_flow_duration_seconds(flow)
    flow_duration = flow_duration_sec * 1_000_000

    bytes_per_packet = total_bytes / total_pkts if total_pkts > 0 else 0
    packets_per_second = total_pkts / flow_duration_sec
    bytes_per_second = total_bytes / flow_duration_sec

    syn_flag = 1 if "02" in flags or tcp.get("syn") is True else 0
    ack_flag = 1 if "10" in flags or tcp.get("ack") is True else 0
    rst_flag = 1 if "04" in flags or tcp.get("rst") is True else 0

    syn_ack_ratio = syn_flag / max(ack_flag, 1)
    rst_ack_ratio = rst_flag / max(ack_flag, 1)

    is_alert = 1 if event.get("event_type") == "alert" else 0

    state["src_ip_times"][src_ip].append(event_ts)
    state["src_ports"][src_ip].append((event_ts, dport))
    state["src_dst_times"][(src_ip, dest_ip)].append(event_ts)
    state["src_dport_times"][(src_ip, dport)].append(event_ts)

    if syn_flag == 1:
        state["src_syn_times"][src_ip].append(event_ts)

    if is_alert == 1:
        state["src_alert_times"][src_ip].append(event_ts)

    clean_old(state["src_ip_times"][src_ip], event_ts, 60)
    clean_old_pairs(state["src_ports"][src_ip], event_ts, 60)
    clean_old(state["src_dst_times"][(src_ip, dest_ip)], event_ts, 60)
    clean_old(state["src_dport_times"][(src_ip, dport)], event_ts, 60)
    clean_old(state["src_syn_times"][src_ip], event_ts, 10)
    clean_old(state["src_alert_times"][src_ip], event_ts, 60)

    same_src_ip_count_60s = len(state["src_ip_times"][src_ip])
    same_src_ip_count_10s = len([
        t for t in state["src_ip_times"][src_ip]
        if event_ts - t <= 10
    ])

    unique_dst_port_count_60s = len(set(
        port for _, port in state["src_ports"][src_ip]
    ))

    same_dst_port_count_60s = len(state["src_dport_times"][(src_ip, dport)])
    same_src_dest_count_60s = len(state["src_dst_times"][(src_ip, dest_ip)])
    syn_count_10s = len(state["src_syn_times"][src_ip])
    alert_count_60s = len(state["src_alert_times"][src_ip])

    label = GROUND_TRUTH_LABEL

    return {
        "source_type": 1,
        "rule_id": 0,
        "rule_level": 0,
        "src_port": src_port,
        "dest_port": dport,
        "proto_tcp": 1 if proto == "TCP" else 0,
        "proto_udp": 1 if proto == "UDP" else 0,
        "pkts_toserver": pkts_toserver,
        "pkts_toclient": pkts_toclient,
        "bytes_toserver": bytes_toserver,
        "bytes_toclient": bytes_toclient,
        "syn_flag": syn_flag,
        "ack_flag": ack_flag,
        "rst_flag": rst_flag,
        "suricata_alert": is_alert,
        "alert_severity": safe_int(alert.get("severity", 0)),
        "signature_id": safe_int(alert.get("signature_id", 0)),
        "is_rdp": 1 if dport == 3389 else 0,
        "is_windows_logon": 0,
        "is_auth_failed": 0,
        "flow_duration": flow_duration,
        "total_pkts": total_pkts,
        "total_bytes": total_bytes,
        "bytes_per_packet": bytes_per_packet,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "syn_ack_ratio": syn_ack_ratio,
        "rst_ack_ratio": rst_ack_ratio,
        "is_ssh": 1 if dport == 22 else 0,
        "is_http": 1 if dport == 80 else 0,
        "is_https": 1 if dport == 443 else 0,
        "is_dns": 1 if dport == 53 else 0,
        "same_src_ip_count_10s": same_src_ip_count_10s,
        "same_src_ip_count_60s": same_src_ip_count_60s,
        "unique_dst_port_count_60s": unique_dst_port_count_60s,
        "same_dst_port_count_60s": same_dst_port_count_60s,
        "syn_count_10s": syn_count_10s,
        "failed_login_count_60s": 0,
        "same_src_dest_count_60s": same_src_dest_count_60s,
        "alert_count_60s": alert_count_60s,
        "label": label
    }


def extract_wazuh(alert):
    rule = alert.get("rule", {})
    desc = rule.get("description", "").lower()
    full_log = alert.get("full_log", "").lower()

    rid = str(rule.get("id", "0"))
    level = safe_int(rule.get("level", 0))

    event_ts = parse_time(alert.get("timestamp", ""))

    src_ip = (
        alert.get("data", {}).get("srcip")
        or alert.get("data", {}).get("src_ip")
        or alert.get("agent", {}).get("name")
        or "unknown"
    )

    event_id = str(
    alert.get("data", {})
         .get("win", {})
         .get("system", {})
         .get("eventID", "")
    )

    groups = alert.get("rule", {}).get("groups", [])
    groups_text = " ".join(groups).lower() if isinstance(groups, list) else str(groups).lower()

    is_auth_failed = 1 if (
        rid in ["5760", "2502", "5503", "5716", "5710", "60122"]
        or event_id == "4625"
        or "authentication_failed" in groups_text
        or "logon failure" in desc
        or "unknown user or bad password" in desc
        or "authentication failed" in desc
        or "failed password" in desc
        or "missed the password" in desc
        or "invalid user" in desc
        or "authentication failure" in full_log
    ) else 0
    is_windows_logon = 1 if (
        "windows logon success" in desc
        or "successful sudo" in desc
        or "pam: login session" in desc
    ) else 0

    if is_auth_failed == 1:
        state["failed_login_times"][src_ip].append(event_ts)

    clean_old(state["failed_login_times"][src_ip], event_ts, 60)

    failed_login_count_60s = len(state["failed_login_times"][src_ip])

    label = GROUND_TRUTH_LABEL

    return {
        "source_type": 2,
        "rule_id": safe_int(rid),
        "rule_level": level,
        "src_port": 0,
        "dest_port": 0,
        "proto_tcp": 0,
        "proto_udp": 0,
        "pkts_toserver": 0,
        "pkts_toclient": 0,
        "bytes_toserver": 0,
        "bytes_toclient": 0,
        "syn_flag": 0,
        "ack_flag": 0,
        "rst_flag": 0,
        "suricata_alert": 0,
        "alert_severity": 0,
        "signature_id": 0,
        "is_rdp": 0,
        "is_windows_logon": is_windows_logon,
        "is_auth_failed": is_auth_failed,
        "flow_duration": 0,
        "total_pkts": 0,
        "total_bytes": 0,
        "bytes_per_packet": 0,
        "packets_per_second": 0,
        "bytes_per_second": 0,
        "syn_ack_ratio": 0,
        "rst_ack_ratio": 0,
        "is_ssh": 1 if is_auth_failed == 1 else 0,
        "is_http": 0,
        "is_https": 0,
        "is_dns": 0,
        "same_src_ip_count_10s": 0,
        "same_src_ip_count_60s": 0,
        "unique_dst_port_count_60s": 0,
        "same_dst_port_count_60s": 0,
        "syn_count_10s": 0,
        "failed_login_count_60s": failed_login_count_60s,
        "same_src_dest_count_60s": 0,
        "alert_count_60s": 0,
        "label": label
    }


def main():
    rows = []

    try:
        with open(EVE_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                try:
                    e = json.loads(line)
                    if e.get("event_type") in ["flow", "alert"]:
                        rows.append(extract_suricata(e))
                except Exception:
                    continue
    except FileNotFoundError:
        print(f"[!] Suricata file not found: {EVE_FILE}")

    try:
        with open(ALERT_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                try:
                    a = json.loads(line)
                    rows.append(extract_wazuh(a))
                except Exception:
                    continue
    except FileNotFoundError:
        print(f"[!] Wazuh file not found: {ALERT_FILE}")

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"[+] Saved dataset: {OUTPUT_CSV}")
    print(f"[+] Total rows: {len(rows)}")
    print(f"[+] Feature count: {len(COLUMNS) - 1}")

    counts = {}
    for r in rows:
        counts[r["label"]] = counts.get(r["label"], 0) + 1

    print("[+] Label distribution:")
    for k, v in counts.items():
        print(f"    {k}: {v}")


if __name__ == "__main__":
    main()
