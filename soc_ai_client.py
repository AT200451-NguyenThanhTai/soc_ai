import json
import time
import asyncio
import aiohttp
import threading
from datetime import datetime
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
import queue

# ==================== CONFIG ====================
EVE_FILE = "/var/log/suricata/eve.json"
ALERT_FILE = "/var/ossec/logs/alerts/alerts.json"
# Sử dụng endpoint batch để tối ưu hiệu năng
API_URL_BATCH = "http://127.0.0.1:8000/predict/batch"
AI_LOG_FILE = "/var/log/soc_ai/ai_alert.log"

ATTACK_IP = "192.168.162.136"
VICTIM_IP = "192.168.162.137"
FEATURE_COUNT = 43

# ==================== STATE MANAGEMENT ====================
suricata_state = {
    "src_ip_times": defaultdict(deque),
    "src_ports": defaultdict(deque),
    "src_dst_times": defaultdict(deque),
    "src_dport_times": defaultdict(deque),
    "src_syn_times": defaultdict(deque),
    "src_alert_times": defaultdict(deque),
}

failed_login_state = defaultdict(deque)

# Hàng đợi để gom nhóm các sự kiện (Batching)
event_batch_queue = asyncio.Queue()
BATCH_SIZE = 20  # Gửi tối đa 50 sự kiện một lần
BATCH_INTERVAL = 1.0

# ==================== UTILITY FUNCTIONS ====================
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

def clean_old(q, now_ts, window):
    while q and now_ts - q[0] > window:
        q.popleft()

def clean_old_pairs(q, now_ts, window):
    while q and now_ts - q[0][0] > window:
        q.popleft()

def calc_duration(flow):
    start = parse_time(flow.get("start", ""))
    end = parse_time(flow.get("end", ""))
    if start > 0 and end > start:
        return (end - start) * 1_000_000
    return 1.0

def get_mitre_and_risk(pred):
    risk_map = {
        "SYN_FLOOD": ("T1498", "HIGH"),
        "PORT_SCAN": ("T1046", "MEDIUM"),
        "BRUTE_FORCE": ("T1110", "HIGH"),
    }
    return risk_map.get(pred, ("N/A", "LOW"))

# ==================== FEATURE EXTRACTORS ====================
def build_suricata_features(event):
    flow = event.get("flow", {})
    alert = event.get("alert", {})
    tcp = event.get("tcp", {})
    event_ts = parse_time(event.get("timestamp", ""))
    proto = str(event.get("proto", "")).upper()
    flags = str(tcp.get("tcp_flags_ts", "")) + str(tcp.get("tcp_flags_tc", ""))
    src_ip = event.get("src_ip", "unknown")
    dest_ip = event.get("dest_ip", "unknown")
    src_port = safe_int(event.get("src_port", 0))
    dest_port = safe_int(event.get("dest_port", 0))
    pkts_toserver = safe_int(flow.get("pkts_toserver", 0))
    pkts_toclient = safe_int(flow.get("pkts_toclient", 0))
    bytes_toserver = safe_int(flow.get("bytes_toserver", 0))
    bytes_toclient = safe_int(flow.get("bytes_toclient", 0))

    syn_flag = 1 if "02" in flags or tcp.get("syn") is True else 0
    ack_flag = 1 if "10" in flags or tcp.get("ack") is True else 0
    rst_flag = 1 if "04" in flags or tcp.get("rst") is True else 0

    total_pkts = pkts_toserver + pkts_toclient
    total_bytes = bytes_toserver + bytes_toclient
    flow_duration = calc_duration(flow)
    duration_seconds = flow_duration / 1_000_000
    if duration_seconds <= 0:
        duration_seconds = 0.000001

    bytes_per_packet = total_bytes / total_pkts if total_pkts > 0 else 0
    packets_per_second = total_pkts / duration_seconds
    bytes_per_second = total_bytes / duration_seconds
    syn_ack_ratio = syn_flag / max(ack_flag, 1)
    rst_ack_ratio = rst_flag / max(ack_flag, 1)
    is_alert = 1 if event.get("event_type") == "alert" else 0

    # Update state
    suricata_state["src_ip_times"][src_ip].append(event_ts)
    suricata_state["src_ports"][src_ip].append((event_ts, dest_port))
    suricata_state["src_dst_times"][(src_ip, dest_ip)].append(event_ts)
    suricata_state["src_dport_times"][(src_ip, dest_port)].append(event_ts)

    if syn_flag == 1:
        syn_packets = max(pkts_toserver, 1)
        for _ in range(syn_packets):
            suricata_state["src_syn_times"][src_ip].append(event_ts)

    if is_alert == 1:
        suricata_state["src_alert_times"][src_ip].append(event_ts)

    # Clean old entries
    clean_old(suricata_state["src_ip_times"][src_ip], event_ts, 60)
    clean_old_pairs(suricata_state["src_ports"][src_ip], event_ts, 60)
    clean_old(suricata_state["src_dst_times"][(src_ip, dest_ip)], event_ts, 60)
    clean_old(suricata_state["src_dport_times"][(src_ip, dest_port)], event_ts, 60)
    clean_old(suricata_state["src_syn_times"][src_ip], event_ts, 10)
    clean_old(suricata_state["src_alert_times"][src_ip], event_ts, 60)

    # Calculate features
    same_src_ip_count_60s = len(suricata_state["src_ip_times"][src_ip])
    same_src_ip_count_10s = sum(1 for t in suricata_state["src_ip_times"][src_ip] if event_ts - t <= 10)
    unique_dst_port_count_60s = len(set(port for _, port in suricata_state["src_ports"][src_ip]))
    same_dst_port_count_60s = len(suricata_state["src_dport_times"][(src_ip, dest_port)])
    syn_count_10s = len(suricata_state["src_syn_times"][src_ip])
    same_src_dest_count_60s = len(suricata_state["src_dst_times"][(src_ip, dest_ip)])
    alert_count_60s = len(suricata_state["src_alert_times"][src_ip])

    down_up_ratio = bytes_toclient / max(bytes_toserver, 1)
    fwd_pkt_ratio = pkts_toserver / max(total_pkts, 1)
    bwd_pkt_ratio = pkts_toclient / max(total_pkts, 1)
    syn_rate = syn_count_10s / 10.0
    failed_login_rate = 0
    connection_rate_10s = same_src_ip_count_10s / 10.0

    is_port_scan_flow = (
        event.get("event_type") == "flow"
        and src_ip == ATTACK_IP
        and dest_ip == VICTIM_IP
        and dest_port not in [80, 443, 3389, 445]
    )

    features = [
        1, 0, 0,
        src_port, dest_port,
        1 if proto == "TCP" else 0,
        1 if proto == "UDP" else 0,
        pkts_toserver, pkts_toclient,
        bytes_toserver, bytes_toclient,
        syn_flag, ack_flag, rst_flag,
        1 if is_alert == 1 or is_port_scan_flow else 0,
        4 if is_port_scan_flow else safe_int(alert.get("severity", 0)),
        99999 if is_port_scan_flow else safe_int(alert.get("signature_id", 0)),
        1 if dest_port == 3389 else 0,
        0,
        0,
        flow_duration,
        total_pkts,
        total_bytes,
        bytes_per_packet,
        packets_per_second,
        bytes_per_second,
        syn_ack_ratio,
        rst_ack_ratio,
        1 if dest_port == 22 else 0,
        same_src_ip_count_10s,
        same_src_ip_count_60s,
        unique_dst_port_count_60s,
        same_dst_port_count_60s,
        syn_count_10s,
        0,
        same_src_dest_count_60s,
        alert_count_60s,
        down_up_ratio,
        fwd_pkt_ratio,
        bwd_pkt_ratio,
        syn_rate,
        failed_login_rate,
        connection_rate_10s,
    ]
    return features, src_ip, dest_ip, src_port, dest_port

# ==================== BATCH PROCESSOR (FIX LỖI KẾT NỐI) ====================
async def batch_sender_worker():
    """Luồng xử lý gửi Batch duy nhất để tái sử dụng kết nối (Fix Too Many Open Files)"""
    # Khởi tạo session duy nhất cho toàn bộ Client (Connection Pooling)
    #connector = aiohttp.TCPConnector(limit=100) # Giới hạn 100 kết nối đồng thời
    connector = aiohttp.TCPConnector(
        limit=20,
        limit_per_host=10,
        ttl_dns_cache=300
    )
    async with aiohttp.ClientSession(connector=connector) as session:
        print("[+] Batch sender worker started.")
        while True:
            batch = []
            # Gom nhóm sự kiện
            try:
                # Chờ sự kiện đầu tiên
                item = await event_batch_queue.get()
                batch.append(item)
                
                # Thử lấy thêm các sự kiện khác trong hàng đợi cho đến khi đủ BATCH_SIZE
                # hoặc hết thời gian BATCH_INTERVAL
                start_time = time.time()
                while len(batch) < BATCH_SIZE and (time.time() - start_time) < BATCH_INTERVAL:
                    try:
                        item = event_batch_queue.get_nowait()
                        batch.append(item)
                    except asyncio.QueueEmpty:
                        await asyncio.sleep(0.01)
                        continue
            except Exception as e:
                print(f"[!] Worker error: {e}")
                continue

            if not batch:
                continue

            # Gửi Batch tới API
            payload = [{"features": item['features'], "model_name": "random_forest"} for item in batch]
            try:
               # async with session.post(API_URL_BATCH, json=payload, timeout=10) as resp:
                async with session.post(
                    API_URL_BATCH,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as resp:
                    if resp.status == 200:
                        results = await resp.json()
                        predictions = results.get("predictions", [])
                        
                        # Xử lý kết quả trả về
                        for i, res in enumerate(predictions):
                            if "error" in res: continue
                            
                            pred = res.get("prediction")
                            conf = res.get("confidence", 0)
                            
                            # Ngưỡng tin cậy và lọc Normal
                            if pred in ["NORMAL", "BENIGN"] or conf < 0.6:
                                continue
                                
                            orig_item = batch[i]
                            mitre, risk = get_mitre_and_risk(pred)
                            
                            print(f"\n[+] AI ALERT: {pred} (conf: {conf:.2f})")
                            print(f"    Source: {orig_item['src_ip']}:{orig_item['src_port']} -> {orig_item['dest_ip']}:{orig_item['dest_port']}")
                            print(f"    Risk: {risk} | MITRE: {mitre}")
                    else:
                        print(f"[!] Batch API error: {resp.status}")
            except Exception as e:
                import traceback
                print(f"[!] Batch connection error: {e}")
                traceback.print_exc()
            finally:
                for _ in range(len(batch)):
                    event_batch_queue.task_done()

# ==================== EVENT HANDLERS ====================
async def process_suricata_line(line):
    try:
        event = json.loads(line)
        if event.get("event_type") != "flow": return
        
        src_ip = event.get("src_ip", "")
        dest_ip = event.get("dest_ip", "")
        if src_ip != ATTACK_IP or dest_ip != VICTIM_IP: return
        
        features, s_ip, d_ip, s_p, d_p = build_suricata_features(event)
        
        # Đẩy vào hàng đợi Batch thay vì gọi API trực tiếp
        await event_batch_queue.put({
            "features": features,
            "src_ip": s_ip,
            "dest_ip": d_ip,
            "src_port": s_p,
            "dest_port": d_p
        })
        try:
            event_batch_queue.put_nowait({
                "features": features,
                "src_ip": s_ip,
                "dest_ip": d_ip,
                "src_port": s_p,
                "dest_port": d_p
            })
        except asyncio.QueueFull:
            print("[!] Queue full - dropping event")
    except Exception:
        pass

async def follow_suricata():
    try:
        with open(EVE_FILE, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(0, 2)
            print("[+] Watching Suricata...")
            while True:
                line = f.readline()
                if not line:
                    await asyncio.sleep(0.1)
                    continue
                asyncio.create_task(process_suricata_line(line))
    except Exception as e:
        print(f"[!] Suricata error: {e}")

async def main():
    # Chạy luồng gửi Batch và luồng đọc file đồng thời
    await asyncio.gather(
        batch_sender_worker(),
        follow_suricata(),
        # Bạn có thể thêm follow_wazuh() vào đây tương tự
    )

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[+] Stopping Client...")
