"""
NetScope Industrial Real-Time WebSocket & REST Capture Server.
Bridges live Scapy/Npcap hardware packet capture, MaxMind GeoLite2 lookups,
IEEE MAC OUI resolution, real ARP subnet scanning, and PCAP import/export
to the NetScope Web UI (both local and https://netscope-web.web.app).
"""
import asyncio
import datetime
import ipaddress
import json
import os
import socket
import tempfile
import threading
import time
from collections import deque

from aiohttp import web
from scapy.all import ARP, Ether, IP, TCP, UDP, Raw, conf, rdpcap, sniff, srp, wrpcap
from scapy.layers.inet6 import IPv6

from netscope.core.device_manager import DeviceManager
from netscope.core.geoip import geoip_lookup
from netscope.core.parser import parse_packet


def _lookup_mac_vendor(mac: str) -> str:
    if not mac or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return ""
    try:
        vendor = conf.manufdb._get_manuf(mac)
        return vendor if vendor and vendor != mac else ""
    except Exception:
        return ""


def _is_private_or_special_ip(ip_str: str) -> bool:
    if not ip_str or ip_str == "N/A":
        return True
    try:
        obj = ipaddress.ip_address(ip_str)
        return obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_unspecified
    except ValueError:
        return True


def _serialize_packet(pkt_id: int, raw_pkt, parsed: dict, geo_cache: dict) -> dict:
    summary = parsed["summary"]
    src_ip = summary.get("source", "N/A")
    dst_ip = summary.get("destination", "N/A")

    sport = None
    dport = None
    flags = ""
    payload_text = None

    if raw_pkt.haslayer(TCP):
        sport = int(raw_pkt[TCP].sport)
        dport = int(raw_pkt[TCP].dport)
        flags = str(raw_pkt[TCP].flags)
        raw_payload = bytes(raw_pkt[TCP].payload)
        if raw_payload:
            try:
                decoded = raw_payload[:2048].decode("utf-8", errors="replace")
                if any(ch.isprintable() and not ch.isspace() for ch in decoded):
                    payload_text = decoded
            except Exception:
                pass
    elif raw_pkt.haslayer(UDP):
        sport = int(raw_pkt[UDP].sport)
        dport = int(raw_pkt[UDP].dport)

    src_mac = raw_pkt[Ether].src if raw_pkt.haslayer(Ether) else ""
    dst_mac = raw_pkt[Ether].dst if raw_pkt.haslayer(Ether) else ""

    def resolve_geo(ip_val: str):
        if _is_private_or_special_ip(ip_val):
            return None
        if ip_val not in geo_cache:
            loc = geoip_lookup.get_location(ip_val)
            geo_cache[ip_val] = {
                "lat": loc["lat"],
                "lng": loc["lon"],
                "city": loc.get("city") or loc.get("country") or "Unknown",
                "country": loc.get("country") or "Unknown",
                "org": "MaxMind GeoLite2",
            } if loc else None
        return geo_cache[ip_val]

    raw_hex = bytes(raw_pkt)[:2048].hex()
    pkt_epoch = float(getattr(raw_pkt, "time", time.time()))

    return {
        "id": pkt_id,
        "time": summary.get("timestamp", ""),
        "epoch": f"{pkt_epoch:.6f}",
        "src": src_ip,
        "dst": dst_ip,
        "sport": sport,
        "dport": dport,
        "srcMac": src_mac,
        "dstMac": dst_mac,
        "flags": flags,
        "proto": summary.get("protocol", "N/A"),
        "len": int(summary.get("length", len(raw_pkt))),
        "info": summary.get("info", ""),
        "layers": parsed.get("layers", []),
        "payloadText": payload_text,
        "rawHex": raw_hex,
        "srcGeo": resolve_geo(src_ip),
        "dstGeo": resolve_geo(dst_ip),
    }


class CaptureEngineState:
    def __init__(self, loop: asyncio.AbstractEventLoop | None = None):
        self.loop = loop
        self.clients: set[web.WebSocketResponse] = set()
        self.is_capturing = False
        self.active_interface = None
        self.capture_thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.lock = threading.Lock()

        self.packet_counter = 0
        self.raw_packets = deque(maxlen=10000)
        self.serialized_packets = deque(maxlen=2000)
        self.pending_batch: list[dict] = []
        self.geo_cache: dict[str, dict | None] = {}
        self.local_public_geo: dict | None = None

        self.device_manager = DeviceManager()
        self.device_stats: dict[str, dict] = {}
        self.hostname_cache: dict[str, str] = {}

        self._detect_local_public_geo_async()

    def _detect_local_public_geo_async(self):
        def worker():
            try:
                import urllib.request
                req = urllib.request.Request("https://ipwho.is/", headers={"User-Agent": "NetScope/2.5"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                if data.get("success") and data.get("latitude") is not None:
                    self.local_public_geo = {
                        "ip": data.get("ip", ""),
                        "lat": data["latitude"],
                        "lng": data["longitude"],
                        "city": f"{data.get('city', '')}, {data.get('country_code', '')}".strip(", "),
                        "country": data.get("country", ""),
                        "org": (data.get("connection") or {}).get("isp", "Local ISP"),
                    }
                    self._schedule_broadcast({"type": "local_geo", "localGeo": self.local_public_geo})
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _sync_devices_from_manager(self):
        now_str = datetime.datetime.now().strftime("%H:%M:%S")
        for mac, info in list(self.device_manager.session_devices.items()):
            ip = info.get("ip", "")
            status = info.get("status", "New")
            existing = self.device_stats.get(mac)
            if existing:
                existing["ip"] = ip
                existing["trusted"] = (status == "Known")
                existing["status"] = status
            else:
                self.device_stats[mac] = {
                    "ip": ip,
                    "mac": mac,
                    "vendor": _lookup_mac_vendor(mac) or "Unknown Vendor",
                    "hostname": self.hostname_cache.get(ip, ""),
                    "trusted": (status == "Known"),
                    "status": status,
                    "packets": 0,
                    "lastSeen": now_str,
                }
                if ip and ip not in self.hostname_cache:
                    self._resolve_hostname_async(mac, ip)

    def _resolve_hostname_async(self, mac: str, ip: str):
        self.hostname_cache[ip] = ""
        def worker():
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                self.hostname_cache[ip] = host
                if mac in self.device_stats:
                    self.device_stats[mac]["hostname"] = host
            except Exception:
                pass
        threading.Thread(target=worker, daemon=True).start()

    def _bump_device_packets(self, raw_pkt):
        self._sync_devices_from_manager()
        if not raw_pkt.haslayer(Ether):
            return
        now_str = datetime.datetime.now().strftime("%H:%M:%S")
        for mac in (raw_pkt[Ether].src, raw_pkt[Ether].dst):
            if mac in self.device_stats:
                self.device_stats[mac]["packets"] += 1
                self.device_stats[mac]["lastSeen"] = now_str

    def get_interfaces(self) -> list[dict]:
        interfaces = []
        virtual_keywords = ("virtual", "virtualbox", "hyper-v", "vmware", "tap-", "wi-fi direct", "miniport")
        for iface in conf.ifaces.values():
            ip = getattr(iface, "ip", "") or ""
            mac = getattr(iface, "mac", "") or ""
            desc = getattr(iface, "description", "") or iface.name
            desc_lower = desc.lower()
            is_loopback = ("loopback" in desc_lower) or (ip == "127.0.0.1")
            is_virtual = any(kw in desc_lower for kw in virtual_keywords)
            has_real_ip = bool(ip and not ip.startswith("169.254.") and not is_loopback)

            if has_real_ip and not is_virtual:
                priority = 0
            elif has_real_ip and is_virtual:
                priority = 1
            elif is_loopback:
                priority = 2
            else:
                priority = 3

            interfaces.append({
                "id": iface.name,
                "name": desc,
                "ip": ip,
                "mac": mac,
                "isLoopback": is_loopback,
                "_priority": priority,
            })
        interfaces.sort(key=lambda x: (x["_priority"], x["name"]))
        for item in interfaces:
            item.pop("_priority", None)
        return interfaces

    def get_status_payload(self) -> dict:
        return {
            "type": "status",
            "isCapturing": self.is_capturing,
            "interface": self.active_interface,
            "packetCount": self.packet_counter,
            "devices": list(self.device_stats.values()),
            "localGeo": self.local_public_geo,
        }

    def _schedule_broadcast(self, payload: dict):
        if not self.clients or not self.loop or self.loop.is_closed():
            return
        msg = json.dumps(payload)
        asyncio.run_coroutine_threadsafe(self._broadcast_raw(msg), self.loop)

    async def _broadcast_raw(self, msg: str):
        stale = []
        for ws in list(self.clients):
            try:
                await ws.send_str(msg)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.clients.discard(ws)

    def start_capture(self, iface_id: str | None = None):
        if self.is_capturing:
            return
        if not iface_id:
            ifaces = self.get_interfaces()
            if not ifaces:
                raise RuntimeError("No capture interfaces available. Ensure Npcap/libpcap is installed.")
            iface_id = ifaces[0]["id"]

        self.active_interface = iface_id
        self.stop_event.clear()
        self.is_capturing = True

        def sniff_loop():
            last_flush = time.time()

            def on_packet(raw_pkt):
                nonlocal last_flush
                if self.stop_event.is_set():
                    return
                parsed = parse_packet(raw_pkt)
                if not parsed:
                    return

                self.device_manager.process_packet(raw_pkt)
                self._bump_device_packets(raw_pkt)

                with self.lock:
                    self.packet_counter += 1
                    pkt_obj = _serialize_packet(self.packet_counter, raw_pkt, parsed, self.geo_cache)
                    self.raw_packets.append(raw_pkt)
                    self.serialized_packets.append(pkt_obj)
                    if len(self.pending_batch) < 100:
                        self.pending_batch.append(pkt_obj)

                now = time.time()
                if (now - last_flush) >= 0.25:
                    self._flush_batch()
                    last_flush = now

            try:
                while not self.stop_event.is_set():
                    sniff(
                        iface=self.active_interface,
                        prn=on_packet,
                        stop_filter=lambda _: self.stop_event.is_set(),
                        store=False,
                        timeout=0.5,
                    )
                    self._flush_batch()
                    last_flush = time.time()
            except Exception as e:
                self._schedule_broadcast({"type": "error", "message": f"Capture error: {e}"})
            finally:
                self._flush_batch()
                self.is_capturing = False
                self._schedule_broadcast(self.get_status_payload())

        self.capture_thread = threading.Thread(target=sniff_loop, daemon=True)
        self.capture_thread.start()
        self._schedule_broadcast(self.get_status_payload())

    def _flush_batch(self):
        with self.lock:
            if not self.pending_batch:
                return
            batch = self.pending_batch[:]
            self.pending_batch.clear()
            devices = list(self.device_stats.values())
        self._schedule_broadcast({
            "type": "packet_batch",
            "packets": batch,
            "devices": devices,
        })

    def stop_capture(self):
        if not self.is_capturing:
            return
        self.stop_event.set()
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=2.0)
        self.is_capturing = False
        self._flush_batch()
        self._schedule_broadcast(self.get_status_payload())

    def clear_capture(self):
        with self.lock:
            self.packet_counter = 0
            self.raw_packets.clear()
            self.serialized_packets.clear()
            self.pending_batch.clear()
            self.device_stats.clear()
            self.device_manager.clear_session()
        self._schedule_broadcast({
            "type": "cleared",
            **self.get_status_payload(),
        })

    def trust_device(self, mac: str):
        self.device_manager.trust_device(mac)
        if mac in self.device_stats:
            self.device_stats[mac]["trusted"] = True
            self.device_stats[mac]["status"] = "Known"
        self._schedule_broadcast({"type": "devices", "devices": list(self.device_stats.values())})

    def rescan_arp(self, iface_id: str | None = None):
        target_iface = iface_id or self.active_interface
        if not target_iface:
            ifaces = self.get_interfaces()
            if ifaces:
                target_iface = ifaces[0]["id"]
        if not target_iface:
            self._schedule_broadcast({
                "type": "devices",
                "devices": list(self.device_stats.values()),
                "toast": "No capture interface selected for ARP scan.",
            })
            return

        iface_obj = conf.ifaces.get(target_iface)
        if iface_obj is None:
            for candidate in conf.ifaces.values():
                if candidate.name == target_iface or getattr(candidate, "description", "") == target_iface:
                    iface_obj = candidate
                    break
        ip = getattr(iface_obj, "ip", "") if iface_obj else ""
        if not ip or ip == "127.0.0.1" or ip.startswith("169.254."):
            self._schedule_broadcast({
                "type": "devices",
                "devices": list(self.device_stats.values()),
                "toast": "Selected interface has no active LAN IPv4 subnet; showing observed devices.",
            })
            return

        def arp_worker():
            try:
                subnet = ".".join(ip.split(".")[:3]) + ".0/24"
                ans, _ = srp(
                    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                    iface=iface_obj.name,
                    timeout=1.5,
                    verbose=0,
                )
                for _, rcv in ans:
                    self.device_manager.process_packet(rcv)
                self._sync_devices_from_manager()
                self._schedule_broadcast({
                    "type": "devices",
                    "devices": list(self.device_stats.values()),
                    "toast": f"Real ARP scan on {subnet} complete ({len(ans)} hosts responded).",
                })
            except Exception as e:
                self._schedule_broadcast({"type": "error", "message": f"ARP scan failed: {e}"})

        threading.Thread(target=arp_worker, daemon=True).start()


def cors_middleware_factory():
    @web.middleware
    async def cors_middleware(request, handler):
        if request.method == "OPTIONS":
            resp = web.Response(status=204)
        else:
            resp = await handler(request)
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
        resp.headers["Access-Control-Allow-Private-Network"] = "true"
        return resp
    return cors_middleware


def create_app(loop: asyncio.AbstractEventLoop | None = None) -> web.Application:
    app = web.Application(middlewares=[cors_middleware_factory()], client_max_size=100 * 1024 * 1024)
    state = CaptureEngineState(loop)
    app["state"] = state

    async def on_startup(app_instance):
        app_instance["state"].loop = asyncio.get_running_loop()

    app.on_startup.append(on_startup)

    async def handle_interfaces(request):
        return web.json_response({"interfaces": state.get_interfaces()})

    async def handle_status(request):
        return web.json_response(state.get_status_payload())

    async def handle_devices(request):
        return web.json_response({"devices": list(state.device_stats.values())})

    async def handle_trust_device(request):
        data = await request.json()
        mac = data.get("mac")
        if not mac:
            return web.json_response({"error": "mac required"}, status=400)
        state.trust_device(mac)
        return web.json_response({"ok": True, "devices": list(state.device_stats.values())})

    async def handle_geoip(request):
        ip = request.match_info.get("ip", "")
        if _is_private_or_special_ip(ip):
            return web.json_response({"ip": ip, "private": True, "geo": None})
        loc = geoip_lookup.get_location(ip)
        return web.json_response({
            "ip": ip,
            "private": False,
            "geo": {
                "lat": loc["lat"],
                "lng": loc["lon"],
                "city": loc.get("city") or loc.get("country") or "Unknown",
                "country": loc.get("country") or "Unknown",
                "org": "MaxMind GeoLite2",
            } if loc else None,
        })

    async def handle_export_pcap(request):
        with state.lock:
            pkts = list(state.raw_packets)
        if not pkts:
            return web.json_response({"error": "No captured packets to export."}, status=400)

        fd, tmp_path = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            wrpcap(tmp_path, pkts)
            with open(tmp_path, "rb") as f:
                data = f.read()
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        return web.Response(
            body=data,
            content_type="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": f'attachment; filename="NetScope-Live-{int(time.time())}.pcap"'},
        )

    async def handle_upload_pcap(request):
        reader = await request.multipart()
        field = await reader.next()
        if not field:
            return web.json_response({"error": "No file uploaded."}, status=400)
        raw_bytes = await field.read()
        suffix = ".pcapng" if (field.filename or "").lower().endswith(".pcapng") else ".pcap"
        fd, tmp_path = tempfile.mkstemp(suffix=suffix)
        os.close(fd)
        try:
            with open(tmp_path, "wb") as f:
                f.write(raw_bytes)
            loaded_pkts = rdpcap(tmp_path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        state.stop_capture()
        state.clear_capture()

        serialized = []
        for raw_pkt in loaded_pkts[:5000]:
            parsed = parse_packet(raw_pkt)
            if not parsed:
                continue
            state.device_manager.process_packet(raw_pkt)
            state._bump_device_packets(raw_pkt)
            with state.lock:
                state.packet_counter += 1
                pkt_obj = _serialize_packet(state.packet_counter, raw_pkt, parsed, state.geo_cache)
                state.raw_packets.append(raw_pkt)
                state.serialized_packets.append(pkt_obj)
                serialized.append(pkt_obj)

        return web.json_response({
            "count": len(serialized),
            "packets": serialized,
            "devices": list(state.device_stats.values()),
            "localGeo": state.local_public_geo,
        })

    async def handle_ws(request):
        ws = web.WebSocketResponse(heartbeat=30.0, max_msg_size=0)
        await ws.prepare(request)
        state.clients.add(ws)

        hello_payload = {
            **state.get_status_payload(),
            "type": "hello",
            "interfaces": state.get_interfaces(),
            "packets": list(state.serialized_packets)[-250:],
        }
        await ws.send_str(json.dumps(hello_payload))

        try:
            async for msg in ws:
                if msg.type == web.WSMsgType.TEXT:
                    try:
                        cmd = json.loads(msg.data)
                    except json.JSONDecodeError:
                        continue
                    action = cmd.get("action")
                    if action == "start_capture":
                        try:
                            state.start_capture(cmd.get("interface"))
                        except Exception as e:
                            await ws.send_str(json.dumps({"type": "error", "message": str(e)}))
                    elif action == "stop_capture":
                        await asyncio.get_running_loop().run_in_executor(None, state.stop_capture)
                    elif action == "clear_capture":
                        state.clear_capture()
                    elif action == "trust_device":
                        if cmd.get("mac"):
                            state.trust_device(cmd["mac"])
                    elif action == "rescan_arp":
                        state.rescan_arp(cmd.get("interface"))
        finally:
            state.clients.discard(ws)

        return ws

    async def handle_index(request):
        return web.FileResponse(os.path.join("public", "index.html"))

    app.router.add_get("/api/interfaces", handle_interfaces)
    app.router.add_get("/api/status", handle_status)
    app.router.add_get("/api/devices", handle_devices)
    app.router.add_post("/api/devices/trust", handle_trust_device)
    app.router.add_get("/api/geoip/{ip:.*}", handle_geoip)
    app.router.add_get("/api/export/pcap", handle_export_pcap)
    app.router.add_post("/api/upload/pcap", handle_upload_pcap)
    app.router.add_get("/ws", handle_ws)

    if os.path.isdir("public"):
        app.router.add_get("/", handle_index)
        app.router.add_static("/", path="public", show_index=False)

    return app


def run_server(host: str = "127.0.0.1", port: int = 8765):
    app = create_app()
    hosts = ["127.0.0.1", "::1"] if host in ("127.0.0.1", "localhost") else host
    print(f"[NetScope Real-Time Capture Server] Listening on http://{host}:{port} (WebSocket: ws://{host}:{port}/ws)")
    web.run_app(app, host=hosts, port=port, print=None)
