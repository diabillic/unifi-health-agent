"""2.4 GHz health: APs sharing a channel, busy airtime, slow clients, and clients that keep reconnecting.

Every check samples each AP's 2.4 GHz radio (get_device_by_mac: radio_table_stats). Airtime alerts on
the average over the last hour, not one reading, and clears only RF_BUSY_HYSTERESIS points lower, so a
busy minute doesn't alert and a borderline channel doesn't flap. Findings stay open while the problem
does, so fixing it (a new channel, less transmit power) shows up as "cleared".
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import datetime

from .config import Config
from .findings import Finding
from .mcp import MCPClient
from .state import State

BAND = "ng"  # UniFi's name for 2.4 GHz
WINDOW = 3600  # seconds of airtime samples to average
MIN_SPAN = 1800  # no airtime verdict on less than this much history
SLOW_KBPS = 2000  # 1 and 2 Mbps: 802.11b rates, the slowest a client can fall back to
COCHANNEL_RSSI = -80  # two APs on one channel only compete when they hear each other at least this well
CLEAR_MARGIN = 10  # airtime must fall this many points below RF_BUSY_PERCENT to clear
NON_OVERLAPPING = (1, 6, 11)


def _mac(d: dict) -> str:
    return str(d.get("mac_address") or d.get("macAddress") or d.get("mac") or "").lower()


def _param(e: dict, key: str) -> dict:
    p = (e.get("parameters") or {}).get(key)
    return p if isinstance(p, dict) else {}


def _int(v) -> int | None:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _seconds(v) -> float:
    """An event time in epoch seconds: epoch seconds or ms (number or numeric string), or an ISO string; 0 if unknown."""
    try:
        t = float(v)
    except (TypeError, ValueError):
        try:
            return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0
    return t / 1000 if t > 1e11 else t


class RFCheck:
    def __init__(self, mcp: MCPClient, cfg: Config, state: State):
        self.mcp, self.cfg = mcp, cfg
        # Kept in the state file, so a restart neither forgets the last hour nor reports open alerts cleared:
        # samples: AP mac -> [[ts, cu_total, cu_self, cu_interf, clients]] · busy / flapping: open alerts
        self.mem = state["rf"]
        for k, empty in (("samples", {}), ("busy", []), ("flapping", [])):
            self.mem.setdefault(k, empty)
        self.snapshot: dict = {}  # the last check, for the agent bus

    def _set(self, name: str, item: str, on: bool) -> None:
        items = set(self.mem[name])
        items.add(item) if on else items.discard(item)
        self.mem[name] = sorted(items)

    def _get(self, tool: str, **args):
        return self.mcp.call_tool(tool, {"site_id": self.cfg.site_id, **args})

    def run(self, now: float, devices: list[dict]) -> list[Finding]:
        aps = {_mac(d): d.get("name") or _mac(d) for d in devices
               if "accessPoint" in (d.get("features") or []) and _mac(d)}
        radios = {}
        for mac in aps:
            detail = self._get("get_device_by_mac", mac=mac)
            stats = detail.get("radio_table_stats") if isinstance(detail, dict) else None
            radio = next((r for r in stats or [] if isinstance(r, dict) and r.get("radio") == BAND), None)
            if radio:
                radios[mac] = radio
        out = self._cochannel(aps, radios) + self._airtime(now, aps, radios)
        out += self._slow_clients(aps) + self._reconnects(now)
        return out

    # --- APs on one channel that hear each other ---

    def _cochannel(self, aps: dict, radios: dict) -> list[Finding]:
        channel = {mac: _int(r.get("channel")) for mac, r in radios.items()}
        graph = self._get("list_site_internal_ap_neighbors_v2")
        edges = graph.get("internal_neighbor_edges") if isinstance(graph, dict) else None
        by_channel: dict[int, dict[frozenset, int]] = defaultdict(dict)
        for e in edges if isinstance(edges, list) else []:
            if not isinstance(e, dict):
                continue
            a, b = str(e.get("ap_mac") or "").lower(), str(e.get("mac") or "").lower()
            ch, sig = _int(e.get("channel")), _int(e.get("signal"))
            if (e.get("band") or e.get("radio")) != BAND or a not in aps or b not in aps or a == b:
                continue
            if ch is None or sig is None or sig < COCHANNEL_RSSI or channel.get(a) != ch or channel.get(b) != ch:
                continue
            pair = frozenset((a, b))
            by_channel[ch][pair] = max(sig, by_channel[ch].get(pair, -999))
        out = []
        for ch, pairs in sorted(by_channel.items()):
            members = sorted({aps[m] for p in pairs for m in p})
            loudest = max(pairs.values())
            free = [c for c in NON_OVERLAPPING if c not in channel.values()]
            out.append(Finding(
                f"rf:cochannel:{ch}",
                f"{' and '.join(members)} share 2.4 GHz channel {ch} and hear each other at up to {loudest} dBm, "
                f"so they split its airtime instead of adding to it. Give each its own channel of 1, 6 and 11"
                + (f" (free now: {', '.join(map(str, free))})." if free else "."),
                details={"channel": ch, "aps": members, "signal": loudest}))
        self.snapshot["channels"] = {aps[m]: c for m, c in channel.items()}
        return out

    # --- busy airtime, averaged over an hour ---

    def _airtime(self, now: float, aps: dict, radios: dict) -> list[Finding]:
        out, report = [], {}
        for mac, r in radios.items():
            total = _int(r.get("cu_total"))
            if total is None:
                continue
            own = (_int(r.get("cu_self_rx")) or 0) + (_int(r.get("cu_self_tx")) or 0)
            q = [s for s in self.mem["samples"].get(mac, []) if now - s[0] <= WINDOW]
            q.append([now, total, own, _int(r.get("cu_interf")) or 0, _int(r.get("num_sta")) or 0])
            q = q[-120:]
            self.mem["samples"][mac] = q
            avg = [statistics.mean(s[i] for s in q) for i in (1, 2, 3, 4)]
            report[aps[mac]] = {"channel": _int(r.get("channel")), "busy_now": total, "busy_avg": round(avg[0]),
                                "own_clients_avg": round(avg[1]), "interference_avg": round(avg[2]),
                                "clients": _int(r.get("num_sta")), "tx_power": r.get("tx_power"),
                                "samples": len(q)}
            if now - q[0][0] < MIN_SPAN:
                continue
            limit = self.cfg.rf_busy_percent
            if not limit or avg[0] < (limit - CLEAR_MARGIN if mac in self.mem["busy"] else limit):
                self._set("busy", mac, False)
                continue
            self._set("busy", mac, True)
            other = max(avg[0] - avg[1], 0)
            cause = (f"{avg[1]:.0f} points of it its own {avg[3]:.0f} clients' traffic. Slow or distant clients use the "
                     "most airtime, so move them closer, or move busy ones (cameras) to 5 GHz or another AP."
                     if avg[1] >= other else
                     f"{other:.0f} points of it other networks and interference. Another channel may be quieter.")
            out.append(Finding(
                f"rf:busy:{aps[mac]}",
                f"{aps[mac]}'s 2.4 GHz channel {_int(r.get('channel'))} has been {avg[0]:.0f}% busy over the last "
                f"hour, {cause} Clients on a channel this full time out and drop off." + self._quieter(mac, r),
                details=report[aps[mac]]))
        for mac in [m for m in self.mem["samples"] if m not in radios]:
            del self.mem["samples"][mac]
            self._set("busy", mac, False)
        self.snapshot["airtime"] = report
        return out

    def _quieter(self, mac: str, radio: dict) -> str:
        """A quieter channel from the AP's last spectrum scan, if it found one."""
        try:
            rows = self._get("list_spectrum_interference", ap_mac=mac)
        except Exception:  # only a hint; the alert stands without it
            return ""
        util = {_int(r.get("channel")): _int(r.get("utilization")) for r in rows or []
                if isinstance(r, dict) and r.get("radio") == BAND}
        mine = util.get(_int(radio.get("channel")))
        best = min((c for c in NON_OVERLAPPING if util.get(c) is not None), key=lambda c: util[c], default=None)
        if best is None or mine is None or best == _int(radio.get("channel")) or util[best] > mine - 15:
            return ""
        return f" Its last spectrum scan found channel {best} at {util[best]}% against {mine}% on its own."

    # --- clients stuck at the slowest rates ---

    def _slow_clients(self, aps: dict) -> list[Finding]:
        rows = self._get("list_client_rf_health", min_retry_pct=self.cfg.rf_retry_percent) or []
        slow: dict[str, list[str]] = defaultdict(list)
        for c in rows if isinstance(rows, list) else []:
            if not isinstance(c, dict) or c.get("radio") != BAND or self.cfg.rf_ignore_clients.search(f"{c.get('name')} {c.get('mac')}"):
                continue
            if 0 < (_int(c.get("tx_rate")) or 0) <= SLOW_KBPS and (c.get("tx_retry_pct") or 0) >= self.cfg.rf_retry_percent:
                ap = aps.get(str(c.get("ap_mac") or "").lower(), c.get("ap_mac") or "an AP")
                slow[ap].append(f"{c.get('name') or c.get('mac')} ({c.get('signal')} dBm, {c.get('tx_retry_pct')}% retried)")
        self.snapshot["slow_clients"] = dict(slow)
        return [Finding(
            f"rf:slow:{ap}",
            f"{len(names)} 2.4 GHz client{'s' if len(names) > 1 else ''} on {ap} "
            f"{'are' if len(names) > 1 else 'is'} down to 1-2 Mbps with {self.cfg.rf_retry_percent}%+ of frames "
            f"retried: {', '.join(sorted(names))}. Each frame at 1 Mbps takes about 50 times the airtime of one at "
            "54 Mbps. Move them closer to an AP (or the AP to them), or check that a nearer AP isn't turned down.",
            details={"clients": names}) for ap, names in sorted(slow.items())]

    # --- clients that keep dropping and reconnecting ---

    def _reconnects(self, now: float) -> list[Finding]:
        hours = self.cfg.rf_flap_hours
        rows = self._get("list_events", hours=hours, limit=3000, event_type="disconnected_wireless") or []
        drops: dict[str, list[dict]] = defaultdict(list)
        for e in rows if isinstance(rows, list) else []:
            if not isinstance(e, dict):
                continue
            band = _param(e, "RADIO_BAND").get("name") or e.get("radio")
            client = _param(e, "CLIENT")
            mac = str(client.get("id") or e.get("user") or "").lower()
            ts = _seconds(e.get("timestamp") or e.get("time"))
            if band == BAND and mac and now - ts <= hours * 3600:
                drops[mac].append(e)
        out, report = [], {}
        for mac, events in drops.items():
            client = _param(events[0], "CLIENT")
            name = client.get("name") or client.get("hostname") or mac
            if self.cfg.rf_ignore_clients.search(f"{name} {mac}"):
                continue
            limit = self.cfg.rf_flap_count
            report[name] = len(events)
            if not limit or len(events) < (limit // 2 + 1 if mac in self.mem["flapping"] else limit):
                self._set("flapping", mac, False)
                continue
            self._set("flapping", mac, True)
            ap_names = sorted({_param(e, "DEVICE").get("name") or "?" for e in events})
            signals = [s for s in (_int(_param(e, "SIGNAL_STRENGTH").get("name")) for e in events) if s is not None]
            ssid = _param(events[0], "WLAN").get("name")
            out.append(Finding(
                f"rf:reconnects:{mac}",
                f"{name}{f' on {ssid}' if ssid else ''} dropped off WiFi {len(events)} times in the last {hours} h "
                f"(via {', '.join(ap_names)}" + (f", median signal {statistics.median(signals):.0f} dBm" if signals else "")
                + "). A strong signal points at the device (some appliances reconnect on a timer: add it to "
                "RF_IGNORE_CLIENTS); a weak one at coverage.",
                details={"client": name, "count": len(events), "aps": ap_names}))
        self.mem["flapping"] = [m for m in self.mem["flapping"] if m in drops]
        self.snapshot["disconnects"] = dict(sorted(report.items(), key=lambda kv: -kv[1]))
        return out
