#!/usr/bin/env python3
# security_monitor.py
# Monitor de segurança unificado:
# - Checagem de logs (tentativas de login falhas) com janela de tempo e limiar
# - Alerta ao detectar alteração em arquivo sensível (hash + mtime)
# - Integração com VirusTotal (IP/Hash) para enriquecer alertas
# - Alertas via stdout, syslog (Linux) e webhook HTTP (Slack/Teams/Discord)
#
# Exemplos:
#   Monitorar auth.log e arquivo sshd_config, com webhook Slack:
#     python3 security_monitor.py \
#       --mode combined \
#       --log-file /var/log/auth.log \
#       --fail-pattern "Failed password.*from (?P<ip>\\d+\\.\\d+\\.\\d+\\.\\d+)" \
#       --window-min 5 --threshold 10 \
#       --watch-file /etc/ssh/sshd_config \
#       --webhook https://hooks.slack.com/services/XXX/YYY/ZZZ
#
#   Monitorar apenas alteração de arquivo e enviar a syslog:
#     python3 security_monitor.py --mode file \
#       --watch-file /etc/ssh/sshd_config --use-syslog
#
#   Integrar VirusTotal (opcional) para enriquecer IPs com reputação:
#     export VT_API_KEY="sua_chave"
#     python3 security_monitor.py --mode log \
#       --log-file /var/log/auth.log --vt-ip-lookup
#
# Obs: no Windows, ajuste o caminho do log (arquivo texto). Syslog é ignorado.

import argparse
import json
import os
import re
import ssl
import sys
import time
import hashlib
import platform
from collections import deque, defaultdict
from datetime import datetime, timedelta
from threading import Thread, Event
from urllib import request, parse
import logging
from logging.handlers import SysLogHandler

IS_WINDOWS = platform.system().lower().startswith("win")

class AlertManager:
    def __init__(self, webhook=None, use_syslog=False, syslog_address=None, timeout=5):
        self.webhook = webhook
        self.timeout = timeout
        self.use_syslog = use_syslog and not IS_WINDOWS
        self.logger = logging.getLogger("security_monitor")
        self.logger.setLevel(logging.INFO)
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(logging.INFO)
        self.logger.addHandler(ch)
        self.syslog_handler = None
        if self.use_syslog:
            try:
                address = syslog_address or "/dev/log"
                if isinstance(address, str) and os.path.exists(address):
                    self.syslog_handler = SysLogHandler(address=address)
                else:
                    # fallback UDP localhost:514
                    self.syslog_handler = SysLogHandler(address=("localhost", 514))
                self.syslog_handler.setLevel(logging.INFO)
                self.logger.addHandler(self.syslog_handler)
            except Exception as e:
                self.logger.warning(f"[WARN] Falha ao inicializar SysLog: {e}")
                self.use_syslog = False

    def _post_webhook(self, payload: dict):
        if not self.webhook:
            return
        data = json.dumps(payload).encode("utf-8")
        req = request.Request(self.webhook, data=data, headers={"Content-Type": "application/json"}, method="POST")
        ctx = ssl.create_default_context()
        try:
            with request.urlopen(req, context=ctx, timeout=self.timeout) as resp:
                # consumir resposta para fechar corretamente
                resp.read(1024)
        except Exception as e:
            self.logger.warning(f"[WARN] Falha no webhook: {e}")

    def alert(self, title: str, message: str, extra: dict | None = None):
        ts = datetime.now().isoformat()
        text = f"[ALERTA] {ts} | {title} | {message}"
        self.logger.info(text)
        if self.use_syslog:
            # já vai para syslog via handler
            pass
        if self.webhook:
            payload = {"text": f"{title}\n{message}"}
            if extra:
                payload["attachments"] = [{"text": json.dumps(extra, ensure_ascii=False)}]
            self._post_webhook(payload)


class LogFollower:
    def __init__(self, path: str, poll_interval=0.25, start_at_end=True):
        self.path = path
        self.poll_interval = poll_interval
        self.start_at_end = start_at_end
        self._fh = None
        self._pos = 0
        self._inode = None
        self._dev = None

    def _open(self):
        self._fh = open(self.path, "r", errors="ignore", encoding="utf-8", newline="")
        st = os.fstat(self._fh.fileno())
        self._inode = getattr(st, "st_ino", None)
        self._dev = getattr(st, "st_dev", None)
        if self.start_at_end:
            self._fh.seek(0, os.SEEK_END)
        else:
            self._fh.seek(0)
        self._pos = self._fh.tell()

    def _rotated(self):
        try:
            st_path = os.stat(self.path)
        except FileNotFoundError:
            return False
        if self._inode is None:
            return False
        return (getattr(st_path, "st_ino", None) != self._inode) or (getattr(st_path, "st_dev", None) != self._dev)

    def lines(self):
        # abre inicialmente
        while True:
            if not self._fh:
                # espera até existir
                while not os.path.exists(self.path):
                    time.sleep(self.poll_interval)
                self._open()
            line = self._fh.readline()
            if line:
                self._pos = self._fh.tell()
                yield line.rstrip("\n")
                continue
            # sem nova linha, verificar rotação/encolhimento
            try:
                st = os.stat(self.path)
                size = st.st_size
            except FileNotFoundError:
                size = 0
            if size < self._pos or self._rotated():
                try:
                    self._fh.close()
                except Exception:
                    pass
                self._fh = None
                continue
            time.sleep(self.poll_interval)


class VirusTotal:
    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str | None, timeout=8):
        self.api_key = api_key
        self.timeout = timeout

    def _get(self, url: str):
        if not self.api_key:
            return None
        req = request.Request(url, headers={"x-apikey": self.api_key})
        ctx = ssl.create_default_context()
        try:
            with request.urlopen(req, context=ctx, timeout=self.timeout) as resp:
                data = resp.read()
                return json.loads(data.decode("utf-8"))
        except Exception:
            return None

    def ip_reputation(self, ip: str):
        return self._get(f"{self.BASE}/ip_addresses/{ip}")

    def hash_report(self, file_hash: str):
        return self._get(f"{self.BASE}/files/{file_hash}")


def sha256_file(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


class FailedLoginDetector:
    def __init__(self, alert_mgr: AlertManager, pattern: str, window_min=5, threshold=10, vt: VirusTotal | None = None, per_ip=True):
        self.alert_mgr = alert_mgr
        self.regex = re.compile(pattern)
        self.window = timedelta(minutes=window_min)
        self.threshold = threshold
        self.events_global = deque()
        self.events_per_ip: dict[str, deque] = defaultdict(deque)
        self.vt = vt
        self.per_ip = per_ip

    def _prune(self, dq: deque, now: datetime):
        while dq and (now - dq[0]) > self.window:
            dq.popleft()

    def process_line(self, line: str):
        m = self.regex.search(line)
        if not m:
            return
        now = datetime.now()
        ip = None
        # Se usar grupo nomeado (?P<ip>...), coletar IP
        if "ip" in self.regex.groupindex:
            try:
                ip = m.group("ip")
            except Exception:
                ip = None
        # Global
        self.events_global.append(now)
        self._prune(self.events_global, now)

        # Per-IP
        if ip:
            dq = self.events_per_ip[ip]
            dq.append(now)
            self._prune(dq, now)
            if self.per_ip and len(dq) >= self.threshold:
                vt_info = self._vt_ip_summary(ip) if self.vt else None
                extra = {"ip": ip, "contador_janela": len(dq), "janela_min": self.window.total_seconds() / 60}
                if vt_info:
                    extra["vt"] = vt_info
                self.alert_mgr.alert(
                    title="Muitas tentativas de login falhas (IP)",
                    message=f"IP {ip} atingiu {len(dq)} eventos nos últimos {int(self.window.total_seconds()/60)} minutos.",
                    extra=extra,
                )
                dq.clear()

        # Global threshold
        if len(self.events_global) >= self.threshold and not self.per_ip:
            self.alert_mgr.alert(
                title="Muitas tentativas de login falhas (global)",
                message=f"{len(self.events_global)} eventos nos últimos {int(self.window.total_seconds()/60)} minutos.",
                extra=None,
            )
            self.events_global.clear()

    def _vt_ip_summary(self, ip: str):
        try:
            data = self.vt.ip_reputation(ip)
            if not data or "data" not in data:
                return None
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
        except Exception:
            return None


class FileChangeWatcher:
    def __init__(self, path: str, alert_mgr: AlertManager, hash_on_change=True, vt: VirusTotal | None = None):
        self.path = path
        self.alert_mgr = alert_mgr
        self.hash_on_change = hash_on_change
        self.vt = vt
        self.last_mtime = None
        self.last_size = None
        self.last_hash = None

    def _snapshot(self):
        try:
            st = os.stat(self.path)
            mtime = st.st_mtime
            size = st.st_size
            return mtime, size
        except FileNotFoundError:
            return None, None

    def _vt_hash_summary(self, h: str):
        try:
            data = self.vt.hash_report(h) if self.vt else None
            if not data or "data" not in data:
                return None
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
        except Exception:
            return None

    def start(self, stop_event: Event, interval=1.0):
        # inicial
        m, s = self._snapshot()
        self.last_mtime, self.last_size = m, s
        if self.hash_on_change and m is not None:
            self.last_hash = sha256_file(self.path)
        while not stop_event.is_set():
            time.sleep(interval)
            m, s = self._snapshot()
            if m is None:
                # arquivo ausente
                if self.last_mtime is not None:
                    self.alert_mgr.alert(
                        title="Arquivo monitorado ausente",
                        message=f"{self.path} foi removido ou está inacessível.",
                        extra=None,
                    )
                self.last_mtime = None
                self.last_size = None
                self.last_hash = None
                continue
            if self.last_mtime is None:
                # apareceu de novo
                self.alert_mgr.alert(
                    title="Arquivo (re)apareceu",
                    message=f"{self.path} agora está presente.",
                    extra={"size": s},
                )
                self.last_mtime, self.last_size = m, s
                if self.hash_on_change:
                    self.last_hash = sha256_file(self.path)
                continue

            if m != self.last_mtime or s != self.last_size:
                extra = {"old_mtime": self.last_mtime, "new_mtime": m, "old_size": self.last_size, "new_size": s}
                vt_summary = None
                new_hash = None
                if self.hash_on_change:
                    new_hash = sha256_file(self.path)
                    extra["sha256"] = new_hash
                    if self.vt and new_hash:
                        vt_summary = self._vt_hash_summary(new_hash)
                if vt_summary:
                    extra["vt"] = vt_summary
                self.alert_mgr.alert(
                    title="Alteração de arquivo detectada",
                    message=f"{self.path} foi modificado.",
                    extra=extra,
                )
                self.last_mtime, self.last_size = m, s
                self.last_hash = new_hash


def run_log_monitor(args, alert_mgr, vt, stop_event: Event):
    follower = LogFollower(args.log_file, poll_interval=args.poll, start_at_end=not args.from_start)
    detector = FailedLoginDetector(
        alert_mgr=alert_mgr,
        pattern=args.fail_pattern,
        window_min=args.window_min,
        threshold=args.threshold,
        vt=vt if args.vt_ip_lookup else None,
        per_ip=not args.global_threshold,
    )
    for line in follower.lines():
        if stop_event.is_set():
            break
        detector.process_line(line)


def run_file_watcher(args, alert_mgr, vt, stop_event: Event):
    watcher = FileChangeWatcher(args.watch_file, alert_mgr, hash_on_change=not args.no_hash, vt=vt if args.vt_hash_lookup else None)
    watcher.start(stop_event, interval=args.poll)


def main():
    parser = argparse.ArgumentParser(description="Monitor de segurança unificado (logs + arquivo + VT).")
    parser.add_argument("--mode", choices=["log", "file", "combined"], default="combined", help="Modo de operação")
    # Log monitor
    parser.add_argument("--log-file", default="/var/log/auth.log", help="Arquivo de log para monitorar")
    parser.add_argument("--fail-pattern", default=r"Failed password.*from (?P<ip>\d+\.\d+\.\d+\.\d+)", help="Regex para falhas de login (use grupo nomeado 'ip' se quiser reputação)")
    parser.add_argument("--window-min", type=int, default=5, help="Janela de tempo (minutos)")
    parser.add_argument("--threshold", type=int, default=10, help="Limiar de eventos para alerta")
    parser.add_argument("--global-threshold", action="store_true", help="Usar limiar global (não por IP)")
    parser.add_argument("--from-start", action="store_true", help="Ler log desde o início (por padrão começa do fim)")
    # File watcher
    parser.add_argument("--watch-file", default="/etc/ssh/sshd_config", help="Arquivo a monitorar por alterações")
    parser.add_argument("--no-hash", action="store_true", help="Não calcular hash ao detectar alteração")
    # Alerta
    parser.add_argument("--webhook", default=None, help="URL de webhook (Slack/Teams/Discord)")
    parser.add_argument("--use-syslog", action="store_true", help="Enviar também para syslog (Linux)")
    parser.add_argument("--syslog-address", default=None, help="Endereço do syslog (ex: /dev/log ou host:porta)")
    parser.add_argument("--poll", type=float, default=0.5, help="Intervalo de polling (segundos)")
    # VirusTotal
    parser.add_argument("--vt-api-key", default=os.environ.get("VT_API_KEY"), help="Chave da API do VirusTotal (ou VT_API_KEY)")
    parser.add_argument("--vt-ip-lookup", action="store_true", help="Consultar reputação de IPs no VT ao alertar")
    parser.add_argument("--vt-hash-lookup", action="store_true", help="Consultar hash de arquivo no VT ao alterar")
    args = parser.parse_args()

    # Syslog address parse
    syslog_address = None
    if args.syslog_address:
        if ":" in args.syslog_address and not os.path.exists(args.syslog_address):
            host, port = args.syslog_address.split(":", 1)
            try:
                syslog_address = (host, int(port))
            except ValueError:
                syslog_address = None
        else:
            syslog_address = args.syslog_address

    alert_mgr = AlertManager(webhook=args.webhook, use_syslog=args.use_syslog, syslog_address=syslog_address)
    vt = VirusTotal(api_key=args.vt_api_key) if (args.vt_ip_lookup or args.vt_hash_lookup) else None

    stop_event = Event()
    threads: list[Thread] = []

    try:
        if args.mode in ("log", "combined"):
            t = Thread(target=run_log_monitor, args=(args, alert_mgr, vt, stop_event), daemon=True)
            t.start()
            threads.append(t)
        if args.mode in ("file", "combined"):
            t = Thread(target=run_file_watcher, args=(args, alert_mgr, vt, stop_event), daemon=True)
            t.start()
            threads.append(t)

        # Espera até Ctrl+C
        while any(t.is_alive() for t in threads):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        for t in threads:
            t.join(timeout=2.0)


if __name__ == "__main__":
    main()