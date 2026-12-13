import argparse
import csv
import json
import os
import signal
import sys
import re
import socket
import struct
import subprocess
import threading
import time


def _positive_float(s):
    try:
        v = float(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"bad timeout value: {s}")
    if v <= 0:
        raise argparse.ArgumentTypeError("timeout must be positive")
    return v


def _positive_int(s):
    try:
        v = int(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"bad repeat value: {s}")
    if v <= 0:
        raise argparse.ArgumentTypeError("repeat must be positive")
    return v


def _parse_argv(argv):
    p = argparse.ArgumentParser(
        prog="syspkt",
        description="Correlate sendto() syscalls with TCP packets on the wire.",
    )
    p.add_argument(
        "host", nargs="?", default="127.0.0.1",
        help="host to connect to (default: 127.0.0.1)",
    )
    p.add_argument(
        "port", nargs="?", type=int, default=9999,
        help="port to connect to (default: 9999)",
    )
    p.add_argument(
        "msg", nargs="?", default="hello",
        help="message to send (default: hello)",
    )
    p.add_argument(
        "--iface", default="lo",
        help="interface to capture on, or 'any' (default: lo)",
    )
    p.add_argument(
        "--timeout", type=_positive_float, default=None,
        help="max seconds to trace",
    )
    p.add_argument(
        "--log-file", default="/tmp/t.log",
        help="strace log path (default: /tmp/t.log)",
    )
    p.add_argument(
        "--pcap", default=None,
        help="write captured packets to pcap file",
    )
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument(
        "--json", action="store_true",
        help="output JSONL",
    )
    fmt.add_argument(
        "--csv", action="store_true",
        help="output CSV (one row per event)",
    )
    p.add_argument(
        "--stats", action="store_true",
        help="print summary line at the end",
    )
    p.add_argument(
        "--keep-log", action="store_true",
        help="keep strace log after run",
    )
    p.add_argument(
        "--no-pkill", action="store_true",
        help="skip pkill of stale servers (for parallel runs)",
    )
    p.add_argument(
        "--print-code", action="store_true",
        help="print generated srv/cli snippets and exit",
    )
    p.add_argument(
        "--repeat", type=_positive_int, default=1,
        help="run N times (default: 1)",
    )
    grp = p.add_mutually_exclusive_group()
    grp.add_argument(
        "--only-data", action="store_true",
        help="show only data packets (pl > 0)",
    )
    grp.add_argument(
        "--only-ctrl", action="store_true",
        help="show only control packets (pl == 0)",
    )
    p.add_argument(
        "-v", "--verbose", action="store_true",
        help="verbose progress",
    )
    return p.parse_args(argv)


class Logger:
    def __init__(self):
        self.start = time.time()
        self.verbose = False
        self.json_out = False
        self.csv_out = False
        self._csv_writer = None

    def log(self, msg):
        if self.verbose and not self.json_out and not self.csv_out:
            sys.stderr.write(f"[{time.time() - self.start:7.3f}] {msg}\n")
            sys.stderr.flush()

    def emit(self, obj):
        if self.json_out:
            sys.stdout.write(json.dumps(obj) + "\n")
            sys.stdout.flush()
        elif self.csv_out:
            self._emit_csv(obj)

    def text(self, *args, **kwargs):
        if not self.json_out and not self.csv_out:
            print(*args, **kwargs)

    def init_csv(self):
        self._csv_writer = csv.writer(sys.stdout, lineterminator="\n")
        self._csv_writer.writerow(
            ["type", "src", "dst", "seq", "flags", "payload_len", "payload"]
        )
        sys.stdout.flush()

    def _emit_csv(self, obj):
        if self._csv_writer is None:
            return
        t = obj.get("type")
        if t == "conn":
            self._csv_writer.writerow(["conn", obj["src"], obj["dst"], "", "", "", ""])
        elif t == "packet":
            flags = "-".join(obj["flags"]) if obj["flags"] else ""
            self._csv_writer.writerow([
                "packet", obj["src"], obj["dst"], obj["seq"],
                flags, obj["payload_len"], obj["payload"],
            ])
        elif t == "sendto":
            self._csv_writer.writerow([
                "sendto", "", "", "", "",
                obj["bytes"],
                "true" if obj["matched"] else "false",
            ])
        elif t == "log":
            self._csv_writer.writerow(["log", obj["path"], "", "", "", "", ""])
        elif t == "pcap":
            self._csv_writer.writerow(["pcap", obj["path"], "", obj["packets"], "", "", ""])
        elif t == "timeout":
            self._csv_writer.writerow(["timeout", "", "", "", "", obj["after"], ""])
        elif t == "interrupted":
            self._csv_writer.writerow(["interrupted", "", "", "", "", "", ""])
        elif t == "srv_code":
            self._csv_writer.writerow(["srv_code", obj["value"], "", "", "", "", ""])
        elif t == "cli_code":
            self._csv_writer.writerow(["cli_code", obj["value"], "", "", "", "", ""])
        sys.stdout.flush()


def _validate_iface(iface):
    if not iface or iface in ("any", "*"):
        return
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    except PermissionError:
        sys.stderr.write("need root or CAP_NET_RAW\n")
        sys.exit(1)
    try:
        sock.bind((iface, 0))
    except OSError as e:
        sys.stderr.write(f"cannot use interface {iface!r}: {e}\n")
        try:
            names = sorted(os.listdir("/sys/class/net"))
            sys.stderr.write(f"available interfaces: {', '.join(names)}\n")
        except OSError:
            pass
        sys.exit(1)
    finally:
        sock.close()


def _validate_parent_dir(path):
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        sys.stderr.write(f"dir does not exist: {parent}\n")
        return False
    return True


def _kill_proc(proc):
    if proc is None:
        return
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _cleanup(*, st, srv, sn, cap_thread, stop_capture, log, logger, keep_log=False):
    logger.log("entering finally")
    stop_capture.set()
    if cap_thread is not None:
        cap_thread.join(timeout=2)
    _kill_proc(st)
    _kill_proc(srv)
    if sn is not None:
        try:
            sn.close()
        except OSError:
            pass
    if keep_log:
        if os.path.exists(log):
            logger.log(f"log kept at {log}")
            logger.text(f"log: {log}", flush=True)
            logger.emit({"type": "log", "path": log})
    else:
        try:
            if os.path.exists(log):
                os.remove(log)
        except OSError:
            pass
    logger.log("cleanup done")


def _pkill_old_servers(logger):
    logger.log("pkill old servers")
    try:
        subprocess.run(
            [
                "pkill", "-f",
                "s\\.setsockopt\\(socket\\.SOL_SOCKET, "
                "socket\\.SO_REUSEADDR, 1\\)",
            ],
            capture_output=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        logger.log(f"pkill skipped: {e}")


def _remove_log_file(log, logger):
    logger.log("removing old log")
    try:
        if os.path.exists(log):
            os.remove(log)
    except OSError as e:
        logger.log(f"remove failed: {e}")


def _spawn_server(srv_code, logger):
    logger.log("spawning server")
    srv = subprocess.Popen(
        [sys.executable, "-c", srv_code],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        logger.log(f"server pid={srv.pid}")
        time.sleep(.5)
        logger.log(f"server warm-up done, poll={srv.poll()!r}")
    except BaseException:
        _kill_proc(srv)
        raise
    return srv


def _open_raw_socket(iface, logger):
    logger.log(f"binding raw socket on {iface}")
    sn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    try:
        if iface and iface not in ("any", "*"):
            sn.bind((iface, 0))
        sn.settimeout(.1)
        try:
            sn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 1024 * 1024)
            logger.log("SO_RCVBUF set to 32MB")
        except OSError as e:
            logger.log(f"SO_RCVBUF failed: {e}")
    except BaseException:
        try:
            sn.close()
        except OSError:
            pass
        raise
    return sn


def _start_capture(sn, port, pkts, stats, stop_capture, logger):
    cap_thread = threading.Thread(
        target=_capture,
        args=(sn, port, pkts, stats, stop_capture),
        daemon=True,
    )
    cap_thread.start()
    logger.log("capture thread started")
    return cap_thread


def _stop_capture(cap_thread, stop_capture, sn, pkts, port, stats, logger):
    logger.log("stopping capture thread")
    stop_capture.set()
    if cap_thread is not None:
        cap_thread.join(timeout=2)
    if sn is not None:
        try:
            sn.close()
        except OSError:
            pass
    logger.log(f"captured {len(pkts)} packets on port {port} (raw reads: {stats['reads']})")


def _spawn_strace(log, cli_code, logger):
    logger.log("spawning strace")
    st = subprocess.Popen(
        [
            "strace", "-f", "-y", "-e", "trace=%network",
            "-o", log, sys.executable, "-c", cli_code,
        ],
        start_new_session=True,
    )
    try:
        st_start = time.time()
        logger.log(f"strace pid={st.pid}")
    except BaseException:
        _kill_proc(st)
        raise
    return st, st_start


def _wait_strace(st, st_start, timeout, logger):
    logger.log(f"waiting for strace (timeout={timeout!r})")
    while True:
        try:
            st.wait(timeout=0.5)
            logger.log(f"strace finished rc={st.returncode} after {time.time() - st_start:.2f}s")
            return False
        except subprocess.TimeoutExpired:
            elapsed = time.time() - st_start
            logger.log(f"strace still running, t={elapsed:.1f}s")
            if timeout is not None and elapsed > timeout:
                logger.log("timeout exceeded, killing strace")
                _kill_proc(st)
                return True


def _build_srv_code(host, port):
    return (
        "import socket; "
        "s=socket.socket(); "
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
        f"s.bind(({host!r}, {port})); "
        "s.listen(1); "
        "c,_=s.accept(); "
        "c.recv(1024); "
        "c.close()"
    )


def _build_cli_code(host, port, msg_hex):
    return (
        "import socket, struct, sys, time; "
        f"s=socket.create_connection(({host!r}, {port})); "
        's.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); '
        "time.sleep(1); "
        f"s.send(bytes.fromhex({msg_hex!r})); "
        "s.close()"
    )


def _parse_packet(data):
    if len(data) < 54:
        return None
    if data[12:14] != b"\x08\x00":
        return None
    if data[23] != 6:
        return None
    ihl = (data[14] & 0x0F) * 4
    tcp_off = 14 + ihl
    if len(data) < tcp_off + 20:
        return None
    sp, dp, sq = struct.unpack("!HHI", data[tcp_off:tcp_off + 8])
    doff = (data[tcp_off + 12] >> 4) * 4
    off = tcp_off + doff
    fl = data[tcp_off + 13]
    pl = len(data) - off
    if pl < 0:
        return None
    return sp, dp, sq, pl, off, fl


def _parse_captured(pkts, port):
    seen = set()
    parsed = []
    for ts, data in pkts:
        info = _parse_packet(data)
        if info is None:
            continue
        sp, dp, sq, pl, off, fl = info
        if port not in (sp, dp):
            continue
        k = (sp, dp, sq, pl)
        if k in seen:
            continue
        seen.add(k)
        parsed.append((sp, dp, sq, pl, off, fl, data))
    return parsed


def _parse_strace_log(path):
    sends = []
    try:
        f = open(path)
    except FileNotFoundError:
        return sends
    with f:
        for line in f:
            m = re.search(r"socket:\[(\d+)\]", line)
            n = re.search(r"=\s*(\d+)\s*$", line)
            if m and n and "send" in line:
                sends.append((m.group(1), int(n.group(1))))
    return sends


def _poll_proc_net_tcp(logger, duration=1.5, timeout_at=None):
    conns = {}
    start = time.time()
    i = 0
    while time.time() - start < duration:
        try:
            with open("/proc/net/tcp") as f:
                for r in f.read().split("\n")[1:]:
                    p = r.split()
                    if len(p) > 9:
                        conns[p[9]] = (p[1], p[2])
        except (FileNotFoundError, OSError):
            pass
        if i % 10 == 0:
            logger.log(f"  poll {i}, {len(conns)} conns")
        if timeout_at is not None and time.time() > timeout_at:
            return conns, True
        time.sleep(.05)
        i += 1
    return conns, False


def _capture(sock, port, out, stats, stop):
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        stats["reads"] += 1
        info = _parse_packet(data)
        if info is None:
            continue
        sp, dp = info[0], info[1]
        if port not in (sp, dp):
            continue
        out.append((time.time(), data))
        stats["matched"] += 1


def _write_pcap(path, pkts):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, data in pkts:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)


def _flags(fl):
    fs = []
    if fl & 0x02:
        fs.append("SYN")
    if fl & 0x01:
        fs.append("FIN")
    if fl & 0x04:
        fs.append("RST")
    if fl & 0x08:
        fs.append("PSH")
    if fl & 0x10:
        fs.append("ACK")
    if fl & 0x20:
        fs.append("URG")
    return fs


def _h2ip(hex_ip, hex_port):
    return (
        f"{int(hex_ip[6:8], 16)}.{int(hex_ip[4:6], 16)}."
        f"{int(hex_ip[2:4], 16)}.{int(hex_ip[0:2], 16)}:"
        f"{int(hex_port, 16)}"
    )


def _parse_conn(conns, ino):
    if ino not in conns:
        return None
    lh, lp = conns[ino][0].split(":")
    rh, rp = conns[ino][1].split(":")
    return (
        _h2ip(lh, lp), _h2ip(rh, rp),
        int(lp, 16), int(rp, 16),
    )


def _emit_packet(sq, pl, off, fl, p, lport, rport, logger):
    fs = _flags(fl)
    fs_s = "-".join(fs) if fs else "NONE"
    if pl == 0:
        logger.text(f"  {fs_s} ->", lport, "->", rport, "seq", sq, flush=True)
    else:
        logger.text(
            f"  {fs_s} ->", lport, "->", rport,
            "seq", sq, "payload", pl, repr(p[off:off + pl]),
            flush=True,
        )
    logger.emit({
        "type": "packet",
        "src": f"{int(p[26])}.{int(p[27])}.{int(p[28])}.{int(p[29])}:{lport}",
        "dst": f"{int(p[30])}.{int(p[31])}.{int(p[32])}.{int(p[33])}:{rport}",
        "seq": sq,
        "flags": fs,
        "payload_len": pl,
        "payload": p[off:off + pl].decode("utf-8", "replace") if pl > 0 else "",
    })


def _match(sends, conns, parsed, logger, show_mode=None):
    matched = 0
    printed_inodes = set()
    for ino, nb in sends:
        logger.text("sendto", nb, "bytes", flush=True)
        info = _parse_conn(conns, ino)
        if info is None:
            logger.log(f"inode {ino} not in conns, skipped")
            logger.emit({"type": "sendto", "bytes": nb, "matched": False})
            continue
        ls, rs, lport, rport = info
        logger.text("  conn", ls, "->", rs, flush=True)
        logger.emit({"type": "conn", "src": ls, "dst": rs})
        events = []
        for sp, dp, sq, pl, off, fl, p in parsed:
            if sp == lport and dp == rport:
                events.append((sq, pl, off, fl, p))
        events.sort()
        if ino not in printed_inodes:
            printed_inodes.add(ino)
            for sq, pl, off, fl, p in events:
                if show_mode == "data" and pl == 0:
                    continue
                if show_mode == "ctrl" and pl > 0:
                    continue
                _emit_packet(sq, pl, off, fl, p, lport, rport, logger)
        hit = False
        for sq, pl, off, fl, p in events:
            if pl == nb:
                matched += 1
                hit = True
                break
        logger.emit({"type": "sendto", "bytes": nb, "matched": hit})
    return matched


def _on_signal(signum, frame):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


def _log_path_for_iter(base, i, total):
    if total <= 1:
        return base
    root, ext = os.path.splitext(base)
    return f"{root}-{i}{ext}"


def _run_once(*, host, port, msg, iface, timeout, log, pcap, stats_flag, keep_log, no_pkill, show_mode, logger):
    logger.log("verbose on")
    logger.log(f"json={logger.json_out!r} csv={logger.csv_out!r} verbose={logger.verbose!r} timeout={timeout!r} iface={iface!r} keep_log={keep_log!r} no_pkill={no_pkill!r} show_mode={show_mode!r}")
    logger.log(f"host={host} port={port} msg={msg!r} log={log!r} pcap={pcap!r}")

    _validate_iface(iface)

    if not _validate_parent_dir(log):
        return 1
    if pcap and not _validate_parent_dir(pcap):
        return 1

    srv_code = _build_srv_code(host, port)
    cli_code = _build_cli_code(host, port, msg.hex())

    logger.text("start", flush=True)

    if not no_pkill:
        _pkill_old_servers(logger)
    else:
        logger.log("skipping pkill (--no-pkill)")

    _remove_log_file(log, logger)

    srv = None
    st = None
    sn = None
    cap_thread = None
    stop_capture = threading.Event()
    stats = {"reads": 0, "matched": 0}
    timed_out = False

    try:
        srv = _spawn_server(srv_code, logger)
        sn = _open_raw_socket(iface, logger)

        pkts = []
        cap_thread = _start_capture(sn, port, pkts, stats, stop_capture, logger)

        st, st_start = _spawn_strace(log, cli_code, logger)

        logger.log("polling /proc/net/tcp")
        timeout_at = (st_start + timeout) if timeout is not None else None
        conns, timed_out = _poll_proc_net_tcp(logger, duration=1.5, timeout_at=timeout_at)
        if timed_out:
            logger.log("timeout during polling, killing strace")
        logger.log(f"collected {len(conns)} conns")

        if timed_out:
            _kill_proc(st)
        else:
            timed_out = _wait_strace(st, st_start, timeout, logger)
        st = None

        _stop_capture(cap_thread, stop_capture, sn, pkts, port, stats, logger)
        cap_thread = None
        sn = None

        if pcap:
            try:
                _write_pcap(pcap, pkts)
                logger.log(f"wrote pcap to {pcap} ({len(pkts)} packets)")
                logger.text(f"pcap: {pcap} ({len(pkts)} packets)", flush=True)
                logger.emit({"type": "pcap", "path": pcap, "packets": len(pkts)})
            except OSError as e:
                sys.stderr.write(f"pcap write failed: {e}\n")

        if timed_out:
            logger.text(f"timeout after {timeout:.1f}s", flush=True)
            logger.emit({"type": "timeout", "after": timeout})
            return 124

        parsed = _parse_captured(pkts, port)
        logger.log(f"parsed {len(parsed)} unique packets")

        sends = _parse_strace_log(log)
        logger.log(f"read {len(sends)} send() calls")

        matched = _match(sends, conns, parsed, logger, show_mode=show_mode)
        logger.log(f"matched {matched} sendto calls")

        if stats_flag and not logger.json_out and not logger.csv_out:
            tx = sum(1 for item in parsed if item[1] == port)
            rx = sum(1 for item in parsed if item[0] == port)
            logger.text(
                f"stats: {len(sends)} syscalls, {matched} matched, "
                f"{len(parsed)} packets ({tx} tx, {rx} rx)",
                flush=True,
            )

        if matched == 0:
            logger.log("no match, exit 1")
            return 1
        return 0

    except KeyboardInterrupt:
        logger.text("\ninterrupted", flush=True)
        logger.emit({"type": "interrupted"})
        return 130
    except Exception as e:
        sys.stderr.write(f"error: {type(e).__name__}: {e}\n")
        return 1
    finally:
        _cleanup(
            st=st,
            srv=srv,
            sn=sn,
            cap_thread=cap_thread,
            stop_capture=stop_capture,
            log=log,
            logger=logger,
            keep_log=keep_log,
        )


def main(argv=None):
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    logger = Logger()

    args = _parse_argv(sys.argv[1:] if argv is None else argv)
    logger.verbose = args.verbose
    logger.json_out = args.json
    logger.csv_out = args.csv

    if logger.csv_out:
        logger.init_csv()

    host = args.host
    port = args.port
    msg = args.msg.encode()
    iface = args.iface
    timeout = args.timeout
    log = args.log_file
    pcap = args.pcap
    stats_flag = args.stats
    keep_log = args.keep_log
    no_pkill = args.no_pkill
    print_code = args.print_code
    repeat = args.repeat
    show_mode = "data" if args.only_data else "ctrl" if args.only_ctrl else None

    if print_code:
        srv_code = _build_srv_code(host, port)
        cli_code = _build_cli_code(host, port, msg.hex())
        if logger.json_out:
            logger.emit({"type": "srv_code", "value": srv_code})
            logger.emit({"type": "cli_code", "value": cli_code})
        else:
            logger.text("srv: " + srv_code, flush=True)
            logger.text("cli: " + cli_code, flush=True)
        return 0

    codes = []
    for i in range(repeat):
        logger.start = time.time()
        log_i = _log_path_for_iter(log, i, repeat)
        pcap_i = _log_path_for_iter(pcap, i, repeat) if pcap else None
        rc = _run_once(
            host=host,
            port=port,
            msg=msg,
            iface=iface,
            timeout=timeout,
            log=log_i,
            pcap=pcap_i,
            stats_flag=stats_flag,
            keep_log=keep_log,
            no_pkill=no_pkill,
            show_mode=show_mode,
            logger=logger,
        )
        codes.append(rc)
        if rc == 130:
            break

    if repeat > 1 and not logger.json_out and not logger.csv_out:
        ok = sum(1 for c in codes if c == 0)
        failed = len(codes) - ok
        logger.text(f"repeat: {len(codes)} runs, {ok} ok, {failed} failed", flush=True)

    return max(codes) if codes else 0


if __name__ == "__main__":
    sys.exit(main())
