# syspkt

Correlate `sendto()` syscalls with TCP packets on the wire.

## What it is

syspkt runs a local echo server, traces a client under `strace`, sniffs
loopback with `AF_PACKET`, and matches them by socket inode and TCP
sequence number. The output is a timeline of syscalls and packets for
one connection.

Useful when you want to know which syscall produced which packet, or
which packet woke up a process.

No eBPF, no BCC, no kernel headers. Just `strace`, `procfs` and a raw
socket.

## How it works

syspkt watches three things at the same time:

- `strace -y` on the client, to see `sendto()` calls with socket inodes
  and return values
- `/proc/net/tcp`, to map socket inodes to `(src, dst)` 5-tuples
- `AF_PACKET` on `lo`, to capture the actual TCP segments

For each `sendto()`, it finds the matching connection and prints the
full TCP dialogue (`SYN`, `ACK`, `PSH-ACK`, `RST-ACK`) with the payload
taken from the wire.

## Requirements

- Linux
- Python 3.7+
- `strace` installed (`apt install strace`)
- root or `CAP_NET_RAW` + `CAP_NET_ADMIN`

## Install

No package yet. Clone and run:

    git clone https://github.com/null-route-dev/syspkt
    cd syspkt

## Usage

Default demo (`127.0.0.1:9999`, message `hello`):

    sudo python3 main.py

Custom host, port and message:

    sudo python3 main.py 127.0.0.1 9999 test
    sudo python3 main.py 127.0.0.1 8080 'hi"there'

Verbose mode shows the progress of each step:

    sudo python3 main.py -v

JSONL output (one object per line, for pipes):

    sudo python3 main.py --json | jq

CSV output (one row per event, for Excel/Sheets):

    sudo python3 main.py --csv > run.csv

Summary line at the end:

    sudo python3 main.py --stats

Save captured packets to a pcap file (open in Wireshark/tshark):

    sudo python3 main.py --pcap /tmp/run.pcap

Keep the strace log after the run:

    sudo python3 main.py --keep-log
    sudo python3 main.py --keep-log --log-file /tmp/my.log

Print generated srv/cli snippets (no root required):

    python3 main.py --print-code
    python3 main.py --print-code 127.0.0.1 8080 hi

Run N times in a row (for leak/stress testing):

    sudo python3 main.py --repeat 5
    sudo python3 main.py --repeat 5 --stats

Show only data or only control packets:

    sudo python3 main.py --only-data
    sudo python3 main.py --only-ctrl

Capture on a different interface:

    sudo python3 main.py --iface any
    sudo python3 main.py --iface wlp0s20f3

Cap trace duration:

    sudo python3 main.py --timeout 0.3

Run in parallel on different ports:

    sudo python3 main.py --no-pkill --keep-log --log-file /tmp/a.log 127.0.0.1 9999 hello &
    sudo python3 main.py --no-pkill --keep-log --log-file /tmp/b.log 127.0.0.1 8080 world &
    wait

Without `--no-pkill`, each run does `pkill -f` for stale servers
before starting, which kills the other run's server.

## Options

    usage: syspkt [-h] [--iface IFACE] [--timeout TIMEOUT]
                  [--log-file LOG_FILE] [--pcap PCAP] [--json | --csv]
                  [--stats] [--keep-log] [--no-pkill] [--print-code]
                  [--repeat REPEAT] [--only-data | --only-ctrl] [-v]
                  [host] [port] [msg]

    positional arguments:
      host                 host to connect to (default: 127.0.0.1)
      port                 port to connect to (default: 9999)
      msg                  message to send (default: hello)

    options:
      -h, --help           show this help message and exit
      --iface IFACE        interface to capture on, or 'any' (default: lo)
      --timeout TIMEOUT    max seconds to trace
      --log-file LOG_FILE  strace log path (default: /tmp/t.log)
      --pcap PCAP          write captured packets to pcap file
      --json               output JSONL
      --csv                output CSV (one row per event)
      --stats              print summary line at the end
      --keep-log           keep strace log after run
      --no-pkill           skip pkill of stale servers (for parallel runs)
      --print-code         print generated srv/cli snippets and exit
      --repeat REPEAT      run N times (default: 1)
      --only-data          show only data packets (pl > 0)
      --only-ctrl          show only control packets (pl == 0)
      -v, --verbose        verbose progress

## Example output

    $ sudo python3 main.py
    start
    sendto 5 bytes
      conn 127.0.0.1:53008 -> 127.0.0.1:9999
      SYN -> 53008 -> 9999 seq 4216988898
      ACK -> 53008 -> 9999 seq 4216988899
      PSH-ACK -> 53008 -> 9999 seq 4216988899 payload 5 b'hello'
      RST-ACK -> 53008 -> 9999 seq 4216988904

With `--stats`:

    $ sudo python3 main.py --stats
    start
    sendto 5 bytes
      conn 127.0.0.1:53008 -> 127.0.0.1:9999
      SYN -> 53008 -> 9999 seq 4216988898
      ACK -> 53008 -> 9999 seq 4216988899
      PSH-ACK -> 53008 -> 9999 seq 4216988899 payload 5 b'hello'
      RST-ACK -> 53008 -> 9999 seq 4216988904
    stats: 1 syscalls, 1 matched, 6 packets (4 tx, 2 rx)

`stats` counts all captured packets on the port, both directions,
deduplicated. May differ from the number of printed lines, which show
only the client → server direction.

With `--json`:

    $ sudo python3 main.py --json
    {"type": "conn", "src": "127.0.0.1:51142", "dst": "127.0.0.1:9999"}
    {"type": "packet", "src": "127.0.0.1:51142", "dst": "127.0.0.1:9999", "seq": 197187434, "flags": ["SYN"], "payload_len": 0, "payload": ""}
    {"type": "packet", "src": "127.0.0.1:51142", "dst": "127.0.0.1:9999", "seq": 197187435, "flags": ["ACK"], "payload_len": 0, "payload": ""}
    {"type": "packet", "src": "127.0.0.1:51142", "dst": "127.0.0.1:9999", "seq": 197187435, "flags": ["PSH", "ACK"], "payload_len": 5, "payload": "hello"}
    {"type": "packet", "src": "127.0.0.1:51142", "dst": "127.0.0.1:9999", "seq": 197187440, "flags": ["RST", "ACK"], "payload_len": 0, "payload": ""}
    {"type": "sendto", "bytes": 5, "matched": true}

With `--csv`:

    $ sudo python3 main.py --csv
    type,src,dst,seq,flags,payload_len,payload
    conn,127.0.0.1:53008,127.0.0.1:9999,,,,
    packet,127.0.0.1:53008,127.0.0.1:9999,4216988898,SYN,0,
    packet,127.0.0.1:53008,127.0.0.1:9999,4216988899,ACK,0,
    packet,127.0.0.1:53008,127.0.0.1:9999,4216988899,PSH-ACK,5,hello
    packet,127.0.0.1:53008,127.0.0.1:9999,4216988904,RST-ACK,0,
    sendto,,,,,5,true

Verbose mode:

    $ sudo python3 main.py -v
    [  0.000] verbose on
    [  0.000] json=False csv=False verbose=True timeout=None iface='lo' keep_log=False no_pkill=False show_mode=None
    [  0.000] host=127.0.0.1 port=9999 msg=b'hello' log='/tmp/t.log' pcap=None
    start
    [  0.024] pkill old servers
    [  0.044] removing old log
    [  0.044] spawning server
    [  0.045] server pid=540102
    [  0.545] server warm-up done, poll=None
    [  0.546] binding raw socket on lo
    [  0.550] SO_RCVBUF set to 32MB
    [  0.551] capture thread started
    [  0.551] spawning strace
    [  0.552] strace pid=540104
    [  0.552] polling /proc/net/tcp
    [  2.080] collected 74 conns
    [  2.080] waiting for strace (timeout=None)
    [  2.080] strace finished rc=0 after 1.53s
    [  2.136] captured 14 packets on port 9999 (raw reads: 14)
    [  2.136] parsed 6 unique packets
    [  2.136] read 1 send() calls
    [  2.136] matched 1 sendto calls
    [  2.137] cleanup done

## Exit codes

    0    at least one sendto() matched a packet
    1    nothing matched
    2    bad CLI arguments (argparse)
    124  timeout (--timeout)
    130  interrupted (Ctrl+C, SIGTERM)

## Testing

    sudo ./signals.sh

Runs four signal-handling scenarios (startup, polling, trace, SIGINT)
and verifies that no orphan processes or log files remain. Requires
root and `strace`. Expected output:

    PASS: SIGTERM during startup
    PASS: SIGTERM during polling
    PASS: SIGTERM during trace
    PASS: SIGINT during polling

    === 4/4 passed, 0 failed ===

## Limitations

- Loopback by default. `--iface any` or a specific interface works,
  but real interfaces have TX/RX duplicates that are only partly
  deduplicated (by `(src, dst, seq, len)`).
- TCP over IPv4 only.
- The client is hardcoded to a single `send()` after `sleep(1)`.
  Multiple messages are not supported.
- The server is a dumb echo that reads once and closes.
- Multiple concurrent connections on the same port are not separated.
- Parallel runs on different ports require `--no-pkill` (see Usage).
- Requires elevated privileges for the raw socket.

## Contributing

Issues and pull requests are welcome.

## License

MIT License – see [LICENSE](LICENSE) for details.
