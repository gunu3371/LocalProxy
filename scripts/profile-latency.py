#!/usr/bin/env python3
"""
LocalProxy 지연 프로파일러 (Mac CLI)

사용 예:
  python3 scripts/profile-latency.py 'http://192.168.1.105:8080/#token=...' --duration 20 --reset
  python3 scripts/profile-latency.py 'http://192.168.1.105:8080/#token=...' --duration 30 --target https://1.1.1.1/cdn-cgi/trace
"""

import argparse
import json
import math
import statistics
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def parse_debug_url(raw: str):
    parsed = urllib.parse.urlsplit(raw.strip())
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("유효한 디버그 URL이 아닙니다. 예: http://192.168.1.105:8080/#token=...")
    frag = urllib.parse.parse_qs(parsed.fragment)
    token = (frag.get("token") or [""])[0]
    if not token:
        raise ValueError("URL fragment(#token=...)에 접속 토큰이 없습니다.")
    base = f"{parsed.scheme}://{parsed.netloc}"
    return base, token


def api_call(base: str, token: str, path: str, method: str = "GET", timeout: float = 3.0):
    req = urllib.request.Request(
        base + path,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Cache-Control": "no-store"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def percentile(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(len(sorted_vals) * p) - 1))
    return sorted_vals[idx]


def fmt_ms(v):
    if v <= 0:
        return "-"
    if v < 1:
        return f"{v * 1000:.0f} us"
    return f"{v:.1f} ms" if v < 100 else f"{v:.0f} ms"


def probe_lan_wifi(base: str, token: str, duration: float, interval: float, stop_evt: threading.Event, out: dict):
    samples = []
    losses = 0
    spikes = []
    sent = 0
    end_at = time.monotonic() + duration
    while not stop_evt.is_set() and time.monotonic() < end_at:
        sent += 1
        t0 = time.perf_counter()
        try:
            api_call(base, token, "/api/ping", timeout=1.5)
            rtt = (time.perf_counter() - t0) * 1000.0
            samples.append(rtt)
            if rtt >= 100.0:
                ts = time.strftime("%H:%M:%S")
                spikes.append((ts, rtt))
                print(f"  [Wi-Fi 스파이크 {ts}] LAN HTTP RTT = {rtt:.1f} ms", flush=True)
        except Exception as exc:
            losses += 1
            ts = time.strftime("%H:%M:%S")
            spikes.append((ts, -1.0))
            print(f"  [Wi-Fi 타임아웃 {ts}] LAN /api/ping 실패: {exc}", flush=True)
        rem = interval - (time.perf_counter() - t0)
        if rem > 0:
            stop_evt.wait(rem)
    out["sent"] = sent
    out["losses"] = losses
    out["samples"] = samples
    out["spikes"] = spikes


def probe_external(target: str, duration: float, interval: float, stop_evt: threading.Event, out: dict):
    samples = []
    losses = 0
    sent = 0
    end_at = time.monotonic() + duration
    while not stop_evt.is_set() and time.monotonic() < end_at:
        sent += 1
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(target, headers={"Cache-Control": "no-store"})
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                resp.read(4096)
            rtt = (time.perf_counter() - t0) * 1000.0
            samples.append(rtt)
        except Exception as exc:
            losses += 1
            ts = time.strftime("%H:%M:%S")
            print(f"  [외부 요청 실패 {ts}] {target}: {exc}", flush=True)
        rem = interval - (time.perf_counter() - t0)
        if rem > 0:
            stop_evt.wait(rem)
    out["sent"] = sent
    out["losses"] = losses
    out["samples"] = samples


def print_probe_summary(title: str, res: dict):
    samples = sorted(res.get("samples", []))
    sent = res.get("sent", 0)
    losses = res.get("losses", 0)
    loss_pct = (losses / sent * 100.0) if sent else 0.0
    print(f"\n[{title}]")
    if not samples:
        print(f"  전송 {sent}회 / 손실 {losses}회 ({loss_pct:.1f}%) · 성공 샘플 없음")
        return
    avg = statistics.fmean(samples)
    print(
        f"  전송 {sent}회 · 손실 {losses}회 ({loss_pct:.1f}%) · "
        f"min {fmt_ms(samples[0])} · avg {fmt_ms(avg)} · "
        f"p50 {fmt_ms(percentile(samples, 0.50))} · "
        f"p95 {fmt_ms(percentile(samples, 0.95))} · "
        f"p99 {fmt_ms(percentile(samples, 0.99))} · "
        f"max {fmt_ms(samples[-1])}"
    )


def print_engine_profiler(prof: dict):
    print("\n[엔진 내부 프로파일러]")
    if not prof:
        print("  프로파일러 데이터가 없습니다. (엔진 재빌드 필요)")
        return
    q_cap = prof.get("tunQueueCapacity") or 1024
    print(
        f"  측정 시간: {prof.get('uptimeSeconds', 0)}s | "
        f"TUN 큐: {prof.get('tunQueueDepth', 0)}/{prof.get('tunQueueMax', 0)} (용량 {q_cap}) | "
        f"동시 Dial: {prof.get('activeDials', 0)}/{prof.get('activeDialsMax', 0)}"
    )
    for label, key in [("TCP Dial", "tcpDialOutcomes"), ("UDP Dial", "udpDialOutcomes")]:
        o = prof.get(key) or {}
        print(
            f"  {label}: 성공 {o.get('ok', 0)} · 타임아웃 {o.get('timeout', 0)} · "
            f"대기초과 {o.get('waitingTimeout', 0)} · 사설차단 {o.get('nonPublic', 0)} · 오류 {o.get('error', 0)}"
        )

    stages = prof.get("stages") or {}
    order = [
        ("tcp_dial", "TCP 외부 연결 (Dial)"),
        ("udp_dial", "UDP 외부 연결 (Dial)"),
        ("tcp_ttfb", "TCP 첫 응답 (TTFB)"),
        ("relay_upload_write", "업로드 쓰기 (출구)"),
        ("relay_download_write", "다운로드 쓰기 (Wi-Fi)"),
        ("wg_rx_gap", "WG 수신 간격 (스톨)"),
        ("tun_read_copy", "TUN 읽기 복사"),
        ("tun_write_inject", "TUN 쓰기 주입"),
    ]
    print(f"\n  {'구간':<24} {'횟수':>8} {'평균':>10} {'p50':>10} {'p95':>10} {'p99':>10} {'최대':>10}")
    print("  " + "-" * 86)
    for key, label in order:
        s = stages.get(key) or {}
        print(
            f"  {label:<24} {s.get('count', 0):>8} "
            f"{fmt_ms(s.get('avgMs', 0)):>10} {fmt_ms(s.get('p50Ms', 0)):>10} "
            f"{fmt_ms(s.get('p95Ms', 0)):>10} {fmt_ms(s.get('p99Ms', 0)):>10} {fmt_ms(s.get('maxMs', 0)):>10}"
        )

    events = prof.get("slowEvents") or []
    if events:
        print(f"\n[최근 느린 이벤트 / 스톨 ({len(events)}건, 최신순 최대 15건)]")
        for ev in events[:15]:
            print(
                f"  {ev.get('time', '')}  {ev.get('stage', ''):<20}  "
                f"{fmt_ms(ev.get('durationMs', 0)):>9}  {ev.get('target', '-'):<22}  {ev.get('detail', '')}"
            )


def main():
    parser = argparse.ArgumentParser(description="LocalProxy Wi-Fi/엔진 구간별 지연 프로파일러")
    parser.add_argument("url", help="앱의 웹 진단 접속 링크 (예: http://192.168.1.105:8080/#token=...)")
    parser.add_argument("--duration", type=float, default=15.0, help="측정 시간(초), 기본 15")
    parser.add_argument("--interval", type=float, default=0.2, help="LAN Wi-Fi 프로브 간격(초), 기본 0.2")
    parser.add_argument("--target", default="", help="선택: 터널 경유 외부 URL (예: https://1.1.1.1/cdn-cgi/trace)")
    parser.add_argument("--reset", action="store_true", help="측정 시작 전 엔진 프로파일러 초기화")
    args = parser.parse_args()

    try:
        base, token = parse_debug_url(args.url)
    except ValueError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        sys.exit(2)

    if args.reset:
        api_call(base, token, "/api/profiler/reset", method="POST")
        print("엔진 프로파일러를 초기화했습니다.", flush=True)

    print(f"{args.duration:.0f}초 동안 측정을 시작합니다 ({base})...", flush=True)
    stop_evt = threading.Event()
    lan_res = {}
    ext_res = {}
    threads = [
        threading.Thread(
            target=probe_lan_wifi,
            args=(base, token, args.duration, args.interval, stop_evt, lan_res),
            daemon=True,
        )
    ]
    if args.target:
        threads.append(
            threading.Thread(
                target=probe_external,
                args=(args.target, args.duration, max(1.0, args.interval * 5), stop_evt, ext_res),
                daemon=True,
            )
        )
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        stop_evt.set()
        for t in threads:
            t.join(timeout=2.0)

    print_probe_summary("Mac ↔ iPhone 로컬 Wi-Fi RTT (/api/ping)", lan_res)
    if args.target:
        print_probe_summary(f"터널 경유 외부 요청 ({args.target})", ext_res)
    try:
        status = api_call(base, token, "/api/status", timeout=5.0)
        print_engine_profiler(status.get("profiler"))
    except Exception as exc:
        print(f"\n엔진 상태 조회 실패: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
