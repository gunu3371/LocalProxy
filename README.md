# LocalProxy

같은 공유기 Wi-Fi(또는 개인용 핫스팟·USB 테더링)에서 WireGuard 트래픽을 받아, 모든 외부 TCP·UDP·ICMP 연결을 **iPhone 셀룰러 전용**으로 중계하는 iOS 사용자 공간 WireGuard 서버입니다.

SwiftUI 앱, 위젯(Live Activity), 실험용 Network Extension, Go 네트워크 엔진(`wireguard-go` + `gVisor` netstack)으로 구성되어 있습니다. 무음 오디오 트릭은 사용하지 않으며, 실기기 검증 기준과 로드맵은 [ROADMAP.md](ROADMAP.md)를 참고하세요.

---

## 주요 특징

- **셀룰러 전용 출구 & IPv6/NAT64 자동 대응**: 활성 셀룰러 인터페이스(`pdp_ip*`)에 직접 바인딩한 네이티브 BSD 소켓과 RFC 7050 NAT64 접두사 탐색(`64:ff9b::/96` 폴백)으로 IPv6 전용 셀룰러 회선에서도 IPv4/IPv6 TCP·UDP·ICMP를 중계합니다.
- **고속·저지연 패킷 파이프라인**: `BatchSize = 64` 배치 TUN/UDP I/O, **동적 DRR 공정 큐**(흐름당 64~768 동적 상한 + MTU 연동 동적 quantum), **RFC 8289 CoDel + ECN CE 마킹**으로 고속 다운로드와 낮은 큐 체류를 동시에 유지합니다.
- **Full-Cone NAT(EIM/EIF) UDP 중계**: 피어·출발지 포트당 비연결형 UDP 소켓을 유지해 STUN·WebRTC·Tailscale 등 P2P 홀 펀칭을 지원합니다.
- **무중단 WireGuard DNS 전달**: DoH / DoT / 평문 DNS를 서버 재시작 없이 전환하며, DoH 공인 IP 캐시·H2 유휴 재시도·500ms 헤징·RFC 8767 serve-stale을 지원합니다.
- **웹 진단 & 성능 프로파일러**: LAN 전용 웹 대시보드에서 60초 슬라이딩 창 기반 자동 병목 진단, 구간별 지연 히스토그램, 배치/드롭/ECN 통계, Go `pprof`, Wi-Fi RTT·셀룰러 프로브를 제공합니다.
- **iOS 통합**: 최대 253개 WireGuard 클라이언트 관리·QR/설정 내보내기, 기기별 트래픽 히스토리, Live Activity(잠금 화면·Dynamic Island), 단축어(App Intents)를 지원합니다.

---

## 빌드 및 설치

Apple Silicon Mac, Xcode, Python 3이 필요합니다. (시뮬레이터·실기기 모두 `arm64`만 지원합니다.)

```sh
scripts/bootstrap.sh
open LocalProxy.xcodeproj
```

- `scripts/bootstrap.sh`는 프로젝트 내부 `.tools/`에만 Go 1.27.3 툴체인을 설치하고 XCFramework를 빌드합니다. 시스템 `xcode-select` 설정은 변경하지 않습니다.
- Go 엔진(`engine/`)을 수정한 뒤에는 `scripts/build-engine.sh`로 `LocalProxyEngine.xcframework`를 다시 빌드합니다.

### 실기기 서명 설정 (`Config/Local.xcconfig`)

`Config/Local.xcconfig`는 `.gitignore`에 포함되어 있습니다. 아래 형식으로 생성해 Xcode 자동 서명을 연결하세요.

```xcconfig
DEVELOPMENT_TEAM = YOUR_TEAM_ID
LP_BUNDLE_ID = com.yourname.LocalProxy
```

- 기기에서 **개발자 모드**와 Mac 신뢰를 허용해야 합니다.
- Network Extension 타깃까지 포함해 빌드하려면 Packet Tunnel capability를 지원하는 프로비저닝 프로파일이 필요합니다.

### 무료 개발자 팀용 Direct 빌드 (Network Extension 제외)

유료 Apple Developer 계정이 없다면 Network Extension을 제외한 프로젝트를 생성해 Personal Team으로 바로 서명·설치할 수 있습니다.

```sh
python3 scripts/generate-project.py --direct
open LocalProxyDirect.xcodeproj
```

사용자 공간 WireGuard 서버, 화면 유지·위치 모드, Live Activity, 웹 진단은 모두 동일하게 동작하며 VPN 확장 선택지만 숨겨집니다.

### SideStore / AltStore IPA 및 시뮬레이터

- **IPA 패키징**: `scripts/package-ipa.sh`로 임시 서명된 `dist/LocalProxy.ipa`(및 SHA-256)를 생성할 수 있습니다. SideStore/AltStore에서 Apple ID로 재서명해 사용하며, Network Extension entitlement 지원 여부는 사이드로딩 도구·계정 정책에 따릅니다.
- **시뮬레이터 실행**: `scripts/run-simulator.sh SIMULATOR_UDID`로 시뮬레이터 전용 저장소와 디버그 웹서버를 자동 시작할 수 있습니다(자동 테스트 기본 포트 UDP 51821). 셀룰러 전용 출구 동작은 실기기 iPhone에서 확인해야 합니다.

---

## 빠른 시작

1. iPhone을 공유기 Wi-Fi(또는 개인용 핫스팟·USB 테더링)에 연결하고 셀룰러 데이터를 켭니다.
2. 앱의 **서버** 탭에서 먼저 `화면 유지 · 기준 테스트` 모드로 서버를 시작합니다(실행 중 자동 잠금 방지).
3. **WireGuard** 탭에서 클라이언트를 추가하고 `.conf` 파일 내보내기 또는 QR 코드 스캔으로 Mac/공유기/다른 기기에 등록합니다.
   - 기본 포트: `UDP 51820` (서버 중지 상태에서 변경 가능)
   - 기본 클라이언트 DNS: `1.0.0.1, 2606:4700:4700::1111` (터널 설정에서 변경 가능)
   - 기본 MTU: `1280` (`1280` / `1380` / `1420` 선택 가능, 서버 중지 후 변경)
4. 연결 후 **WireGuard** 탭에서 핸드셰이크·실시간 속도·활성 연결을 확인합니다.

> **참고**: WireGuard UDP에는 USB 테더링의 IP 연결이나 LAN Wi-Fi처럼 실제 UDP 포트가 도달 가능한 경로가 필요합니다(TCP 포워딩으로 대체 불가).

---

## 아키텍처 및 네트워크 동작

### 셀룰러 전용 출구 & NAT64

- `nw_path_monitor(cellular)`로 활성 셀룰러 인터페이스를 추적하며, 셀룰러를 사용할 수 없으면 외부 연결이 실패합니다.
- **IP 리터럴 목적지(TCP·UDP)**: 활성 셀룰러 인터페이스에 `IP_BOUND_IF` / `IPV6_BOUND_IF`로 직접 바인딩한 네이티브 BSD 소켓으로 연결합니다.
- **IPv6 전용 셀룰러(`v4=0, v6=1`)**: RFC 7050(`ipv4only.arpa`)으로 통신사 NAT64 접두사를 자동 탐색·캐시하고(실패 시 `64:ff9b::/96`), IPv4 리터럴을 RFC 6052 IPv6 주소로 합성해 연결합니다.
- **도메인 목적지·폴백**: `Network.framework`(`nw_connection_t`, `TCP_NODELAY`·파이프라이닝 I/O)를 사용합니다.
- **보안 필터**: 사설·루프백·브로드캐스트·멀티캐스트·터널 내부 IP 리터럴은 즉시 `ENETUNREACH`로 거절합니다.
- **ICMP / ICMPv6 중계**: 비특권 ICMP 소켓을 셀룰러 인터페이스에 고정해 IPv4 `ping`과 네이티브 IPv6 `ping6`을 중계합니다(IPv6 전용 셀룰러에서는 IPv4 Echo를 NAT64 ICMPv6 Echo로 변환). 합계 최대 128세션·30초 유휴 만료이며, traceroute·ICMP 오류 중계·IP 단편 재조립은 지원하지 않습니다.

### WireGuard 게이트웨이·동적 DRR·CoDel/ECN

- **게이트웨이 TCP**: CUBIC 혼잡 제어, SACK, 수신 버퍼 자동 조정, 재전송 대기 상한 30초, keepalive(60초 무응답 후 30초×4회), `TIME_WAIT` 1초를 적용합니다. 셀룰러 BSD TCP 소켓은 `SO_RCVBUF = 64 KiB`, TCP 포워더는 512슬롯 중 외부 연결 시도에 384슬롯을 배정해 DNS·새 SYN용 128슬롯을 보존합니다.
- **동적 DRR + CoDel/ECN (`engine/fairqueue.go`)**:
  - 전체 1,024패킷 큐를 5-튜플 흐름별 큐로 분리하고, 신규/소량 흐름(`newFlows`)에 우선권을 부여합니다.
  - **동적 흐름 한도**: 여유 큐 용량의 3/4을 활성 흐름 수로 나눠 `64 ~ 768`패킷 범위에서 실시간 조절합니다. 단일 고속 다운로드 시 버스트를 흡수하고, 다중 흐름 경합 시 자동으로 한도를 조입니다.
  - **동적 Quantum**: 터널 MTU를 기준으로 활성 흐름 수에 따라 `4×MTU`(1흐름) → `2×MTU`(2흐름) → `1×MTU`(3흐름 이상)로 조절합니다(`newFlows` 초기 예산은 `1×MTU` 고정).
  - **RFC 8289 CoDel + ECN CE 마킹**: 흐름별 및 우회 큐에 `target = 5 ms` / `interval = 100 ms` CoDel을 적용하며, ECN 지원(ECT(0)/ECT(1)) IPv4/IPv6 패킷은 드롭 대신 CE 비트를 마킹합니다(IPv4 RFC 1624 증분 체크섬 갱신).
  - 라우터처럼 자체 SQM/CAKE를 운영하는 피어는 WireGuard 클라이언트 상세에서 **QoS·큐 분배 끄기 (라우터용)**(`BypassQoS`)를 선택할 수 있습니다.
- **배치 처리 & Wi-Fi 저지연 소켓**:
  - TUN 읽기(`gateway.go`)와 iOS/macOS WireGuard UDP 송수신(`wg_bind_apple.go`)은 최대 **64패킷 배치(`BatchSize = 64`)**로 처리하며, 중간 `ToView` 복사 없이 0-alloc 핫패스로 동작합니다.
  - WireGuard UDP 소켓은 저지연 Wi-Fi QoS(`SO_NET_SERVICE_TYPE = NET_SERVICE_TYPE_VI`)와 단계적 버퍼 크기(`4 MB → 512 KB`)를 적용합니다.
- **Full-Cone NAT UDP 중계**: `(피어 IP, 출발지 포트, IPv4/IPv6)`당 하나의 `PacketConn`을 유지하며 동시 최대 1,024세션(일반 60초, 포트 53 전용 5초 유휴 만료)으로 제한합니다.

### WireGuard DNS 전달

**DNS** 탭에서 전달 방식을 변경하면 WireGuard를 중지하지 않고 즉시 적용됩니다. 터널로 유입되는 IPv4/IPv6 포트 53(UDP/TCP)에만 적용되며, iPhone 자체 DNS에는 영향을 주지 않습니다.

| 방식 | 서버 주소 예시 |
| --- | --- |
| 클라이언트 DNS 사용 (기본) | 클라이언트가 지정한 서버로 직접 전달 |
| DoH (HTTPS) | `https://cloudflare-dns.com/dns-query` |
| DoT (TLS) | `one.one.one.one` (기본 포트 853) |
| 지정 DNS (평문) | `1.0.0.1` 또는 `192.168.1.53:5353` (기본 포트 53) |

- **DoH 지연·복원력 최적화**: 최초 해석된 공인 IP를 5분간 캐시해 재연결 시 빠른 BSD 셀룰러 소켓으로 연결(실패 시 호스트명 조회로 자동 폴백), HTTP/2 유휴 끊김 시 새 연결로 1회 자동 재시도, 500ms 초과 시 보조 연결로 헤징합니다.
- **캐시 & 편의 기능**: TLS 인증서 검증(실패 시 평문 전환 금지), 동일 인플라이트 질의 병합, RFC 8767 serve-stale(만료 정상 응답 최대 10분간 TTL 30초 반환 후 백그라운드 갱신), Cloudflare·Google·Quad9·AdGuard 프리셋, 수동 캐시 비우기, 최근 100건 검색·오류 필터, `HTTPS`/`SVCB` 힌트의 트래픽 히스토리 도메인 매핑을 제공합니다.

---

## 앱 기능 및 백그라운드 실행

하단 탭은 **서버 · WireGuard · DNS** 3개로 구성됩니다.

- **WireGuard 클라이언트 관리**: 최대 253개 피어(`10.77.0.2~254`, `fd77::2~254`), 실행 중 추가·편집·활성/비활성·삭제·PSK 변경, LAN 우회(`AllowedIPs`에서 사설 대역 제외), Keepalive(25초/끄기), 접속 인터페이스 자동(`bridge*` 우선)/수동 선택, `.conf` 공유 및 로컬 QR 생성.
- **실시간 통계 & 트래픽 히스토리**: 피어별 송수신 속도·누적량·최신 200개 활성 연결, 기기 공개키 기준 트래픽 히스토리(최대 4,096행, 5초 주기 원자적 저장, CSV/JSON 내보내기, 기기별/전체/삭제 피어 정리), 앱/확장 프로세스 CPU·RSS 모니터링.
- **자동 중지 및 알림**: 저배터리 자동 중지(20%/15%/10%) 및 상태 로컬 알림(`UNUserNotificationCenter`).
- **Live Activity & 단축어**: 잠금 화면·Dynamic Island에 연결 수·속도·누적량·셀룰러 상태·실행 시간 표시(`LocalProxyWidget`, iOS 16.2+, 최대 8시간), `localproxy://stop` 중지 링크, App Intents 단축어(시작·중지·상태 조회).
- **백그라운드 실행 방식** (서버 중지 후 전환):
  - **화면 유지 · 기준 테스트**: `isIdleTimerDisabled`로 화면을 켜 둔 채 실행.
  - **위치 기반 · 실험**: ‘항상’ 위치 권한 + `kCLLocationAccuracyThreeKilometers`(좌표 미저장/미전송). 잠금·정지 시 OS 정책상 지속 실행은 보장되지 않습니다.
  - **Network Extension · 실험**: Packet Tunnel 프로세스 내부에서 Go 소프트 메모리 한도 32 MiB로 실행(iPhone 전체 트래픽을 가로채지 않는 최소 터널 설정). 강제 종료·재부팅·메모리 압박 후 자동 복구는 제공하지 않습니다.

---

## 웹 진단 & 성능 프로파일러

서버 탭의 **웹 진단 → 디버그 모드**를 켜면 실행 중 TCP 8080에서 LAN·루프백 전용 진단 웹서버가 열립니다(WireGuard 연결 유지 상태로 토글 가능).

- **자동 병목 진단 (Profiler v2)**: 60초 슬라이딩 창으로 `[현재 진행]`과 `[과거 누적]` 문제를 구분하고, Go 힙/고루틴/GC 일시정지, TUN 처리량·실시간 60샘플 추이 그래프, 세분화된 구간별 히스토그램(`TCP/UDP Dial`, `TTFB`, `DNS 업스트림/캐시`, `TCP/UDP NAT 쓰기`, `TUN 큐 체류`, `WG UDP 송신`, `WG 수신 간격`), TUN 큐 깊이·흐름/용량/CoDel 드롭·ECN 마킹, 배치 평균/최대 크기, UDP NAT 세션, DoH 헤징/재시도/IP 캐시, TCP/DNS 실패 사유 Top 5, 클라이언트 백프레셔, 최근 슬로우 이벤트 50건을 표시합니다.
- **원격 프로브 & 프로파일링 API**:
  - Go `pprof`: `/api/pprof/cpu`, `/api/pprof/heap`, `/api/pprof/allocs`, `/api/pprof/goroutine`
  - Wi-Fi RTT 프로브: `/api/ping`
  - 셀룰러 경로·NAT64 프로브: `/api/cellular-probe` (동시 1건 제한, 중복 요청 HTTP 429)
  - 프로파일러 초기화: `/api/profiler/reset`
- **CLI 진단 스크립트**:

```sh
python3 scripts/profile-latency.py 'http://<IPHONE_IP>:8080/#token=...' \
  --duration 20 --reset --pprof-cpu cpu.pb.gz --pprof-heap heap.pb.gz --json report.json
```

---

## 테스트 및 벤치마크

### 단위·통합·경쟁 상태 테스트

```sh
cd engine
env GOPATH="$PWD/../.tools/gopath" GOMODCACHE="$PWD/../.tools/mod" GOCACHE="$PWD/../.tools/cache" \
  ../.tools/go/bin/go test -race -count=1 ./...
```

### 동적 DRR & 게이트웨이 핫패스 벤치마크

```sh
cd engine
env GOPATH="$PWD/../.tools/gopath" GOMODCACHE="$PWD/../.tools/mod" GOCACHE="$PWD/../.tools/cache" \
  ../.tools/go/bin/go test -run='^$' -bench='^Benchmark(FairEndpoint|GatewayRead)' -benchmem ./...
```

### 셀룰러 에뮬레이션 부하 테스트

```sh
scripts/traffic-test.sh             # LTE 20/5 Mbps, RTT 40 ms, 버퍼 500 ms
scripts/traffic-test.sh --matrix    # good-5g / lte / congested-lte
LP_DOWN_MBPS=10 LP_BUFFER_MS=1000 LP_BULK=8 LP_DNS=plain scripts/traffic-test.sh
```

상세 설정과 결과는 [docs/traffic-test.md](docs/traffic-test.md) 및 [docs/wireguard-optimization.md](docs/wireguard-optimization.md)를 참고하세요.

---

## 보안·키 관리 및 리소스 회수

- **키 저장**: 개인키는 각 프로세스 Keychain에 `AfterFirstUnlockThisDeviceOnly`로 저장합니다(시뮬레이터는 Application Support 사용). 내보낸 `.conf`와 QR에는 클라이언트 개인키가 포함되므로 기기마다 별도 클라이언트를 생성하고 공개하지 마세요.
- **웹 진단 접근 제어**: LAN·루프백 IP만 허용하며 공인 IP 요청은 HTTP 403을 반환합니다. 접속 링크의 임시 토큰은 URL fragment로 전달해 API Bearer 헤더로 검증하며, 진단 JSON·IPC 출력에서 서버 개인키·PSK·접속 토큰은 제거됩니다.
- **메모리·리소스 회수**: TCP/UDP 중계 버퍼 풀링, 연결별 원자 카운터 집계(종료 시 제거), 서버 중지 시 gVisor/네트워크 인터페이스 정리 및 Go 미사용 힙 메모리 OS 반환 요청을 수행합니다.

---

## 의존성 및 참고

- [SocksBypassHEV](https://github.com/gru2007/SocksBypassHEV) (MIT, 앱 내부 서버 구조 참고 — 바이너리/코드 미복사)
- [wireguard-go](https://git.zx2c4.com/wireguard-go/) (MIT)
- [gVisor](https://gvisor.dev/) (Apache-2.0)
- Go 모듈 버전은 `engine/go.mod`, `engine/go.sum`에 고정되어 있으며, 배포 시 각 의존성의 LICENSE/NOTICE를 포함해야 합니다.
