# LocalProxy

같은 공유기 Wi-Fi(또는 핫스팟·USB 테더링)에서 WireGuard 요청을 받고, 모든 외부 TCP·UDP·ICMP 연결은 **iPhone 셀룰러 전용**으로 엽니다. 실기기 검증 기준은 [ROADMAP.md](ROADMAP.md)를 참고하세요.

일반 iPhone에서 실행하는 WireGuard 서버입니다. SwiftUI 앱과 실험용 Network Extension, Go 네트워크 엔진으로 구성합니다. SocksBypassHEV의 앱 내부 서버 구조를 참고했으며 해당 바이너리/코드를 복사하지 않았습니다. 무음 오디오는 사용하지 않습니다.

## 빌드

Apple Silicon Mac + Xcode, Python 3이 필요합니다.

```sh
scripts/bootstrap.sh
open LocalProxy.xcodeproj
```

이미 Go 엔진을 빌드했다면 Xcode에서 바로 빌드할 수 있습니다. 엔진 수정 후에는 `scripts/build-engine.sh`를 실행합니다. Go 1.27.3 배포본은 프로젝트 내부 `.tools`에만 설치합니다. 시스템 xcode-select 설정은 변경하지 않습니다. 시뮬레이터/실기기 모두 arm64만 제공합니다.

실기기 서명용 `Config/Local.xcconfig` 예시:

```xcconfig
DEVELOPMENT_TEAM = YOUR_TEAM_ID
LP_BUNDLE_ID = com.yourname.LocalProxy
```

두 타깃에 자동 서명을 설정하고 Network Extensions의 Packet Tunnel capability를 지원하는 프로비저닝 프로파일을 사용하세요. 기기에서 개발자 모드와 Mac 신뢰를 허용해야 합니다. VPN 권한은 Network Extension 모드 최초 시작 시 요청합니다.

## 사용

1. iPhone의 셀룰러 데이터와 개인용 핫스팟을 켭니다.
2. Mac을 Wi-Fi 핫스팟 또는 USB 테더링에 연결합니다.
3. 먼저 ‘화면 유지’ 모드로 서버를 시작합니다. 서버 실행 중에는 자동 잠금을 방지(`isIdleTimerDisabled`)하며, 중지하면 해제합니다.
4. 앱의 주소를 확인하고 WireGuard 설정을 `.conf` 파일로 내보내 Mac WireGuard에 가져옵니다. 클라이언트마다 별도 설정을 생성하며 최대 253개를 등록할 수 있습니다. 기본 내보내기 설정에는 IPv4·IPv6 DNS(`1.0.0.1, 2606:4700:4700::1111`)가 함께 포함됩니다.
5. WireGuard 기본 포트는 UDP 51820이며 서버를 중지한 상태에서 변경할 수 있습니다. Wi-Fi와 USB 각각 iPhone의 접근 가능한 주소를 설정합니다. 주소는 고정값으로 가정하지 않습니다.

WireGuard 게이트웨이 안쪽의 TCP는 CUBIC 혼잡 제어와 1024패킷 DRR 공정 큐(RFC 8289 CoDel·ECN CE 마킹 포함), 재전송 대기 상한 30초를 사용합니다. TUN 읽기와 iOS/macOS WireGuard UDP 송수신은 최대 64패킷 배치(`BatchSize = 64`)로 처리해 락·고루틴 깨우기·소켓 오버헤드를 줄입니다. iOS/macOS의 WireGuard UDP 소켓은 저지연 Wi-Fi QoS(`SO_NET_SERVICE_TYPE = NET_SERVICE_TYPE_VI`)와 단계적 버퍼 크기(`4 MB → 512 KB`)를 적용합니다. TCP 연결 종료 시간과 UDP 읽기 제한은 각각 별도로 적용됩니다. 게이트웨이 TCP는 SACK·수신 버퍼 자동 조정을 명시적으로 켜고, 60초 무응답 후 30초 간격 4회 keepalive로 사라진 클라이언트의 중계를 회수하며, TIME_WAIT는 1초입니다. 터널 UDP는 `(피어 IP, 출발지 포트, IPv4/IPv6)`당 하나의 비연결형 소켓(`PacketConn`)을 유지하는 Full-Cone NAT(EIM/EIF)로 중계해 STUN·Tailscale 등의 직접 홀 펀칭이 동일 외부 포트를 사용하도록 하며(DNS 전달이 가로채는 포트 53은 제외), 동시 1024개로 제한하고 포트 53 전용 세션은 60초 대신 5초 유휴 후 닫습니다. 내보내는 설정의 PersistentKeepalive는 WireGuard 탭 ‘터널 설정’에서 25초(기본값) 또는 끄기를 선택할 수 있습니다.

모든 외부 연결은 셀룰러 전용으로 동작합니다. `nw_path_monitor(cellular)`로 활성 셀룰러 인터페이스를 추적하며, 셀룰러를 사용할 수 없으면 연결이 실패합니다. IP 리터럴 목적지(WireGuard TCP·UDP)는 활성 셀룰러 인터페이스에 `IPV6_BOUND_IF`/`IP_BOUND_IF`로 직접 바인딩한 네이티브 BSD 소켓으로 연결하며, IPv6 전용 셀룰러(`v4=0, v6=1`)에서는 RFC 7050(`ipv4only.arpa`)으로 통신사 NAT64 접두사를 찾아 캐시하고, 탐색 실패 시 `64:ff9b::/96`을 사용합니다. 이 접두사로 IPv4 리터럴을 RFC 6052 IPv6 목적지로 합성합니다. 도메인 목적지와 폴백 연결은 `Network.framework`(`nw_connection_t`, `TCP_NODELAY`·파이프라이닝 I/O)를 사용합니다. 사설·루프백·브로드캐스트·멀티캐스트·터널 내부 IP 리터럴은 즉시 `ENETUNREACH`로 거절합니다. WireGuard는 IPv4/IPv6 TCP·UDP를 사용자 공간에서 중계합니다. WireGuard는 IPv4 ICMP Echo(ping)와 네이티브 IPv6 ICMPv6 Echo(ping6)를 모두 비특권 ICMP 소켓으로 중계하며, 소켓을 활성 셀룰러 인터페이스에 고정합니다. IPv6 전용 셀룰러에서는 IPv4 Echo를 NAT64 목적지의 ICMPv6 Echo로 변환하고 응답을 IPv4 Echo Reply로 돌려줍니다. 셀룰러 경로를 사용할 수 없거나 소켓을 고정할 수 없으면 해당 ping은 실패합니다. traceroute, ICMP 오류 중계, IP 단편 재조립, IP 포워딩은 지원하지 않습니다. IPv4·IPv6 ICMP 세션은 합계 최대 128개이며 30초 유휴 시 종료됩니다.

WireGuard UDP에는 USB 테더링의 IP 연결을 사용해야 합니다. UDP 포트가 실기기에서 도달 가능해야 하며 TCP 포워딩으로 대체할 수 없습니다.

셀룰러 버퍼블로트를 줄이기 위해 128 KiB를 초과한 대용량 TCP 다운로드는 RTT에 따라 수신 속도를 조절합니다. 셀룰러 BSD TCP 소켓은 `SO_RCVBUF`를 64 KiB로 설정합니다. TCP 포워더는 전체 512슬롯 중 외부 연결 시도에 최대 384슬롯을 사용해 DNS와 새 SYN 처리를 위한 여유 128슬롯을 둡니다.

### WireGuard DNS 전달

**DNS** 탭에서 전달 방식을 선택하면 WireGuard를 중지하지 않고 적용합니다. 기존 클라이언트 설정을 다시 내보낼 필요는 없습니다. 기본값인 **클라이언트 DNS 사용**은 클라이언트가 지정한 서버로 그대로 연결합니다.

| 방식 | 서버 주소 예시 |
| --- | --- |
| DoH | `https://cloudflare-dns.com/dns-query` |
| DoT | `one.one.one.one` (기본 포트 853) |
| 지정 DNS (평문) | `1.0.0.1` 또는 `192.168.1.53:5353` (기본 포트 53) |

이 기능은 WireGuard 터널로 들어오는 IPv4·IPv6 UDP/TCP 목적지 포트 53에 적용됩니다. iPhone 자체의 DNS와 앱이 직접 보내는 DoH·DoT는 기존 경로를 사용합니다. 업스트림 연결도 셀룰러 전용 경로로 나가며, DoH 호스트명은 최초 해석된 공인 IP를 5분간 캐시해 재연결 시 BSD 셀룰러 소켓으로 빠르게 연결하고 실패 시 호스트명 조회로 폴백합니다. 유휴 HTTP/2 스트림 끊김 시 새 연결로 1회 자동 재시도하고 500 ms 초과 시 보조 연결로 헤징합니다. DoH·DoT는 TLS 인증서를 검증하며 실패 시 평문 DNS로 전환하지 않습니다. 동시에 들어온 같은 질의(이름·타입·클래스·CD 비트·전송 방식)는 업스트림 요청 1회로 합칩니다. 만료된 정상 응답은 최대 10분간 TTL 30초로 즉시 응답하고 백그라운드에서 갱신합니다(RFC 8767 serve-stale). NXDOMAIN 등 부정 응답은 만료 후 재사용하지 않습니다.

DNS 탭에서 Cloudflare·Google·Quad9·AdGuard 프리셋을 한 번에 적용하고 DNS 캐시를 수동으로 비울 수 있습니다. 최근 질의는 최대 100건을 표시하며 검색과 오류 필터를 제공합니다. `HTTPS`/`SVCB` 응답의 `ipv4hint`·`ipv6hint`도 트래픽 히스토리에 도메인을 연결하는 데 사용합니다.

### Live Activity (잠금 화면·Dynamic Island)

서버 탭의 ‘잠금 화면 Live Activity’(기본 켜짐)를 켜면 서버 실행 중 잠금 화면과 Dynamic Island에 WireGuard 연결 수(최근 3분 핸드셰이크 기준), 업로드·다운로드 속도와 누적량, 활성 연결 수, 셀룰러 사용 가능 여부, 실행 시간을 표시합니다. 위젯 확장(`LocalProxyWidget`, iOS 16.2 이상)이 화면을 그리고 앱이 상태를 갱신합니다. 속도만 바뀔 때는 5초 이상 간격으로, 서버·피어·셀룰러 상태가 바뀌면 즉시 갱신합니다. 앱이 정지되거나 Network Extension 모드에서 앱이 닫혀 1분 넘게 갱신되지 않으면 iOS가 오래된 정보로 표시합니다. iOS 정책상 최대 8시간 후 종료되며, 서버를 중지하면 바로 사라집니다. 처음 표시될 때 iOS가 실시간 현황 허용 여부를 묻습니다.

Live Activity의 중지 링크(`localproxy://stop`)에서 서버를 중지할 수 있습니다. iOS 단축어에는 App Intents로 서버 시작·중지·상태 조회를 제공합니다.

## 백그라운드 검증

- 위치 모드: ‘항상’ 권한, background location, 일시정지 비활성화, `kCLLocationAccuracyThreeKilometers`(Wi-Fi 채널 스캔 최소화). 좌표는 저장/전송하지 않습니다. 정지 상태와 잠금 중 지속 실행은 보장하지 않습니다. 위치 권한 거부 시 설정에서 변경한 뒤 다시 시작하세요.
- Network Extension 모드: Packet Tunnel 프로세스 안에서 동일한 서버를 실행하고 Go 런타임의 소프트 메모리 한도를 32 MiB로 설정합니다. 기본 경로를 가로채지 않는 최소 네트워크 설정을 사용하며, iPhone 트래픽을 외부 VPN으로 보내는 기능이 아닙니다. OS가 이 구성과 인바운드 서버 소켓을 허용하는지 실기기 확인이 필요합니다. VPN 상태가 연결 중/해제 중이면 버튼이 비활성화됩니다.
- 두 방식은 동시에 실행하지 않습니다. 서버를 중지한 후 실행 방식을 바꾸세요.
- 앱/확장 강제 종료, 재부팅, 메모리 압박 이후의 자동 복구는 제공하지 않습니다. 위치 모드의 앱 종료 시 새로 시작해야 합니다.

위치 기능이나 Network Extension 자체가 무제한 실행 권한은 아닙니다. 통신사의 테더링 분류·제한 우회 여부도 별도의 실제 회선 시험 대상입니다.

## 검증

```sh
cd engine
env GOPATH="$PWD/../.tools/gopath" GOMODCACHE="$PWD/../.tools/mod" GOCACHE="$PWD/../.tools/cache" ../.tools/go/bin/go test -race -v ./...
```

테스트는 실제 wireguard-go 클라이언트와 서버를 루프백 UDP로 연결하고, 호스트의 네트워크 주소에 있는 HTTP/UDP echo 서버로 TCP·UDP를 전달합니다. 키 검증, 개인키 로그 제거도 검사합니다. 이는 iPhone 셀룰러/잠금/테더링 검증을 대체하지 않습니다.

실기기 승인 기준: 각 모드 × Wi-Fi/USB에서 (1) 기본 HTTP/HTTPS·DNS·UDP, (2) 잠금 후 1/5/15/30분에 기존 연결과 새 연결, (3) 정지 상태, 저전력 모드, 통화 전후, (4) 셀룰러 끊김/복구, (5) 서버 중지 후 포트 종료를 확인합니다. 모드별 결과와 OS/기종/서명 조건을 기록하세요. 셀룰러·잠금 유지와 다중 클라이언트의 실기기 동시 접속은 별도 검증 대상입니다.

### 트래픽 부하 테스트 (셀룰러 에뮬레이션)

```sh
scripts/traffic-test.sh             # LTE 20/5 Mbps, RTT 40 ms, 통신사 버퍼 500 ms
scripts/traffic-test.sh --matrix    # good-5g / lte / congested-lte 세 가지
LP_DOWN_MBPS=10 LP_BUFFER_MS=1000 LP_BULK=8 LP_DNS=plain scripts/traffic-test.sh
```

실제 엔진(WireGuard 서버·게이트웨이·DNS 전달)을 띄우고, 출구 연결을 gVisor 스택 두 개 사이의 에뮬레이션 셀룰러 링크(속도 제한, 지연, 모든 흐름이 공유하는 tail-drop 통신사 큐)로 보냅니다. WireGuard 클라이언트가 대용량 다운로드 `LP_BULK`개로 하향 링크를 채우는 동안 DNS(250 ms마다, 고유 이름), 새 TCP 연결·첫 바이트·4 KB 요청(500 ms마다)을 측정해 idle/load 구간별 p50/p95/p99/최대와 실패 수를 출력합니다. 결과 JSON은 `.build/traffic/`에 저장됩니다. 설정 항목은 `engine/loadtest_test.go` 상단에 있습니다. 일반 `go test`에서는 건너뜁니다. 설정 항목, 출력 읽는 법, 끊김(`LP_OUTAGE_S`)·연결 폭주(`LP_CHURN`) 시나리오, 지금까지 결과는 [docs/traffic-test.md](docs/traffic-test.md)에 정리했습니다.

## 키와 로그

개인키는 각 프로세스의 Keychain에 AfterFirstUnlockThisDeviceOnly로 저장합니다. 확장 최초 시작 시 설정을 시작 옵션으로 전달합니다. 내보낸 WireGuard `.conf`에는 클라이언트 개인키가 포함됩니다. 진단 IPC에서는 서버 개인키와 preshared key를 제거하지만 피어 공개키, endpoint와 바이트 수는 포함할 수 있습니다. 클라이언트 설정·서버 키는 실행마다 재생성하지 않습니다.

### 웹 디버그 모드

서버 탭의 ‘웹 진단 → 디버그 모드’를 켜고 서버를 실행하면 TCP 8080에서 진단 웹서버가 열립니다. 실행 중에도 WireGuard 연결을 유지한 채 켜고 끌 수 있습니다. 표시된 인터페이스별 ‘접속 링크 공유’로 같은 Wi-Fi/USB 테더링 네트워크의 Mac에 링크를 전달해 브라우저에서 여세요. 앱 내부 실행과 Network Extension 모두 같은 기능을 제공합니다. 포트를 사용 중이면 오류를 표시하며, 디버그 모드를 끄거나 서버를 중지하면 웹서버와 상세 WireGuard 로그를 종료합니다.

웹 화면에서 서버 포트·MTU, **성능·지연 프로파일러**(자동 병목 진단, Go 힙 메모리·한도 사용률·고루틴·GC 일시정지, TUN 평균 처리량/패킷율, 최근 60샘플 실시간 추이 그래프, 구간별 최소·평균·p50·p95·p99·최대 — TCP/UDP Dial·TTFB·DNS 업스트림/캐시·TCP/UDP NAT 쓰기·TUN 큐 체류·WG 수신 간격, TUN 큐 깊이·드롭, TCP Dial 슬롯/UDP 흐름 한도 초과 드롭, Dial 결과, 최근 느린 이벤트·Wi-Fi 스톨 50건 및 구간 필터, Go `pprof` 내려받기 `/api/pprof/cpu`·`/api/pprof/heap`·`/api/pprof/allocs`·`/api/pprof/goroutine`, 200ms 간격 Wi-Fi RTT 프로브 `/api/ping`, 셀룰러 경로 진단 `/api/cellular-probe`, 초기화 `/api/profiler/reset`), DNS 전달·인터넷 출구·세션 데이터 사용량, 피어 공개키·터널 주소·endpoint·마지막 핸드셰이크·누적 송수신량·초당 속도, 활성 TCP/UDP 연결(최신 200개), 최근 로그(최대 200줄), 비밀키를 제외한 원본 상태를 확인합니다. 2초 자동 갱신은 중지할 수 있고, 숨겨진 탭에서는 갱신을 멈춥니다. ‘진단 JSON 저장’은 트래픽 이력과 프로파일러 스냅샷을 함께 내려받습니다. 실시간 조회는 전체 트래픽 이력을 매번 읽지 않습니다.

Mac 터미널에서 LAN Wi-Fi RTT·터널 외부 응답·엔진 내부 구간별 지연·Go `pprof` 프로파일을 한 번에 측정하려면 `scripts/profile-latency.py`를 사용할 수 있습니다:

```sh
python3 scripts/profile-latency.py 'http://<IPHONE_IP>:8080/#token=...' --duration 20 --reset --pprof-cpu cpu.pb.gz --pprof-heap heap.pb.gz --json report.json
```

웹서버는 모든 인터페이스에서 HTTP를 수신하되 LAN·루프백 IP에서만 접근을 허용합니다. 공인 IP 요청은 HTTP 403을 반환합니다. `/api/cellular-probe`는 한 번에 한 건을 실행하며 중복 요청은 HTTP 429를 반환합니다. 접속 링크에는 매번 디버그 서버를 켤 때 생성하는 임시 토큰이 포함되므로 신뢰하는 네트워크에서만 사용하고 링크를 공개하지 마세요. 토큰은 URL fragment로 전달하고 API 요청의 Bearer 헤더로 사용합니다. API는 토큰 없이는 상태를 반환하지 않으며 서버 개인키·preshared key·접속 토큰은 내려받는 진단 JSON에 포함하지 않습니다. 피어 공개키, endpoint, 목적지 주소는 포함됩니다. 디버그 설정은 다음 서버 실행에도 유지됩니다. 시뮬레이터에서 `--smoke-server --debug-web` 실행 인수로 서버와 웹 진단을 함께 시작할 수 있습니다.

## 의존성과 참고

- https://github.com/gru2007/SocksBypassHEV (MIT, 구조 참고)
- https://git.zx2c4.com/wireguard-go/ (MIT)
- https://gvisor.dev/ (Apache-2.0)
- Go 모듈의 버전과 전이 의존성은 engine/go.mod 및 engine/go.sum에 고정합니다. 배포 시 각 의존성의 LICENSE/NOTICE를 포함해야 합니다.

시뮬레이터 실행(시뮬레이터 전용 저장소 사용):

```sh
scripts/run-simulator.sh SIMULATOR_UDID
```

시뮬레이터에서는 서명 없는 실행을 위해 키를 앱의 Application Support에 저장하며, 실제 기기에서는 Keychain을 사용합니다. 이 스크립트는 디버그 서버를 자동 시작합니다. 셀룰러 전용 출구의 실제 회선은 iPhone에서 확인해야 합니다.

이전 검증에서 Go 경쟁 상태 검사를 포함한 WireGuard TCP·UDP 테스트와 시뮬레이터/실기기용 앱·확장 빌드가 통과했습니다(실기기는 서명 없이 컴파일만). 자동 시뮬레이터 테스트는 호스트 포트 충돌 방지를 위해 WireGuard UDP 51821을 사용합니다. 실기기 기본값은 51820입니다.

## SideStore / AltStore IPA

`dist/LocalProxy.ipa`는 실제 iPhone arm64 Release 빌드이며 앱과 Packet Tunnel 확장을 포함합니다. Apple 배포 서명 대신 임시 서명을 사용했으므로 SideStore/AltStore에서 IPA를 가져와 Apple ID로 재서명해야 합니다. `scripts/package-ipa.sh`로 다시 생성할 수 있습니다. SHA-256은 `dist/LocalProxy.ipa.sha256`에 기록됩니다.

Network Extension entitlement를 유지했습니다. 계정·프로비저닝 및 사이드로딩 도구가 이 권한을 허용하지 않으면 설치 또는 VPN 모드가 실패할 수 있습니다. IPA 패키징 성공이 SideStore/AltStore 실기기 설치 성공을 의미하지는 않습니다. 실제 설치와 백그라운드 동작은 아직 검증하지 않았습니다.

## 무료 개발자 팀으로 USB 직접 테스트

`python3 scripts/generate-project.py --direct`는 Network Extension을 제외한 `LocalProxyDirect.xcodeproj`를 생성합니다. 사용자 공간 WireGuard 서버, 위치 모드는 유지하며 VPN 확장 선택지는 숨깁니다. Xcode에서 Personal Team으로 서명할 수 있습니다. 번들 ID를 별도로 사용하므로 기존 SideStore 앱과 나란히 설치됩니다. 실기기 셀룰러/잠금 동작은 이 앱에서도 별도 확인해야 합니다.


### WireGuard 클라이언트 메뉴

하단 WireGuard 탭의 클라이언트 목록에서 각 피어의 공개키, VPN 주소, 실제 접속 endpoint, 마지막 핸드셰이크, 서버 수신/송신 바이트를 확인하고 `.conf`를 내보낼 수 있습니다. 상태는 최근 3분 내 핸드셰이크 여부이며 상시 연결 보장은 아닙니다. 서버 재시작 시 통계는 초기화됩니다.

설정 내보내기의 ‘설정의 접속 인터페이스’에서 자동·특정 인터페이스·직접 입력을 선택합니다. 자동은 이름이 bridge+숫자인 인터페이스를 숫자순으로 우선하고 없으면 다른 인터페이스를 사용합니다. 선택은 저장되며 명시적으로 선택한 주소가 사라지면 내보내기를 비활성화합니다. 이 선택은 클라이언트 설정의 Endpoint만 바꾸며 서버 소켓의 바인딩이나 외부 라우팅은 변경하지 않습니다.

기본 하단 탭은 **서버 · WireGuard · DNS**로 구성합니다. 서버 탭에서 실행 상태와 진단을 관리하고, WireGuard 탭에서 피어 상태와 클라이언트 설정을 확인하며, DNS 탭에서 DNS 전달을 관리합니다. 탭 전환은 서버 실행 상태를 변경하지 않습니다.


### 여러 WireGuard 클라이언트

WireGuard 탭의 + 또는 ‘클라이언트 추가’에서 기기별 이름을 등록합니다. 키와 고유 주소(10.77.0.2~254, 대응하는 fd77:: 주소)가 자동 배정됩니다. 각 항목에서 사용 여부·이름 변경·삭제, 상태와 전송량 조회, `.conf` 내보내기를 할 수 있습니다. 파일 이름에는 주소 슬롯을 포함합니다. 서로 다른 기기에는 각각의 설정 파일을 사용하세요.

기존 단일 클라이언트는 기존 키와 .2 주소를 그대로 유지해 새 Keychain 저장소로 이관합니다. 클라이언트 추가·편집·활성화·비활성화·삭제와 선택적 PresharedKey(PSK) 변경은 서버 실행 중 적용되며 다른 피어의 연결은 유지됩니다. MTU를 변경하려면 서버를 중지해야 합니다.

두 개의 실제 wireguard-go 클라이언트가 서버에 동시에 핸드셰이크하고 HTTP를 중계하는 호스트 통합 테스트와 경쟁 상태 검사를 통과했습니다. 이는 iPhone에서의 동시 접속·처리량 검증을 대체하지 않습니다.

클라이언트 설정은 한 번에 복사하거나 iOS 공유 시트(ShareLink)로 보낼 수 있습니다. 터널 설정에서 내보내는 클라이언트 설정의 DNS를 지정하고, Split-Tunnel LAN 우회 옵션으로 사설 서브넷을 `AllowedIPs`에서 제외할 수 있습니다.

### QR로 클라이언트 추가

WireGuard 탭 → 클라이언트 선택 → ‘QR 코드로 클라이언트 추가’를 누릅니다. 다른 기기의 WireGuard 앱에서 + → QR 코드로 생성을 선택해 스캔하세요. QR에는 해당 클라이언트의 `.conf` 내용과 개인키가 포함되므로 기기마다 별도 클라이언트를 생성하고 공개하지 마세요. 인터페이스 선택을 바꾸면 QR의 Endpoint도 갱신됩니다. QR 생성은 로컬에서 처리하며 이미지나 개인키를 외부 서비스에 보내지 않습니다. 앱에서 외부 QR을 카메라로 가져오는 기능은 포함하지 않습니다.

### 독립 서버 제어와 실시간 통계 (0.4.0)

WireGuard는 서버 탭과 WireGuard 탭에서 제어합니다. 서버를 중지하면 터널과 중계 연결을 닫고 위치 업데이트 또는 VPN 확장도 중지합니다.

WireGuard 클라이언트 상세에는 서버 시작 후 누적 송수신 바이트, 상태 조회 사이의 카운터 차이로 계산한 속도, 클라이언트 Endpoint, 현재 활성 TCP/UDP 목적지 IP와 포트를 표시합니다. 실시간 통계는 현재 서버 세션 기준입니다. 최대 200개의 최신 활성 연결을 표시하고 종료 시 제거합니다. 실제 HTTPS 호스트명을 추측하거나 역방향 DNS로 대체하지 않습니다.

### 기기별 트래픽 히스토리 (0.5.0)

별도 하단 탭 대신 WireGuard → 클라이언트 → 트래픽 히스토리에서 확인합니다. WireGuard 목록에는 기기별 누적 총량·업로드·다운로드와 현재 속도를 요약합니다. 히스토리는 클라이언트 공개키로 구분하므로 삭제된 주소를 다른 기기에 다시 배정해도 기록이 섞이지 않습니다. 목적지 IP별로 포트·프로토콜을 합산하고 최초·최근 통신 시간을 저장합니다. 실제로 쓰기에 성공한 TCP·UDP 페이로드 바이트를 기록하며 터널 세션 바이트와 다를 수 있습니다.

히스토리는 최근 4,096행까지 보관합니다. 클라이언트별 또는 전체 기록을 지우고, 삭제된 클라이언트의 남은 기록을 정리하거나 CSV·JSON으로 내보낼 수 있습니다. 서버 탭에서는 배터리 부족 시 자동 중지와 로컬 알림(`UNUserNotificationCenter`)을 선택할 수 있습니다.

기록은 Application Support에 원자적으로 저장하며 약 5초 간격으로 디스크에 반영합니다. 강제 종료 시 마지막 저장 이후 데이터가 유실될 수 있습니다. 히스토리는 이번 업데이트 이후부터 수집하며 이전 버전의 세션 통계를 소급 복원하지 않습니다. 직접 실행과 Network Extension의 저장소는 분리되고 확장 모드는 앱이 조회한 기록을 로컬에 캐시합니다. 히스토리는 WireGuard 기기 기준입니다.


### 리소스 및 연결 최적화 (0.6.0)

서버 탭에서 상태 조회 주기에 맞춰 갱신되는 CPU 사용률과 RSS 메모리를 확인합니다. CPU는 코어 1개가 100%이며 일반/위치 모드는 앱 프로세스, Network Extension 실행 중에는 확장 프로세스 수치를 표시합니다. 확장 통계 응답이 10초 이상 없으면 이전 값을 계속 표시하지 않습니다. iPhone 전체 사용량이 아닙니다.

TCP/UDP 중계 버퍼를 풀로 재사용합니다. WireGuard 통계는 쓰기마다 전역 기록 잠금을 잡는 대신 기기·목적지별 원자 카운터에 누적해 조회/저장 시 합산합니다. 기록 정렬은 변경 시만 수행하며 JSON 인코딩·디스크 쓰기는 집계 잠금 밖에서 수행합니다.

### WireGuard 패킷·상태 조회 최적화

WireGuard와 gVisor 사이의 패킷 읽기는 게이트웨이 수명의 취소 컨텍스트를 공유하고, 중간 `ToView` 복사 없이 WireGuard 버퍼로 직접 복사합니다. 종료 시 대기 중인 읽기를 취소하고 남은 패킷 참조를 해제합니다. iOS 기본 UDP 구현에 맞춰 단일 패킷 배치를 유지합니다.

WireGuard 탭의 ‘터널 설정’에서 MTU 1280(기본값), 1380, 1420을 선택할 수 있습니다. 서버를 중지한 뒤 변경하고 각 클라이언트의 설정 파일이나 QR을 다시 가져오세요. 엔진과 내보낸 설정에 같은 MTU를 적용합니다. 큰 MTU에서 연결이 불안정하면 1280으로 복원하세요. MTU는 클라이언트와 iPhone 사이의 실제 Wi-Fi/USB 경로에 맞춰 확인해야 합니다.

실시간 피어·연결·리소스 상태는 `scenePhase`와 서버 상태에 따라 조회합니다. 포그라운드에서는 실행 중 1초, 중지 상태 3초 간격이며, 백그라운드에서는 실행 중 5초 간격으로 조회하고 중지 상태에서는 조회를 멈춥니다. 자동 갱신에서 전체 히스토리는 `trafficVersion`이 바뀌었을 때 최소 5초 간격으로 가져옵니다. 히스토리 화면 진입이나 수동 새로고침은 전체 조회를 요청합니다. 기록은 엔진에서 약 5초 간격으로 디스크에 저장하며, 앱은 확장 모드의 전체 기록을 가져올 때 캐시를 갱신합니다. 피어 IPC와 상태 JSON은 각각 샘플당 한 번 파싱하고 기기별 히스토리·총량도 전체 갱신 시에만 계산합니다.

구현·검증·호스트 벤치마크는 [docs/wireguard-optimization.md](docs/wireguard-optimization.md)를 참고하세요. 호스트의 패킷 읽기 성능은 실기기 셀룰러 처리량 향상률을 의미하지 않습니다.

### 서버 중지와 메모리 회수

연결별 트래픽 카운터는 양방향 중계가 끝나면 다음 집계에서 제거합니다. 저장 타이머와 히스토리 캐시는 실행 중인 서버가 소유하며, 전체 중지 시 진행 중인 연결과 저장 작업의 종료를 기다리고 마지막 기록을 디스크에 반영합니다. 중지 상태에서 기록을 조회해도 저장 타이머나 전역 히스토리 캐시를 만들지 않습니다. WireGuard 종료는 gVisor 작업과 네트워크 인터페이스의 정리까지 기다립니다. 전체 중지 후에는 Go 런타임에 사용하지 않는 힙 메모리를 OS로 반환하도록 요청합니다.

중지된 로컬 서버의 기록은 최초 조회·서버 중지·수동 새로고침 때 읽습니다. 서버 중지는 앱 프로세스의 종료가 아니므로 RSS가 0이 되거나 앱 최초 실행 값과 같아지지는 않습니다. 저장된 목적지별 히스토리는 삭제하지 않으며, 기록이 많아지면 이를 읽고 표시하는 데 필요한 메모리도 늘어납니다. 호스트 회귀 테스트는 10회 재시작, 10,000회 완료 연결의 집계 회수, 동시 집계·종료 시 바이트 보존, 활성 WireGuard 중계가 있는 상태의 종료를 검사합니다. iPhone에서 장시간 사용한 RSS 변화는 별도 실기기 확인이 필요합니다.
