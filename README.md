# LocalProxy

공유기 Wi-Fi 수신 + 셀룰러 전용 출구 기능의 계획은 [ROADMAP.md](ROADMAP.md)를 참고하세요. 이 출구 정책은 아직 구현되지 않았습니다.

일반 iPhone에서 실행하는 WireGuard 서버 + SOCKS5 프록시. SwiftUI 앱과 실험용 Network Extension, Go 네트워크 엔진으로 구성합니다. SocksBypassHEV의 앱 내부 서버 구조를 참고했으며 해당 바이너리/코드를 복사하지 않았습니다. 무음 오디오는 사용하지 않습니다.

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
3. 먼저 ‘화면 유지’ 모드로 서버를 시작합니다. 이 모드는 자동 잠금을 해제하지 않으므로 화면을 직접 켜 두세요.
4. 앱의 주소를 확인하고 WireGuard 설정을 `.conf` 파일로 내보내 Mac WireGuard에 가져옵니다. 클라이언트마다 별도 설정을 생성하며 최대 253개를 등록할 수 있습니다.
5. SOCKS5: 앱 표시 주소, TCP 9876. 예: `curl --socks5-hostname IPHONE_IP:9876 https://example.com`.
6. WireGuard: UDP 51820. Wi-Fi와 USB 각각 iPhone의 접근 가능한 주소를 설정합니다. 주소는 고정값으로 가정하지 않습니다.

외부 연결과 DNS 조회는 iOS 기본 라우팅을 따릅니다. Wi-Fi에 연결되어 있으면 Wi-Fi로 나갈 수 있으므로 셀룰러 테스트 시 iPhone의 Wi-Fi 연결을 해제하세요. 앱 자체의 NAT64 탐색·캐시·주소 합성은 사용하지 않으며 시스템의 기본 주소 조회와 연결에 맡깁니다. WireGuard는 IPv4/IPv6 TCP·UDP를 사용자 공간에서 중계합니다. ICMP, IP 포워딩, SOCKS5 BIND는 지원하지 않습니다. UDP ASSOCIATE는 지원하며 FRAG가 0이 아닌 분할 패킷은 버립니다. SOCKS5는 인증이 없으므로 신뢰하는 클라이언트만 연결하세요.

USB의 `go-ios forward`는 TCP SOCKS5 접속의 대안입니다. WireGuard UDP에는 USB 테더링의 IP 연결을 사용해야 합니다. UDP 포트가 실기기에서 도달 가능해야 하며 TCP 포워딩으로 대체할 수 없습니다.

## 백그라운드 검증

- 위치 모드: ‘항상’ 권한, background location, 일시정지 비활성화. 좌표는 저장/전송하지 않습니다. 정지 상태와 잠금 중 지속 실행은 보장하지 않습니다. 위치 권한 거부 시 설정에서 변경한 뒤 다시 시작하세요.
- Network Extension 모드: Packet Tunnel 프로세스 안에서 동일한 서버를 실행합니다. 기본 경로를 가로채지 않는 최소 네트워크 설정을 사용하며, iPhone 트래픽을 외부 VPN으로 보내는 기능이 아닙니다. OS가 이 구성과 인바운드 서버 소켓을 허용하는지 실기기 확인이 필요합니다. VPN 상태가 연결 중/해제 중이면 버튼이 비활성화됩니다.
- 두 방식은 동시에 실행하지 않습니다. 서버를 중지한 후 실행 방식을 바꾸세요.
- 앱/확장 강제 종료, 재부팅, 메모리 압박 이후의 자동 복구는 제공하지 않습니다. 위치 모드의 앱 종료 시 새로 시작해야 합니다.

위치 기능이나 Network Extension 자체가 무제한 실행 권한은 아닙니다. 통신사의 테더링 분류·제한 우회 여부도 별도의 실제 회선 시험 대상입니다.

## 검증

```sh
cd engine
env GOPATH="$PWD/../.tools/gopath" GOMODCACHE="$PWD/../.tools/mod" GOCACHE="$PWD/../.tools/cache" ../.tools/go/bin/go test -race -v ./...
```

테스트는 실제 wireguard-go 클라이언트와 서버를 루프백 UDP로 연결하고, 호스트의 네트워크 주소에 있는 HTTP/UDP echo 서버로 TCP·UDP를 전달합니다. SOCKS5 분할 수신, 키 검증, 개인키 로그 제거도 검사합니다. 이는 iPhone 셀룰러/잠금/테더링 검증을 대체하지 않습니다.

실기기 승인 기준: 각 모드 × Wi-Fi/USB에서 (1) 기본 HTTP/HTTPS·DNS·UDP, (2) 잠금 후 1/5/15/30분에 기존 연결과 새 연결, (3) 정지 상태, 저전력 모드, 통화 전후, (4) 셀룰러 끊김/복구, (5) 서버 중지 후 포트 종료를 확인합니다. 모드별 결과와 OS/기종/서명 조건을 기록하세요. 셀룰러·잠금 유지와 다중 클라이언트의 실기기 동시 접속은 별도 검증 대상입니다.

## 키와 로그

개인키는 각 프로세스의 Keychain에 AfterFirstUnlockThisDeviceOnly로 저장합니다. 확장 최초 시작 시 설정을 시작 옵션으로 전달합니다. 내보낸 WireGuard `.conf`에는 클라이언트 개인키가 포함됩니다. 진단 IPC에서는 서버 개인키와 preshared key를 제거하지만 피어 공개키, endpoint와 바이트 수는 포함할 수 있습니다. 클라이언트 설정·서버 키는 실행마다 재생성하지 않습니다.

## 의존성과 참고

- https://github.com/gru2007/SocksBypassHEV (MIT, 구조 참고)
- https://git.zx2c4.com/wireguard-go/ (MIT)
- https://gvisor.dev/ (Apache-2.0)
- Go 모듈의 버전과 전이 의존성은 engine/go.mod 및 engine/go.sum에 고정합니다. 배포 시 각 의존성의 LICENSE/NOTICE를 포함해야 합니다.

시뮬레이터 실행(시뮬레이터 전용 저장소 사용):

```sh
scripts/run-simulator.sh SIMULATOR_UDID
```

시뮬레이터에서는 서명 없는 실행을 위해 키를 앱의 Application Support에 저장하며, 실제 기기에서는 Keychain을 사용합니다. 이 스크립트는 디버그 서버를 자동 시작합니다. 실기기에서도 특정 셀룰러 인터페이스에 강제로 바인딩하지 않습니다.

현재 확인 결과: Go 경쟁 상태 검사 포함 SOCKS5/WireGuard TCP·UDP 테스트 통과, 시뮬레이터 앱의 SOCKS5로 외부 HTTPS 응답 200 확인, 시뮬레이터/실기기용 앱·확장 빌드 성공(실기기는 서명 없이 컴파일만). 자동 시뮬레이터 테스트는 호스트 포트 충돌 방지를 위해 WireGuard UDP 51821을 사용합니다. 실기기 기본값은 51820입니다.

## SideStore / AltStore IPA

`dist/LocalProxy.ipa`는 실제 iPhone arm64 Release 빌드이며 앱과 Packet Tunnel 확장을 포함합니다. Apple 배포 서명 대신 임시 서명을 사용했으므로 SideStore/AltStore에서 IPA를 가져와 Apple ID로 재서명해야 합니다. `scripts/package-ipa.sh`로 다시 생성할 수 있습니다. SHA-256은 `dist/LocalProxy.ipa.sha256`에 기록됩니다.

Network Extension entitlement를 유지했습니다. 계정·프로비저닝 및 사이드로딩 도구가 이 권한을 허용하지 않으면 설치 또는 VPN 모드가 실패할 수 있습니다. IPA 패키징 성공이 SideStore/AltStore 실기기 설치 성공을 의미하지는 않습니다. 실제 설치와 백그라운드 동작은 아직 검증하지 않았습니다.

## 무료 개발자 팀으로 USB 직접 테스트

`python3 scripts/generate-project.py --direct`는 Network Extension을 제외한 `LocalProxyDirect.xcodeproj`를 생성합니다. SOCKS5, 사용자 공간 WireGuard 서버, 위치 모드는 유지하며 VPN 확장 선택지는 숨깁니다. Xcode에서 Personal Team으로 서명할 수 있습니다. 번들 ID를 별도로 사용하므로 기존 SideStore 앱과 나란히 설치됩니다. 실기기 셀룰러/잠금 동작은 이 앱에서도 별도 확인해야 합니다.


### SOCKS5 UDP

클라이언트가 TCP 9876에서 UDP ASSOCIATE를 요청하면 같은 iPhone 주소의 동적 UDP 포트를 응답합니다. 클라이언트는 응답 포트로 RFC 1928 UDP 헤더를 붙여 전송하고 TCP 제어 연결을 유지해야 합니다. IPv4·IPv6·도메인 목적지를 지원하며, 목적지별 UDP 소켓은 60초 응답 대기 시간과 세션당 최대 128개 제한을 둡니다. TCP 연결의 클라이언트 IP와 최초 UDP 송신 포트를 확인합니다. 제어 연결 종료 또는 서버 중지 시 릴레이를 닫습니다. USB TCP 포트 포워딩만으로는 이 UDP 포트에 접근할 수 없으므로 실제 USB 테더링 또는 Wi-Fi IP 연결이 필요합니다. macOS 기본 프록시 설정만으로 모든 앱의 UDP가 자동 전달되지는 않으며 UDP ASSOCIATE 지원 클라이언트가 필요합니다.

### WireGuard 클라이언트 메뉴

하단 WireGuard 탭의 클라이언트 목록에서 각 피어의 공개키, VPN 주소, 실제 접속 endpoint, 마지막 핸드셰이크, 서버 수신/송신 바이트를 확인하고 `.conf`를 내보낼 수 있습니다. 상태는 최근 3분 내 핸드셰이크 여부이며 상시 연결 보장은 아닙니다. 2초마다 엔진 상태를 조회하고 서버 재시작 시 통계는 초기화됩니다.

설정 내보내기의 ‘설정의 접속 인터페이스’에서 자동·특정 인터페이스·직접 입력을 선택합니다. 자동은 이름이 bridge+숫자인 인터페이스를 숫자순으로 우선하고 없으면 다른 인터페이스를 사용합니다. 선택은 저장되며 명시적으로 선택한 주소가 사라지면 내보내기를 비활성화합니다. 이 선택은 클라이언트 설정의 Endpoint만 바꾸며 서버 소켓의 바인딩이나 외부 라우팅은 변경하지 않습니다.

하단 탭은 서버·SOCKS5·WireGuard로 구성합니다. 서버 탭에서 두 서버의 실행과 진단을 관리하고, SOCKS5 탭에서 접속 주소/인터페이스/UDP 안내와 테스트 명령을 확인합니다. WireGuard 탭은 피어 상태와 클라이언트 설정 내보내기를 제공합니다. 탭 전환은 서버 실행 상태를 변경하지 않습니다.


### 여러 WireGuard 클라이언트

WireGuard 탭의 + 또는 ‘클라이언트 추가’에서 기기별 이름을 등록합니다. 키와 고유 주소(10.77.0.2~254, 대응하는 fd77:: 주소)가 자동 배정됩니다. 각 항목에서 사용 여부·이름 변경·삭제, 상태와 전송량 조회, `.conf` 내보내기를 할 수 있습니다. 파일 이름에는 주소 슬롯을 포함합니다. 서로 다른 기기에는 각각의 설정 파일을 사용하세요.

기존 단일 클라이언트는 기존 키와 .2 주소를 그대로 유지해 새 Keychain 저장소로 이관합니다. 추가·삭제·사용 여부 변경은 서버를 중지한 뒤 가능하며 다음 시작에 반영됩니다. 클라이언트를 모두 사용 안 함으로 설정해도 SOCKS5 서버는 사용할 수 있습니다. SOCKS5는 원래부터 여러 TCP/UDP 세션을 동시에 처리하며 WireGuard처럼 기기별 키 등록을 요구하지 않습니다.

두 개의 실제 wireguard-go 클라이언트가 서버에 동시에 핸드셰이크하고 HTTP를 중계하는 호스트 통합 테스트와 경쟁 상태 검사를 통과했습니다. 이는 iPhone에서의 동시 접속·처리량 검증을 대체하지 않습니다.

### QR로 클라이언트 추가

WireGuard 탭 → 클라이언트 선택 → ‘QR 코드로 클라이언트 추가’를 누릅니다. 다른 기기의 WireGuard 앱에서 + → QR 코드로 생성을 선택해 스캔하세요. QR에는 해당 클라이언트의 `.conf` 내용과 개인키가 포함되므로 기기마다 별도 클라이언트를 생성하고 공개하지 마세요. 인터페이스 선택을 바꾸면 QR의 Endpoint도 갱신됩니다. QR 생성은 로컬에서 처리하며 이미지나 개인키를 외부 서비스에 보내지 않습니다. 앱에서 외부 QR을 카메라로 가져오는 기능은 포함하지 않습니다.

### 독립 서버 제어와 실시간 통계 (0.4.0)

하단 순서는 서버·WireGuard·SOCKS5입니다. 각 프로토콜 탭과 서버 탭에서 독립적으로 켜고 끌 수 있습니다. SOCKS5 종료는 해당 TCP/UDP 세션만, WireGuard 종료는 해당 터널과 중계 연결만 닫습니다. 전체 중지 버튼은 둘 다 종료합니다. 두 서버가 모두 꺼지면 위치 업데이트 또는 VPN 확장도 중지합니다.

WireGuard 클라이언트 상세에는 서버 시작 후 누적 송수신 바이트, 약 2초 간격 카운터 차이로 계산한 속도, 클라이언트 Endpoint, 현재 활성 TCP/UDP 목적지 IP와 포트를 표시합니다. 기본 통계는 세션 단위이며 장기 사용량 기록은 저장하지 않습니다. 최대 200개의 최신 활성 연결을 표시하고 종료 시 제거합니다. 실제 HTTPS 호스트명을 추측하거나 역방향 DNS로 대체하지 않습니다.

### 기기별 트래픽 히스토리 (0.5.0)

별도 하단 탭 대신 WireGuard → 클라이언트 → 트래픽 히스토리에서 확인합니다. WireGuard 목록에는 기기별 누적 총량·업로드·다운로드와 현재 속도를 요약합니다. 히스토리는 클라이언트 공개키로 구분하므로 삭제된 주소를 다른 기기에 다시 배정해도 기록이 섞이지 않습니다. 목적지 IP별로 포트·프로토콜을 합산하고 최초·최근 통신 시간을 저장합니다. 실제로 쓰기에 성공한 TCP·UDP 페이로드 바이트를 기록하며 터널 세션 바이트와 다를 수 있습니다.

기록은 Application Support에 원자적으로 저장하며 약 5초 간격으로 디스크에 반영합니다. 강제 종료 시 마지막 저장 이후 데이터가 유실될 수 있습니다. 히스토리는 이번 업데이트 이후부터 수집하며 이전 버전의 세션 통계를 소급 복원하지 않습니다. 직접 실행과 Network Extension의 저장소는 분리되고 확장 모드는 앱이 조회한 기록을 로컬에 캐시합니다. SOCKS5 기기를 WireGuard 클라이언트 키와 임의로 연결하지 않으며 이 히스토리는 WireGuard 기기 기준입니다.


### 리소스 및 연결 최적화 (0.6.0)

서버 탭에서 약 2초 간격 CPU 사용률과 RSS 메모리를 확인합니다. CPU는 코어 1개가 100%이며 일반/위치 모드는 앱 프로세스, Network Extension 실행 중에는 확장 프로세스 수치를 표시합니다. 확장 통계 응답이 10초 이상 없으면 이전 값을 계속 표시하지 않습니다. iPhone 전체 사용량이 아닙니다.

앱 자체 NAT64 대역 탐색·캐시·합성 재시도를 제거했습니다. 시스템 기본 소켓/주소 조회 경로를 사용하며 IPv4 리터럴의 IPv6 전용 회선 접근 가능 여부는 OS와 회선에 따라 달라집니다. TCP/UDP 중계 버퍼를 풀로 재사용하고 SOCKS UDP 응답 패킷 버퍼도 재사용합니다. WireGuard 통계는 쓰기마다 전역 기록 잠금을 잡는 대신 기기·목적지별 원자 카운터에 누적해 조회/저장 시 합산합니다. 기록 정렬은 변경 시만 수행하며 JSON 인코딩·디스크 쓰기는 집계 잠금 밖에서 수행합니다.
