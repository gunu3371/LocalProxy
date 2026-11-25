# WireGuard 최적화 검증

## 변경

- 패킷마다 생성하던 취소 컨텍스트·감시 고루틴을 게이트웨이 수명 컨텍스트로 대체했습니다.
- gVisor의 backing view를 참조가 살아 있는 동안 순회하고 헤더 예약 공간을 건너뛰어 최종 버퍼에 직접 복사합니다. `ToView` 중간 복사를 제거했습니다.
- 잘못된 오프셋·빈 배치와 부족한 출력 버퍼는 오류로 처리합니다. 출력 버퍼 부족 시 패킷을 조용히 잘라 전달하지 않습니다.
- MTU는 서버와 내보내기에 함께 적용합니다. 기존 설정에서 필드가 없으면 1280으로 동작하며 실행 중 변경은 거부합니다. 앱은 1280·1380·1420을 제공합니다.
- 기존 `LPStatus` 전체 응답을 유지하고 `LPLiveStatus`를 추가했습니다. 실시간 응답은 `traffic` 키 자체를 생략하므로 기록 크기에 따른 집계·인코딩 비용을 피합니다. JSON 인코딩은 엔진 수명 잠금 밖에서 수행합니다.
- 전체 히스토리는 약 10초 간격 및 화면 진입·수동 새로고침 시 조회합니다. 누락된 히스토리는 빈 목록으로 취급하지 않습니다. 확장 IPC는 한 번에 한 요청만 허용하며 10초 무응답 후 재시도합니다.
- 피어 응답과 상태 JSON의 반복 파싱을 제거하고, 기기별 기록·총량을 히스토리 갱신 시 캐시합니다. 활성 연결 정렬은 연결 잠금 밖에서 수행합니다.

`BatchSize`는 1을 유지했습니다. 현재 wireguard-go의 iOS 기본 바인드는 Linux/Android의 배치 UDP 경로를 사용하지 않습니다. 전송 버퍼나 gVisor TCP 윈도 크기는 계측 없이 늘리지 않았습니다.

## 호스트 마이크로벤치마크

Apple M4, macOS arm64, race 비활성화, 500ms × 3회 중앙값입니다. 다른 빌드 작업도 진행 중이었으므로 절대 시간은 실행 환경에 따라 달라집니다.

| 항목 | 기존/전체 응답 | 최적화/실시간 응답 |
| --- | ---: | ---: |
| 패킷 64 B 읽기 | 589 ns | 134 ns |
| 패킷 1280 B 읽기 | 626 ns | 153 ns |
| 패킷 1420 B 읽기 | 1043 ns | 284 ns |
| 패킷 읽기당 추가 할당 | 4회, 약 256 B | 0회, 0 B |
| 10,000개 기록 + 활성 연결 200개 상태 조회 | 2.85 ms | 52.4 µs |
| 위 상태 조회당 할당 바이트 | 약 4.49 MB | 약 58.5 KB |

패킷 벤치마크는 동일한 큐 삽입 비용을 포함하고 테스트 파일에 보존한 기존 읽기 구현과 비교합니다. 상태 벤치마크는 캐시된 동일한 히스토리에서 전체 응답과 기록을 제외한 응답을 비교합니다. 전체 히스토리 조회 자체가 빨라졌다는 의미는 아닙니다.

이 수치는 WireGuard 암호화, 외부 소켓, 무선·셀룰러 구간을 포함한 종단 처리량이나 iPhone 발열·배터리 측정이 아닙니다.

## 재현

프로젝트 루트에서:

```sh
cd engine
export GOPATH="$PWD/../.tools/gopath"
export GOMODCACHE="$PWD/../.tools/mod"
export GOCACHE="$PWD/../.tools/cache"
../.tools/go/bin/go test -race -count=1 ./...
../.tools/go/bin/go test -run='^$' -bench='BenchmarkGatewayRead|BenchmarkStatusLargeHistory' -benchmem -benchtime=500ms -count=3 ./...
```

테스트는 종료와 동시 읽기, 다중 view·헤더 오프셋·버퍼 부족, 전체/실시간 상태의 호환성, 동시 수명 변경, 최신 활성 연결 200개를 검사합니다. 실제 wireguard-go 클라이언트로 MTU 1280·1380·1420 각각에서 큰 TCP 응답과 MTU에 맞춘 UDP 데이터그램도 전달합니다. 실기기 처리량·발열·백그라운드 유지 시간은 별도 확인이 필요합니다.

실행 결과: 전체 Go `-race` 테스트와 `go vet` 통과, Swift 피어 파서·히스토리 회귀 테스트 통과, Go XCFramework 생성 성공, 앱·확장의 시뮬레이터 Debug 및 iPhone Release 빌드 성공(실기기 서명 없음). 실행한 시뮬레이터 앱에서 서버 상태 갱신과 SOCKS5를 통한 외부 HTTPS 200 응답을 확인했습니다. MTU 선택 화면의 직접 조작과 실기기 Network Extension 동작은 확인하지 않았습니다.

## Wi-Fi + 셀룰러 전용 최적화 및 지연 프로파일러

공유기 Wi-Fi(DHCP 고정 IP) + WireGuard + 셀룰러 전용 환경의 실기기(`iPhone 17`) 프로파일링 결과에서 확인된 병목을 아래와 같이 개선했습니다:

- **Wi-Fi 구간 절전/스캔 완화**:
  - 위치 기반 모드의 `desiredAccuracy`를 `kCLLocationAccuracyThreeKilometers`로 낮춰 CoreLocation의 오프채널 Wi-Fi 스캔으로 인한 주기적 패킷 손실을 방지했습니다.
  - ‘화면 유지’ 모드 실행 중 `UIApplication.shared.isIdleTimerDisabled = true`를 적용했습니다.
  - Apple 플랫폼 전용 WireGuard UDP 바인드(`engine/wg_bind_apple.go`)에서 `SO_NET_SERVICE_TYPE = NET_SERVICE_TYPE_VI`(WMM Interactive Video)와 단계적 소켓 버퍼(`4 MB → 2 MB → 1 MB → 512 KB`)를 적용했습니다.
- **gVisor 및 중계 버퍼 최적화**:
  - gVisor TCP 혼잡 제어를 `tcp.NewProtocolCUBIC`으로 변경하고 아웃바운드 채널 큐를 `256 → 1024`로 확장했습니다.
  - TCP 중계 풀 버퍼를 `32 KB → 128 KB`로 확대했습니다.
- **셀룰러 전용 출구 최적화**:
  - `Network.framework` 어댑터에 `nw_tcp_options_set_no_delay(true)`, `nw_service_class_responsive_data`, 128 KB 청크 및 깊이 4 수신/송신 파이프라이닝을 적용했습니다.
  - IPv6 전용/464XLAT 셀룰러(`pdp_ip0`, `v4=0, v6=1`)에서 Wi-Fi 연결 중 IPv4 리터럴이 `Network.framework`의 `path=unsatisfied`로 실패하던 문제를 해결하기 위해, `nw_path_monitor(cellular)`로 추적한 활성 인터페이스에 `IPV6_BOUND_IF`/`IP_BOUND_IF` 네이티브 BSD 소켓으로 직접 연결하며 IPv4 리터럴은 RFC 6052 NAT64(`64:ff9b::/96`)로 합성합니다.
  - 사설·루프백·브로드캐스트·멀티캐스트·터널 내부 IP 리터럴은 셀룰러 전용 모드에서 즉시 `ENETUNREACH`로 거절합니다.
  - 내보낸 WireGuard 클라이언트 설정에 IPv6 DNS(`2606:4700:4700::1111`)를 함께 포함합니다.
- **지연 프로파일러**:
  - 엔진 내부 8개 구간(`tcp_dial`, `udp_dial`, `tcp_ttfb`, `relay_upload_write`, `relay_download_write`, `wg_rx_gap`, `tun_read_copy`, `tun_write_inject`)의 무할당 히스토그램·느린 이벤트 50건·TUN 큐 깊이를 `engine/profiler.go`에서 집계하고 웹 디버그 UI(`/api/status`, `/api/ping`, `/api/cellular-probe`, `/api/profiler/reset`) 및 `scripts/profile-latency.py`에서 조회할 수 있습니다.
