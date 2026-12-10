# 트래픽 테스트 환경 (셀룰러 에뮬레이션)

실제 엔진(WireGuard 서버·게이트웨이·DNS 전달)을 Mac에서 띄우고, 엔진의 셀룰러 출구를 **에뮬레이션된 셀룰러 링크**로 보내서 부하·끊김 상황을 재현하는 테스트 환경입니다. 기기 없이 "다운로드가 몰리면 DNS/새 연결이 어떻게 되는가", "셀룰러가 잠깐 끊겼다 돌아오면 얼마나 빨리 회복하는가"를 숫자로 확인할 수 있습니다.

## 빠른 사용법

```sh
scripts/traffic-test.sh                     # 기본: LTE 20/5 Mbps, RTT 40 ms, 통신사 버퍼 500 ms, 다운로드 4개
scripts/traffic-test.sh --matrix            # good-5g / lte / congested-lte 세 프로필 연속 실행
LP_DOWN_MBPS=8 LP_BUFFER_MS=1500 LP_RTT_MS=80 scripts/traffic-test.sh   # 혼잡한 LTE
LP_CHURN=60 LP_BULK=4 scripts/traffic-test.sh                           # 초당 새 연결 60개 + 다운로드
LP_OUTAGE_S=20 LP_CHURN=20 scripts/traffic-test.sh                      # 부하 중간에 셀룰러 20초 완전 끊김
LP_LABEL=before-fix scripts/traffic-test.sh                             # 결과 파일 이름 지정
```

- 한 번 실행에 약 30초(idle 5 s + load 20 s + 마무리)가 걸립니다. `LP_OUTAGE_S`를 주면 그만큼 늘어납니다.
- 결과 표는 터미널에, 같은 내용의 JSON은 `.build/traffic/<label>.json`에 저장됩니다(`.build`는 gitignore 대상). 저장 위치는 `LP_OUT_DIR`로 바꿀 수 있습니다.
- Go는 `.tools/go/bin/go`를 사용합니다. 없으면 `scripts/bootstrap.sh`를 먼저 실행하거나 `GO=/path/to/go`로 지정하세요.
- 일반 `go test ./...`에서는 건너뜁니다(`LP_LOADTEST`가 없으면 skip). 스크립트 없이 직접 실행하려면:

```sh
cd engine
LP_LOADTEST=1 LP_LOADTEST_OUT=/tmp/run.json ../.tools/go/bin/go test -count=1 -run '^TestTrafficLoad$' -v .
```

## 구성

```
 WireGuard 클라이언트          LocalProxy 엔진 (실제 코드)                 에뮬레이션 셀룰러             "인터넷"
 (wireguard-go netstack)       ┌──────────────────────────────┐         ┌──────────────────┐        (gVisor 스택)
 10.77.0.2 ──UDP 127.0.0.1──▶  │ WireGuard 서버 → 게이트웨이  │ dial ─▶ │ phone 100.64.0.2 │        bulk   198.51.100.10:80
   · 다운로드 LP_BULK개        │ (fair queue, TCP forwarder)  │ (test   │   ▲ Down  │ Up   │ ◀────▶ small  198.51.100.20:80
   · DNS/HTTP/churn 프로브     │ DNS 전달 (DoH/plain)         │  Dial   │   │ 속도·지연·큐    │        DNS    198.51.100.53:53/443
                               └──────────────────────────────┘  Hook)  └──────────────────┘
```

| 파일 | 역할 |
|---|---|
| [engine/netem_test.go](../engine/netem_test.go) | `netemLink`: 한 방향 셀룰러 링크. 속도 제한(직렬화), 모든 흐름이 공유하는 tail-drop 통신사 큐(버퍼블로트가 생기는 곳), 고정 단방향 지연, `Blackhole`(전부 버림). `netemNetwork`: phone/internet 두 gVisor 스택을 Down/Up 링크로 연결 |
| [engine/loadtest_test.go](../engine/loadtest_test.go) | `TestTrafficLoad`: 서버 띄우기, 엔진 시작, WireGuard 클라이언트 연결, 프로브·부하·끊김 시나리오, 리포트 출력 |
| [engine/dial.go](../engine/dial.go) | `testDialHook`: 테스트에서만 설정. 엔진의 비셀룰러 dial 경로를 netem 네트워크로 돌림(프로파일러 집계는 그대로) |
| [scripts/traffic-test.sh](../scripts/traffic-test.sh) | 실행 래퍼, `--matrix`, 결과 JSON 저장 |

"인터넷" 쪽 서버:

- **bulk** `198.51.100.10:80`: 64 KB씩 끝없이 보내는 다운로드 원천
- **small** `198.51.100.20:80`: 4 KB 응답. 연결·첫 바이트 측정용
- **DNS** `198.51.100.53`: UDP 53과 DoH 443(자체 서명 인증서, h2). 엔진의 DoH 클라이언트는 이 인증서를 신뢰하도록 설정됩니다.

## 설정 항목 (환경 변수)

| 변수 | 기본값 | 의미 |
|---|---|---|
| `LP_DOWN_MBPS` / `LP_UP_MBPS` | 20 / 5 | 셀룰러 하향/상향 속도 |
| `LP_RTT_MS` | 40 | 기본 왕복 지연(큐 대기 제외) |
| `LP_BUFFER_MS` | 500 | 통신사 큐 크기. 하향 최대 속도로 이 시간만큼의 바이트(최소 16패킷) |
| `LP_BULK` | 4 | 동시 대용량 다운로드 수. 0은 기본값으로 처리됩니다 |
| `LP_IDLE_S` / `LP_LOAD_S` | 5 / 20 | idle 구간 / load 구간 길이(초) |
| `LP_DNS` | `doh` | 엔진 DNS 전달 방식: `doh` \| `plain` \| `off` |
| `LP_CHURN` | 0 | 배경 새 연결 수(초당). 앱·브라우저가 소켓을 계속 여는 상황 |
| `LP_OUTAGE_S` | 0 | load 구간 중간에 셀룰러 링크를 이 시간(초) 동안 양방향 완전 차단 |
| `LP_LABEL` | `run-<시각>` | 결과 파일 이름(스크립트 전용) |
| `LP_OUT_DIR` | `.build/traffic` | 결과 저장 폴더(스크립트 전용) |
| `LP_LOADTEST_OUT` | — | JSON 경로(직접 `go test` 할 때) |

`--matrix` 프로필:

| 이름 | 하향 | 통신사 버퍼 | RTT |
|---|---|---|---|
| good-5g | 50 Mbps | 200 ms | 40 ms |
| lte | 20 Mbps | 500 ms | 40 ms |
| congested-lte | 8 Mbps | 1500 ms | 80 ms |

## 측정하는 것

구간(phase): `idle`(빈 링크 기준값) → `load`(다운로드 시작) → `outage`(차단 중, `LP_OUTAGE_S`일 때) → `after`(복구 후).

| 프로브 | 주기 | 내용 |
|---|---|---|
| `dns` | 250 ms | 매번 고유 이름으로 UDP 질의(캐시 회피). 스텁 리졸버처럼 5초 제한·재시도 없음 → 타임아웃은 앱이 보는 실패 |
| `connect` | 500 ms | small 서버로 새 TCP 연결 시간(15초 제한) |
| `ttfb` | 500 ms | 요청 후 첫 바이트까지 |
| `small_total` | 500 ms | 연결부터 4 KB 응답 완료까지 |
| `churn` | `LP_CHURN`/s | 배경 연결 + 작은 요청(20초 제한, URLSession/브라우저 포기 시점 근사) |

티커를 멈춰도 진행 중인 프로브는 취소하지 않으므로 종료 시점 때문에 실패가 생기지 않습니다. idle 구간의 connect가 전부 실패하면 테스트 자체가 실패합니다(환경 고장 감지).

## 출력 읽는 법

형식 예시입니다(숫자는 설명용).

```
link: down 20 Mbps, up 5 Mbps, RTT 40 ms, carrier buffer 500 ms | 4 bulk downloads | DNS doh | churn 0 conn/s
engine: outbound dials in flight max 3 | tcp dial {...} | p99 52 ms max 61 ms
bulk: 19.1 Mbps (95% of link) | carrier queue max 498 ms, drops down 812 up 0 | tunnel queue max 140 pkts

phase  probe             n   fail    p50 ms    p95 ms    p99 ms    max ms
idle   dns              20      0      44.1      46.0      ...
load   dns              80      0     520.3     ...
```

- **link**: 이번 실행 조건.
- **engine**: 엔진 프로파일러 값. 동시 진행 중인 외부 dial 최대치(게이트웨이 forwarder 한도 512와 비교), dial 결과(성공/타임아웃 등), 엔진이 본 TCP dial p99/최대. 프로브의 connect는 느린데 여기 dial은 빠르면 문제는 엔진 안쪽(게이트웨이/큐)입니다.
- **bulk**: 다운로드 처리량과 링크 이용률, 통신사 큐 최대 대기(ms), 링크 drop 수, 엔진 터널 큐 최대 깊이.
- **outage** (차단 시나리오만): 복구 후 처음 성공하기까지 걸린 시간과 그 전에 실패한 수. `never`면 복구 못 함.
- **표**: 구간·프로브별 횟수, 실패, p50/p95/p99/최대(성공한 것만).

판단 기준 예:

- `load`의 dns/connect가 `idle` 대비 크게 늘고 carrier queue max가 버퍼 크기에 붙어 있으면 → 통신사 큐 버퍼블로트(엔진 바깥). QoS(ingress shaping) 대상.
- tunnel queue max가 크고 small_total이 느린데 carrier queue는 여유 → 엔진 내부 큐 문제.
- connect/churn 최대가 정확히 ~15 s, ~7 s, ~3 s 같은 SYN 재전송 경계 → 연결 요청이 어딘가에서 무시됨.

## 지금까지 결과 (2026-11 기준)

| 시나리오 | 관찰 | 조치 |
|---|---|---|
| congested-lte, 다운로드 4개 | 개선 전: DNS p50 416.8 ms · p95 4199.8 ms(실패 1건), small_total p95 9129.2 ms, 하향 드롭 1,040건 | `qos.go` 128 KiB 초과 대용량 TCP 다운로드 RTT 기반 수신 페이싱 + `network_apple.go` 셀룰러 BSD TCP `SO_RCVBUF` 64 KiB 제한 적용 → DNS 실패 0건, p50 286.0 ms · p95 1515.5 ms, small_total p95 2680.3 ms, 하향 드롭 5건 (LTE 20 Mbps 기준 DNS p95 587.3 ms → 122.3 ms, 통신사 큐 500 ms → 102 ms, 드롭 0건; 대용량 처리량 83% → 55% / 78% → 41% 트레이드오프) |
| DoH 연결 하나가 응답 없음 | 1 s 뒤 두 번째 연결로 hedge, 1.0 s에 응답 | `dns.go` DoH 이중 연결·hedge·ping 헬스체크 |
| `LP_CHURN=60`, 부하 없음 | 새 연결 약 1%가 정확히 ~15 s 멈춤(엔진 dial은 모두 130 ms 이하) | gVisor TIME_WAIT 포트 재사용 문제 → `gatewayTimeWait` 15 s → 1 s. 최대 15,088 ms → 97 ms |
| `LP_OUTAGE_S=20` + churn | 복구 후 DNS 0.36 s, 새 연결 0.53 s. 차단 중 dial in flight 554(> 512) | 엔진이 끊긴 상태에 갇히는 현상은 재현 안 됨 |

## 한계

- iOS의 셀룰러 경로 상태 변화(`nw_path_monitor`의 unsatisfied/인터페이스 변경), NAT64, 인터페이스 바인딩은 흉내 내지 않습니다. 테스트에서는 비셀룰러 dial 경로를 `testDialHook`으로 돌립니다.
- 아이폰↔클라이언트 Wi-Fi 구간은 손실·지연 없는 로컬 UDP입니다.
- netem 링크는 단일 FIFO 큐 + 고정 지연이며, 실제 무선 구간의 스케줄링·재전송·속도 변동은 없습니다.
- 수치는 Mac 부하에 따라 실행마다 조금씩 달라집니다. 비교는 같은 조건으로 여러 번 돌려 보세요.

## 시나리오 추가하기

1. 링크 동작을 바꾸려면 `netemLink`(예: 손실률, 속도 변동)를 수정합니다. 차단은 `network.Down/Up.Blackhole`을 켜고 끄면 됩니다.
2. 새 측정은 `TestTrafficLoad`에서 `ticker(주기, 함수)`로 등록하고 `rec.add("이름", phase, 시간, err)`로 기록합니다. 리포트의 프로브 목록(`"dns", "connect", ...`) 두 곳에 이름을 추가하세요.
3. 새 환경 변수는 파일 상단 주석과 이 문서의 표에 함께 적어 주세요.
