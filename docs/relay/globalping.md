# Globalping: 측정 네트워크를 통한 가정 회선 출발지 (relay egress)

Globalping(jsDelivr 운영, <https://globalping.io>)의 공개 네트워크 측정 서비스가 어떻게 동작하는지,
그리고 보안 관점에서 무엇을 뜻하는지 정리한 노트다. 누구나 자원봉사자의 가정 회선 IP를 출발지로 빌려 HTTP
요청을 보낼 수 있으므로, 이 저장소의 목적(공격자가 쓰는 출발지 인프라 추적)에 해당한다. 다만 프로브 IP의
주인은 요청자가 아니므로 **탐지 IOC가 아니라 relay-egress 맥락**으로만 다룬다.

공식 소스와 실제 측정으로 확인한 사실과 확인하지 못한 부분을 구분해 적는다. 소스 인용은 2026-12-14
기준 commit이다: `jsdelivr/globalping` `04fba91`, `jsdelivr/globalping-probe` `5ae5a8a`.

## 이 저장소의 산출물

| 경로 | 내용 |
|---|---|
| `scripts/collect_globalping_egress.py` | 프로브별 출발지 IP 수집기 (순환 갱신) |
| `.github/workflows/globalping-egress.yml` | 2시간마다 수집기를 실행하고 바뀐 CSV를 main에 커밋 |
| `data/relay/globalping-egress.csv` | 수집 결과. relay-egress 맥락 전용이며 탐지 산출물에 들어가지 않는다 |
| `queries/manual/sigma/globalping-probe-useragent.yml` | User-Agent 기반 Sigma 룰 (수동 관리) |
| `queries/manual/logpresso/globalping-probe-useragent.logpresso` | 같은 내용의 Logpresso 쿼리 (수동 관리) |

수집 방법: 공개 프로브 목록(`GET /v1/probes`)에는 IP가 없다. 그래서 프로브를 (국가, 도시, ASN) 그룹으로
나눠 측정당 50개씩 HTTP 측정을 만들고, 대상은 `https://1.1.1.1/cdn-cgi/trace`(Cloudflare가 요청자 IP를
`ip=`로 돌려줌)로 한다. 그렇게 각 프로브의 출발지 IP를 기록한다.

```sh
python3 scripts/collect_globalping_egress.py --country KR --dry-run   # 계획만 출력
python3 scripts/collect_globalping_egress.py --country KR             # 한국 프로브 수집
GLOBALPING_TOKEN=... python3 scripts/collect_globalping_egress.py         # 전체 중 갱신할 그룹
```

- 실행할 때마다 **갱신이 필요한 그룹만** 측정한다. 행이 없거나 `--stale-after`(기본 7일)보다 오래된 그룹이
  대상이다. 가정 회선 그룹을 먼저, 그다음 한 번도 수집하지 않은 그룹, 그다음 오래된 그룹 순으로 측정한다.
- 새로 수집한 그룹은 그 그룹의 이전 행을 교체한다(바뀐 유동 IP가 쌓이지 않게). `--prune-after`(기본 30일)
  동안 다시 관측되지 않은 행은 지운다.
- API는 **프로브 1개당 1점**을 차감한다. 익명 호출은 IP당 시간당 250점이다. 한도에 걸리면 그때까지 모은
  결과를 저장하고 종료 코드 2로 끝난다. GitHub Actions가 2시간마다 한 번씩 실행하므로 전체 5,700여 개를
  처음 채우는 데 약 2일이 걸린다. 러너마다 IP가 다르다고 job을 병렬로 늘려 한도를 늘리지 않는다
  (서비스 rate limit 우회). 빠르게 하려면 저장소 secret `GLOBALPING_TOKEN`을 설정한다.
- 가정 회선은 유동 IP이므로 `observed_at`이 오래된 행은 현재 프로브라고 볼 수 없다.

## 1. 프로브는 누가, 어디서 돌리나

- 자원봉사자 누구나 Docker 컨테이너(`globalping-probe`)를 실행하면 프로브가 된다. VPS, 집 서버,
  라즈베리파이 등 어디서나 된다. 월 $10 이상 후원자는 가정이나 사무실에 둘 하드웨어 프로브를 받을 수 있다.
- 프로브는 API에 바깥으로 연결해 작업을 받는다. 포트를 열지 않는다. 권장 실행 옵션이 `--network host`라서
  측정 트래픽은 **호스트의 공인 IP에서 그대로 나간다**.
- 공개 운영 규칙: 공인 IPv4 하나(또는 IPv6 /64 하나)당 프로브 1개만 허용한다. 한 계정이 같은 ASN·도시에
  등록할 수 있는 프로브는 최대 2개다. VPN·Tor·익명 프록시를 거치는 프로브는 차단한다.
- 프로브 목록의 `tags`에서 `eyeball-network`는 일반 가입자 회선(가정·모바일)이고, `datacenter-network`는
  IDC 회선이다. `u-<GitHub ID>`는 그 사용자가 자기 계정에 등록(adopt)한 프로브라는 뜻이다.
- 2026-12-16 기준 한국 프로브는 40개이고, 그중 KT·SK브로드밴드·LG U+·SKT 등 `eyeball-network` 회선이
  10개 이상이다(`data/relay/globalping-egress.csv`).

## 2. 누구나 HTTP 요청을 보낼 수 있나

- 가입 없이 익명으로 가능하다. `POST /v1/measurements` 한 번으로 전 세계 프로브에서 대상 URL로 요청이 나간다.
- 제한값(`jsdelivr/globalping`의 `config/default.cjs`):
  - 측정 생성: 익명은 시간당 250회, 로그인 사용자는 시간당 500회
  - 측정 1회에 쓸 수 있는 프로브: 익명 50개, 로그인 사용자 500개
  - 측정 타임아웃 30초. 프로브 하나가 동시에 진행하는 테스트는 최대 5개
- HTTP 측정 옵션(`jsdelivr/globalping-probe`의 `src/command/http-command.ts`):
  - 메서드는 `GET`, `HEAD`, `OPTIONS`만 허용한다(기본값 `HEAD`). **POST나 요청 본문은 보낼 수 없다.**
  - 프로토콜은 `HTTP`, `HTTPS`, `HTTP2`
  - `host`, `path`, `query`, 임의 `headers`, `port`, `resolver`를 지정할 수 있다.
  - 응답 본문은 10,000자까지만 수집한다(`undici.ts`의 `DOWNLOAD_LIMIT`). 응답 헤더도 10,000자에서 자른다.
  - User-Agent는 `globalping probe (https://github.com/jsdelivr/globalping)`로 고정된다(`undici.ts:410`).
    요청자가 `headers`에 User-Agent를 넣어도 바뀌지 않는다. 프로브는 요청자 헤더를 먼저 넣은 뒤 `user-agent`,
    `host`, `connection`을 덮어쓴다(`undici.ts`의 `dispatch` 호출). 2026-12-16에 실제 측정으로도 확인했다
    (`2gPqeYqAn0YluvOSC00021h06`: `User-Agent: Mozilla/5.0 test`를 요청 → httpbin에는 `globalping probe`로 도착,
    함께 넣은 `X-Test: hello`는 그대로 도착).
  - **User-Agent 외의 헤더는 요청자 마음대로 넣을 수 있다**(최대 128개, 값 8KB). API와 프로브 어디에도
    `X-Forwarded-For`·`X-Real-IP` 같은 전달 헤더를 거르는 코드가 없다. 공개 echo 서비스(httpbin,
    postman-echo)는 자기 프록시에서 이 헤더를 지워서 실제 도착 여부는 확인하지 못했다. 대상 앱이
    전달 헤더를 신뢰하면 앱 로그의 클라이언트 IP가 요청자가 지정한 값으로 찍힐 수 있다.
  - `target`과 `request.host`를 따로 줄 수 있다(`httpSchema`가 IP·도메인을 둘 다 허용). 즉 실제 접속 대상은
    IP로, `Host` 헤더는 임의 도메인으로 보낼 수 있다. 가상호스팅 라우팅을 요청자가 고르는 셈이고, 대상의
    도메인 기반 opt-out(아래 5절 #971)을 피하는 경로가 된다.
  - 2026-12-16부터 프로브의 HTTP 요청에는 **측정 ID 헤더가 붙는다**(`globalping-probe` PR #444, 머지됨).
    요청자가 끌 수 없으며, 요청받은 서버는 이 헤더로 해당 요청을 특정 측정으로 역추적할 수 있다(5절 #971).
- 차단 장치:
  - 사설 IP는 대상으로 지정할 수 없다.
  - 악성 도메인·IP 목록을 대상에서 막는다(`src/lib/malware/`). 같은 목록에 있는 IP는 API 접근 자체도 막는다
    (`src/lib/http/middleware/blacklist.ts`).
  - **HTTP 요청 WAF**: OWASP CRS 규칙 일부로 공격 페이로드가 담긴 요청을 프로브에 보내기 전에 막는다
    (`config/default.cjs`의 `httpRequestWaf`, `src/measurement/schema/http-request-waf.ts`). 2026-12-14 코드
    기준 `enabled: true`이고 production 설정에서 끄지 않는다. 다만 **오류가 나거나 200ms 안에 검사가 끝나지
    않으면 검사 없이 통과시킨다(fail open)**. 대기 중인 검사가 64개를 넘을 때도 검사하지 않는다.
    운영 서버에 실제로 적용됐는지는 직접 확인하지 않았다.

## 3. 실측: 121.141.126.21은 Globalping 프로브인가

맞다(2026-12-15 측정 시점 기준).

- KISA whois 결과: KT KORNET(AS4766)이 고객에게 할당한 `121.141.126.0/24`(네트워크 구분 CUSTOMER),
  주소는 서울 강서구 화곡동이다. 역방향 DNS는 없다.
- 프로브 목록에는 IP가 나오지 않는다. 그래서 KT(AS4766) 프로브 전체에서 `https://ifconfig.me/ip`로 HTTP GET을
  보내 각 프로브의 출발지 IP를 확인했다.

```sh
curl -s -X POST https://api.globalping.io/v1/measurements -H 'content-type: application/json' \
  -d '{"type":"http","target":"ifconfig.me","locations":[{"magic":"AS4766","limit":20}],
       "measurementOptions":{"protocol":"HTTPS","request":{"method":"GET","path":"/ip"}}}'
# 이어서 GET https://api.globalping.io/v1/measurements/<id>
```

| 도시 | 태그 | 출발지 IP |
|---|---|---|
| Seoul | eyeball-network, u-Royna2544 | **121.141.126.21** |
| Seoul | eyeball-network, u-kappa-aka | 220.120.65.245 |
| Cheonan | eyeball-network, u-gunu3371 | 210.204.157.138 |
| Suwon | eyeball-network, u-soop-probe | 110.70.55.51 |
| Seoul | eyeball-network | 14.38.204.28 |
| Seoul | eyeball-network | 125.147.95.137 |

가정 회선은 유동 IP일 수 있으므로 이 매핑은 측정 시점에만 유효하다.
같은 방법으로 특정 IP가 프로브인지 확인할 수 있다. 해당 ASN의 프로브에서 IP 확인 서비스로 요청을 보내면 된다.
2026-12-16에 `collect_globalping_egress.py --country KR`로 다시 수집했을 때도 같은 프로브가 같은 IP였다.

## 4. 측정 이력은 남나, 누가 볼 수 있나

- 측정 결과는 Redis에 **7일** 동안 저장된다(`config/default.cjs`의 `resultTTL`).
- 측정 API는 생성(`POST /v1/measurements`)과 ID로 하나를 조회(`GET /v1/measurements/{id}`)하는 것뿐이다.
  **전체 측정을 나열하거나 검색하는 공개 API는 없다.** 조회에 인증은 필요 없다. 측정 ID에는 영숫자 16자
  난수가 들어가서(`src/measurement/id.ts`) 추측할 수 없다.

| 입장 | 확인할 수 있는 것 |
|---|---|
| 일반 사용자 | 자기가 만든 측정 ID의 결과만 볼 수 있다. 남의 측정 이력은 볼 수 없다. |
| 프로브 운영자 | 프로브 로그에 `http request <측정ID> received.`가 찍힌다(`globalping-probe/src/probe.ts:184`, 대상 URL은 없음). 7일 안에 그 ID로 API를 조회하면 대상과 결과를 볼 수 있다. 요청자의 신원은 나오지 않는다. |
| 요청을 받은 서버 | 접근 로그에 프로브 IP와 고정 User-Agent `globalping probe (...)`가 남는다. 2026-12-16부터는 측정 ID 헤더도 함께 온다(`globalping-probe` PR #444). 그 ID를 7일 안에 API로 조회하면 자신에게 온 측정의 대상·결과를 확인할 수 있다. |
| jsDelivr(운영사) | 요청자의 IP·계정과 측정을 연결하는 정보는 운영사만 가진 것으로 보인다(소스로 확인하지 않음). |

확인하지 못한 것: 로그인 사용자의 대시보드에 자기 측정 이력이 나오는지, 운영사 내부 로그의 보관 기간.
프로브 로그는 API로도 전송되므로(`globalping-probe/src/lib/logger.ts`) 프로브를 등록한 운영자가 대시보드에서
로그를 볼 가능성이 있지만 확인하지 않았다.

## 5. 악용 사례와 위험

### 확인된 사례와 공식 대응
- **프로브 운영자가 신고를 받은 사례**(2026년, 중국어 블로그 "从 Abuse 邮件溯源至 Globalping"):
  Hetzner 서버에서 프로브를 돌리던 운영자가 CERT-Bund로부터 abuse 신고를 받았다. 프로브 로그의 측정 ID를
  API로 조회해 보니, 신고 내용(대상 `gw.netnut.net`, `85.17.70.16:5959`)이 누군가 요청한 Globalping 측정과
  일치했다. 남이 시킨 트래픽이 프로브 운영자의 IP로 찍힌다는 위험이 실제로 일어난 사례다.
- **GitHub issue #957 "Prevent misuse of HTTP measurements"**(2026-12-02 등록, Backlog 상태): 구체적인 사건이나
  통계는 적혀 있지 않다. 다음 대책을 제안한다.
  - OWASP CRS 기반 WAF로 공격 페이로드를 차단한다(위 2절에서 보듯 코드에는 이미 들어갔다).
  - 도메인·IP만 지정한 HTTP 측정은 계속 익명으로 허용하고, **path·query·headers·Host를 지정하는 측정은
    로그인한 사용자만** 쓰게 한다(시행일은 미리 공지 예정).
  - 차단된 요청을 계정별로 추적한다.

- **jsdelivr/globalping#971**(2026-12-16, windshock 제안 → 같은 날 **CLOSED**): 대상 운영자가 요청을 추적할 수
  있게 해 달라는 제안이다. HTTP 측정 요청마다 측정 ID 헤더를 넣고, 도메인 소유자가 DNS TXT로 HTTP 측정을
  거부할 수 있게 하고, abuse 신고 절차를 문서화해 달라는 내용이었다. 메인테이너(MartinKolarik) 회신으로
  세 항목이 모두 처리됐다.
  - **측정 ID 헤더: 채택·구현됨.** `jsdelivr/globalping-probe` **PR #444 "feat: add the measurement ID header to
    HTTP requests"**가 2026-12-16에 머지됐다. 이제 프로브의 HTTP 요청에 측정 ID 헤더가 붙어, 요청받은 서버가
    접근 로그에서 그 요청을 특정 측정으로 역추적할 수 있다(7일 안에 그 ID로 API 조회). 4절의 "요청을 받은
    서버" 행이 프로브 IP·고정 User-Agent에 더해 이 헤더까지 보게 된다.
  - **DNS TXT opt-out: 반려.** "User-Agent로 막는 편이 더 쉽다"며 TXT 메커니즘 대신 User-Agent 차단 방법을
    문서화하기로 했다. 이슈에 달린 보강 코멘트(abdullah-jfreaks)가 TXT opt-out의 허점을 정확히 짚었다. HTTP
    측정은 `target`을 IP로 두고 `request.host`에 임의 도메인을 넣을 수 있어서(`httpSchema`가 둘 다 허용),
    API가 `target`의 TXT만 검사하면 opt-out한 도메인을 `request.host`에 실어 그 origin의 IP로 보내면 그대로
    통과한다. 게다가 IP로만 접근되는 origin은 TXT를 걸 도메인 자체가 없다. 이는 2절의 "User-Agent 외 헤더
    (Host 포함)는 요청자가 지정할 수 있다"와 같은 뿌리다.
  - **abuse 신고 절차: 문서화 예정.**

### 판단
- "공격자가 Globalping을 많이 쓴다"는 공개된 통계나 보고서는 찾지 못했다. 일반적인 가정용 프록시(residential
  proxy) 악용 보고서들도 Globalping을 언급하지 않는다.
- 공격 도구로서 Globalping은 제약이 크다. GET·HEAD·OPTIONS만 되고, POST나 요청 본문을 보낼 수 없다. 응답은
  10KB에서 잘린다. 시간당 횟수가 제한되고 User-Agent가 고정이라 쉽게 식별된다. 상용 가정용 프록시보다 훨씬
  불편하다.
- 그래도 현실적인 악용 시나리오는 있다.
  - GET 한 번으로 터지는 취약점(경로 순회, URL 파라미터 SQLi나 명령 주입, 알려진 CVE 확인용 요청)을 가정용 IP
    수백 개에서 분산해 시도. WAF가 알려진 패턴을 걸러도 fail-open 구조이고, 우회 페이로드가 나올 여지가 있다.
  - IP나 국가 기반 접근 통제, 지역 차단 우회 확인, 국가별 응답 차이 정찰
  - 저강도 분산 요청(측정 1회에 프로브 50~500개)
  - 그 결과로 프로브 운영자가 abuse 신고와 IP 평판 하락을 떠안는다.

### 방어 측 대응
- User-Agent 룰의 한계: 정상 프로브는 이 문자열을 바꿀 수 없다. 하지만 (1) Globalping과 무관한 누구나 이
  문자열을 흉내 낼 수 있고, (2) 코드를 고친 프로브(운영 규칙 위반)는 다른 값을 보낼 수 있다. 또 ping·traceroute·
  DNS·mtr 측정에는 User-Agent 자체가 없다. 그래서 User-Agent와 출발지 IP(`data/relay/globalping-egress.csv`)를
  함께 본다. 둘 다 맞으면 Globalping 경유일 가능성이 높고, 문자열만 맞고 IP가 프로브가 아니면 흉내 낸 것을 의심한다.
- 웹서버나 WAF에서 User-Agent `globalping probe`로 식별하고, 필요하면 차단하거나 rate-limit을 건다.
  고정 문자열이라 위조된 것이 아니라면 신뢰할 수 있는 식별자다. 룰은 `queries/manual/`에 있다.
- 출발지 IP가 `data/relay/globalping-egress.csv`에 있으면 "Globalping 프로브를 거친 요청일 수 있다"는
  맥락으로만 쓴다. 차단 목록에 넣지 않는다(프로브 운영자는 요청자가 아니고, 가정 회선 IP는 바뀐다).
- "가정용 IP에서 왔으니 실제 사용자"라는 가정을 하지 않는다.
- 자기 회선에서 프로브를 돌린다면, 남의 요청이 자기 IP로 나간다는 점을 받아들여야 한다. 신고가 오면 로그의
  측정 ID를 7일 안에 API로 조회해서 확인한다.

## 출처

- <https://github.com/jsdelivr/globalping>, <https://github.com/jsdelivr/globalping-probe> (README와 소스)
- <https://github.com/jsdelivr/globalping/issues/957>
- <https://github.com/jsdelivr/globalping/issues/971> (traceability 제안, CLOSED)
- <https://github.com/jsdelivr/globalping-probe/pull/444> (측정 ID 헤더, 머지됨)
- <https://aoang.x2ox.com/2026/abuse-report-globalping/>
- <https://blog.globalping.io/how-secure-is-running-globalping-probes/>
- <https://arxiv.org/html/2411.00124v3> (Globalping 논문)
