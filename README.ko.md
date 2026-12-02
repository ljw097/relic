# Relic

[English](README.md) | **한국어**

Relic은 리버싱과 포너블(pwn) 문제를 풀 때 쓰려고 만들고 있는 디스어셈블러·디컴파일러입니다.
GUI는 PySide6, 명령어 디코딩은 capstone을 쓰고, 그 위에 올라가는 분석기·디컴파일러·디버거는 전부 직접
만들었습니다.

목표는 솔직히 좀 거창합니다. IDA Pro + Hex-Rays만큼, 할 수 있다면 그보다 낫게 만드는 겁니다. 아직 거기까지는
멀었지만, x86-64나 ARM 바이너리를 열어서 함수를 훑어보고, 이름을 붙이고, 의사 코드를 읽고, 디버거로
오버플로 오프셋을 재는 정도는 지금도 충분히 됩니다. 현재 버전은
[1.11.0](https://github.com/ljw097/relic/releases/tag/v1.11.0)입니다.

![Relic 디버거: vuln()에서 gets() 직후에 멈춘 화면. 입력한 AAAA…가 레지스터와 스택 telescope에 보인다](docs/screenshots/debugger.png)

## 설치

[릴리스 페이지](https://github.com/ljw097/relic/releases/tag/v1.11.0)에서 운영체제에 맞는 실행 파일을 받아
실행하면 됩니다. 설치 과정은 없습니다.

- **Windows**: `relic-<버전>-windows-x86_64.exe`
- **Linux**: `relic-<버전>-linux-x86_64.tar.gz` (안에 `relic` 파일 하나)
- **macOS**: Apple 실리콘은 `relic-<버전>-macos-arm64.zip`, Intel은 `-macos-x86_64.zip`이고 안에 `Relic.app`이
  들어 있습니다. 서명이 안 되어 있어서 처음 한 번은 오른쪽 클릭 후 "열기"를 골라야 합니다.

릴리스마다 `SHA256SUMS` 파일이 있고, 릴리스 노트 끝에도 같은 해시가 있습니다. 받은 파일은
`sha256sum -c SHA256SUMS --ignore-missing`(macOS는 `shasum -a 256 -c SHA256SUMS`)로 확인할 수 있습니다.

처음에는 빈 창으로 열립니다. File > Open(`Ctrl+O`)이나 File > Open Recent로 열거나, 파일을 창에 끌어다
놓으면 됩니다. 같은 실행 파일로 아래에 나오는 명령도 쓸 수 있습니다(`relic info FILE`,
`Relic.exe decompile FILE` 등).

Python 3.10 이상이 있다면 릴리스 페이지의 wheel을 설치해도 됩니다.

```sh
python3 -m venv .venv
.venv/bin/pip install https://github.com/ljw097/relic/releases/download/v1.11.0/relic_re-1.11.0-py3-none-any.whl
.venv/bin/relic
```

소스에서 바로 실행하려면:

```sh
git clone https://github.com/ljw097/relic && cd relic
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

분석과 디컴파일은 어느 운영체제에서나 똑같이 됩니다. 몇몇 기능은 따로 필요한 것이 있습니다.

- 디버거는 `gdb`가 있어야 합니다(`sudo apt install gdb`). ARM, MIPS 같은 다른 아키텍처 바이너리를
  디버깅하려면 `gdb-multiarch`와 `qemu-user`도 설치하세요.
- 어셈블리를 입력해서 패치하는 기능(`Ctrl+Alt+A`)은 keystone이 필요합니다. `pip install 'relic-re[asm]'`로
  따로 설치합니다.

## 버전 규칙

릴리스는 [유의적 버전(Semantic Versioning)](https://semver.org/lang/ko/)을 따릅니다. 공개 인터페이스는
명령과 그 옵션, `--json` 출력, 스크립팅·플러그인 API([docs/scripting.md](docs/scripting.md)), 프로젝트
파일입니다. MAJOR 버전은 이것들을 호환되지 않게 바꿀 수 있고, MINOR 버전은 기능을 더하고, PATCH 버전은 버그만
고칩니다. 이전 버전의 프로젝트 파일은 계속 열립니다. 의사 코드와 리스팅 텍스트는 인터페이스가 아닙니다. 릴리스마다
나아집니다. 릴리스별 변경 사항은 [docs/releases](docs/releases/)에 있습니다.

## 할 수 있는 것

| | |
|---|---|
| ![리스팅](docs/screenshots/listing.png) | ![그래프](docs/screenshots/graph.png) |
| 리스팅. 문자열 참조는 주석으로, 호출 대상은 이름으로 보입니다 | CFG 그래프. 분기가 성립하는 쪽은 초록, 아닌 쪽은 빨강이고 루프로 돌아가는 간선은 옆으로 돌아갑니다 |
| ![의사 코드](docs/screenshots/pseudocode.png) | ![취약점](docs/screenshots/vulns.png) |
| 의사 코드. 점프 테이블이 `switch`로 돌아왔습니다 | Vulns 탭. 포맷 스트링 버그, `gets()` 호출, ret2win 후보가 보입니다 |

(스크린샷은 모두 [`tests/src/vuln.c`](tests/src/vuln.c)를 빌드한 바이너리입니다.)

**파일 형식.** ELF(실행 파일, 공유 라이브러리, `.o`, 코어 덤프), PE, Mach-O(유니버설 파일 포함), COFF 객체,
`.a` 아카이브 멤버, Intel HEX와 S-record, raw 덤프를 엽니다. raw 펌웨어는 적재 주소를 추정해 줍니다
(`--base auto`).

**아키텍처.** x86, x86-64, ARM/Thumb, AArch64, MIPS32(빅·리틀 엔디언), MIPS64, RISC-V, PowerPC 32/64비트는
의사 코드까지 나옵니다. 그 밖에 몇 가지는 디스어셈블만 됩니다.

**분석.** 함수와 CFG, 상호 참조, 문자열, 점프 테이블을 찾고, stripped 바이너리에서도 `main`을 찾습니다.
어떤 컴파일러와 libc로 빌드했는지도 알려 줍니다. 정적 링크된 stripped 바이너리에서는 FLIRT 방식 바이트
시그니처로 libc 같은 라이브러리 함수를 알아봅니다. 시그니처 파일은 설치된 툴체인의 정적 라이브러리로 바로
만들 수 있습니다(`relic sigs build --system`).

**디컴파일러.** 제어 흐름 복원은 기본이고, 메모리 접근 모양을 보고 구조체를 알아냅니다. 타입은 `Y`로 직접
지정할 수도 있습니다. libc와 Windows API 원형을 알고, 부동소수점도 다루며, C 헤더를 가져올 수 있습니다.
매개변수와 그 타입은 함수 자신과 그 함수가 부르는 함수들이 그 값을 어떻게 쓰는지 보고 정하고, 가변 인자 함수는
`...`로 나옵니다. gcc가 조회 표나 computed `goto`로 바꾼 switch도 온전히 복원합니다. 결과는 다시 컴파일할 수 있는
C를 목표로 합니다. 테스트에서 디컴파일 결과를 다시 컴파일해 원본과 똑같이 동작하는지 확인하고, 아래 벤치마크에서는
84개 함수 중 81개가 원본과 같이 동작합니다(Ghidra 75, angr 67).

**자동 이름.** stripped 바이너리의 함수는 코드에 단서가 있으면 이름이 붙습니다. `assert()`에 넘기는 함수
이름(`table_insert`), 함수 이름으로 시작하는 로그 메시지(`"shell_getc: ..."`), `xmalloc`·`usage`·`fatal`·
`j_puts` 썽크 같은 익숙한 모양이 그 단서입니다. 변수는 쓰이는 모양대로 이름이 붙습니다.
`fd = open(path, ...)`, `len = strlen(str)`, `FILE *fp`, `home = getenv("HOME")`, 루프 카운터 `i`·`j`,
`lines = count_lines(...)` 같은 식입니다. 직접 붙인 이름이 항상 우선입니다. 이름을 왜 그렇게 붙였는지는
`relic funcs`로 볼 수 있고, View ▸ Automatic names(또는 `--no-auto-names`)를 끄면 원래 이름으로 돌아갑니다.

**GUI.** 이름 바꾸기, 주석, xref, 검색, 북마크, 바이트 패치, 되돌리기처럼 IDA에서 손에 익은 기능은 대부분
있고, 단축키도 되도록 IDA와 같게 맞췄습니다.

**디버거.** 밑에서는 gdb(GDB/MI)가 돌고, 화면은 pwndbg처럼 꾸몄습니다. 로컬 실행, gdbserver 원격 연결,
qemu-user로 다른 아키텍처 실행, 실행 중인 프로세스에 붙기가 되고, 레지스터·스택 telescope·메모리 맵·
glibc 힙 청크를 볼 수 있습니다.

**스크립팅.** GUI 안의 Python 콘솔, 일괄 실행용 `relic script`, 플러그인이 있습니다.

**포너블 도우미.** checksec, 위험한 함수 호출, 상수가 아닌 포맷 문자열, 폭 지정 없는 `scanf("%s")`,
ret2win 후보를 찾아 줍니다. IDA에는 기본으로 없는 기능이라 따로 넣었습니다.

**바이너리 비교.** `relic diff OLD NEW`는 BinDiff처럼 두 빌드의 함수를 짝지어서, 어떤 함수가 바뀌었고
어떤 함수가 새로 생기거나 없어졌는지 알려 줍니다. stripped 바이너리에서도 되기 때문에, 패치가 무엇을
고쳤는지 알아볼 때 여기서 시작하면 됩니다. `--port`를 주면 붙여 둔 이름, 주석, 변수 이름을 새 빌드로 옮겨 줍니다.

### IDA와 비교하면 어디쯤인지

정확히 잰 값이 아니라 제 어림값입니다. 영역마다 "IDA가 하는 일 중에서 Relic이 비슷한 수준으로 하는 비율"로
보시면 됩니다. 전체 값은 영역별 가중 평균이고, 가중치는 실제로 리버싱할 때 그 영역이 저한테 얼마나 중요한지로
정했습니다. 지금은 **약 94%**입니다.

| 영역 (가중치) | 진행률 | 비고 |
|---|---|---|
| 파일 형식 (8) | 100% | Objective-C 메타데이터까지 읽는 Mach-O 포함(의사 코드에 `[obj msg:arg]`) |
| 프로세서 (8) | 100% | 디컴파일: x86/x64, ARM/Thumb, AArch64, MIPS32/64, RISC-V, PowerPC 32/64. 디스어셈블만: SPARC, SystemZ, M68K, SH, TriCore, eBPF, WebAssembly |
| 자동 분석 (14) | 100% | stripped bash 함수의 99.9%, `.eh_frame`을 지워도 99.96%를 찾습니다. brotli, Lua, zstd 벤치마크 빌드에서 F1 0.995~1.000. RTTI로 C++ 클래스 복원, 가상·간접 호출 대상 해석, computed `goto` 테이블, 코드 사이 데이터 구분. bash 분석에 약 7초 |
| 라이브러리 식별 (8) | 100% | 테스트용 stripped 정적 바이너리에서 원래 함수의 83~94%에 이름을 붙이고, 틀린 이름은 없습니다 |
| 타입 시스템 (10) | 99% | libc 플래그는 상수 이름으로(`PROT_READ \| PROT_WRITE`), 헤더의 `#define` 묶음은 열거형으로. 구조체를 값으로 넘기고 돌려받는 것은 x86-64 Linux와 Windows, AArch64, 32비트 ARM(하드·소프트 플로트), RISC-V 32·64, PowerPC 32/64(두 바이트 순서 모두), MIPS(o32와 n64, 정수 필드)에서 됩니다(헤더의 원형으로). 필드 여럿이 레지스터 하나에 들어가는 경우, float 둘이 SSE 레지스터 하나에 들어가는 경우, HFA, 레지스터와 스택에 걸친 구조체도 됩니다. 소프트 플로트 ARM의 libgcc 호출은 보통 `double`/`float` 연산으로 읽습니다. MIPS 실수 연산도 디컴파일합니다(n64 전부, o32는 실수 인자가 앞에 올 때). MIPS에서 실수 필드가 있는 구조체는 아직입니다. 디버그 정보와 비교한 매개변수 타입은 종류와 크기 기준 81%가 맞습니다(angr 72%, Ghidra 41%) |
| 디컴파일러 (20) | 70% | 벤치마크 함수 84개 중 81개는 결과를 다시 컴파일하면 원본과 같은 값을 계산합니다(Ghidra, angr보다 많음). 구조화가 남긴 goto는 코드가 읽기 어려워지지 않는 곳에서 플래그 변수로 바꿉니다(cat 195 → 163, gzip 362 → 228, grep 1087 → 645). `--gotos all`이면 전부 바꿉니다. 남은 것은 대부분 gnulib `quotearg` 같은 큰 상태 기계에 있습니다. 변수는 아직 소스보다 많이 남깁니다(같은 값의 복사는 합쳐서 -O2에서 지역 변수 15% 감소). SSE/AVX는 intrinsic으로, x87은 `long double`까지 됩니다 |
| 대화형 UI (12) | 100% | |
| 스크립팅·확장 (8) | 100% | |
| 디버거 (7) | 100% | Windows 프로그램은 wine에서 Windows용 gdbserver.exe로 |
| 프로젝트·협업 (5) | 100% | 스냅숏, 버전 기록, 병합, Lumina 방식의 이름 공유 |

영역마다 어디까지를 100%로 보는지, 무엇이 남았는지는 [TODO.md](TODO.md)에 적어 두었습니다.
끝낸 작업의 기록은 [docs/history.md](docs/history.md)에 있습니다.

### 다른 오픈소스 도구와의 비교

brotli, Lua, zstd(와 Relic의 테스트 프로그램)를 -O0/-O2, x86-64/AArch64로 빌드해 strip한 뒤
Ghidra, angr, RetDec, radare2, LIEF와 비교했습니다. 방법, 전체 수치와 한계는
[docs/benchmarks.md](docs/benchmarks.md)에 있습니다(영어). 요약하면, 함수 탐지는 코드 분석기 중 Relic이 가장
정확하고 angr, Ghidra보다 빠르며, 의사코드는 올바른 C인 비율과 원본과 같이 동작하는 비율이 가장 높고 자료형도 가장 잘 맞습니다.
함수당 디컴파일 속도는 Ghidra가 빠르고, 데이터 흐름은 angr 결과가 소스에 가장 가깝습니다.

![빌드별 함수 탐지 F1: Relic은 모든 빌드에서 0.995–1.000, angr 0.89–0.97, Ghidra는 -O0에서 0.98·-O2에서 0.73–0.79, radare2 0.73–0.90, LIEF는 .eh_frame이 있으면 0.998, 없으면 0.018](docs/benchmarks/detection-f1.svg)

![함수 탐지 시간: Relic 빌드당 7–14초, angr 19–50초, radare2 5–19초, Ghidra 43–257초](docs/benchmarks/detection-time.svg)

![의사코드가 올바른 C인 함수의 비율: brotli Relic 82%, RetDec 82%, Ghidra 69%, angr 49%; zstd Relic 95%, RetDec 83%, Ghidra 69%, angr 41%; lua Relic 98–99%, Ghidra 95–97%, RetDec 92–97%, angr 88–91%; radare2 0%](docs/benchmarks/decompiler-valid-c.svg)

![함수당 디컴파일 시간: Ghidra 5–192ms, Relic 95–333ms, angr 151–2,007ms](docs/benchmarks/decompiler-time.svg)

디컴파일 결과를 다시 컴파일해서도 평가했습니다. 원본과 같은 값을 계산하는지(함수마다 입력 40개로 원본과
비교), 제어 흐름과 데이터 흐름이 소스와 얼마나 비슷한지, 자료형이 디버그 정보와 얼마나 맞는지입니다.

![디컴파일 결과 품질: 문법 유효성 Relic 94%, RetDec 89%, Ghidra 84%, angr 70%; 동작 동치성 Relic 96%, Ghidra 89%, angr 80%, RetDec 44%; 제어 흐름 유사도 Relic 56%, Ghidra 54%, angr 53%, RetDec 51%; 데이터 흐름 유사도 angr 52%, Relic 48%, Ghidra 48%, RetDec 37%; 자료형(종류와 크기) Relic 81%, angr 72%, Ghidra 41%, RetDec 17%; 자료형(정확) Relic 48%, angr 31%, Ghidra 26%, RetDec 7%](docs/benchmarks/decompiler-quality.svg)

## CLI

대부분의 기능은 GUI 없이도 쓸 수 있습니다. 자주 쓰는 명령:

```sh
relic info      ./chall              # 헤더, 섹션, 링크된 라이브러리, 컴파일러
relic checksec  ./chall              # 보호 기법(NX, PIE, 카나리, RELRO 등)
relic funcs     ./chall              # 함수 목록
relic disasm    ./chall main
relic decompile ./chall main
relic vulns     ./chall              # 취약점 후보
relic strings   ./chall -g bin/sh    # 부분 문자열로 거르기(대소문자 무시)
relic xrefs     ./chall menu         # 이 주소를 참조하는 곳
relic classes   ./app                # RTTI로 복원한 C++ 클래스: 기반 클래스, vtable, 가상 메서드
```

자주는 아니지만 알아 두면 편한 명령:

```sh
relic decompile ./chall -a -o chall.c            # 바이너리 전체를 C 파일 하나로
relic decompile ./chall main --gotos all         # goto를 하나도 남기지 않고(대신 플래그 변수)
relic decompile ./chall main --header chall.h    # 직접 작성한 구조체 선언을 적용해서
relic cfg       ./chall classify | dot -Tsvg > cfg.svg
relic search    ./chall --bytes '48 8b ?? 05'    # --text, --imm 0x186a0, --insn 'call.*system'도 가능
relic patch     ./chall main+0x2f --invert       # 조건 분기를 뒤집어 ./chall.patched로 저장
relic script    ./chall rename_all.py
relic sigs build /usr/lib/x86_64-linux-gnu/libc.a -o ~/.relic/sigs/glibc-x64.sig
relic project   ./chall commit -m "named the parser"
relic diff      ./chall ./chall_fixed            # 패치로 바뀐 함수 (-f FUNC: 어떻게 바뀌었는지)
relic disasm    sc.bin --arch x64 --base 0x1000 -n 30   # 셸코드 같은 raw 데이터
```

주소는 `0x401000`, `401000`, `main`, `main+0x10` 중 어떤 형식으로 써도 됩니다.
명령별 옵션은 `relic <명령> -h`로 확인할 수 있습니다.

### 예시

`tests/src/vuln.c`를 `-no-pie -fno-stack-protector`로 빌드한 뒤 실행하면:

```
$ relic vulns vuln64.out
[high  ] 0x4014d0 show_note            format-string   printf() called with a non-constant format string
[high  ] 0x40162e vuln                 dangerous-call  gets() never checks bounds: stack/heap overflow
[info  ] 0x401296 win                  win-function    win runs system("/bin/sh") - ret2win target?
[info  ] 0x4012a8 win                  dangerous-call  system() call
[info  ] 0x401511 del_note             dangerous-call  free() call (check for UAF / double free)
[info  ] 0x401531 del_note             dangerous-call  free() call (check for UAF / double free)
```

같은 소스를 `-fstack-protector-strong -pie -O1`로 빌드해 디컴파일하면:

```
$ relic decompile vuln64_pie.out vuln
void vuln(void)
{
    char buf_58[72];  // ret-0x58
    // stack canary at ret-0x10 (check hidden)

    puts("name?");
    gets(buf_58);
    __printf_chk(1, "hello %s (%d)\n", buf_58, checksum(buf_58));
}
```

지역 변수 이름의 숫자는 그 변수가 반환 주소 슬롯에서 몇 바이트 아래에 있는지를 나타냅니다.
`buf_58`은 반환 주소보다 0x58바이트 아래에서 시작하므로, 버퍼 시작부터 0x58바이트를 채우면 그다음 8바이트가 반환 주소입니다.
다만 이 빌드에는 `ret-0x10` 위치에 스택 카나리가 있어(버퍼 72 = 0x58 − 0x10바이트 바로 위), 그대로 덮어쓰면
함수가 반환하기 전에 카나리 검사에 걸립니다. 카나리를 유출해 같은 값으로 채우거나, 카나리가 없는 빌드여야 합니다.
포너블에서는 이 오프셋 표기가 가장 유용합니다.

구조체도 자동으로 복원합니다. 아래는 전역 배열 `notes`의 원소가 가리키는 구조체로,
이 배열을 쓰는 모든 함수가 같은 구조체 정의를 공유합니다.

```
$ relic decompile vuln64.out add_note
struct s_notes {  // recovered, 12 bytes
    char *f_0;
    int f_8;
};
...
        notes[i] = malloc(16);
        notes[i]->f_0 = malloc(size);
        notes[i]->f_8 = size;
```

GUI에서 `N`으로 이 구조체를 `struct note { char *data; int size; }`처럼 고치면 다른 함수의 의사 코드에도 바로 반영됩니다.

패치가 무엇을 바꿨는지 알고 싶으면 두 빌드를 비교합니다. 아래 `chall_fixed`는 같은 소스에서 `gets`를 `fgets`로
바꾸고 함수 하나를 더한 것이고, `chall`처럼 strip했습니다.

```
$ relic diff chall chall_fixed
17 matched (16 identical, 1 changed), 1 added, 0 removed

similar         old         new  how      name
  92.0%      40160c      40160c  calls    sub_40160c

added:
      401708  sub_401708  (25 bytes)

$ relic diff chall chall_fixed -f sub_40160c -d
sub_40160c: 0x40160c -> 0x40160c, 92% alike (matched by calls)
--- old:sub_40160c @ 0x40160c
+++ new:sub_40160c @ 0x40160c
@@ -1,8 +1,8 @@
 void sub_40160c(void)
 {
-    char buf_48[64];  // ret-0x48
+    char line[64];  // ret-0x48
 
     puts("name?");
-    gets(buf_48);
-    printf("hello %s (%d)\n", buf_48, sub_401539(buf_48));
+    fgets(line, 64, stdin);
+    printf("hello %s (%d)\n", line, sub_401539(line));
 }
```

함수는 주소를 지운 코드로 비교하므로 위치만 옮겨진 함수는 같은 것으로 봅니다. 짝은 똑같은 코드, 이름, 호출
그래프(이미 짝지은 함수의 호출 대상과 호출자), 유사도 순서로 찾습니다. `-d` 없이 `-f`만 주면 의사 코드 대신
명령어를 비교하고, `--json`은 결과 전체를 스크립트에 넘기기 좋게 출력합니다. GUI에서는 File > Compare with older
build가 같은 목록과 함수별 diff(명령어 또는 의사 코드)를 보여 주고, 함수를 두 번 클릭하면 그리로 갑니다.

이미 분석해 둔 프로그램의 새 버전이 나오면 `--port`로 작업한 것을 옮길 수 있습니다. 짝지은 함수마다 이름(직접
붙인 이름, 새 빌드가 stripped면 옛 빌드의 심벌), 바뀌지 않은 명령어에 단 주석·북마크·숫자 표시 형식, 변수
이름과 타입(코드가 똑같으면 전부, 바뀌었으면 인자만)이 넘어갑니다. 바뀌지 않은 명령어가 쓰는 전역 변수에도 옛
이름이 붙습니다. 새 빌드에 이미 있는 것은 `--overwrite`를 주지 않는 한 그대로 두고, 결과는 새 빌드의 프로젝트
파일에 저장합니다(`--no-save`면 목록만 보여 줍니다). GUI에서는 File > Port from older build, 스크립트에서는
`port_from("old_build")`입니다. 예를 들어 `chall`에서 함수 세 개와 `notes` 배열에 이름을 붙이고 `read_name`에
주석 세 개를 달았는데 그중 하나가 패치로 바뀐 `gets` 호출에 있었다면 이렇게 나옵니다.

```
$ relic diff chall chall_fixed --port
0x40133b  add_note
0x401539  hash_string
0x40160c  read_name
0x4040a0  notes  (global)
ported 3 function name(s), 1 global(s), 2 comment(s), 1 on changed code not placed
saved chall_fixed.relic.json
```

## GUI

```sh
relic ./chall          # relic gui ./chall과 같음
```

처음 쓸 때의 흐름은 이렇습니다.

1. 바이너리를 열면 백그라운드에서 분석이 돌고, 끝나면 `main`으로 이동합니다. stripped 바이너리에서도 `main`을 찾습니다.
2. 왼쪽 함수 목록에서 더블클릭하면 그 함수로 가고, `call`의 대상을 더블클릭하면 호출된 함수로 따라갑니다. `Esc`로 돌아옵니다.
3. `Space`는 그래프, `Tab`은 의사 코드, `Ctrl+H`는 헥스 뷰입니다. 뷰를 바꿔도 커서 위치는 유지됩니다.
4. 읽으면서 `N`으로 이름을, `;`로 주석을 달고 `Ctrl+S`로 저장합니다. 바이너리 옆의 `<binary>.relic.json`에 저장되며,
   분석 결과 자체가 아니라 사용자가 한 편집(이름, 주석, 타입, 패치 등)만 저장합니다. 분석은 열 때마다 다시 합니다.
5. 포너블 문제라면 하단의 Vulns와 Checksec 탭을 먼저 확인해 보세요.

### 단축키

IDA를 써 봤다면 대부분 같은 키입니다.

| 키 | 동작 |
|---|---|
| `G` | 주소 / 심볼로 이동 |
| `Esc` / `Ctrl+Enter` | 뒤로 / 앞으로 |
| `Space` | 리스팅 ↔ 그래프 |
| `Tab`, `F5` | 리스팅 ↔ 의사 코드 |
| `Ctrl+H` | 헥스 뷰 |
| `N` | 이름 바꾸기 (의사 코드에서는 변수, 구조체, 필드도) |
| `;` / `:` | 주석 / 반복 주석(그 주소를 참조하는 곳마다 보임) |
| `Y` | 타입 지정 (`char *`, `struct note *` 등) |
| `X` | 상호 참조(xref) |
| `U` / `C` / `D` / `A` / `*` | 정의 해제 / 코드로 / 데이터로 / 문자열로 / 배열로 |
| `P` / `Ctrl+Delete` | 함수 만들기 / 지우기 |
| `H` / `R` / `B` | 숫자 표시를 16진↔10진 / 문자 / 2진으로 |
| `Alt+B` / `Alt+T` / `Alt+I` / `Ctrl+Alt+I` | 바이트 패턴 / 텍스트 / 즉칫값 / 명령(정규식) 검색 |
| `Ctrl+Z` / `Ctrl+Shift+Z` | 실행 취소 / 다시 실행 |
| `Alt+M` / `Ctrl+M` | 북마크 추가 / 북마크 목록 |
| `Ctrl+F` | 함수 목록 |
| `Ctrl+Shift+G` | 현재 함수의 호출 그래프 |
| `Ctrl+Shift+S` | 구조체 창 |
| `Ctrl+Shift+P` / `Alt+F7` | Python 콘솔 / 스크립트 파일 실행 |
| `Shift+F5` | 시그니처 창 |
| `Ctrl+Alt+P` / `Ctrl+Alt+N` / `Ctrl+Alt+J` / `Ctrl+Alt+A` | 바이트 패치 / NOP으로 채우기 / 조건 분기 뒤집기 / 어셈블리로 패치 |
| `F9` / `Shift+F9` / `Ctrl+F2` | 디버거 실행·계속 / `main`에서 멈추게 시작 / 중지 |
| `F7` / `F8` / `Ctrl+F7` / `F4` | 한 단계(함수 안으로) / 한 단계(함수 건너뛰기) / 함수 끝까지 / 커서까지 실행 |
| `F2` / `Ctrl+Alt+B` / `Ctrl+Alt+W` | 중단점 / 함수 이름으로 중단점 / watchpoint |
| `Ctrl+Shift+L` | 라이트 / 다크 테마 |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | 글꼴 크게 / 작게 / 기본 크기 |
| `Ctrl+.` | 진행 중인 분석·검색 취소 |

### 디버거

Debug 메뉴(`F9`)를 쓰면 열려 있는 바이너리를 gdb에서 실행합니다. 원격 gdbserver 연결, qemu-user로 다른 아키텍처
바이너리 실행, 실행 중인 프로세스에 붙기는 Debug ▸ Debugger target에서 선택합니다.
디버깅 중인 프로그램의 표준 입출력은 Console 패널로 주고받습니다.
Windows 실행 파일은 Linux에서 wine으로 띄우고 Windows용 `gdbserver.exe`로 디버깅합니다(`sudo apt install wine gdb-mingw-w64-target`).

패널 구성은 pwndbg와 비슷합니다. Registers 패널은 직전 정지 이후 바뀐 값을 강조하고, 포인터는 가리키는 값을 따라가
함께 보여 줍니다. Stack 패널은 telescope 형식이며, 그 밖에 Backtrace, Vmmap, Memory, Breakpoints, Threads, Modules
패널이 있습니다. 값을 더블클릭하면 코드 주소는 리스팅에서, 그 밖의 주소는 Memory 패널에서 엽니다.
바이너리를 패치했다면 디버거는 패치를 적용한 임시 사본을 실행합니다.

#### 따라 해 보기: `vuln()`의 오버플로 오프셋 재기

맨 위 스크린샷을 이 순서대로 찍었습니다. `tests/bins/vuln64.out`은 테스트를 한 번 실행하면 만들어집니다
(`-no-pie -fno-stack-protector` 빌드라 카나리가 없습니다).

1. `relic tests/bins/vuln64.out`으로 열고, Debug ▸ Program arguments에 `5`를 넣습니다. 인자가 있으면 `main`이 `vuln()`을 호출합니다.
2. `vuln`으로 이동해 `F2`로 중단점을 겁니다.
3. `F9`를 두 번 누릅니다. 처음에는 엔트리 포인트에서, 두 번째에는 `vuln`에서 멈춥니다.
4. `call gets` 바로 다음 줄에 커서를 두고 `F4`를 누릅니다. 프로그램이 입력을 기다리면 Console의 stdin 입력란에 `AAAAAAAABBBBBBBB`를 입력합니다.
5. Stack 패널에 `0x4141414141414141`이 보이고, 그 몇 줄 아래에 반환 주소 `main+0x3c`가 보입니다.
6. Memory 패널에 `$rbp-0x40`을 입력하면 버퍼 시작부터 덤프됩니다. 버퍼는 `rbp-0x40`에서 시작하고 저장된 `rbp`(8바이트)
   바로 위가 반환 주소이므로 오프셋은 0x40 + 8 = 0x48입니다. 의사 코드의 `char buf_48[64]; // ret-0x48`과 같은 값입니다.

Console의 `gdb>` 입력란에는 `x/8gx $rsp` 같은 gdb 명령을 그대로 입력할 수 있습니다.
Docker 컨테이너 안에서는 ptrace 권한(`--cap-add=SYS_PTRACE`)이 있어야 gdb가 정상적으로 동작합니다.

## 스크립팅

GUI의 Python 콘솔(`Ctrl+Shift+P`), 플러그인, `relic script`는 모두 같은 API를 씁니다.
`here()`, `goto()`, `rename()`, `comment()`, `functions()`, `xrefs_to()`, `decompile()`, `search()`, `patch()` 등이 있으며,
전체 목록은 [docs/scripting.md](docs/scripting.md)에 있습니다.

플러그인은 `~/.relic/plugins/`(또는 환경 변수 `RELIC_PLUGINS`에 지정한 디렉터리)에 `register(api)` 함수를 정의한
Python 파일을 두면 됩니다.

```python
# ~/.relic/plugins/mark_gets.py
def register(api):
    def run(ns):
        for f in ns["functions"]():
            if "gets(" in ns["decompile"](f):
                ns["comment"](f.addr, "calls gets")
    api.add_action("Mark gets() callers", run, "Ctrl+Alt+G")     # Plugins 메뉴에 항목 추가

    def deco(an, line):                                           # 리스팅의 각 줄에 주석·배경색 지정
        if line.mnemonic == "call" and "gets" in line.operands:
            return {"comment": "unbounded read", "color": "#5a1e1e"}
    api.add_line_decorator(deco)
```

플러그인에서 예외가 발생해도 GUI는 계속 동작하며, 오류 내용은 Python 콘솔에 출력됩니다.

Python 라이브러리로도 쓸 수 있습니다.

```python
from relic.analysis import analyze

an = analyze("./chall")
print(an.checksec())
for v in an.vulns():
    print(v.severity, hex(v.addr), v.message)
```

## 코드 구조

```
relic/
  loader/      ELF / PE / Mach-O / COFF / 코어 덤프 / 펌웨어를 공통 Binary 모델로 적재
  disasm.py    capstone 래퍼
  analysis/    함수·CFG, xref, 문자열, 시그니처, 컴파일러 식별, checksec, 취약점 탐지, 프로젝트 파일
  decompiler/  리프터 → SSA·최적화 → 제어 흐름 구조화 → C 출력 (설계: docs/decompiler-plan.md)
  debugger/    GDB/MI 세션
  gui/         PySide6 창과 뷰
  scripting.py 콘솔·플러그인·relic script가 공유하는 API
  __main__.py  CLI
```

## 테스트

```sh
.venv/bin/pytest -q
.venv/bin/ruff check .
```

테스트는 gcc와 크로스 컴파일러로 샘플 바이너리를 그때그때 빌드합니다. 디컴파일 결과를 다시 컴파일해
원본과 같은 값을 내는지까지 확인합니다. 필요한 컴파일러가 없는 테스트는 건너뛰고(skip),
GUI 테스트는 `QT_QPA_PLATFORM=offscreen`으로 화면 없이 실행합니다.

버그나 이상한 의사 코드를 발견하면 해당 바이너리를 첨부해 이슈로 남겨 주세요.

## 라이선스

MIT
