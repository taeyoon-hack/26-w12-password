# 비밀번호 보안 도구 (`26-w12-password`)

> 실습 안내와 완성 기준은 [`guide.md`](./guide.md)를 참고했습니다.

## 소개

브라우저 내부에서 **비밀번호 강도·엔트로피 분석**, **`crypto.getRandomValues()` 기반 안전한 비밀번호 생성**, **k-익명성(`SHA-1` 앞 5글자) 해킹 유출 확인**, 그리고 **PBKDF2 + AES-256-GCM 암호화 금고 체험**을 한데 모은 사이버보안 점검 대시보드 웹앱입니다.

- **무저장·최소 전송 원칙**: 입력하거나 생성한 비밀번호는 React 메모리 상태에만 유지되며 `localStorage`나 `console.log`에 남기지 않습니다.

## Vite 프로젝트 직접 구성 경험

1. **직접 구성과 기존 템플릿의 차이**: 11주차까지는 미리 준비된 템플릿 위에서 코드만 수정했지만, 이번에는 `npm create vite@latest .`로 React(JavaScript) 프로젝트를 직접 생성하고 `gh-pages` 설치, `vite.config.js`의 `base: './'` 설정, `package.json`의 `"deploy": "gh-pages -d dist"` 스크립트까지 빌드·배포 파이프라인을 처음부터 직접 구성했습니다.
2. **`README.md` 덮어쓰기 및 `.gitignore` 보강**: `create-vite`가 기존 `README.md`를 기본 Vite 안내문으로 덮어쓰는 동작을 확인한 뒤 `README.template.md`로 회고 양식을 복구했습니다. 또한 기본 `.gitignore`에는 `*.local`만 제외되어 있어 `.env` 파일 자체가 커밋될 위험이 있으므로 `.env`, `.env.*`, `!.env.example` 규칙을 추가해 민감 정보가 저장소에 올라가지 않도록 차단했습니다.

## 나의 AI 기획·구현 과정

1. **AI 협업 방식**: `guide.md`의 4가지 필수 기준과 확장 아이디어를 바탕으로 기능 모듈(`src/utils/passwordSecurity.js`, `StrengthChecker`, `BreachChecker`, `PasswordGenerator`, `AesVault`)을 설계한 뒤 단계별로 구현하고, 프로덕션 빌드 및 Web Crypto·HIBP API 동작을 검증하며 진행했습니다.
2. **비밀번호 "강도"의 기준**: 길이(8자·12자·16자 이상), 문자 종류(대문자·소문자·숫자·특수문자), 엔트로피(bits)와 예상 해독 시간을 기본 지표로 삼고, 흔한 취약 비밀번호(`password`, `123456`, `qwerty` 등), 키보드/숫자 연속 패턴(`1234`, `qwer`, `abcd`), 3연속 반복 문자에 감점 및 경고 메시지를 부여했습니다.
3. **구현 중 겪은 문제와 해결**:
   - HIBP 응답의 해시 접미어가 **대문자**이고 `Add-Padding: true` 헤더 사용 시 `:0` 가짜 항목이 함께 내려오므로, 브라우저에서 `SHA-1` 해시를 `.toUpperCase()`로 변환하고 유출 횟수가 `0`인 패딩 라인을 필터링하도록 구현했습니다.
   - 로컬 Windows 환경의 Application Control 정책으로 `oxlint` 네이티브 바인딩(`.node`) 실행이 차단되어, `npm run build` 번들링 검증과 Node Web Crypto/API 검증 스크립트로 핵심 로직을 교차 검증했습니다.

## 보안 점검 (사이버보안과 체크포인트)

1. **`crypto.getRandomValues()`를 써야 하는 이유**: `Math.random()`은 내부 상태로부터 예측 가능한 의사난수(PRNG)이므로 공격자가 패턴이나 시드를 추론할 수 있습니다. 반면 `crypto.getRandomValues()`는 운영체제의 엔트로피 풀을 사용하는 암호학적 난수 생성기(CSPRNG)이며, 여기에 rejection sampling을 적용해 모듈로 편향 없이 문자를 선택합니다.
2. **Network 탭에서 확인한 실제 요청 주소**:
   - 테스트 입력 `"password"` 기준 실제 요청 URL: `https://api.pwnedpasswords.com/range/5BAA6`
   - 전체 SHA-1 해시(`5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`)나 비밀번호 원문은 전송되지 않고, 앞 **5글자(`5BAA6`)**만 전송되며 나머지 35글자 대조는 브라우저에서 대문자 기준으로 수행합니다.
3. **k-익명성 방식의 한계**: 비밀번호 원문과 전체 해시는 보호되지만, API 서버는 여전히 **해시 앞 5글자, 요청자의 IP 주소, 요청 시각 및 요청 빈도**를 관측할 수 있으므로 완전한 익명은 아닙니다.

## 실행 및 배포 링크

- Netlify 배포 URL: <!-- Netlify에서 dev 브랜치 배포 후 실제 URL(https://<사이트>.netlify.app)을 입력해 주세요 -->
- GitHub Pages 배포 URL: https://taeyoon-hack.github.io/26-w12-password/

## 나만의 확장 기능

- **`Add-Padding: true` 헤더 적용 및 필터링**: 응답 크기를 통한 해시 추측을 막기 위해 패딩 헤더를 사용하고, 수신된 `:0` 더미 항목 개수를 화면에 함께 표시합니다.
- **k-익명성 네트워크 전송 투명성 패널**: 서버로 전송된 앞 5글자와 브라우저 내부에만 유지된 뒤 35글자를 시각적으로 분리해 보여 줍니다.
- **PBKDF2 + AES-256-GCM 암호화 금고 탭**: 비밀번호에서 키를 유도(PBKDF2, SHA-256 100,000회)해 메모를 암호화·복호화하며, 비밀번호를 분실하면 왜 복구가 불가능한지 직접 체험할 수 있습니다.
- **취약 패턴 감점 및 엔트로피 분석**: 흔한 비밀번호, 연속 키보드 문자열, 반복 문자 탐지 및 예상 해독 시간 안내를 제공합니다.
