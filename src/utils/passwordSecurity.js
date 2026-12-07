/**
 * 브라우저 전용 비밀번호 보안 유틸리티 모듈
 * - 강도 검사: 100% 브라우저 로컬 계산
 * - 비밀번호 생성: crypto.getRandomValues() (CSPRNG) + rejection sampling
 * - 유출 확인: Web Crypto SHA-1 + HIBP k-익명성 Range API (앞 5글자만 전송)
 * - 암호화 금고: PBKDF2 + AES-256-GCM
 */

const CHARSETS = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}|;:,.<>?',
};

const AMBIGUOUS_REGEX = /[0O1lI]/g;

const COMMON_WEAK_WORDS = new Set([
  'password',
  'password123',
  '123456',
  '12345678',
  '123456789',
  'qwerty',
  'qwerty123',
  'qwer1234',
  'admin',
  'letmein',
  'welcome',
  'iloveyou',
  'monkey',
  'dragon',
  'baseball',
  'football',
  'abc123',
  '111111',
  '000000',
]);

const SEQUENTIAL_PATTERNS = [
  '0123456789',
  '9876543210',
  'abcdefghijklmnopqrstuvwxyz',
  'zyxwvutsrqponmlkjihgfedcba',
  'qwertyuiopasdfghjklzxcvbnm',
  'qwertzuiop',
  'asdfghjkl',
  'zxcvbnm',
];

/**
 * [0, max) 범위의 편향 없는 암호학적 난수 정수를 반환합니다.
 * @param {number} max - 상한(미포함)
 * @returns {number}
 */
function getSecureRandomInt(max) {
  if (max <= 0 || !Number.isInteger(max)) {
    throw new Error('유효한 양의 정수가 필요합니다.');
  }
  const limit = Math.floor(0x100000000 / max) * max;
  const buffer = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buffer);
    if (buffer[0] < limit) {
      return buffer[0] % max;
    }
  }
}

/**
 * 배열을 Fisher-Yates 알고리즘과 crypto.getRandomValues()로 안전하게 섞습니다.
 * @param {string[]} items
 * @returns {string[]}
 */
function secureShuffle(items) {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = getSecureRandomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

/**
 * 키보드 연속 문자열이나 오름/내림차순 4연속 패턴 여부를 검사합니다.
 * @param {string} password
 * @returns {boolean}
 */
function hasSequentialPattern(password) {
  const lower = password.toLowerCase();
  if (lower.length < 4) return false;
  for (let i = 0; i <= lower.length - 4; i += 1) {
    const slice = lower.slice(i, i + 4);
    if (SEQUENTIAL_PATTERNS.some((pattern) => pattern.includes(slice))) {
      return true;
    }
  }
  return false;
}

/**
 * 동일 문자 3회 이상 연속 반복 여부를 검사합니다.
 * @param {string} password
 * @returns {boolean}
 */
function hasRepeatedChars(password) {
  return /(.)\1{2,}/.test(password);
}

/**
 * 비밀번호 엔트로피(bits) 기준 대략적인 무차별 대입 예상 시간을 한국어로 반환합니다.
 * (초당 10^10회 오프라인 추측 기준)
 * @param {number} entropyBits
 * @returns {string}
 */
function formatCrackTime(entropyBits) {
  if (entropyBits <= 0) return '즉시';
  const guessesPerSecond = 1e10;
  const seconds = Math.pow(2, entropyBits - 1) / guessesPerSecond;
  if (seconds < 1) return '1초 미만';
  if (seconds < 60) return `${Math.round(seconds)}초`;
  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)}분`;
  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)}시간`;
  const days = hours / 24;
  if (days < 365) return `${Math.round(days)}일`;
  const years = days / 365;
  if (years < 1000) return `${Math.round(years)}년`;
  if (years < 1e6) return `${Math.round(years / 1000)}천 년`;
  if (years < 1e9) return `${Math.round(years / 1e6)}백만 년`;
  return '수십억 년 이상';
}

/**
 * 브라우저 내부에서 비밀번호 강도를 분석합니다.
 * @param {string} password
 */
export function analyzePasswordStrength(password) {
  if (!password) {
    return {
      score: 0,
      level: '미입력',
      tone: 'neutral',
      entropyBits: 0,
      crackTime: '-',
      checks: {
        length8: false,
        length12: false,
        lowercase: false,
        uppercase: false,
        numbers: false,
        symbols: false,
      },
      warnings: [],
      tips: ['비밀번호를 입력하거나 생성기로 안전한 비밀번호를 만들어 보세요.'],
    };
  }

  const checks = {
    length8: password.length >= 8,
    length12: password.length >= 12,
    lowercase: /[a-z]/.test(password),
    uppercase: /[A-Z]/.test(password),
    numbers: /[0-9]/.test(password),
    symbols: /[^A-Za-z0-9]/.test(password),
  };

  let poolSize = 0;
  if (checks.lowercase) poolSize += 26;
  if (checks.uppercase) poolSize += 26;
  if (checks.numbers) poolSize += 10;
  if (checks.symbols) poolSize += 32;
  if (poolSize === 0) poolSize = 26;

  const rawEntropy = password.length * Math.log2(poolSize);

  const warnings = [];
  let penalty = 0;

  if (COMMON_WEAK_WORDS.has(password.toLowerCase())) {
    warnings.push('매우 흔히 쓰이는 취약한 비밀번호입니다.');
    penalty += 45;
  }
  if (hasSequentialPattern(password)) {
    warnings.push('연속된 숫자나 키보드 배열(예: 1234, qwer, abcd)이 포함되어 있습니다.');
    penalty += 18;
  }
  if (hasRepeatedChars(password)) {
    warnings.push('같은 문자가 3번 이상 연속 반복됩니다.');
    penalty += 15;
  }
  if (password.length < 8) {
    warnings.push('길이가 8자 미만으로 너무 짧습니다.');
  }

  const classCount = [
    checks.lowercase,
    checks.uppercase,
    checks.numbers,
    checks.symbols,
  ].filter(Boolean).length;

  let score = 0;
  score += Math.min(40, password.length * 2.5);
  score += classCount * 12;
  if (password.length >= 12) score += 8;
  if (password.length >= 16) score += 8;
  score = Math.max(5, Math.min(100, Math.round(score - penalty)));

  const effectiveEntropy = Math.max(0, Math.round(rawEntropy - penalty * 0.7));

  let level = '매우 약함';
  let tone = 'danger';
  if (score >= 85) {
    level = '매우 강함';
    tone = 'strong';
  } else if (score >= 65) {
    level = '강함';
    tone = 'good';
  } else if (score >= 45) {
    level = '보통';
    tone = 'medium';
  } else if (score >= 25) {
    level = '약함';
    tone = 'weak';
  }

  const tips = [];
  if (!checks.length12) tips.push('12자 이상으로 길이를 늘리면 해독 난이도가 크게 올라갑니다.');
  if (!checks.uppercase) tips.push('영문 대문자를 추가해 보세요.');
  if (!checks.lowercase) tips.push('영문 소문자를 추가해 보세요.');
  if (!checks.numbers) tips.push('숫자를 섞어 보세요.');
  if (!checks.symbols) tips.push('특수문자(!@#$ 등)를 포함하면 문자 집합이 넓어집니다.');

  return {
    score,
    level,
    tone,
    entropyBits: effectiveEntropy,
    crackTime: formatCrackTime(effectiveEntropy),
    checks,
    warnings,
    tips,
  };
}

/**
 * crypto.getRandomValues()로 암호학적으로 안전한 비밀번호를 생성합니다.
 * @param {object} options
 * @returns {string}
 */
export function generateSecurePassword({
  length = 16,
  uppercase = true,
  lowercase = true,
  numbers = true,
  symbols = true,
  excludeAmbiguous = false,
}) {
  const activeSets = [];
  if (uppercase) activeSets.push(CHARSETS.uppercase);
  if (lowercase) activeSets.push(CHARSETS.lowercase);
  if (numbers) activeSets.push(CHARSETS.numbers);
  if (symbols) activeSets.push(CHARSETS.symbols);

  if (activeSets.length === 0) {
    throw new Error('최소 한 종류 이상의 문자를 선택해야 합니다.');
  }

  const sanitizedSets = activeSets
    .map((set) => (excludeAmbiguous ? set.replace(AMBIGUOUS_REGEX, '') : set))
    .filter((set) => set.length > 0);

  const combinedPool = sanitizedSets.join('');
  const safeLength = Math.max(sanitizedSets.length, Math.min(64, Number(length) || 16));

  const chars = [];
  for (const set of sanitizedSets) {
    chars.push(set[getSecureRandomInt(set.length)]);
  }
  while (chars.length < safeLength) {
    chars.push(combinedPool[getSecureRandomInt(combinedPool.length)]);
  }

  return secureShuffle(chars).join('');
}

/**
 * Web Crypto API로 문자열의 SHA-1 해시를 대문자 16진수 40자리로 계산합니다.
 * @param {string} text
 * @returns {Promise<string>}
 */
export async function sha1UppercaseHex(text) {
  const encoded = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-1', encoded);
  const hashBytes = new Uint8Array(hashBuffer);
  return Array.from(hashBytes, (byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

/**
 * HIBP Pwned Passwords Range API로 k-익명성 유출 여부를 확인합니다.
 * 해시의 앞 5글자만 전송하며, 대조는 브라우저에서 대문자 기준으로 수행합니다.
 * @param {string} password
 * @param {object} [options]
 * @returns {Promise<object>}
 */
export async function checkPasswordPwned(password, { addPadding = true } = {}) {
  if (!password) {
    throw new Error('확인할 비밀번호를 입력해 주세요.');
  }

  const fullHash = await sha1UppercaseHex(password);
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);
  const requestUrl = `https://api.pwnedpasswords.com/range/${prefix}`;

  const headers = addPadding ? { 'Add-Padding': 'true' } : {};
  const response = await fetch(requestUrl, {
    method: 'GET',
    headers,
  });

  if (!response.ok) {
    throw new Error(`유출 확인 서버 응답 오류 (HTTP ${response.status})`);
  }

  const bodyText = await response.text();
  const lines = bodyText.split(/\r?\n/).filter((line) => line.trim().length > 0);

  let matchedCount = 0;
  let paddingCount = 0;

  for (const line of lines) {
    const [lineSuffixRaw, countRaw] = line.split(':');
    if (!lineSuffixRaw || countRaw === undefined) continue;

    const lineSuffix = lineSuffixRaw.trim().toUpperCase();
    const count = Number.parseInt(countRaw.trim(), 10);

    if (count === 0) {
      paddingCount += 1;
      continue;
    }

    if (lineSuffix === suffix && Number.isFinite(count) && count > 0) {
      matchedCount = count;
    }
  }

  return {
    leaked: matchedCount > 0,
    count: matchedCount,
    prefix,
    suffix,
    totalLines: lines.length,
    paddingCount,
    requestUrl,
    addPadding,
  };
}

function bytesToBase64(bytes) {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKeyFromPassword(password, saltBytes) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 100000,
      hash: 'SHA-256',
    },
    keyMaterial,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * 비밀번호 기반 키 유도(PBKDF2) + AES-256-GCM으로 평문을 암호화합니다.
 * @param {string} plaintext
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function encryptTextWithPassword(plaintext, password) {
  if (!plaintext) throw new Error('암호화할 메모 내용을 입력해 주세요.');
  if (!password) throw new Error('암호화 키로 사용할 비밀번호를 입력해 주세요.');

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKeyFromPassword(password, salt);

  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(plaintext),
  );

  const cipherBytes = new Uint8Array(cipherBuffer);
  return `${bytesToBase64(salt)}.${bytesToBase64(iv)}.${bytesToBase64(cipherBytes)}`;
}

/**
 * PBKDF2 + AES-256-GCM 암호문을 복호화합니다. 비밀번호가 틀리면 인증 태그 검증에 실패합니다.
 * @param {string} payload
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function decryptTextWithPassword(payload, password) {
  if (!payload) throw new Error('복호화할 암호문 데이터를 입력해 주세요.');
  if (!password) throw new Error('복호화 비밀번호를 입력해 주세요.');

  const parts = payload.trim().split('.');
  if (parts.length !== 3) {
    throw new Error('올바른 암호문 형식(salt.iv.ciphertext)이 아닙니다.');
  }

  const salt = base64ToBytes(parts[0]);
  const iv = base64ToBytes(parts[1]);
  const cipherBytes = base64ToBytes(parts[2]);

  const key = await deriveAesKeyFromPassword(password, salt);

  try {
    const plainBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      cipherBytes,
    );
    return new TextDecoder().decode(plainBuffer);
  } catch {
    throw new Error('복호화에 실패했습니다. 비밀번호가 틀렸거나 암호문이 손상되었습니다.');
  }
}

