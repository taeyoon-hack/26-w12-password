import { useState } from 'react';
import { generateSecurePassword } from '../utils/passwordSecurity';

const DEFAULT_OPTIONS = {
  length: 16,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: false,
};

export default function PasswordGenerator({ onUsePassword }) {
  const [options, setOptions] = useState(DEFAULT_OPTIONS);
  const [generated, setGenerated] = useState(() => generateSecurePassword(DEFAULT_OPTIONS));
  const [copied, setCopied] = useState(false);

  const selectedCount = [
    options.uppercase,
    options.lowercase,
    options.numbers,
    options.symbols,
  ].filter(Boolean).length;

  const regenerate = (nextOptions = options) => {
    const next = generateSecurePassword(nextOptions);
    setGenerated(next);
    setCopied(false);
  };

  const handleToggle = (key) => {
    const updated = { ...options, [key]: !options[key] };
    const nextSelected = [
      updated.uppercase,
      updated.lowercase,
      updated.numbers,
      updated.symbols,
    ].filter(Boolean).length;

    if (nextSelected === 0) return;
    setOptions(updated);
    regenerate(updated);
  };

  const handleLengthChange = (nextLength) => {
    const updated = { ...options, length: Number(nextLength) };
    setOptions(updated);
    regenerate(updated);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(generated);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section className="card generator-card">
      <div className="card-header">
        <div>
          <span className="badge badge-crypto">CSPRNG · crypto.getRandomValues()</span>
          <h2>3. 안전한 비밀번호 생성기</h2>
        </div>
      </div>

      <p className="section-desc">
        예측 가능한 <code>Math.random()</code> 대신 Web Crypto API의 암호학적 난수 생성기(
        <code>crypto.getRandomValues()</code>)와 편향 제거 샘플링을 사용합니다.
      </p>

      <div className="generated-display">
        <code className="generated-code">{generated}</code>
        <div className="generated-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => regenerate()}>
            다시 생성
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={handleCopy}>
            {copied ? '복사됨' : '복사'}
          </button>
        </div>
      </div>

      <div className="slider-row">
        <label htmlFor="length-slider">
          비밀번호 길이: <strong>{options.length}자</strong>
        </label>
        <input
          id="length-slider"
          type="range"
          min={8}
          max={48}
          value={options.length}
          onChange={(e) => handleLengthChange(e.target.value)}
        />
      </div>

      <div className="option-grid">
        <label className="option-item">
          <input
            type="checkbox"
            checked={options.uppercase}
            disabled={options.uppercase && selectedCount === 1}
            onChange={() => handleToggle('uppercase')}
          />
          <span>영문 대문자 (A-Z)</span>
        </label>
        <label className="option-item">
          <input
            type="checkbox"
            checked={options.lowercase}
            disabled={options.lowercase && selectedCount === 1}
            onChange={() => handleToggle('lowercase')}
          />
          <span>영문 소문자 (a-z)</span>
        </label>
        <label className="option-item">
          <input
            type="checkbox"
            checked={options.numbers}
            disabled={options.numbers && selectedCount === 1}
            onChange={() => handleToggle('numbers')}
          />
          <span>숫자 (0-9)</span>
        </label>
        <label className="option-item">
          <input
            type="checkbox"
            checked={options.symbols}
            disabled={options.symbols && selectedCount === 1}
            onChange={() => handleToggle('symbols')}
          />
          <span>특수문자 (!@#$...)</span>
        </label>
        <label className="option-item option-wide">
          <input
            type="checkbox"
            checked={options.excludeAmbiguous}
            onChange={() => handleToggle('excludeAmbiguous')}
          />
          <span>혼동하기 쉬운 문자 제외 (0, O, 1, l, I)</span>
        </label>
      </div>

      <button
        type="button"
        className="btn btn-secondary btn-full"
        onClick={() => onUsePassword(generated)}
      >
        이 비밀번호로 강도 · 유출 점검하기
      </button>
    </section>
  );
}

