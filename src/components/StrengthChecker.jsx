import { useState } from 'react';
import { analyzePasswordStrength } from '../utils/passwordSecurity';

const CRITERIA_LABELS = [
  { key: 'length8', label: '8자 이상' },
  { key: 'length12', label: '12자 이상 권장' },
  { key: 'lowercase', label: '소문자 (a-z)' },
  { key: 'uppercase', label: '대문자 (A-Z)' },
  { key: 'numbers', label: '숫자 (0-9)' },
  { key: 'symbols', label: '특수문자 (!@#)' },
];

export default function StrengthChecker({ password, onChangePassword, onClear }) {
  const [visible, setVisible] = useState(false);
  const [copied, setCopied] = useState(false);

  const analysis = analyzePasswordStrength(password);

  const handleCopy = async () => {
    if (!password) return;
    try {
      await navigator.clipboard.writeText(password);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <span className="badge badge-local">로컬 전용 분석 · 외부 전송 0</span>
          <h2>1. 비밀번호 강도 검사</h2>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={() => onChangePassword('password')}
          title="대표적인 유출 비밀번호로 동작을 테스트합니다"
        >
          유출 테스트 (password)
        </button>
      </div>

      <div className="input-group">
        <label htmlFor="password-input" className="sr-only">
          점검할 비밀번호 입력
        </label>
        <input
          id="password-input"
          type={visible ? 'text' : 'password'}
          value={password}
          onChange={(e) => onChangePassword(e.target.value)}
          placeholder="점검할 비밀번호를 입력하거나 생성기에서 불러오세요..."
          autoComplete="off"
          spellCheck="false"
        />
        <div className="input-actions">
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setVisible((prev) => !prev)}
          >
            {visible ? '숨기기' : '보기'}
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleCopy}
            disabled={!password}
          >
            {copied ? '복사됨' : '복사'}
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onClear}
            disabled={!password}
          >
            지우기
          </button>
        </div>
      </div>

      <div className="meter-section">
        <div className="meter-top">
          <span className={`strength-label tone-${analysis.tone}`}>
            강도: {analysis.level} ({analysis.score}/100)
          </span>
          <span className="meta-text">
            엔트로피 <strong>{analysis.entropyBits} bits</strong> · 예상 해독{' '}
            <strong>{analysis.crackTime}</strong>
          </span>
        </div>
        <div className="meter-track" role="progressbar" aria-valuenow={analysis.score} aria-valuemin={0} aria-valuemax={100}>
          <div
            className={`meter-fill tone-${analysis.tone}`}
            style={{ width: `${analysis.score}%` }}
          />
        </div>
      </div>

      <div className="criteria-grid">
        {CRITERIA_LABELS.map(({ key, label }) => {
          const passed = analysis.checks[key];
          return (
            <div key={key} className={`criterion-pill ${passed ? 'passed' : ''}`}>
              <span>{passed ? '✓' : '○'}</span>
              <span>{label}</span>
            </div>
          );
        })}
      </div>

      {analysis.warnings.length > 0 && (
        <ul className="feedback-list warning-list">
          {analysis.warnings.map((warning) => (
            <li key={warning}>⚠️ {warning}</li>
          ))}
        </ul>
      )}

      {analysis.tips.length > 0 && (
        <ul className="feedback-list tip-list">
          {analysis.tips.map((tip) => (
            <li key={tip}>💡 {tip}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

