import { useState } from 'react';
import {
  decryptTextWithPassword,
  encryptTextWithPassword,
} from '../utils/passwordSecurity';

export default function AesVault() {
  const [plaintext, setPlaintext] = useState('');
  const [encPassword, setEncPassword] = useState('');
  const [cipherOutput, setCipherOutput] = useState('');
  const [encError, setEncError] = useState('');

  const [cipherInput, setCipherInput] = useState('');
  const [decPassword, setDecPassword] = useState('');
  const [decryptedOutput, setDecryptedOutput] = useState('');
  const [decError, setDecError] = useState('');

  const handleEncrypt = async (e) => {
    e.preventDefault();
    setEncError('');
    try {
      const payload = await encryptTextWithPassword(plaintext, encPassword);
      setCipherOutput(payload);
    } catch (err) {
      setEncError(err instanceof Error ? err.message : '암호화에 실패했습니다.');
    }
  };

  const handleDecrypt = async (e) => {
    e.preventDefault();
    setDecError('');
    setDecryptedOutput('');
    try {
      const plain = await decryptTextWithPassword(cipherInput, decPassword);
      setDecryptedOutput(plain);
    } catch (err) {
      setDecError(err instanceof Error ? err.message : '복호화에 실패했습니다.');
    }
  };

  const sendToDecrypt = () => {
    if (!cipherOutput) return;
    setCipherInput(cipherOutput);
    setDecryptedOutput('');
    setDecError('');
  };

  return (
    <div className="vault-layout">
      <section className="card">
        <div className="card-header">
          <div>
            <span className="badge badge-crypto">PBKDF2 (100,000회) + AES-256-GCM</span>
            <h2>메모 암호화</h2>
          </div>
        </div>
        <p className="section-desc">
          비밀번호에서 암호화 키를 유도(PBKDF2)해 브라우저에서 직접 AES-GCM으로 암호화합니다.
          매번 <code>crypto.getRandomValues()</code>로 새 Salt와 IV를 생성합니다.
        </p>

        <form onSubmit={handleEncrypt} className="vault-form">
          <label className="field-label" htmlFor="vault-plaintext">
            비밀 메모
          </label>
          <textarea
            id="vault-plaintext"
            rows={4}
            value={plaintext}
            onChange={(e) => setPlaintext(e.target.value)}
            placeholder="암호화할 텍스트를 입력하세요..."
          />

          <label className="field-label" htmlFor="vault-enc-password">
            금고 비밀번호
          </label>
          <input
            id="vault-enc-password"
            type="password"
            value={encPassword}
            onChange={(e) => setEncPassword(e.target.value)}
            placeholder="암호화에 사용할 비밀번호 입력"
            autoComplete="off"
          />

          <button type="submit" className="btn btn-primary">
            브라우저에서 암호화하기
          </button>
        </form>

        {encError && <div className="alert alert-danger">❌ {encError}</div>}

        {cipherOutput && (
          <div className="vault-result">
            <div className="packet-row">
              <span className="packet-key">생성된 암호문 (salt.iv.ciphertext)</span>
              <code className="cipher-box">{cipherOutput}</code>
            </div>
            <button type="button" className="btn btn-secondary btn-sm" onClick={sendToDecrypt}>
              오른쪽 복호화 칸으로 보내기 →
            </button>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <span className="badge badge-local">무결성 검증 · 비밀번호 분실 시 복구 불가</span>
            <h2>메모 복호화 체험</h2>
          </div>
        </div>
        <p className="section-desc">
          올바른 비밀번호와 틀린 비밀번호(한 글자만 바꿔도!)로 각각 복호화를 시도해 보세요.
          비밀번호를 잃어버리면 개발자도 서버도 절대 복구할 수 없는 이유를 확인할 수 있습니다.
        </p>

        <form onSubmit={handleDecrypt} className="vault-form">
          <label className="field-label" htmlFor="vault-cipher-input">
            암호문 (salt.iv.ciphertext)
          </label>
          <textarea
            id="vault-cipher-input"
            rows={4}
            value={cipherInput}
            onChange={(e) => setCipherInput(e.target.value)}
            placeholder="암호문을 붙여넣거나 왼쪽에서 불러오세요..."
            spellCheck="false"
          />

          <label className="field-label" htmlFor="vault-dec-password">
            복호화 비밀번호
          </label>
          <input
            id="vault-dec-password"
            type="password"
            value={decPassword}
            onChange={(e) => setDecPassword(e.target.value)}
            placeholder="암호화할 때 사용한 비밀번호 입력"
            autoComplete="off"
          />

          <button type="submit" className="btn btn-secondary">
            복호화 시도하기
          </button>
        </form>

        {decError && <div className="alert alert-danger">🔒 {decError}</div>}

        {decryptedOutput && (
          <div className="alert alert-success">
            <strong>🔓 복호화 성공</strong>
            <p className="decrypted-text">{decryptedOutput}</p>
          </div>
        )}
      </section>
    </div>
  );
}

