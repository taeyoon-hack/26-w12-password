import { useState } from 'react';
import AesVault from './components/AesVault';
import BreachChecker from './components/BreachChecker';
import PasswordGenerator from './components/PasswordGenerator';
import StrengthChecker from './components/StrengthChecker';
import './App.css';

export default function App() {
  const [activeTab, setActiveTab] = useState('audit');
  const [password, setPassword] = useState('');

  const handleUseGenerated = (generated) => {
    setPassword(generated);
    setActiveTab('audit');
  };

  return (
    <div className="app-shell">
      <header className="hero-header">
        <div className="hero-top">
          <span className="pill-tag">Web Crypto API · k-Anonymity · Zero Storage</span>
          <h1>비밀번호 보안 점검 대시보드</h1>
          <p className="hero-subtitle">
            비밀번호를 외부로 보내거나 저장하지 않고 강도를 분석하고, 암호학적 난수로 새 비밀번호를
            만들며, SHA-1 해시 앞 5글자만으로 해킹 유출 여부를 확인합니다.
          </p>
        </div>

        <nav className="tab-nav" aria-label="도구 메뉴">
          <button
            type="button"
            className={`tab-btn ${activeTab === 'audit' ? 'active' : ''}`}
            onClick={() => setActiveTab('audit')}
          >
            🛡️ 강도 점검 · 생성 · 유출 확인
          </button>
          <button
            type="button"
            className={`tab-btn ${activeTab === 'vault' ? 'active' : ''}`}
            onClick={() => setActiveTab('vault')}
          >
            🔐 AES-GCM 암호화 금고
          </button>
        </nav>
      </header>

      <main className="main-content">
        {activeTab === 'audit' ? (
          <div className="dashboard-grid">
            <div className="dashboard-col">
              <StrengthChecker
                password={password}
                onChangePassword={setPassword}
                onClear={() => setPassword('')}
              />
              <BreachChecker password={password} />
            </div>
            <div className="dashboard-col">
              <PasswordGenerator onUsePassword={handleUseGenerated} />
              <section className="card info-card">
                <h2>🔎 사이버보안 3대 원칙 적용 현황</h2>
                <ul className="principle-list">
                  <li>
                    <strong>무저장 원칙:</strong> 입력·생성된 비밀번호는 React 메모리 상태에만
                    존재하며 <code>localStorage</code>나 <code>console.log</code>에 남지 않습니다.
                  </li>
                  <li>
                    <strong>CSPRNG 생성:</strong> <code>Math.random()</code>을 배제하고{' '}
                    <code>crypto.getRandomValues()</code>만 사용합니다.
                  </li>
                  <li>
                    <strong>최소 전송(k-익명성):</strong> 유출 확인 시 SHA-1 해시 앞 5글자만{' '}
                    <code>api.pwnedpasswords.com/range/</code>로 전송합니다.
                  </li>
                </ul>
              </section>
            </div>
          </div>
        ) : (
          <AesVault />
        )}
      </main>

      <footer className="app-footer">
        <p>
          26-w12-password · React + Vite (JavaScript) · Web Crypto API &amp; HIBP Range API
        </p>
      </footer>
    </div>
  );
}
