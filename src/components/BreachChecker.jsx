import { useState } from 'react';
import { checkPasswordPwned } from '../utils/passwordSecurity';

export default function BreachChecker({ password }) {
  const [addPadding, setAddPadding] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [resultState, setResultState] = useState({ checkedFor: '', data: null });

  const activeResult = resultState.checkedFor === password ? resultState.data : null;

  const handleCheck = async () => {
    if (!password) return;
    setLoading(true);
    setError('');
    try {
      const data = await checkPasswordPwned(password, { addPadding });
      setResultState({ checkedFor: password, data });
    } catch (err) {
      setError(err instanceof Error ? err.message : '유출 확인 중 오류가 발생했습니다.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <span className="badge badge-network">최소 전송 원칙 · k-익명성 (앞 5글자만 전송)</span>
          <h2>2. 해킹 유출 여부 확인</h2>
        </div>
      </div>

      <p className="section-desc">
        입력한 비밀번호 원문은 절대 전송하지 않습니다. 브라우저가 계산한 SHA-1 해시의{' '}
        <strong>앞 5글자</strong>만 HIBP API로 보내고, 나머지 35글자 대조는 브라우저 안에서
        대문자 기준으로 수행합니다.
      </p>

      <div className="breach-controls">
        <label className="checkbox-inline">
          <input
            type="checkbox"
            checked={addPadding}
            onChange={(e) => setAddPadding(e.target.checked)}
          />
          <span>
            <code>Add-Padding: true</code> 헤더 사용 (응답 크기로 추측하는 공격 방지)
          </span>
        </label>

        <button
          type="button"
          className="btn btn-primary"
          onClick={handleCheck}
          disabled={!password || loading}
        >
          {loading ? '조회 중...' : '유출 여부 확인하기'}
        </button>
      </div>

      {error && <div className="alert alert-danger">❌ {error}</div>}

      {!activeResult && !error && (
        <div className="alert alert-info">
          ℹ️ 타이핑할 때마다 서버에 요청하지 않고, 버튼을 누를 때만 5글자 해시 접두어를
          조회합니다. 확인 후 브라우저 개발자 도구(<code>F12</code> → Network 탭)에서 실제
          요청 주소를 검증해 보세요.
        </div>
      )}

      {activeResult && (
        <div className="breach-result-wrap">
          {activeResult.leaked ? (
            <div className="alert alert-danger">
              <strong>🚨 유출 이력 발견! ({activeResult.count.toLocaleString()}회 노출)</strong>
              <p>
                이 비밀번호는 과거 실제 해킹 유출 데이터셋에 포함되어 있습니다. 절대 사용하지
                마세요.
              </p>
            </div>
          ) : (
            <div className="alert alert-success">
              <strong>✅ 유출 목록에서 발견되지 않았습니다 (0회)</strong>
              <p>
                알려진 유출 데이터와 일치하는 해시가 없습니다. 단, 강도 검사 점수가 낮다면 더
                길고 무작위한 비밀번호를 권장합니다.
              </p>
            </div>
          )}

          <div className="packet-box">
            <div className="packet-row">
              <span className="packet-key">실제 전송 URL</span>
              <code className="packet-val url-val">{activeResult.requestUrl}</code>
            </div>
            <div className="packet-row">
              <span className="packet-key">SHA-1 해시 분할</span>
              <div className="hash-split">
                <span className="hash-prefix" title="서버로 전송된 앞 5글자">
                  {activeResult.prefix} <small>(전송됨)</small>
                </span>
                <span className="hash-suffix" title="브라우저 내부에만 유지된 뒤 35글자">
                  {activeResult.suffix} <small>(로컬 전용 · 미전송)</small>
                </span>
              </div>
            </div>
            <div className="packet-row">
              <span className="packet-key">수신 및 필터링</span>
              <span className="packet-val">
                총 <strong>{activeResult.totalLines.toLocaleString()}</strong>개 후보 수신
                {activeResult.addPadding && (
                  <>
                    {' '}
                    (<code>:0</code> 패딩 더미 <strong>{activeResult.paddingCount}</strong>개 제외)
                  </>
                )}
              </span>
            </div>
            <p className="limit-note">
              ⚠️ k-익명성의 한계: 비밀번호 원문은 보호되지만, 서버는 여전히 앞 5글자(
              <code>{activeResult.prefix}</code>), 요청자 IP 주소, 요청 시각을 관측할 수
              있습니다.
            </p>
          </div>
        </div>
      )}
    </section>
  );
}

