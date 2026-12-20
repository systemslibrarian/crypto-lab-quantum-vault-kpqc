// SPDX-License-Identifier: MIT
// Lightweight i18n — English (default) and Korean UI strings.
// Call setLang('ko') to switch language globally.
// Use t(key) anywhere in TypeScript for the current language.
// Static HTML elements use data-en / data-ko attributes, toggled by main.ts.

const LOCALE_KEY = 'qv-locale';

const strings: Record<string, { en: string; ko: string }> = {
  storeSecret:       { en: 'store a secret',           ko: '비밀 저장' },
  enterPasswords:    { en: 'enter passwords to open',  ko: '비밀번호로 열기' },
  secretMessage:     { en: 'Secret message',           ko: '비밀 메시지' },
  secretPlaceholder: { en: 'Type your secret…',        ko: '비밀을 입력하세요…' },
  showPasswords:     { en: 'Show passwords',           ko: '비밀번호 표시' },
  aliceKey:          { en: "Alice's key",              ko: '영희 키' },
  bobKey:            { en: "Bob's key",                ko: '철수 키' },
  carolKey:          { en: "Carol's key",              ko: '민수 키' },
  alicePh:           { en: "alice's password",         ko: '영희 비밀번호' },
  bobPh:             { en: "bob's password",           ko: '철수 비밀번호' },
  carolPh:           { en: "carol's password",         ko: '민수 비밀번호' },
  thresholdNote:     { en: 'Any 2 of these 3 passwords will unlock this box.',
                       ko: '이 3개 비밀번호 중 2개로 보관함을 열 수 있습니다.' },
  thresholdOpen:     { en: 'Enter at least 2 of the 3 passwords to unlock this box.',
                       ko: '3개 비밀번호 중 최소 2개를 입력하세요.' },
  sealBtn:           { en: 'Seal deposit box',         ko: '봉인하기' },
  openBtn:           { en: 'Open box',                 ko: '열기' },
  clearBtn:          { en: 'Clear / Delete box',       ko: '보관함 비우기 / 삭제' },
  cancelBtn:         { en: 'Cancel',                   ko: '취소' },
  confirmClear:      { en: 'Are you sure you want to empty and delete this box?',
                       ko: '이 보관함을 정말로 비우고 삭제하시겠습니까?' },
  sealing:           { en: 'Sealing…',                 ko: '봉인 중…' },
  opening:           { en: 'Opening…',                 ko: '열기 중…' },
  msgEmpty:          { en: 'Message cannot be empty.', ko: '메시지를 입력하세요.' },
  minChars:          { en: 'Min 4 characters.',        ko: '최소 4자 이상.' },
  required:          { en: 'Required.',                ko: '필수 항목.' },
  allDiff:           { en: 'All 3 passwords must be different.',
                       ko: '3개의 비밀번호는 모두 달라야 합니다.' },
  sealedIn:          { en: 'Secret sealed in box',     ko: '봉인 완료 — 보관함' },
  sealedCheck:       { en: '✓',                        ko: '✓' },
  decrypted:         { en: 'decrypted',                ko: '복호화 완료' },
  accessDenied:      { en: 'access denied',            ko: '접근 거부' },
  thresholdMet:      { en: 'of 3 passwords correct — threshold met — secret recovered',
                       ko: '/ 3개 중 임계값 충족 — 비밀 복원 완료' },
  accessDeniedMsg:   { en: 'ACCESS DENIED',            ko: '접근 거부' },
  needPasswords:     { en: 'need 2 of 3 passwords, only',
                       ko: '필요: 2개, 현재 유효:' },
  correct:           { en: 'correct',                  ko: '개' },
  occupied:          { en: 'occupied',                 ko: '사용 중' },
  empty:             { en: 'empty',                    ko: '비어 있음' },
  boxLabel:          { en: 'Box',                      ko: '보관함' },
  selectedLabel:     { en: 'selected',                 ko: '선택됨' },
  // Pipeline step labels
  pipeAes:           { en: 'AES-256-GCM',              ko: 'AES-256-GCM' },
  pipeShamirSplit:   { en: 'Shamir split',             ko: '샤미르 분할' },
  pipeSmaugWrap:     { en: 'SMAUG-T wrap',             ko: '스마우그-T 래핑' },
  pipeHaetaeSign:    { en: 'HAETAE sign',              ko: '해태 서명' },
  pipeHaetaeVerify:  { en: 'HAETAE verify',            ko: '해태 검증' },
  pipeSmaugUnlock:   { en: 'SMAUG-T unlock',           ko: '스마우그-T 해제' },
  pipeShamirRecon:   { en: 'Shamir reconstruct',       ko: '샤미르 복원' },
  // Per-step plain-language narration, revealed as each pipeline pill animates.
  narrAes:           { en: 'Your secret is locked with one random AES-256 key.',
                       ko: '비밀이 하나의 무작위 AES-256 키로 잠깁니다.' },
  narrShamirSplit:   { en: 'That key is split into 3 pieces — any 2 rebuild it exactly, 1 alone reveals nothing.',
                       ko: '그 키가 3조각으로 나뉩니다 — 아무 2개면 정확히 복원, 1개만으론 아무것도 못 얻습니다.' },
  narrSmaugWrap:     { en: 'Each piece is sealed to one keyholder with the KpqC post-quantum candidate SMAUG-T.',
                       ko: '각 조각이 KpqC 포스트퀀텀 후보 알고리즘 SMAUG-T로 한 명의 키홀더에게 봉인됩니다.' },
  narrHaetaeSign:    { en: 'HAETAE signs the container with a fresh key included in it. That key is not authenticated.',
                       ko: 'HAETAE가 컨테이너에 포함된 새 공개 키로 검증할 서명을 만듭니다. 그 공개 키의 신원은 인증되지 않습니다.' },
  narrHaetaeVerify:  { en: 'We check the included key. An edit with its old signature fails; a replacement key and new signature can still pass.',
                       ko: '포함된 공개 키로 확인합니다. 내용을 바꾸고 기존 서명을 유지하면 실패하지만, 공개 키와 서명을 모두 바꾸면 통과할 수 있습니다.' },
  signatureTrust:   { en: 'The embedded signature key is not authenticated. Someone can replace the key and re-sign public container data; this does not unlock encrypted shares. Trust requires a key authenticated outside the container.',
                       ko: '컨테이너에 포함된 서명 공개 키는 인증되지 않습니다. 누구나 자신의 공개 키로 바꾸고 공개 컨테이너 데이터에 다시 서명할 수 있지만, 암호화된 조각은 풀리지 않습니다. 신뢰하려면 컨테이너 외부에서 인증된 공개 키가 필요합니다.' },
  narrSmaugUnlock:   { en: 'Each password unlocks its keyholder’s SMAUG-T seal to recover a piece.',
                       ko: '각 비밀번호가 키홀더의 SMAUG-T 봉인을 열어 조각을 되찾습니다.' },
  narrShamirRecon:   { en: 'The recovered pieces are combined by Lagrange interpolation back into the key.',
                       ko: '되찾은 조각들이 라그랑주 보간으로 다시 키로 결합됩니다.' },
  narrAesDecrypt:    { en: 'AES-GCM attempts authenticated decryption with the reconstructed key. Confirmation requires that operation to succeed.',
                       ko: 'AES-GCM이 복원된 키로 인증된 복호화를 시도합니다. 이 작업이 성공해야 키를 확인할 수 있습니다.' },
  // Failure-mode pill sublabels
  pillShareUnavailable: { en: 'share unavailable', ko: '조각 없음' },
  pillNeedCount:     { en: 'of 2 needed',            ko: '/ 2개 필요' },
  pillSigInvalid:    { en: 'signature invalid under the included key — no shares opened',
                       ko: '포함된 공개 키에 대한 서명 무효 — 조각을 열지 않음' },
  // Key-strip visualization
  ksSealCaption:     { en: 'The real 32-byte AES key (first 16 bytes shown) splits into 3 shares:',
                       ko: '실제 32바이트 AES 키(앞 16바이트 표시)가 3개 조각으로 나뉩니다:' },
  ksSealAria:        { en: 'AES key splitting into three Shamir shares',
                       ko: 'AES 키가 3개의 샤미르 조각으로 분할됨' },
  ksKeyLabel:        { en: 'AES key',                 ko: 'AES 키' },
  ksSplitInto:       { en: 'Shamir split (2-of-3)',   ko: '샤미르 분할 (3개 중 2개)' },
  ksReconKeyLabel:   { en: 'rebuilt key',             ko: '복원된 키' },
  ksReconWrongLabel: { en: 'unconfirmed candidate',   ko: '확인되지 않은 후보' },
  ksLagrange:        { en: 'Lagrange combine',        ko: '라그랑주 결합' },
  ksOpenAria:        { en: 'Shares combined back into the AES key',
                       ko: '조각들이 다시 AES 키로 결합됨' },
  ksOpenCaptionOk:   { en: 'The recovered shares combine into the reconstructed key shown below (first 16 bytes). Its confirmation depends on authenticated decryption:',
                       ko: '되찾은 조각들이 아래의 복원된 키(앞 16바이트)로 결합됩니다. 키 확인은 인증된 복호화의 성공 여부에 달려 있습니다:' },
  ksOpenCaptionBad:  { en: '1 share alone yields one unauthenticated candidate; the real key remains unknown:',
                       ko: '조각 1개만으로는 인증되지 않은 후보 하나만 나오며 실제 키는 알 수 없습니다:' },
  ksReconOk:         { en: '✓ Reconstructed key; confirmed by successful authenticated decryption.',
                       ko: '✓ 복원된 키 — 성공한 인증된 복호화로 확인되었습니다.' },
  ksReconBad:        { en: '✗ Under threshold — this candidate is unconfirmed and authenticated decryption fails.',
                       ko: '✗ 임계값 미달 — 이 후보는 확인되지 않았으며 인증된 복호화가 실패합니다.' },
  ksAuthFailed:      { en: 'AES-GCM authentication failed or could not complete; the reconstructed key is unconfirmed.',
                       ko: 'AES-GCM 인증이 실패했거나 완료되지 않았습니다. 복원된 키는 확인되지 않았습니다.' },
  ksEvidenceNote:    { en: 'These are reconstruction bytes, with no independent original-key comparison. A copied strip would not be evidence. Successful AES-GCM decryption is the check; no original key is stored to supply this display.',
                       ko: '이 바이트는 복원 결과이며 독립적인 원본 키 비교는 없습니다. 복사한 키 스트립은 증거가 아닙니다. 확인에는 AES-GCM 복호화 성공을 사용하며, 이 표시를 위해 원본 키를 저장하지 않습니다.' },
  ksNoOriginal:      { en: 'With only one share there is nothing to compare against: a single share reveals NOTHING about the real key, so its true bytes stay unknown. That unknowability is the whole point of the 2-of-3 threshold.',
                       ko: '조각이 하나뿐이면 비교할 대상이 없습니다. 조각 하나는 실제 키에 대해 아무것도 드러내지 않으므로 진짜 바이트는 알 수 없습니다. 이 알 수 없음이 바로 3개 중 2개 임계값의 핵심입니다.' },
  // How-this-box-works walkthrough
  howTitle:          { en: 'How this box works',      ko: '이 상자의 작동 방식' },
  howIntro:          { en: 'Four primitives compose into one seal. Watch each sentence light up as its step runs when you seal or open a box.',
                       ko: '네 가지 기본 요소가 하나의 봉인으로 조합됩니다. 상자를 봉인하거나 열 때 각 단계가 실행되면 해당 문장이 켜집니다.' },
  // Classical-vs-PQ side note
  pqToggleLabel:     { en: 'What if we’d used classical RSA here?',
                       ko: '여기서 기존 RSA를 썼다면?' },
  pqClassical:       { en: 'RSA / ECDH (classical)',  ko: 'RSA / ECDH (기존)' },
  pqPost:            { en: 'SMAUG-T (post-quantum)',  ko: 'SMAUG-T (양자내성)' },
  pqClassicalBody:   { en: 'Quantum computers already exist. Fault tolerance controls errors. Q-Day also requires the capacity and speed to break a deployed system such as RSA or ECDH in practice. Someone who saves a box protected only by a vulnerable exchange today might then be able to open it.',
                       ko: '양자 컴퓨터는 이미 존재합니다. 내결함성은 계산 중 오류가 미치는 영향을 줄여 줍니다. Q-Day는 양자 컴퓨터가 실제로 쓰이는 RSA나 ECDH를 현실적인 시간 안에 깰 수 있는 규모와 속도까지 갖추는 시점입니다. 취약한 키 교환 방식만으로 보호된 상자를 지금 복사해 두면 그때 열 수 있을지도 모릅니다.' },
  pqPostBody:        { en: 'SMAUG-T’s security rests on module-lattice assumptions for which no efficient quantum attack is currently known. If those assumptions, parameters, and this implementation hold, a harvested box is intended to resist that attack class; this demo is not a guarantee.',
                       ko: 'SMAUG-T는 현재 효율적인 양자 공격이 알려지지 않은 모듈 격자 가정에 기반합니다. 그 가정과 매개변수 및 구현이 유지될 경우 수집된 상자는 해당 공격 유형에 견디도록 설계되었지만, 이 데모는 보장을 제공하지 않습니다.' },
  // Tamper demo
  tamperBtn:         { en: 'Tamper with this container',
                       ko: '이 컨테이너 변조하기' },
  tamperNote:        { en: 'Flips one byte of the ciphertext, then tries to open — HAETAE catches it.',
                       ko: '암호문 1바이트를 뒤집은 뒤 열기를 시도합니다 — HAETAE가 잡아냅니다.' },
  // Footer
  footerCopyright:   { en: '© 2026 Paul Clark',        ko: '© 2026 Paul Clark' },
  footerLicense:     { en: 'MIT License',              ko: 'MIT 라이선스' },
  // Algorithm names (order swaps per locale)
  algoSmaug:         { en: 'SMAUG-T (스마우그-T)',     ko: '스마우그-T (SMAUG-T)' },
  algoHaetae:        { en: 'HAETAE (해태)',            ko: '해태 (HAETAE)' },
  // Tooltips
  haetaeTooltip:     { en: '해태 — mythical Korean guardian', ko: '해태 — 한국의 수호 신수' },
  // Toggle aria
  switchToKorean:    { en: 'Switch to Korean',         ko: '영어로 전환' },
  switchToEnglish:   { en: 'Switch to English',        ko: '영어로 전환' },
  // Export / Import
  exportBtn:         { en: 'Export .qvault',           ko: '.qvault 내보내기' },
  exportSuccess:     { en: 'File downloaded',          ko: '파일 다운로드 완료' },
  importBtn:         { en: 'Import .qvault',           ko: '.qvault 가져오기' },
  importOrCreate:    { en: 'or import an existing file',
                       ko: '또는 기존 파일 가져오기' },
  importing:         { en: 'Verifying…',               ko: '검증 중…' },
  importSuccess:     { en: 'Container loaded and verified',
                       ko: '컨테이너 로드 및 검증 완료' },
  importErrorJson:   { en: 'Invalid file format',      ko: '잘못된 파일 형식' },
  importErrorVer:    { en: 'Unsupported vault format', ko: '지원하지 않는 볼트 형식' },
  importErrorField:  { en: 'Incomplete container',     ko: '불완전한 컨테이너' },
  importErrorPart:   { en: 'Invalid participant count', ko: '잘못된 참여자 수' },
  importErrorData:   { en: 'Corrupted data',           ko: '손상된 데이터' },
  importErrorAlgo:   { en: 'Unsupported algorithm',    ko: '지원하지 않는 알고리즘' },
  importErrorSig:    { en: 'Container signature invalid — file may be tampered',
                       ko: '컨테이너 서명이 유효하지 않습니다 — 파일이 변조되었을 수 있습니다' },
  chooseFile:        { en: 'Choose .qvault file',      ko: '.qvault 파일 선택' },
};

let _lang: 'en' | 'ko' = 'en';

// Detect initial locale from localStorage or navigator.language
function detectInitialLocale(): 'en' | 'ko' {
  try {
    const stored = localStorage.getItem(LOCALE_KEY);
    if (stored === 'ko' || stored === 'en') return stored;
  } catch {
    // localStorage may be unavailable (private browsing, etc.)
  }
  // Auto-detect from browser language
  if (typeof navigator !== 'undefined' && navigator.language?.startsWith('ko')) {
    return 'ko';
  }
  return 'en';
}

// Initialize on module load
_lang = detectInitialLocale();

/**
 * Set the active UI language and persist to localStorage.
 * @param lang - The language code ('en' or 'ko')
 */
export function setLang(lang: 'en' | 'ko'): void {
  _lang = lang;
  try {
    localStorage.setItem(LOCALE_KEY, lang);
  } catch {
    // Ignore storage errors
  }
}

/**
 * Get the current UI language.
 * @returns The active language code
 */
export function getLang(): 'en' | 'ko' {
  return _lang;
}

/**
 * Translate a key to the current language.
 * Falls back to English, then to the key itself if not found.
 * @param key - The translation key (e.g., 'sealBtn', 'openBtn')
 * @returns The translated string
 */
export function t(key: string): string {
  return strings[key]?.[_lang] ?? strings[key]?.en ?? key;
}
