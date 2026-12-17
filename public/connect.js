// Connect with BYOID — external module for public/connect.html.
//
// The page is served at GET /oauth/authorize only after the server has
// validated client_id, redirect_uri, state, PKCE and byoid_trust against the
// static client registry. It reads the BYOID wallet from localStorage and the
// DID private key from IndexedDB, asks POST /api/oauth/assess for the
// server-computed trust rating, and signs the server-issued consent object with
// the DID key before POST /api/oauth/approve. No inline script runs.

import { b64url, canonicalize, isDid, isRevAddress, signEs256, utf8 } from '/shared.js';

const WALLET_KEY = 'byoid.wallet.v1';
const DB_NAME = 'byoid-poc';
const DB_STORE = 'keys';
const PRIVATE_KEY_ID = 'wallet-key';

const root = document.getElementById('connect-root');
const state = {
  phase: 'loading',
  wallet: null,
  privateKey: null,
  keyError: null,
  data: null,
  error: null,
  actionError: null,
  busy: false,
  redirectTo: null,
  declared: false,
  shared: new Set(),
};

const MAX_SHARED = 16;
const FIELD_LABELS = { email: 'Email', handle: 'Username', name: 'Name' };
const FIELD_ORDER = ['email', 'handle', 'name'];

/**
 * Every detail the person could share: one entry per field of each linked
 * account, so two email addresses from two logins are two separate choices.
 * Demo links are left out: they never count and are not verified.
 */
function shareableDetails() {
  const links = Array.isArray(state.wallet?.links) ? state.wallet.links : [];
  const details = [];
  for (const link of links) {
    if (!link || link.demo || typeof link.attestation !== 'string') continue;
    const profile = link.profile || {};
    for (const field of FIELD_ORDER) {
      const value = profile[field];
      if (typeof value !== 'string' || !value) continue;
      details.push({
        key: `${link.provider}|${link.subjectHash}|${field}`,
        provider: link.provider,
        subjectHash: link.subjectHash,
        attestation: link.attestation,
        attestationHash: link.attestationHash,
        field,
        value,
        verified: field !== 'email' || profile.emailVerified === true,
      });
    }
  }
  return details;
}

/**
 * Tick what the app asked for, once per assessment: for each requested field,
 * the first verified value. Other values, such as a second email, stay
 * unticked so each one is a separate choice.
 */
function applyRequestedDefaults() {
  state.shared = new Set();
  const requested = Array.isArray(state.data?.requestedDetails) ? state.data.requestedDetails : [];
  for (const field of requested) {
    const first = shareableDetails().find((detail) => detail.field === field && detail.verified);
    if (first) state.shared.add(first.key);
  }
}

function renderShareChoices() {
  const details = shareableDetails();
  const requested = Array.isArray(state.data?.requestedDetails) ? state.data.requestedDetails : [];
  const asked = requested.length
    ? `<p class="small">This app asks for: <strong>${esc(requested.map((field) => FIELD_LABELS[field].toLowerCase()).join(', '))}</strong>. The first verified one of each is ticked; change it if you like.</p>`
    : '<p class="small muted">This app asks for nothing beyond your DID and rating.</p>';
  if (!details.length) {
    return `${asked}<p class="small muted">You have no linked account details to share. Link an account in the <a href="/" target="_blank" rel="noopener">BYOID wallet</a>, then re-check.</p>`;
  }
  const items = details.map((detail) => {
    const checked = state.shared.has(detail.key);
    const disabled = state.busy || (!checked && state.shared.size >= MAX_SHARED);
    const note = detail.verified ? '' : ' <span class="badge badge-warn">not verified by the provider</span>';
    return `<li><label style="display:flex;gap:8px;align-items:flex-start">
      <input type="checkbox" data-action="share" data-id="${esc(detail.key)}" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''} />
      <span>${esc(FIELD_LABELS[detail.field])}: <strong>${esc(detail.value)}</strong> <small class="muted">from ${esc(detail.provider)}</small>${note}</span>
    </label></li>`;
  }).join('');
  return `${asked}<p class="small muted">Only ticked details are shared. BYOID checks each against what the provider reported when you linked the account.</p><ul class="factor-list">${items}</ul>`;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}

function loadWallet() {
  try {
    const raw = localStorage.getItem(WALLET_KEY);
    if (!raw) return null;
    const wallet = JSON.parse(raw);
    if (!wallet || wallet.version !== 1 || !isDid(wallet.did)) return null;
    return wallet;
  } catch {
    return null;
  }
}

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function idbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, 'readonly');
    const request = tx.objectStore(DB_STORE).get(key);
    request.onsuccess = () => resolve(request.result || null);
    request.onerror = () => reject(request.error);
  });
}

function readAuthRequest() {
  const params = new URLSearchParams(window.location.search);
  const request = {
    response_type: params.get('response_type') || '',
    client_id: params.get('client_id') || '',
    redirect_uri: params.get('redirect_uri') || '',
    state: params.get('state') || '',
    code_challenge: params.get('code_challenge') || '',
    code_challenge_method: params.get('code_challenge_method') || '',
  };
  const scope = params.get('scope');
  if (scope !== null) request.scope = scope;
  const trust = params.get('byoid_trust');
  if (trust !== null) request.byoid_trust = trust;
  return request;
}

async function assess() {
  state.phase = 'loading';
  state.error = null;
  state.actionError = null;
  render();

  const wallet = loadWallet();
  if (!wallet) {
    state.phase = 'no-wallet';
    render();
    return;
  }
  state.wallet = wallet;

  if (!state.privateKey && !state.keyError) {
    try {
      const key = await idbGet(PRIVATE_KEY_ID);
      if (key) state.privateKey = key;
      else state.keyError = 'The DID signing key is not in this browser.';
    } catch (error) {
      state.keyError = `Could not read the browser key store: ${error.message}`;
    }
  }

  const attestations = (Array.isArray(wallet.links) ? wallet.links : [])
    .map((link) => link?.attestation)
    .filter((value) => typeof value === 'string' && value);

  const payload = { ...readAuthRequest(), did: wallet.did, attestations };
  const revAddress = wallet.revProof?.address;
  if (typeof revAddress === 'string' && isRevAddress(revAddress)) {
    payload.revAddress = revAddress.trim();
  }

  try {
    const response = await fetch('/api/oauth/assess', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(
        data?.error?.message || `The BYOID server refused the assessment (HTTP ${response.status}).`,
      );
    }
    state.data = data;
    applyRequestedDefaults();
    state.phase = 'ready';
  } catch (error) {
    state.phase = 'error';
    state.error = error.message || 'Could not reach the BYOID server.';
  }
  render();
}

function renderLadder(data) {
  const rows = (data.ladder || [])
    .map((step) => {
      const current = step.rating === data.rating;
      const reached = data.rating >= step.rating;
      const range = step.maxFactors === null
        ? `${step.minFactors}+ points`
        : `${step.minFactors}–${step.maxFactors} points`;
      return `<li class="rating-step${reached ? ' is-reached' : ''}${current ? ' is-current' : ''}">
        <span class="rating-num">${esc(step.rating)}</span>
        <span class="rating-meta"><strong>${esc(step.label)}</strong><small class="muted">${esc(range)}</small></span>
        ${current ? '<span class="badge badge-accent">Current</span>' : ''}
      </li>`;
    })
    .join('');
  return `<ol class="rating-ladder" aria-label="Trust rating ladder">${rows}</ol>`;
}

function renderFactors(data) {
  const factors = Array.isArray(data.factors) ? data.factors : [];
  if (!factors.length) {
    return '<p class="muted small">No factors are counted yet. Only anchored, verified factors raise your rating.</p>';
  }
  const items = factors
    .map((factor) => {
      const value = Number.isFinite(factor.value) ? factor.value : 1;
      const id = factor.type === 'rev'
        ? ` <span class="mono-inline">${esc(factor.address)}</span>`
        : factor.subjectHash
          ? ` <span class="mono-inline">${esc(String(factor.subjectHash).slice(0, 14))}…</span>`
          : '';
      const since = factor.accountCreatedMonth ? ` · since ${esc(factor.accountCreatedMonth)}` : '';
      const basis = factor.valueBasis ? `<br><small class="muted">${esc(factor.valueBasis)}${since}</small>` : '';
      return `<li><span class="badge badge-ok">+${esc(value)}</span><strong>${esc(factor.label)}</strong>${id}${basis}</li>`;
    })
    .join('');
  return `<ul class="factor-list">${items}</ul>`;
}

function renderIgnored(data) {
  const ignored = Array.isArray(data.ignored) ? data.ignored : [];
  if (!ignored.length) return '';
  const items = ignored
    .map((entry) => {
      const badge = entry.demo
        ? '<span class="badge badge-warn">demo, not counted</span>'
        : `<span class="badge badge-quiet">${esc(entry.reason || 'not counted')}</span>`;
      const subject = entry.subjectHash ? ` · ${esc(String(entry.subjectHash).slice(0, 12))}…` : '';
      return `<li>${badge} <span>${esc(entry.provider || entry.type)}${subject}</span></li>`;
    })
    .join('');
  return `<div class="ignored-block"><p class="small muted" style="margin:14px 0 0">Ignored evidence</p><ul class="factor-list ignored-list">${items}</ul></div>`;
}

function renderGuidance(data) {
  const guidance = data.guidance || {};
  const nextLine = guidance.nextRating === null || guidance.nextRating === undefined
    ? '<p class="small muted">You are at the highest rating on the ladder.</p>'
    : `<p class="small"><strong>Next rating ${esc(guidance.nextRating)}</strong> needs ${esc(guidance.nextThreshold)} points; add <strong>${esc(guidance.factorsNeeded)}</strong> more.</p>`;
  const suggestions = (guidance.suggestions || [])
    .map((suggestion) => `<li>${esc(suggestion)}</li>`)
    .join('');
  const options = (guidance.options || [])
    .map((option) => `<li${option.available ? '' : ' class="muted"'}><strong>${esc(option.label)}</strong> · ${esc(option.value)}${
      option.note ? `<br><small class="muted">${esc(option.note)}</small>` : ''
    }</li>`)
    .join('');
  const menu = options
    ? `<p class="small" style="margin:14px 0 4px"><strong>Choose your next factor</strong> (any mix works)</p><ul class="guidance-list">${options}</ul>`
    : '';
  return `${nextLine}<ul class="guidance-list">${suggestions}</ul>${menu}`;
}

function renderNoWallet() {
  root.innerHTML = `
    <div class="card connect-error">
      <p class="eyebrow">Connect with BYOID</p>
      <h1 class="connect-title">No BYOID wallet in this browser</h1>
      <p class="card-lede">
        Connecting requires a wallet on this origin: a <span class="mono-inline">did:byoid</span>
        identity in localStorage and its P-256 signing key in IndexedDB. Create or import your
        identity on the BYOID home page, then return to the app and start the connection again.
      </p>
      <div class="card-actions">
        <a class="btn btn-primary" href="/">Open BYOID home</a>
      </div>
    </div>`;
}

function renderError() {
  root.innerHTML = `
    <div class="card connect-error">
      <p class="eyebrow">Connect with BYOID</p>
      <h1 class="connect-title">Could not assess this request</h1>
      <div class="demo-callout callout-error"><strong>Not completed.</strong> ${esc(state.error)}</div>
      <div class="card-actions">
        <button class="btn btn-primary" type="button" data-action="recheck">Re-check rating</button>
        <a class="btn btn-secondary" href="/">Open BYOID home</a>
      </div>
    </div>`;
}

function renderRedirecting() {
  const href = state.redirectTo || '/';
  root.innerHTML = `
    <div class="card connect-error">
      <p class="eyebrow">Connect with BYOID</p>
      <h1 class="connect-title">Returning you to the app…</h1>
      <p class="card-lede">Your one-time authorization code is on its way to the app's registered redirect URI.</p>
      <div class="card-actions">
        <a class="btn btn-primary" href="${esc(href)}">Continue</a>
      </div>
    </div>`;
}

function renderAssessment() {
  const data = state.data;
  const guidance = data.guidance || {};
  const requirementMet = Boolean(guidance.requirementMet);
  const requiredRating = guidance.requiredRating ?? data.request?.requiredRating ?? 0;
  const anchored = Boolean(data.didAnchored);
  const declaration = data.optionalDeclaration || '';
  const approveDisabled = !requirementMet || !state.privateKey || state.busy || !anchored;
  const keyCallout = state.privateKey
    ? ''
    : `<div class="demo-callout callout-error"><strong>Signing key unavailable.</strong> ${
        esc(state.keyError || 'The DID private key is not in this browser.')
      } <a href="/" target="_blank" rel="noopener">Open the BYOID wallet</a> to import your backup, then re-check.</div>`;
  const requirementCallout = requirementMet
    ? ''
    : `<div class="demo-callout"><strong>Rating ${esc(requiredRating)} is required to approve.</strong> You currently have rating ${esc(data.rating)}. Add ${esc(guidance.factorsNeededForRequirement ?? '')} more point(s) with any of the factors under Guidance, then re-check.</div>`;
  const declarationBox = declaration
    ? `<label class="small" style="display:flex;gap:8px;align-items:flex-start;margin:12px 0">
        <input type="checkbox" data-action="declare" ${state.declared ? 'checked' : ''} ${state.busy ? 'disabled' : ''} />
        <span>Optional: also sign <em>&ldquo;${esc(declaration)}&rdquo;</em><br><span class="muted">Signed statement only. It is not a check that you are human, adds 0 points and is not needed to approve. If you tick it, the app is told you declared it yourself.</span></span>
      </label>`
    : '';
  const anchoredCallout = anchored
    ? ''
    : `<div class="demo-callout"><strong>DID not anchored.</strong> ${
        data.didDeactivated
          ? 'This DID is deactivated and cannot approve.'
          : 'Anchor this DID event log on rholo in the BYOID wallet, then re-check.'
      }</div>`;
  const actionError = state.actionError
    ? `<div class="demo-callout callout-error"><strong>Not approved.</strong> ${esc(state.actionError)}</div>`
    : '';
  const approveLabel = state.busy ? 'Waiting for your DID key signature…' : 'Approve and share';

  root.innerHTML = `
    <div class="connect-grid">
      <div class="stack">
        <div class="card">
          <div class="card-head">
            <div>
              <p class="eyebrow">Connect with BYOID</p>
              <h1 class="connect-title">${esc(data.client?.name || 'This app')} wants to verify your trust rating</h1>
            </div>
            <span class="pill pill-quiet">${esc(data.client?.clientId || '')}</span>
          </div>
          <p class="card-lede">
            Approving shares your DID, trust rating and factor count with this app in a signed ID
            token, plus only the details you tick below. Your private key never leaves this browser; only a signature over the consent
            is sent to BYOID.
          </p>
          <div class="trust-now">
            <span class="rating-value">${esc(data.rating)}</span>
            <span class="muted">/ 4 trust rating · ${esc(data.factorValue ?? data.factorCount)} point(s) from ${esc(data.factorCount)} factor(s) · requires ${esc(requiredRating)}</span>
          </div>
          <div class="info-box">
            <h4>What will be shared</h4>
            <ul>
              <li>Your DID: <span class="mono-inline">${esc(data.did)}</span></li>
              <li>Trust rating: <strong>${esc(data.rating)} / 4</strong> (server-computed)</li>
              <li>Factor count and points: <strong>${esc(data.factorCount)}</strong> factor(s), <strong>${esc(data.factorValue ?? data.factorCount)}</strong> point(s)</li>
              ${state.declared ? '<li>That you declared yourself human (self-declared, unverified)</li>' : ''}
              ${state.shared.size
                ? `<li>The ${state.shared.size} detail(s) you ticked under <strong>Choose what to share</strong></li>`
                : '<li>Nothing else: no usernames, emails, provider tokens or factor details unless you tick them below</li>'}
            </ul>
          </div>
          ${keyCallout}
          ${anchoredCallout}
          ${requirementCallout}
          ${actionError}
          <div class="info-box">
            <h4>Choose what to share</h4>
            ${renderShareChoices()}
          </div>
          ${declarationBox}
          <div class="card-actions connect-actions">
            <button class="btn btn-accent" type="button" data-action="approve" ${approveDisabled ? 'disabled' : ''}>${approveLabel}</button>
            <button class="btn btn-secondary" type="button" data-action="deny" ${state.busy ? 'disabled' : ''}>Deny</button>
            <button class="btn btn-ghost" type="button" data-action="recheck" ${state.busy ? 'disabled' : ''}>Re-check rating</button>
            <a class="btn btn-ghost" href="/" target="_blank" rel="noopener">Open BYOID wallet to add a factor</a>
          </div>
        </div>
        <div class="card">
          <div class="card-head">
            <div><p class="eyebrow">Trust rating</p><h2>Where you sit on the ladder</h2></div>
            <span class="badge badge-accent">Rating ${esc(data.rating)}</span>
          </div>
          <p class="card-lede">The server computes this rating from your anchored DID log. Each factor is worth points (most are worth 1; an established, active account is worth 2; an account under 30 days old waits). Thresholds are 2, 4, 8 and 16 points.</p>
          ${renderLadder(data)}
        </div>
      </div>
      <div class="stack">
        <div class="card">
          <div class="card-head">
            <div><p class="eyebrow">Evidence</p><h2>Counted factors (${esc(data.factorCount)}, ${esc(data.factorValue ?? data.factorCount)} points)</h2></div>
          </div>
          ${renderFactors(data)}
          ${renderIgnored(data)}
          ${data.revProof && data.revProof.reason && !data.revProof.counted
            ? `<p class="small muted" style="margin-top:12px">REV proof card: ${esc(data.revProof.reason)}${
                data.revProof.address ? ` (<span class="mono-inline">${esc(data.revProof.address)}</span>)` : ''
              }</p>`
            : ''}
        </div>
        <div class="card">
          <div class="card-head">
            <div><p class="eyebrow">What is missing</p><h2>Guidance</h2></div>
          </div>
          ${renderGuidance(data)}
          <div class="card-actions connect-actions">
            <button class="btn btn-secondary btn-sm" type="button" data-action="recheck" ${state.busy ? 'disabled' : ''}>Re-check rating</button>
            <a class="btn btn-ghost btn-sm" href="/" target="_blank" rel="noopener">Open BYOID wallet</a>
          </div>
        </div>
      </div>
    </div>`;
}

function render() {
  if (state.phase === 'loading') {
    root.innerHTML = `
      <div class="card connect-error">
        <p class="eyebrow">Connect with BYOID</p>
        <h1 class="connect-title">Checking your BYOID wallet…</h1>
        <p class="card-lede">Reading your local wallet and asking BYOID for your current trust rating.</p>
      </div>`;
    return;
  }
  if (state.phase === 'no-wallet') return renderNoWallet();
  if (state.phase === 'error') return renderError();
  if (state.phase === 'redirecting') return renderRedirecting();
  return renderAssessment();
}

async function approve() {
  if (state.busy || !state.data || !state.privateKey) return;
  if (!state.data.guidance?.requirementMet || !state.data.didAnchored) return;
  state.busy = true;
  state.actionError = null;
  render();
  try {
    const declared = Boolean(state.declared && state.data.optionalDeclaration);
    const disclosures = shareableDetails()
      .filter((detail) => state.shared.has(detail.key))
      .map(({ provider, subjectHash, attestation, attestationHash, field, value }) => ({
        provider, subjectHash, attestation, attestationHash, field, value,
      }));
    const share = disclosures.map(({ provider, subjectHash, field, value }) => ({ provider, subjectHash, field, value }));
    const signed = {
      ...(declared
        ? { ...state.data.consent, declaration: state.data.optionalDeclaration }
        : state.data.consent),
      ...(share.length ? { share } : {}),
    };
    const bytes = utf8(canonicalize(signed));
    const signature = b64url(await signEs256(state.privateKey, bytes));
    const response = await fetch('/api/oauth/approve', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ consentId: state.data.consentId, signature, declared, disclosures }),
    });
    const result = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(result?.error?.message || `Approval failed (HTTP ${response.status}).`);
    }
    if (typeof result?.redirectTo !== 'string' || !result.redirectTo) {
      throw new Error('The approval response did not include a redirect URI.');
    }
    state.busy = false;
    state.redirectTo = result.redirectTo;
    state.phase = 'redirecting';
    render();
    window.location.assign(result.redirectTo);
  } catch (error) {
    state.busy = false;
    state.actionError = `${error.message || 'Approval failed.'} Use Re-check to refresh your rating and consent.`;
    render();
  }
}

async function deny() {
  if (state.busy || !state.data) return;
  state.busy = true;
  state.actionError = null;
  render();
  try {
    const response = await fetch('/api/oauth/deny', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ consentId: state.data.consentId }),
    });
    const result = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(result?.error?.message || `Denial failed (HTTP ${response.status}).`);
    }
    if (typeof result?.redirectTo !== 'string' || !result.redirectTo) {
      throw new Error('The denial response did not include a redirect URI.');
    }
    state.busy = false;
    state.redirectTo = result.redirectTo;
    state.phase = 'redirecting';
    render();
    window.location.assign(result.redirectTo);
  } catch (error) {
    state.busy = false;
    state.actionError = `${error.message || 'Denial failed.'} Use Re-check to refresh your consent and try again.`;
    render();
  }
}

root.addEventListener('click', async (event) => {
  const target = event.target instanceof Element ? event.target.closest('[data-action]') : null;
  if (!target || !root.contains(target)) return;
  if (target.disabled) return;
  const action = target.dataset.action;
  if (action === 'recheck') {
    if (state.busy) return;
    await assess();
  } else if (action === 'approve') {
    await approve();
  } else if (action === 'deny') {
    await deny();
  } else if (action === 'share') {
    const id = target.dataset.id;
    if (target.checked) state.shared.add(id);
    else state.shared.delete(id);
    render();
  } else if (action === 'declare') {
    state.declared = Boolean(target.checked);
    render();
  }
});

assess();
