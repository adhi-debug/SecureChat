'use strict';

const messagesEl = document.getElementById('messages');
const messageInput = document.getElementById('message-input');
const sendBtn = document.getElementById('send-btn');
const imageInput = document.getElementById('image-input');
const moderationWarning = document.getElementById('message-moderation-warning');
const lightbox = document.getElementById('lightbox');
const lightboxImg = document.getElementById('lightbox-img');
const connDot = document.getElementById('connected-dot');
const presenceLabel = document.getElementById('peer-presence-label');
const cryptoToggleBtn = document.getElementById('toggle-crypto-panel');
const cryptoInspector = document.getElementById('crypto-inspector');
const closeCryptoBtn = document.getElementById('close-crypto-panel');
const fpBadge = document.getElementById('crypto-fingerprint-badge');
const inspectorFp = document.getElementById('inspector-fingerprint');
const inspectorNonce = document.getElementById('inspector-last-nonce');
const encryptionStatus = document.getElementById('chat-encryption-status');
const keyTrustStatus = document.getElementById('key-trust-status');
const trustPeerKeyButton = document.getElementById('trust-peer-key-btn');
const blockContactButton = document.getElementById('block-contact-btn');
const reportContactButton = document.getElementById('report-contact-btn');
const exportChatButton = document.getElementById('export-chat-btn');
const clearChatButton = document.getElementById('clear-chat-btn');
const currentUser = window.__CURRENT_USER__;
const peerUser = window.__PEER_USER__;
const maxImageBytes = Number(window.__MAX_IMAGE_BYTES__ || 8 * 1024 * 1024);
const STORAGE_PREFIX = `secchat_key_${currentUser.username}_${peerUser.username}_`;

let sessionAesKey = null;
let sessionAesKeys = [];
let sessionFingerprint = null;
let localDHKeyPair = null;
let peerKeyTrusted = false;
let pendingPeerPublicKeyHex = null;
let pendingFingerprint = null;
let keyStateEpoch = 0;
let socket;
const pendingIncomingPayloads = [];
const objectUrls = [];
const earlyDeliveryStatuses = new Map();
const allowedReactions = new Set(['👍', '❤️', '😂', '😮', '😢']);

function formatTime(timestamp) {
  const date = timestamp ? new Date(timestamp * 1000) : new Date();
  return String(date.getHours()).padStart(2, '0') + ':' + String(date.getMinutes()).padStart(2, '0');
}

function bufToHex(buffer) {
  return Array.from(new Uint8Array(buffer), byte => byte.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  if (!hex || hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new TypeError('Invalid encrypted payload.');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < hex.length; index += 2) {
    bytes[index / 2] = Number.parseInt(hex.slice(index, index + 2), 16);
  }
  return bytes;
}

function setEncryptionStatus(message, ready = false) {
  const statusText = encryptionStatus?.querySelector('span:last-child');
  if (statusText) statusText.textContent = message;
  encryptionStatus?.classList.toggle('is-ready', ready);
  cryptoToggleBtn?.classList.toggle('is-ready', ready);
  syncSendState();
}

function syncSendState() {
  const text = messageInput?.value.trim() || '';
  const blocked = Boolean(text && window.SecureChatModeration.isDisallowedMessage(text));
  if (moderationWarning) moderationWarning.hidden = !blocked;
  if (sendBtn) sendBtn.disabled = !sessionAesKey || !peerKeyTrusted || !socket?.connected || !text || blocked;
}

function updateNonce(nonce) {
  if (inspectorNonce && nonce) inspectorNonce.textContent = `${nonce.slice(0, 16)}…`;
}

async function getOrCreateKeyPair() {
  const storedPrivate = localStorage.getItem(STORAGE_PREFIX + 'priv');
  const storedPublic = localStorage.getItem(STORAGE_PREFIX + 'pub');

  if (storedPrivate && storedPublic) {
    try {
      const privateKey = await window.crypto.subtle.importKey(
        'jwk',
        JSON.parse(storedPrivate),
        {name: 'ECDH', namedCurve: 'P-256'},
        true,
        ['deriveKey', 'deriveBits']
      );
      const publicKey = await window.crypto.subtle.importKey(
        'jwk',
        JSON.parse(storedPublic),
        {name: 'ECDH', namedCurve: 'P-256'},
        true,
        []
      );
      return {privateKey, publicKey};
    } catch (error) {
      console.warn('Stored browser key was unreadable; generating a new key pair.', error);
    }
  }

  const keyPair = await window.crypto.subtle.generateKey(
    {name: 'ECDH', namedCurve: 'P-256'},
    true,
    ['deriveKey', 'deriveBits']
  );
  localStorage.setItem(STORAGE_PREFIX + 'priv', JSON.stringify(await window.crypto.subtle.exportKey('jwk', keyPair.privateKey)));
  localStorage.setItem(STORAGE_PREFIX + 'pub', JSON.stringify(await window.crypto.subtle.exportKey('jwk', keyPair.publicKey)));
  return keyPair;
}

async function initClientCrypto() {
  try {
    if (!window.crypto?.subtle) {
      setEncryptionStatus('WebCrypto is unavailable. Use a secure browser context to start a chat.');
      return;
    }
    localDHKeyPair = await getOrCreateKeyPair();
    const publicKey = await window.crypto.subtle.exportKey('raw', localDHKeyPair.publicKey);
    socket.emit('signal_key_exchange', {
      recipient: peerUser.username,
      dh_pub: bufToHex(publicKey)
    });

    const cachedPeerPublicKey = localStorage.getItem(STORAGE_PREFIX + 'peer_pub');
    if (cachedPeerPublicKey) await deriveSharedKeyFromPub(cachedPeerPublicKey);
  } catch (error) {
    console.error('Crypto initialization failed:', error);
    setEncryptionStatus('Could not initialize browser encryption. Refresh the chat to retry.');
  }
}

function getPeerKeyHistory() {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_PREFIX + 'peer_pub_history') || '[]');
    return Array.isArray(stored)
      ? stored.filter(value => typeof value === 'string' && /^[0-9a-f]{130}$/i.test(value))
      : [];
  } catch (error) {
    console.warn('Stored peer key history was unreadable.', error);
    return [];
  }
}

async function deriveKeyMaterial(peerPublicHex) {
  const peerPublicKey = await window.crypto.subtle.importKey(
    'raw',
    hexToBytes(peerPublicHex),
    {name: 'ECDH', namedCurve: 'P-256'},
    false,
    []
  );
  const key = await window.crypto.subtle.deriveKey(
    {name: 'ECDH', public: peerPublicKey},
    localDHKeyPair.privateKey,
    {name: 'AES-GCM', length: 256},
    false,
    ['encrypt', 'decrypt']
  );
  const localPublicHex = bufToHex(await window.crypto.subtle.exportKey('raw', localDHKeyPair.publicKey));
  const transcript = [localPublicHex, peerPublicHex.toLowerCase()].sort().join('');
  const digest = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(transcript));
  return {key, fingerprint: bufToHex(digest)};
}

function renderKeyTrustStatus(isKeyChange) {
  if (trustPeerKeyButton) {
    trustPeerKeyButton.disabled = !pendingPeerPublicKeyHex;
    trustPeerKeyButton.textContent = isKeyChange
      ? 'Verify and trust changed key'
      : 'I compared the safety number';
  }
  if (keyTrustStatus) {
    keyTrustStatus.textContent = isKeyChange
      ? 'The contact key changed. Messages and images stay encrypted here until you compare the new safety number through a separate trusted channel.'
      : 'Messages and images stay encrypted here until you compare the safety number through a separate trusted channel.';
  }
}

function concealDecryptedMessages() {
  if (!messagesEl) return;
  messagesEl.querySelectorAll('.bubble-wrap').forEach(wrap => {
    wrap.removeAttribute('data-decrypted');
    if (wrap.dataset.type === 'image') {
      const image = wrap.querySelector('.bubble-img');
      if (image?.src.startsWith('blob:')) {
        URL.revokeObjectURL(image.src);
        const index = objectUrls.indexOf(image.src);
        if (index >= 0) objectUrls.splice(index, 1);
      }
      image?.remove();
      if (!wrap.querySelector('[data-media-placeholder]')) {
        const placeholder = document.createElement('div');
        placeholder.className = 'encrypted-image-placeholder';
        placeholder.dataset.mediaPlaceholder = '';
        placeholder.textContent = 'Encrypted image · verify safety number to decrypt';
        wrap.insertBefore(placeholder, wrap.querySelector('.bubble-time'));
      }
      return;
    }

    const text = wrap.querySelector('.text-bubble-content, .bubble');
    if (text) text.textContent = 'Encrypted message · verify safety number to decrypt';
    if (wrap._reactionState) wrap._reactionState = {};
    const reactions = wrap.querySelector('.message-reactions');
    reactions?.replaceChildren();
  });
}

async function deriveSharedKeyFromPub(peerPublicHex) {
  try {
    if (!localDHKeyPair) return;
    const epoch = ++keyStateEpoch;
    const normalizedPeerKey = peerPublicHex.toLowerCase();
    const storedPeerKey = localStorage.getItem(STORAGE_PREFIX + 'peer_pub')?.toLowerCase() || '';
    const cachedPeerKey = /^[0-9a-f]{130}$/.test(storedPeerKey) ? storedPeerKey : '';
    const keyChanged = Boolean(cachedPeerKey && cachedPeerKey !== normalizedPeerKey);
    if (keyChanged) {
      peerKeyTrusted = false;
      concealDecryptedMessages();
    }
    const candidates = [...new Set([
      normalizedPeerKey,
      cachedPeerKey,
      ...getPeerKeyHistory().map(value => value.toLowerCase())
    ].filter(Boolean))];
    const materials = [];
    for (const candidate of candidates) materials.push(await deriveKeyMaterial(candidate));
    if (epoch !== keyStateEpoch || !localDHKeyPair) return;

    sessionAesKey = materials[0].key;
    sessionAesKeys = materials.map(item => item.key);
    sessionFingerprint = materials[0].fingerprint;
    const trustedFingerprint = localStorage.getItem(STORAGE_PREFIX + 'trusted_fp');
    peerKeyTrusted = !keyChanged
      && cachedPeerKey === normalizedPeerKey
      && trustedFingerprint === sessionFingerprint;
    pendingPeerPublicKeyHex = peerKeyTrusted ? null : normalizedPeerKey;
    pendingFingerprint = peerKeyTrusted ? null : sessionFingerprint;

    const fingerprintLabel = sessionFingerprint.match(/.{1,4}/g)?.join(' ') || sessionFingerprint;
    if (fpBadge) fpBadge.textContent = peerKeyTrusted ? `Verified · ${fingerprintLabel}` : `Unverified · ${fingerprintLabel}`;
    if (inspectorFp) inspectorFp.textContent = fingerprintLabel;
    if (peerKeyTrusted) {
      if (keyTrustStatus) keyTrustStatus.textContent = 'This key matches the fingerprint you verified on this device.';
      if (trustPeerKeyButton) {
        trustPeerKeyButton.disabled = true;
        trustPeerKeyButton.textContent = 'Key verified on this device';
      }
      setEncryptionStatus('Verified contact key. New messages are encrypted in your browser and relayed through the server.', true);
    } else {
      renderKeyTrustStatus(keyChanged);
      setEncryptionStatus(keyChanged
        ? 'Contact key changed. Compare the safety number before sending.'
        : 'Compare and verify this contact’s safety number before sending.');
    }
    connDot?.classList.remove('offline');
    if (peerKeyTrusted) decryptHistoricalBubbles();
    else concealDecryptedMessages();
  } catch (error) {
    console.error('Browser key derivation failed:', error);
    sessionAesKey = null;
    setEncryptionStatus('Could not complete the key exchange. Sending is disabled.');
  }
}

async function handlePeerKeyExchange(data) {
  if (data.sender !== peerUser.username || !data.dh_pub) return;
  if (!/^[0-9a-f]{130}$/i.test(data.dh_pub)) return;
  await deriveSharedKeyFromPub(data.dh_pub);

  if (localDHKeyPair && data.need_response !== false) {
    const publicKey = await window.crypto.subtle.exportKey('raw', localDHKeyPair.publicKey);
    socket.emit('signal_key_exchange', {
      recipient: peerUser.username,
      dh_pub: bufToHex(publicKey),
      need_response: false
    });
  }
}

async function encryptBytes(plainBytes) {
  if (!sessionAesKey) throw new Error('The secure browser session is not ready yet.');
  const nonce = window.crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await window.crypto.subtle.encrypt(
    {name: 'AES-GCM', iv: nonce},
    sessionAesKey,
    plainBytes
  ));
  const tag = encrypted.slice(-16);
  return {ciphertext: bufToHex(encrypted), nonce: bufToHex(nonce), tag: bufToHex(tag)};
}

async function decryptBytes(ciphertextHex, nonceHex, key = sessionAesKey) {
  if (!key) throw new Error('The secure browser session is not ready yet.');
  return new Uint8Array(await window.crypto.subtle.decrypt(
    {name: 'AES-GCM', iv: hexToBytes(nonceHex)},
    key,
    hexToBytes(ciphertextHex)
  ));
}

async function decryptBytesWithKnownKeys(ciphertextHex, nonceHex) {
  let lastError;
  for (const key of sessionAesKeys) {
    try {
      return await decryptBytes(ciphertextHex, nonceHex, key);
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError || new Error('No matching chat key is available.');
}

async function decryptText(ciphertextHex, nonceHex, key = sessionAesKey) {
  const plaintext = await decryptBytes(ciphertextHex, nonceHex, key);
  return new TextDecoder().decode(plaintext);
}

async function decryptTextWithKnownKeys(ciphertextHex, nonceHex) {
  const plaintext = await decryptBytesWithKnownKeys(ciphertextHex, nonceHex);
  return new TextDecoder().decode(plaintext);
}

function appendTimestamp(wrap, timestamp, isMine = false, delivered = false) {
  const time = document.createElement('div');
  time.className = 'bubble-time';
  time.textContent = formatTime(timestamp);
  wrap.appendChild(time);
  if (isMine) {
    const delivery = document.createElement('span');
    delivery.className = 'message-delivery';
    delivery.textContent = delivered ? 'Delivered' : (wrap.dataset.clientId ? 'Sending…' : 'Sent');
    wrap.appendChild(delivery);
  }
}

function ensureMessageControls(wrap) {
  if (wrap.querySelector('.message-actions')) return;

  const reactions = document.createElement('div');
  reactions.className = 'message-reactions';
  reactions.setAttribute('aria-label', 'Message reactions');
  wrap.appendChild(reactions);

  const details = document.createElement('details');
  details.className = 'message-actions';
  const summary = document.createElement('summary');
  summary.textContent = '•••';
  summary.setAttribute('aria-label', 'Message actions');
  details.appendChild(summary);
  const menu = document.createElement('div');
  menu.className = 'message-action-menu';

  const reactionPicker = document.createElement('div');
  reactionPicker.className = 'reaction-picker';
  ['👍', '❤️', '😂', '😮', '😢'].forEach(emoji => {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.messageReaction = emoji;
    button.textContent = emoji;
    button.setAttribute('aria-label', `React with ${emoji}`);
    button.disabled = !Number(wrap.dataset.id);
    reactionPicker.appendChild(button);
  });
  menu.appendChild(reactionPicker);

  const deleteForMe = document.createElement('button');
  deleteForMe.type = 'button';
  deleteForMe.dataset.deleteScope = 'me';
  deleteForMe.textContent = 'Delete for me';
  deleteForMe.disabled = !Number(wrap.dataset.id);
  menu.appendChild(deleteForMe);

  if (wrap.dataset.isMine === 'true') {
    const deleteForEveryone = document.createElement('button');
    deleteForEveryone.type = 'button';
    deleteForEveryone.dataset.deleteScope = 'everyone';
    deleteForEveryone.textContent = 'Delete for everyone';
    deleteForEveryone.disabled = !Number(wrap.dataset.id);
    menu.appendChild(deleteForEveryone);
  }

  details.appendChild(menu);
  wrap.appendChild(details);
}

function enableMessageControls(wrap) {
  wrap.querySelectorAll('.message-action-menu button').forEach(button => {
    button.disabled = false;
  });
}

function updateDeliveryState(wrap, delivered) {
  wrap.dataset.delivered = delivered ? '1' : '0';
  const status = wrap.querySelector('.message-delivery');
  if (status) status.textContent = delivered ? 'Delivered' : 'Sent';
}

function findMessageWrap(messageId) {
  const normalizedId = String(messageId);
  return [...(messagesEl?.querySelectorAll('.bubble-wrap[data-id]') || [])]
    .find(wrap => wrap.dataset.id === normalizedId);
}

function updateMessageReaction(messageId, username, emoji) {
  const wrap = findMessageWrap(messageId);
  if (!wrap) return;
  if (emoji && !allowedReactions.has(emoji)) return;
  if (!wrap._reactionState) wrap._reactionState = {};
  if (emoji) wrap._reactionState[username] = emoji;
  else delete wrap._reactionState[username];

  const reactions = wrap.querySelector('.message-reactions');
  if (!reactions) return;
  reactions.replaceChildren();
  const totals = new Map();
  Object.values(wrap._reactionState).forEach(value => totals.set(value, (totals.get(value) || 0) + 1));
  totals.forEach((count, value) => {
    const badge = document.createElement('span');
    badge.className = 'message-reaction-badge';
    badge.textContent = `${value} ${count}`;
    reactions.appendChild(badge);
  });
}

function renderMessage(data) {
  const wrap = document.createElement('div');
  wrap.className = `bubble-wrap ${data.is_mine ? 'sent' : 'recv'}`;
  if (data.id) wrap.dataset.id = String(data.id);
  if (data.client_id) wrap.dataset.clientId = data.client_id;
  wrap.dataset.isMine = String(Boolean(data.is_mine));
  wrap.dataset.type = 'text';
  wrap.dataset.ts = String(data.timestamp || Math.floor(Date.now() / 1000));
  wrap.dataset.decrypted = 'true';
  const bubble = document.createElement('div');
  bubble.className = 'bubble';
  bubble.textContent = data.text;
  wrap.appendChild(bubble);
  appendTimestamp(wrap, data.timestamp, Boolean(data.is_mine), Boolean(data.delivered));
  ensureMessageControls(wrap);
  messagesEl.querySelector('.chat-empty-state')?.remove();
  messagesEl.appendChild(wrap);

  if (window.gsap) {
    window.gsap.fromTo(wrap,
      {opacity: 0, y: 10},
      {opacity: 1, y: 0, duration: 0.2, ease: 'power2.out'}
    );
  }
  scrollToBottom();
  return wrap;
}

function createImageUrl(bytes, mimeType) {
  const blob = new Blob([bytes], {type: mimeType || 'application/octet-stream'});
  const url = URL.createObjectURL(blob);
  objectUrls.push(url);
  return url;
}

function renderImage(data) {
  const wrap = data.wrap || document.createElement('div');
  if (!data.wrap) {
    wrap.className = `bubble-wrap ${data.is_mine ? 'sent' : 'recv'}`;
    if (data.id) wrap.dataset.id = String(data.id);
    if (data.client_id) wrap.dataset.clientId = data.client_id;
    wrap.dataset.isMine = String(Boolean(data.is_mine));
    wrap.dataset.type = 'image';
    appendTimestamp(wrap, data.timestamp, Boolean(data.is_mine), Boolean(data.delivered));
    ensureMessageControls(wrap);
    messagesEl.querySelector('.chat-empty-state')?.remove();
    messagesEl.appendChild(wrap);
  }
  const image = document.createElement('img');
  image.className = 'bubble-img';
  image.src = data.url;
  image.alt = data.filename || 'Encrypted shared image';
  image.addEventListener('click', () => openLightbox(data.url));
  const placeholder = wrap.querySelector('[data-media-placeholder]');
  if (placeholder) placeholder.replaceWith(image);
  else wrap.insertBefore(image, wrap.querySelector('.bubble-time'));
  scrollToBottom();
}

function openLightbox(source) {
  if (!lightbox || !lightboxImg) return;
  lightboxImg.src = source;
  lightbox.hidden = false;
  document.querySelector('.lightbox-close')?.focus();
}

function closeLightbox() {
  if (lightbox) lightbox.hidden = true;
}

function scrollToBottom() {
  if (messagesEl) messagesEl.scrollTop = messagesEl.scrollHeight;
}

function isLegacyUploadedImage(ciphertext, nonce) {
  return (ciphertext.startsWith('/uploads/') || ciphertext.startsWith('http')) && nonce === 'img-nonce';
}

async function decryptHistoricalBubbles() {
  if (!sessionAesKey || !peerKeyTrusted || !messagesEl) return;
  const epoch = keyStateEpoch;
  const fingerprint = sessionFingerprint;
  const bubbles = messagesEl.querySelectorAll('.bubble-wrap[data-ciphertext]:not([data-decrypted])');
  for (const wrap of bubbles) {
    const ciphertext = wrap.dataset.ciphertext || '';
    const nonce = wrap.dataset.nonce || '';
    if (wrap.dataset.isMine !== 'true' && wrap.dataset.delivered !== '1' && Number(wrap.dataset.id)) {
      socket.emit('message_received_ack', {id: Number(wrap.dataset.id)});
    }
    if (wrap.dataset.type === 'image') {
      const placeholder = wrap.querySelector('[data-media-placeholder]');
      if (!placeholder) continue;
      if (isLegacyUploadedImage(ciphertext, nonce)) {
        const image = document.createElement('img');
        image.className = 'bubble-img';
        image.src = ciphertext;
        image.alt = 'Previously uploaded image (not encrypted)';
        image.addEventListener('click', () => openLightbox(image.src));
        placeholder.replaceWith(image);
        wrap.dataset.decrypted = 'legacy';
        continue;
      }
      try {
        const bytes = await decryptBytesWithKnownKeys(ciphertext, nonce);
        if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) continue;
        const url = createImageUrl(bytes, 'image/*');
        renderImage({wrap, url, filename: 'Encrypted image'});
        wrap.dataset.decrypted = 'true';
      } catch (error) {
        if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) continue;
        placeholder.textContent = 'Image unavailable · decryption failed';
        wrap.dataset.decrypted = 'failed';
      }
      continue;
    }

    const text = wrap.querySelector('.text-bubble-content');
    if (!text || !ciphertext || !nonce || nonce === 'plain-fallback') {
      if (text && nonce === 'plain-fallback') text.textContent = 'Previously sent without an encryption session.';
      continue;
    }
    try {
      const plaintext = await decryptTextWithKnownKeys(ciphertext, nonce);
      if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) continue;
      text.textContent = plaintext;
      wrap.dataset.decrypted = 'true';
    } catch (error) {
      if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) continue;
      text.textContent = 'Encrypted message · key unavailable or authentication failed';
      wrap.dataset.decrypted = 'failed';
    }
  }
  const reactionRecords = messagesEl.querySelectorAll('.reaction-record:not([data-decrypted])');
  for (const record of reactionRecords) {
    if (record.dataset.sender !== currentUser.username && record.dataset.delivered !== '1') {
      socket.emit('message_received_ack', {id: Number(record.dataset.id)});
    }
    try {
      const payload = JSON.parse(await decryptTextWithKnownKeys(record.dataset.ciphertext, record.dataset.nonce));
      if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) continue;
      if (Number(payload.target_message_id) === Number(record.dataset.targetId)) {
        updateMessageReaction(payload.target_message_id, record.dataset.sender, payload.emoji);
      }
      record.dataset.decrypted = 'true';
    } catch (error) {
      if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) continue;
      console.warn('Stored encrypted reaction could not be decrypted.', error);
    }
    record.remove();
  }
  scrollToBottom();
}

async function receivePayload(data) {
  if (data.sender !== peerUser.username || !sessionAesKey) return;
  if (!peerKeyTrusted) {
    if (!pendingIncomingPayloads.some(payload => payload.id && payload.id === data.id)) {
      pendingIncomingPayloads.push(data);
    }
    return;
  }
  const epoch = keyStateEpoch;
  const fingerprint = sessionFingerprint;
  if (Number(data.id)) socket.emit('message_received_ack', {id: Number(data.id)});
  updateNonce(data.nonce);
  try {
    if (data.message_type === 'reaction') {
      const reaction = JSON.parse(await decryptTextWithKnownKeys(data.ciphertext, data.nonce));
      if (Number(reaction.target_message_id) !== Number(data.target_message_id)) {
        throw new TypeError('Reaction target did not match its encrypted payload.');
      }
      if (reaction.emoji && !allowedReactions.has(reaction.emoji)) {
        throw new TypeError('Reaction emoji is not allowed.');
      }
      if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) return;
      updateMessageReaction(reaction.target_message_id, data.sender, reaction.emoji);
      return;
    }
    if (data.message_type === 'image') {
      const bytes = await decryptBytesWithKnownKeys(data.ciphertext, data.nonce);
      if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) return;
      const extra = data.extra || {};
      renderImage({
        url: createImageUrl(bytes, extra.mime_type || 'image/*'),
        filename: extra.filename || 'Encrypted image',
        timestamp: data.timestamp,
        id: data.id,
        is_mine: false
      });
    } else {
      const text = await decryptText(data.ciphertext, data.nonce);
      if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) return;
      renderMessage({text, timestamp: data.timestamp, id: data.id, is_mine: false});
    }
  } catch (error) {
    if (!peerKeyTrusted || epoch !== keyStateEpoch || fingerprint !== sessionFingerprint) return;
    console.error('Incoming encrypted payload could not be decrypted.', error);
    renderMessage({
      text: data.message_type === 'image'
        ? 'Encrypted image · authentication failed'
        : 'Encrypted message · key unavailable or authentication failed',
      timestamp: data.timestamp,
      is_mine: false
    });
  }
}

function makeClientMessageId() {
  return bufToHex(window.crypto.getRandomValues(new Uint8Array(16)));
}

function handleDispatchResult(clientId, result) {
  const wrap = [...(messagesEl?.querySelectorAll('.bubble-wrap[data-client-id]') || [])]
    .find(item => item.dataset.clientId === clientId);
  if (!wrap) return;
  if (!result?.ok) {
    const status = wrap.querySelector('.message-delivery');
    if (status) status.textContent = result?.error || 'Failed to send';
    return;
  }
  wrap.dataset.id = String(result.id);
  const delivered = Boolean(result.delivered || earlyDeliveryStatuses.get(Number(result.id)));
  earlyDeliveryStatuses.delete(Number(result.id));
  updateDeliveryState(wrap, delivered);
  enableMessageControls(wrap);
}

async function handleSend() {
  const text = messageInput?.value.trim();
  if (!text) return;
  if (window.SecureChatModeration.isDisallowedMessage(text)) {
    syncSendState();
    return;
  }
  if (!sessionAesKey || !peerKeyTrusted) {
    setEncryptionStatus('Verify the contact’s safety number before sending.');
    return;
  }
  if (!socket?.connected) {
    setEncryptionStatus('Chat server is disconnected. The message was not sent.');
    return;
  }

  sendBtn.disabled = true;
  try {
    const encrypted = await encryptBytes(new TextEncoder().encode(text));
    const timestamp = Math.floor(Date.now() / 1000);
    const clientId = makeClientMessageId();
    const payload = {
      recipient: peerUser.username,
      message_type: 'text',
      ...encrypted,
      signature: '',
      client_id: clientId
    };
    const wrap = renderMessage({text, timestamp, is_mine: true, client_id: clientId});
    socket.emit('send_encrypted_payload', payload, result => handleDispatchResult(clientId, result));
    updateNonce(encrypted.nonce);
    messageInput.value = '';
  } catch (error) {
    console.error('Message encryption or dispatch failed.', error);
    setEncryptionStatus(error.message || 'Message could not be encrypted or sent.');
  } finally {
    syncSendState();
    messageInput?.focus();
  }
}

async function sendImage(file) {
  if (!file) return;
  if (!file.type.startsWith('image/')) {
    window.alert('Choose an image file to share.');
    return;
  }
  if (file.size > maxImageBytes) {
    window.alert(`Choose an image smaller than ${Math.floor(maxImageBytes / 1024 / 1024)} MB.`);
    return;
  }
  if (!sessionAesKey || !peerKeyTrusted || !socket?.connected) {
    setEncryptionStatus('Verify the contact’s safety number before sending an image.');
    return;
  }

  imageInput.disabled = true;
  try {
    const imageBytes = new Uint8Array(await file.arrayBuffer());
    const encrypted = await encryptBytes(imageBytes);
    const localUrl = createImageUrl(imageBytes, file.type);
    const clientId = makeClientMessageId();
    const payload = {
      recipient: peerUser.username,
      message_type: 'image',
      ...encrypted,
      signature: '',
      extra: {filename: file.name, mime_type: file.type},
      client_id: clientId
    };
    renderImage({url: localUrl, filename: file.name, timestamp: Math.floor(Date.now() / 1000), is_mine: true, client_id: clientId});
    socket.emit('send_encrypted_payload', payload, result => handleDispatchResult(clientId, result));
    updateNonce(encrypted.nonce);
  } catch (error) {
    console.error('Image encryption or dispatch failed.', error);
    setEncryptionStatus(error.message || 'The image could not be encrypted or sent.');
  } finally {
    imageInput.disabled = false;
    imageInput.value = '';
  }
}

async function sendReaction(wrap, selectedEmoji) {
  const targetId = Number(wrap.dataset.id);
  if (!targetId || !peerKeyTrusted || !socket?.connected) return;
  const currentEmoji = wrap._reactionState?.[currentUser.username] || '';
  const emoji = currentEmoji === selectedEmoji ? '' : selectedEmoji;
  const encrypted = await encryptBytes(new TextEncoder().encode(JSON.stringify({
    target_message_id: targetId,
    emoji
  })));
  const clientId = makeClientMessageId();
  socket.emit('send_encrypted_payload', {
    recipient: peerUser.username,
    message_type: 'reaction',
    target_message_id: targetId,
    client_id: clientId,
    ...encrypted,
    signature: ''
  }, result => {
    if (!result?.ok) {
      setEncryptionStatus(result?.error || 'Reaction could not be sent.');
      return;
    }
    updateMessageReaction(targetId, currentUser.username, emoji);
  });
}

async function deleteMessage(wrap, scope) {
  const messageId = Number(wrap.dataset.id);
  if (!messageId) return;
  if (scope === 'everyone' && !window.confirm('Delete this message for both participants? A recipient may already have seen or saved it.')) return;
  try {
    const response = await fetch(`/api/messages/${messageId}/delete`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({scope})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not delete message.');
    if (scope === 'me') wrap.remove();
  } catch (error) {
    window.alert(error.message);
  }
}

function exportTextChat() {
  const lines = [...(messagesEl?.querySelectorAll('.bubble-wrap[data-type="text"][data-decrypted="true"]') || [])]
    .map(wrap => {
      const text = wrap.querySelector('.bubble')?.textContent || '';
      if (!text.trim()) return null;
      const timestamp = Number(wrap.dataset.ts);
      const dateValue = new Date(timestamp * 1000);
      const date = Number.isFinite(timestamp) && timestamp > 0 && Number.isFinite(dateValue.getTime())
        ? dateValue.toISOString()
        : 'Unknown time';
      const sender = wrap.dataset.isMine === 'true' ? currentUser.username : peerUser.username;
      return `[${date}] ${sender}: ${text}`;
    })
    .filter(Boolean);

  if (!lines.length) {
    window.alert('There are no decrypted text messages to export. Images and attachments are not included.');
    return;
  }

  const content = [
    `SecureChat text conversation with ${peerUser.username}`,
    'Images and attachments are excluded.',
    '',
    ...lines
  ].join('\n');
  const url = URL.createObjectURL(new Blob([content], {type: 'text/plain;charset=utf-8'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = `securechat-${peerUser.username}-${new Date().toISOString().slice(0, 10)}.txt`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function clearConversation() {
  if (!window.confirm(`Hide the current chat history with ${peerUser.username} from your account? They will keep their copy.`)) return;
  try {
    const response = await fetch(`/api/conversations/${encodeURIComponent(peerUser.username)}/clear`, {
      method: 'POST'
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not clear this conversation.');

    messagesEl.replaceChildren();
    const emptyState = document.createElement('div');
    emptyState.className = 'empty-state chat-empty-state';
    const mark = document.createElement('span');
    mark.className = 'empty-mark';
    mark.textContent = '✦';
    const heading = document.createElement('strong');
    heading.textContent = 'Chat cleared for you';
    const description = document.createElement('p');
    description.textContent = 'New messages will appear here. Your contact keeps their copy of earlier messages.';
    emptyState.append(mark, heading, description);
    messagesEl.appendChild(emptyState);
  } catch (error) {
    window.alert(error.message);
  }
}

async function changeContactBlock(action) {
  try {
    const response = await fetch('/api/contact/block', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({peer: peerUser.username, action})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not update contact block.');
    if (action === 'block') window.location.href = '/portal';
  } catch (error) {
    window.alert(error.message);
  }
}

async function reportContact() {
  const category = window.prompt('Report category: harassment, threats, spam, or other');
  if (!category) return;
  const normalizedCategory = category.trim().toLowerCase();
  if (!['harassment', 'threats', 'spam', 'other'].includes(normalizedCategory)) {
    window.alert('Choose harassment, threats, spam, or other. No message text is included in the report.');
    return;
  }
  try {
    const response = await fetch('/api/contact/report', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({peer: peerUser.username, category: normalizedCategory})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Could not submit report.');
    window.alert('Report submitted. No decrypted message text was sent.');
  } catch (error) {
    window.alert(error.message);
  }
}

trustPeerKeyButton?.addEventListener('click', () => {
  if (!pendingPeerPublicKeyHex || !pendingFingerprint) return;
  const currentPeerKey = localStorage.getItem(STORAGE_PREFIX + 'peer_pub')?.toLowerCase() || '';
  if (currentPeerKey && currentPeerKey !== pendingPeerPublicKeyHex
      && !window.confirm('This contact key changed. Trusting it may make older messages unavailable if you did not keep the previous key. Continue only after verifying the safety number out of band.')) return;

  const history = getPeerKeyHistory();
  if (currentPeerKey && currentPeerKey !== pendingPeerPublicKeyHex && !history.includes(currentPeerKey)) {
    history.unshift(currentPeerKey);
  }
  localStorage.setItem(STORAGE_PREFIX + 'peer_pub_history', JSON.stringify(history.slice(0, 8)));
  localStorage.setItem(STORAGE_PREFIX + 'peer_pub', pendingPeerPublicKeyHex);
  localStorage.setItem(STORAGE_PREFIX + 'trusted_fp', pendingFingerprint);
  peerKeyTrusted = true;
  pendingPeerPublicKeyHex = null;
  pendingFingerprint = null;
  if (keyTrustStatus) keyTrustStatus.textContent = 'This key is trusted on this device. A future key change will require another comparison.';
  if (trustPeerKeyButton) {
    trustPeerKeyButton.disabled = true;
    trustPeerKeyButton.textContent = 'Key verified on this device';
  }
  if (fpBadge) fpBadge.textContent = `Verified · ${sessionFingerprint.match(/.{1,4}/g)?.join(' ') || sessionFingerprint}`;
  setEncryptionStatus('Verified contact key. New messages are encrypted in your browser and relayed through the server.', true);
  decryptHistoricalBubbles().then(() => {
    const queuedPayloads = pendingIncomingPayloads.splice(0);
    queuedPayloads.forEach(payload => {
      const alreadyLoaded = [...messagesEl.querySelectorAll('[data-id]')]
        .some(record => record.dataset.id === String(payload.id));
      if (!alreadyLoaded) receivePayload(payload);
    });
  }).catch(error => console.error('Verified message history could not be decrypted.', error));
});

window.addEventListener('storage', event => {
  if (event.key !== null
      && (!event.key.startsWith(STORAGE_PREFIX) || event.newValue !== null)) return;
  keyStateEpoch += 1;
  localDHKeyPair = null;
  sessionAesKey = null;
  sessionAesKeys = [];
  sessionFingerprint = null;
  peerKeyTrusted = false;
  pendingPeerPublicKeyHex = null;
  pendingFingerprint = null;
  pendingIncomingPayloads.length = 0;
  concealDecryptedMessages();
  setEncryptionStatus('Saved keys were removed in another tab. Reload this chat to create a new key and verify the safety number again.');
});

blockContactButton?.addEventListener('click', () => {
  if (window.confirm(`Block ${peerUser.username}? This ends the connection and prevents new messages or requests.`)) {
    changeContactBlock('block');
  }
});
reportContactButton?.addEventListener('click', reportContact);
exportChatButton?.addEventListener('click', () => {
  exportTextChat();
  exportChatButton.closest('details')?.removeAttribute('open');
});
clearChatButton?.addEventListener('click', () => {
  clearConversation();
  clearChatButton.closest('details')?.removeAttribute('open');
});

socket = io();
socket.on('connect', initClientCrypto);
socket.on('disconnect', () => {
  if (presenceLabel) presenceLabel.textContent = 'Connection lost';
  connDot?.classList.add('offline');
  setEncryptionStatus('Chat server disconnected. Messages cannot be sent until it reconnects.');
});
socket.on('signal_key_exchange', handlePeerKeyExchange);
socket.on('receive_encrypted_payload', receivePayload);
socket.on('message_delivery_status', data => {
  const wrap = findMessageWrap(data.id);
  if (wrap) updateDeliveryState(wrap, Boolean(data.delivered));
  else if (data.delivered) earlyDeliveryStatuses.set(Number(data.id), true);
});
socket.on('messages_deleted', data => {
  (data.ids || []).forEach(id => findMessageWrap(id)?.remove());
});
socket.on('contact_blocked', () => {
  window.location.href = '/portal';
});
socket.on('operation_throttled', data => {
  setEncryptionStatus(data.message || 'You are sending too quickly. Please wait.');
});
socket.on('operation_error', data => {
  setEncryptionStatus(data.message || 'This operation could not be completed.');
});

messagesEl?.addEventListener('click', event => {
  const target = event.target;
  const reactionButton = target.closest('[data-message-reaction]');
  const deleteButton = target.closest('[data-delete-scope]');
  const wrap = target.closest('.bubble-wrap');
  if (!wrap) return;
  if (reactionButton) {
    sendReaction(wrap, reactionButton.dataset.messageReaction).catch(error => {
      console.error('Encrypted reaction could not be sent.', error);
      setEncryptionStatus('Reaction could not be encrypted or sent.');
    });
  } else if (deleteButton) {
    deleteMessage(wrap, deleteButton.dataset.deleteScope);
  }
});

socket.on('presence', data => {
  if (data.user !== peerUser.username) return;
  const online = data.status === 'online';
  connDot?.classList.toggle('offline', !online);
  if (presenceLabel) presenceLabel.textContent = online ? 'Online' : 'Offline';
});

sendBtn?.addEventListener('click', handleSend);
messageInput?.addEventListener('keydown', event => {
  if (event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault();
    handleSend();
  }
});
messageInput?.addEventListener('input', syncSendState);
imageInput?.addEventListener('change', () => sendImage(imageInput.files?.[0]));
cryptoToggleBtn?.addEventListener('click', () => {
  const expanded = cryptoToggleBtn.getAttribute('aria-expanded') === 'true';
  cryptoToggleBtn.setAttribute('aria-expanded', String(!expanded));
  cryptoInspector.hidden = expanded;
});
closeCryptoBtn?.addEventListener('click', () => {
  cryptoInspector.hidden = true;
  cryptoToggleBtn?.setAttribute('aria-expanded', 'false');
});
lightbox?.addEventListener('click', event => {
  if (event.target === lightbox || event.target.closest('.lightbox-close')) closeLightbox();
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && lightbox && !lightbox.hidden) closeLightbox();
});
window.addEventListener('beforeunload', () => objectUrls.forEach(URL.revokeObjectURL));

messagesEl?.querySelectorAll('.bubble-wrap').forEach(wrap => {
  if (wrap.dataset.isMine === 'true' && !wrap.querySelector('.message-delivery')) {
    const delivery = document.createElement('span');
    delivery.className = 'message-delivery';
    delivery.textContent = wrap.dataset.delivered === '1' ? 'Delivered' : 'Sent';
    wrap.appendChild(delivery);
  }
  ensureMessageControls(wrap);
});

syncSendState();
window.setTimeout(() => {
  scrollToBottom();
  decryptHistoricalBubbles();
}, 200);
