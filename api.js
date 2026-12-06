require('dotenv').config();

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '2h';
const ADMIN_JWT_ISSUER = 'tyoncaommo-admin';
const ADMIN_JWT_AUDIENCE = 'tyoncaommo-api';
const TELEGRAM_JWT_ISSUER = 'tyoncaommo-telegram-bot';
const TELEGRAM_JWT_AUDIENCE = 'tyoncaommo-api:telegram-internal';

const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const net = require('net');
const https = require('https');
const crypto = require('crypto');
const tls = require('tls');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const archiver = require('archiver');
const { Pool } = require('pg');
const {
    S3Client,
    GetObjectCommand,
    PutObjectCommand,
    DeleteObjectCommand,
    ListObjectsV2Command
} = require('@aws-sdk/client-s3');
const bcrypt = require('bcryptjs');
const { OAuth2Client } = require('google-auth-library');

// Keep the security-critical helpers in this entry point. The production
// deployment runs api.js from a source bundle that may not include lib/.
// Versioned AES-256-GCM ciphertext remains compatible with the existing
// partner-encryption migration and stored records.
const CIPHERTEXT_VERSION_PREFIX = 'v2:';
const CURRENT_SECRET_ENV = 'API_KEY_ENCRYPTION_SECRET';
const LEGACY_SECRET_ENV = 'API_KEY_ENCRYPTION_LEGACY_SECRET';
const DEFAULT_RANDOM_TOKEN_ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyz';

function isPlaceholderSecret(secret) {
    return /(?:replace[-_ ]?with|change[-_ ]?me|your[-_ ]?(?:secret|key)|example[-_ ]?(?:secret|key))/i
        .test(String(secret || ''));
}

const TELEGRAM_INTERNAL_SECRET_CONFIGURED = Boolean(String(process.env.TELEGRAM_INTERNAL_SECRET || '').trim());
const TELEGRAM_INTERNAL_SECRET = (() => {
    const configuredSecret = String(process.env.TELEGRAM_INTERNAL_SECRET || '').trim();
    if (configuredSecret) {
        if (Buffer.byteLength(configuredSecret, 'utf8') < 32) {
            throw new Error('TELEGRAM_INTERNAL_SECRET must contain at least 32 bytes.');
        }
        if (isPlaceholderSecret(configuredSecret)) {
            throw new Error('TELEGRAM_INTERNAL_SECRET must not contain a template or placeholder value.');
        }
        if (configuredSecret === String(JWT_SECRET || '').trim()) {
            throw new Error('TELEGRAM_INTERNAL_SECRET must be independent of JWT_SECRET.');
        }
        return configuredSecret;
    }

    // Compatibility bridge for existing deployments: domain-separated key
    // material prevents direct JWT key reuse. Configure an independent random
    // TELEGRAM_INTERNAL_SECRET in production to also separate key rotation.
    return Buffer.from(crypto.hkdfSync(
        'sha256',
        Buffer.from(String(JWT_SECRET || ''), 'utf8'),
        Buffer.from('tyoncaommo-key-separation-v1', 'utf8'),
        Buffer.from('telegram-internal-jwt-signing', 'utf8'),
        32
    )).toString('hex');
})();

const TELEGRAM_INTERNAL_ROUTE_RULES = [
    ['GET', /^\/api\/admin\/dashboard\/orders$/],
    ['GET', /^\/api\/admin\/telegram\/(?:employee-report|employee-withdrawals|settings)$/],
    ['POST', /^\/api\/admin\/telegram\/settings$/],
    ['POST', /^\/api\/admin\/telegram\/employees\/[^/]+\/adjust$/],
    ['POST', /^\/api\/admin\/telegram\/employee-withdrawals\/\d+\/(?:claim|proof|complete|reject)$/],
    ['POST', /^\/api\/admin\/(?:processing-order|complete-order|refund-order|reject-order)$/],
    ['PATCH', /^\/api\/admin\/(?:automxh|press|tiktok)\/orders\/[^/]+$/],
    ['POST', /^\/api\/telegram\/(?:employee\/(?:lookup|wallet|wallet-history|orders|order-detail|withdrawals)|order-offer|order-group-message)$/],
    ['POST', /^\/api\/telegram\/orders\/[^/]+\/(?:claim|complete)$/]
];

function isAllowedTelegramInternalRoute(method, pathname) {
    const normalizedMethod = String(method || '').toUpperCase();
    return TELEGRAM_INTERNAL_ROUTE_RULES.some(([allowedMethod, pattern]) =>
        normalizedMethod === allowedMethod && pattern.test(String(pathname || ''))
    );
}

function readEncryptionSecret(name, minimumBytes = 1) {
    const secret = String(process.env[name] || '').trim();
    if (!secret) return null;
    if (Buffer.byteLength(secret, 'utf8') < minimumBytes) {
        throw new Error(`${name} must contain at least ${minimumBytes} bytes.`);
    }
    if (isPlaceholderSecret(secret)) {
        throw new Error(`${name} must not contain a template or placeholder value.`);
    }
    return secret;
}

function deriveEncryptionKey(secret) {
    return crypto.createHash('sha256').update(secret, 'utf8').digest();
}

function getCurrentEncryptionKey() {
    const secret = readEncryptionSecret(CURRENT_SECRET_ENV, 32);
    if (!secret) throw new Error(`${CURRENT_SECRET_ENV} is required for encrypted-data operations.`);
    const jwtSecret = String(process.env.JWT_SECRET || '').trim();
    if (jwtSecret && secret === jwtSecret) {
        throw new Error(`${CURRENT_SECRET_ENV} must be independent of JWT_SECRET.`);
    }
    return deriveEncryptionKey(secret);
}

function getExplicitLegacyEncryptionKey() {
    const secret = readEncryptionSecret(LEGACY_SECRET_ENV);
    return secret ? deriveEncryptionKey(secret) : null;
}

try {
    getCurrentEncryptionKey();
} catch (error) {
    console.error(`[CONFIG] ${CURRENT_SECRET_ENV} is unavailable; encrypted-data features are disabled: ${error.message}`);
}

function encryptWithKey(value, key, versioned) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([
        cipher.update(String(value), 'utf8'),
        cipher.final()
    ]);
    const encryptedKey = encrypted.toString('base64');
    return {
        encryptedKey: versioned ? `${CIPHERTEXT_VERSION_PREFIX}${encryptedKey}` : encryptedKey,
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64')
    };
}

function encryptPartnerApiKey(value) {
    return encryptWithKey(value, getCurrentEncryptionKey(), true);
}

function decryptWithKey(record, encryptedPayload, key) {
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encryptedPayload)) {
        throw new Error('Encrypted value is not valid base64.');
    }
    const iv = Buffer.from(String(record.encryption_iv || ''), 'base64');
    const authTag = Buffer.from(String(record.encryption_tag || ''), 'base64');
    if (iv.length !== 12 || authTag.length !== 16) {
        throw new Error('Encrypted value has invalid AES-GCM parameters.');
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    return Buffer.concat([
        decipher.update(Buffer.from(encryptedPayload, 'base64')),
        decipher.final()
    ]).toString('utf8');
}

function decryptPartnerApiKey(record) {
    const encryptedValue = String(record && record.encrypted_key || '');
    const isCurrentVersion = encryptedValue.startsWith(CIPHERTEXT_VERSION_PREFIX);
    const hasUnknownVersion = !isCurrentVersion && /^v\d+:/.test(encryptedValue);
    if (hasUnknownVersion) throw new Error('Encrypted value uses an unsupported key version.');
    const payload = isCurrentVersion
        ? encryptedValue.slice(CIPHERTEXT_VERSION_PREFIX.length)
        : encryptedValue;
    const currentKey = getCurrentEncryptionKey();
    const legacyKey = isCurrentVersion ? null : getExplicitLegacyEncryptionKey();
    const candidates = [currentKey];
    if (legacyKey && !legacyKey.equals(currentKey)) candidates.push(legacyKey);
    let lastError;
    for (const key of candidates) {
        try {
            return decryptWithKey(record, payload, key);
        } catch (error) {
            lastError = error;
        }
    }
    throw new Error('Encrypted value could not be authenticated with the configured key versions.', {
        cause: lastError
    });
}

function hashSessionToken(token) {
    return crypto.createHash('sha256').update(String(token), 'utf8').digest('hex');
}

function hashRegistrationOtp(email, otp) {
    const secret = String(process.env.OTP_HASH_SECRET || '').trim();
    if (Buffer.byteLength(secret, 'utf8') < 32) {
        throw new Error('OTP_HASH_SECRET must contain at least 32 bytes.');
    }
    if (isPlaceholderSecret(secret)) {
        throw new Error('OTP_HASH_SECRET must not contain a template or placeholder value.');
    }
    const normalizedEmail = String(email || '').trim().toLowerCase();
    const normalizedOtp = String(otp || '').trim();
    return crypto.createHmac('sha256', secret)
        .update(normalizedEmail, 'utf8')
        .update('\0', 'utf8')
        .update(normalizedOtp, 'utf8')
        .digest('hex');
}

function generateSecureRandomToken(length, alphabet = DEFAULT_RANDOM_TOKEN_ALPHABET) {
    if (!Number.isSafeInteger(length) || length < 1 || length > 1024) {
        throw new RangeError('Random token length must be an integer from 1 to 1024.');
    }
    if (typeof alphabet !== 'string' || alphabet.length < 2 || alphabet.length > 256 ||
        new Set(alphabet).size !== alphabet.length) {
        throw new TypeError('Random token alphabet must contain 2 to 256 unique characters.');
    }
    const acceptedByteLimit = 256 - (256 % alphabet.length);
    let result = '';
    while (result.length < length) {
        const bytesNeeded = length - result.length;
        for (const byte of crypto.randomBytes(bytesNeeded)) {
            if (byte >= acceptedByteLimit) continue;
            result += alphabet[byte % alphabet.length];
            if (result.length === length) break;
        }
    }
    return result;
}


const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
const TELEGRAM_WEBHOOK_SECRET = (process.env.TELEGRAM_WEBHOOK_SECRET || '').trim();
const TELEGRAM_BOT_USERNAME = (process.env.TELEGRAM_BOT_USERNAME || '').trim().replace(/^@/, '');
const TELEGRAM_SUPPORT_USERNAME = (process.env.TELEGRAM_SUPPORT_USERNAME || 'tyoncao_support')
    .trim().replace(/^@/, '').replace(/[^A-Za-z0-9_]/g, '');
const TELEGRAM_ADMIN_IDS = new Set(
    `${process.env.TELEGRAM_ADMIN_IDS || ''},${process.env.TELEGRAM_ADMIN_ID || ''}`
        .split(',').map(value => value.trim()).filter(Boolean)
);
const TELEGRAM_ENABLED = !!(
    TELEGRAM_BOT_TOKEN && TELEGRAM_WEBHOOK_SECRET && TELEGRAM_BOT_USERNAME && TELEGRAM_ADMIN_IDS.size
);
const { Telegraf } = require('telegraf');

const BOT_TOKEN = TELEGRAM_BOT_TOKEN;
const TELEGRAM_GROUP_ID = (process.env.TELEGRAM_GROUP_ID || '').trim();
const ADMIN_PIN = (process.env.ADMIN_PIN || '').trim();
const API_BASE = (process.env.API_BASE || `http://localhost:${process.env.PORT || 3000}`).replace(/\/+$/, '');

if (!BOT_TOKEN || !TELEGRAM_ADMIN_IDS.size) {
  console.warn('⚠️ Thiếu TELEGRAM_BOT_TOKEN hoặc TELEGRAM_ADMIN_ID — bot tắt');
}
if (BOT_TOKEN && !TELEGRAM_INTERNAL_SECRET_CONFIGURED) {
  console.warn('⚠️ TELEGRAM_INTERNAL_SECRET chưa được cấu hình; API đang dùng khóa dẫn xuất tương thích. Hãy cấu hình khóa riêng tối thiểu 32 byte trong production.');
}
if (BOT_TOKEN && !TELEGRAM_GROUP_ID) {
  console.warn('⚠️ Thiếu TELEGRAM_GROUP_ID — bot sẽ không gửi thông báo đơn hàng');
}

let bot;
const telegramGroupMembershipCache = new Map();

async function isTelegramGroupMember(telegramId) {
    const userId = String(telegramId == null ? '' : telegramId).trim();
    if (!userId || !TELEGRAM_GROUP_ID || !bot || !BOT_TOKEN) return false;
    const now = Date.now();
    const cached = telegramGroupMembershipCache.get(userId);
    if (cached && cached.expiresAt > now) return cached.isMember;

    try {
        const member = await bot.telegram.getChatMember(TELEGRAM_GROUP_ID, userId);
        const isMember = member.status === 'creator' || member.status === 'administrator' ||
            member.status === 'member' || (member.status === 'restricted' && member.is_member === true);
        telegramGroupMembershipCache.set(userId, {
            isMember,
            expiresAt: now + (isMember ? 30000 : 15000)
        });
        return isMember;
    } catch (error) {
        telegramGroupMembershipCache.set(userId, { isMember: false, expiresAt: now + 10000 });
        console.warn('[TG] Không thể xác minh thành viên group; từ chối lệnh DM:', error.message);
        return false;
    }
}

if (BOT_TOKEN) {
    bot = new Telegraf(BOT_TOKEN);
    bot.use(async (ctx, next) => {
    if (!ctx.from) return;
    const chat = ctx.chat || (ctx.callbackQuery && ctx.callbackQuery.message && ctx.callbackQuery.message.chat);
    if (chat && chat.type !== 'private') {
        if (String(chat.id) !== String(TELEGRAM_GROUP_ID)) return;
    }
    if (isAdmin(ctx.from.id)) {
        if (chat && chat.type === 'private') {
            await pool.query(
                `INSERT INTO public.telegram_admin_chats (telegram_id, chat_id, updated_at)
                 VALUES ($1,$2,NOW())
                 ON CONFLICT (telegram_id) DO UPDATE SET chat_id = EXCLUDED.chat_id, updated_at = NOW()`,
                [String(ctx.from.id), String(chat.id)]
            ).catch(error => console.error('[TG] Không thể lưu DM Admin:', error.message));
        }
        return next();
    }
    if ((!chat || chat.type === 'private') && !await isTelegramGroupMember(ctx.from.id)) {
        // Do not disclose bot commands or employee features to outsiders.
        return;
    }
    try {
        const result = await callApi('/api/telegram/employee/lookup', {
            telegramId: String(ctx.from.id)
        });
        if (result && result.success && result.data && result.data.employee) {
            ctx.state.employee = result.data.employee;
            if (chat && chat.type === 'private') {
                await pool.query(
                    `UPDATE public.telegram_employees
                     SET private_chat_id = $1, updated_at = NOW()
                     WHERE telegram_id = $2 AND active = TRUE`,
                    [String(chat.id), String(ctx.from.id)]
                ).catch(error => console.error('[TG] Không thể lưu DM nhân viên:', error.message));
            }
            return next();
        }
    } catch (error) {
        console.error('[TG] Không thể xác minh quyền nhân viên:', error.message);
    }
    // Người ngoài group/nhân viên chưa được nhận diện không được bot phản hồi.
    // Không còn ngoại lệ cho /start, /help hoặc /id.
    if (ctx.callbackQuery) {
        return ctx.answerCbQuery('⛔ Bot chỉ phản hồi thành viên trong group nhân viên.').catch(() => {});
    }
    return;
});

    const manualTelegramCommandTimes = new Map();
    bot.use(async (ctx, next) => {
        const messageText = String(ctx.message && ctx.message.text || '').trim();
        const command = messageText.match(/^\/([A-Za-z0-9_]+)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]*))?$/);
        if (!command) return next();
        const commandName = command[1].toLowerCase();
        const commandArguments = String(command[2] || '').trim();
        const now = Date.now();
        const windowStart = now - 60000;
        const history = (manualTelegramCommandTimes.get(String(ctx.from.id)) || []).filter(time => time > windowStart);
        if (history.length >= 5) {
            manualTelegramCommandTimes.set(String(ctx.from.id), history);
            const waitSeconds = Math.max(1, Math.ceil((history[0] + 60000 - now) / 1000));
            return ctx.reply(`⏳ Giới hạn chống spam: tối đa 5 lệnh nhập tay mỗi phút. Thử lại sau ${waitSeconds} giây.`);
        }
        history.push(now);
        manualTelegramCommandTimes.set(String(ctx.from.id), history);
        if (manualTelegramCommandTimes.size > 5000) {
            for (const [userId, timestamps] of manualTelegramCommandTimes) {
                if (!timestamps.some(time => time > windowStart)) manualTelegramCommandTimes.delete(userId);
            }
        }
        return next();
    });

} else {
    console.warn('⚠️ Không có TELEGRAM_BOT_TOKEN — bot Telegram không hoạt động');
    bot = new Telegraf('dummy:token');
}
if (BOT_TOKEN) {
    bot.telegram.getMe()
        .then(info => { bot.botInfo = info; })
        .catch(err => console.error('❌ getMe lỗi:', err.message));
}

const fmtMoney = n => new Intl.NumberFormat('vi-VN').format(n || 0) + 'đ';
const isAdmin = id => TELEGRAM_ADMIN_IDS.has(String(id));

async function callApi(endpoint, body = {}, method = 'POST') {
  const requestMethod = String(method || 'POST').toUpperCase();
  const targetUrl = new URL(endpoint, API_BASE);
  const requestPath = targetUrl.pathname;
  if (!isAllowedTelegramInternalRoute(requestMethod, requestPath)) {
    throw new Error(`Telegram Bot không được phép gọi ${requestMethod} ${requestPath}.`);
  }
  const token = jwt.sign(
    {
      username: 'telegram-bot',
      role: 'telegram-service',
      method: 'telegram-internal',
      scope: `${requestMethod}:${requestPath}`
    },
    TELEGRAM_INTERNAL_SECRET,
    {
      algorithm: 'HS256',
      expiresIn: '30s',
      issuer: TELEGRAM_JWT_ISSUER,
      audience: TELEGRAM_JWT_AUDIENCE,
      jwtid: crypto.randomBytes(24).toString('hex')
    }
  );
  const options = {
    method: requestMethod,
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${token}`
    }
  };
  if (requestMethod !== 'GET') options.body = JSON.stringify(body);
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 10000);
  try {
    const res = await fetch(`${API_BASE}${endpoint}`, { ...options, signal: controller.signal });
    const result = await res.json();
    if (!res.ok && result && !result.error) result.error = `API trả về lỗi HTTP ${res.status}.`;
    return result;
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('API quá thời gian chờ phản hồi.');
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}
function escapeTelegramHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeTelegramHtmlPreservingMarkup(value) {
  const trustedTokenPattern = /(&(?:amp|lt|gt|quot|apos|#\d+|#x[\da-f]+);|<\/?(?:b|strong|i|em|u|ins|s|strike|del|code|pre|tg-spoiler)>)/gi;
  return String(value == null ? '' : value).split(trustedTokenPattern).map((part, index) =>
    index % 2 === 1 ? part : escapeTelegramHtml(part)
  ).join('');
}

function isTelegramOrderDetailLine(line) {
  return /^(👤|📲|🔗|🖥|🆔|🔐|📎|📝|Tài khoản:|Khách:|Liên hệ:|ID truy cập:|Mật khẩu:)/u.test(String(line || ''));
}

function maskTelegramOrderDetailLine(line) {
  const source = String(line || '');
  const separator = source.indexOf(':');
  const label = separator >= 0 ? source.slice(0, separator + 1) : '';
  const hiddenLine = label ? `${label} ••••••••` : '••••••••';
  return `<tg-spoiler>${escapeTelegramHtml(hiddenLine)}</tg-spoiler>`;
}

function telegramContactKeyboard() {
  return {
    inline_keyboard: [[{
      text: '💬 Liên hệ hỗ trợ',
      url: `https://t.me/${TELEGRAM_SUPPORT_USERNAME || 'tyoncao'}`
    }]]
  };
}

function renderTelegramOrderText(messageText, { detailsHidden = false, statusLabel = null, parseMarkup = false } = {}) {
  return String(messageText || '').split('\n').map(line => {
    const statusPrefix = line.startsWith('📌 Trạng thái:')
      ? '📌 Trạng thái:'
      : line.startsWith('Trạng thái:') ? 'Trạng thái:' : null;
    const renderedLine = statusLabel && statusPrefix
      ? `${statusPrefix} ${statusLabel}`
      : line;
    if (detailsHidden && isTelegramOrderDetailLine(renderedLine)) {
      return maskTelegramOrderDetailLine(renderedLine);
    }
    const safeLine = parseMarkup
      ? escapeTelegramHtmlPreservingMarkup(renderedLine)
      : escapeTelegramHtml(renderedLine);
    return safeLine;
  }).filter(line => line !== null).join('\n');
}

function hideTelegramOrderDetails(messageText) {
  return String(messageText || '').split('\n')
    .map(line => isTelegramOrderDetailLine(line) ? maskTelegramOrderDetailLine(line) : line)
    .join('\n');
}

function orderInlineKeyboard(orderType, orderId, detailsHidden = false, processing = false, terminal = false, employeeUrl = '', startKey = '', employeeMode = false, contactUrl = '') {
  const prefix = orderType === 'order' ? 'ord'
    : orderType === 'automxh' ? 'ax'
      : orderType === 'press' ? 'pr' : 'tk';
  const callbackData = action => `${prefix}:${action}:${orderId}${startKey ? `:${startKey}` : ''}`;
  const inlineKeyboard = [
    [{ text: detailsHidden ? '👁 Hiện thông tin' : '🙈 Ẩn thông tin', callback_data: callbackData(detailsHidden ? 'show' : 'hide') }]
  ];
  if (contactUrl) inlineKeyboard.push([{ text: '📩 Nhắn Telegram khách hàng', url: contactUrl }]);
  if (!terminal) {
    if (!processing) inlineKeyboard.push([{ text: '✅ Tiếp nhận', callback_data: callbackData('receive') }]);
    if (processing && employeeUrl) {
      inlineKeyboard.push([{ text: '👤 Mở đơn riêng', url: employeeUrl }]);
      inlineKeyboard.push([{ text: '✅ Done — Hoàn thành đơn', callback_data: callbackData('done') }]);
    } else if (processing && employeeMode) {
      inlineKeyboard.push([{ text: '✅ Done — Hoàn thành đơn', callback_data: callbackData('done') }]);
    } else {
      inlineKeyboard.push([
        { text: '❌ Hủy kèo', callback_data: callbackData('cancel') },
        { text: '✅ Done kèo', callback_data: callbackData('done') }
      ]);
    }
  }
  return {
    inline_keyboard: inlineKeyboard
  };
}

async function sendOrderNotificationToGroup(text, options = {}) {
  if (!BOT_TOKEN || !TELEGRAM_GROUP_ID) {
    console.warn('[TG] Bỏ qua thông báo đơn hàng: chưa cấu hình TELEGRAM_GROUP_ID.');
    return null;
  }
  return bot.telegram.sendMessage(TELEGRAM_GROUP_ID, text, options);
}

async function sendGroupOrderOffer(orderType, orderId, messageText, { terminal = false } = {}) {
  if (!BOT_TOKEN || !TELEGRAM_GROUP_ID || !TELEGRAM_BOT_USERNAME) {
    throw new Error('Cần TELEGRAM_BOT_TOKEN, TELEGRAM_GROUP_ID và TELEGRAM_BOT_USERNAME để gửi thông báo nhận đơn.');
  }
  const startKey = crypto.randomBytes(6).toString('hex');
  const encryptedText = encryptPartnerApiKey(String(messageText || ''));
  await pool.query(
    `INSERT INTO public.telegram_order_messages
         (start_key, order_type, order_id, chat_id, message_text_encrypted,
          message_text_iv, message_text_tag)
     VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [startKey, orderType, String(orderId), TELEGRAM_GROUP_ID,
      encryptedText.encryptedKey, encryptedText.iv, encryptedText.tag]
  );
  const replyMarkup = terminal
    ? { inline_keyboard: [] }
    : { inline_keyboard: [[{
        text: '✅ Tiếp nhận',
        callback_data: `offer:${startKey}`
      }]] };
  try {
    const message = await sendOrderNotificationToGroup(hideTelegramOrderDetails(messageText), {
      parse_mode: 'HTML',
      reply_markup: replyMarkup
    });
    if (!message) throw new Error('Telegram chưa gửi được thông báo vào group.');
    await pool.query(
      `UPDATE public.telegram_order_messages SET message_id = $1 WHERE start_key = $2`,
      [message.message_id, startKey]
    );
    return { ...message, startKey };
  } catch (error) {
    await pool.query(`DELETE FROM public.telegram_order_messages WHERE start_key = $1`, [startKey]).catch(() => {});
    throw error;
  }
}

async function loadTelegramOrderOffer(startKey) {
  const { rows } = await pool.query(
    `SELECT start_key, order_type, order_id, chat_id, message_id,
            message_text_encrypted, message_text_iv, message_text_tag
     FROM public.telegram_order_messages
     WHERE start_key = $1 AND created_at >= NOW() - INTERVAL '90 days'`,
    [startKey]
  );
  const row = rows[0];
  if (!row) return null;
  const messageText = decryptPartnerApiKey({
    encrypted_key: row.message_text_encrypted,
    encryption_iv: row.message_text_iv,
    encryption_tag: row.message_text_tag
  });
  return {
    startKey: row.start_key,
    orderType: row.order_type,
    orderId: row.order_id,
    chatId: String(row.chat_id),
    messageId: row.message_id == null ? null : String(row.message_id),
    messageText
  };
}

async function markTelegramOrderOfferAccepted(ctx, startKey, statusLabel) {
  const groupResult = await callApi('/api/telegram/order-group-message', { startKey });
  if (!groupResult || !groupResult.success || !groupResult.data) return false;
  const group = groupResult.data;
  const text = renderTelegramOrderText(group.messageText, {
    detailsHidden: true,
    statusLabel,
    parseMarkup: true
  });
  await ctx.telegram.editMessageText(
    group.chatId,
    Number(group.messageId),
    undefined,
    text,
    { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
  );
  return true;
}

async function notifyAdminNewPaidOrder(order) {
  if (!BOT_TOKEN || !TELEGRAM_GROUP_ID) {
    console.warn(`[TG] Không thể báo đơn ${order.orderCode}: chưa cấu hình TELEGRAM_GROUP_ID.`);
    return false;
  }

  const text = [
    '🔔 <b>ĐƠN HÀNG ĐÃ THANH TOÁN ĐỦ</b>',
    '',
    `📦 Mã đơn: <code>${escapeTelegramHtml(order.orderCode)}</code>`,
    `👤 Khách: ${escapeTelegramHtml(order.customerName || order.customerUsername || 'N/A')}`,
    `📲 Liên hệ (SĐT/Telegram): ${escapeTelegramHtml(order.customerPhone || 'N/A')}`,
    `💰 Số tiền: <b>${fmtMoney(order.amount)}</b>`,
    `🎯 Gói: ${escapeTelegramHtml(order.planName || order.plan || 'N/A')}`,
    order.remoteTool ? `🖥 Công cụ hỗ trợ: ${escapeTelegramHtml(order.remoteTool)}` : '',
    order.remoteId ? `🆔 ID truy cập: <code>${escapeTelegramHtml(order.remoteId)}</code>` : '',
    order.remotePass ? `🔐 Mật khẩu truy cập: <code>${escapeTelegramHtml(order.remotePass)}</code>` : '',
    '📌 Trạng thái: Chờ admin tiếp nhận',
    `⏰ ${new Date(order.paidAt || Date.now()).toLocaleString('vi-VN')}`
  ].filter(Boolean).join('\n');

  try {
    await recordOrderTelegramDelivery(order.orderCode, 'sending', 'system');
  } catch (error) {
    console.error(`[TG] Không thể ghi nhận trạng thái gửi đơn ${order.orderCode}:`, error.message);
  }

  let sentMessage;
  try {
    sentMessage = await sendGroupOrderOffer('order', order.orderCode, text);
  } catch (error) {
    try {
      await recordOrderTelegramDelivery(order.orderCode, 'failed', 'system', null, error.message);
    } catch (statusError) {
      console.error(`[TG] Không thể lưu lỗi gửi đơn ${order.orderCode}:`, statusError.message);
    }
    console.error('[TG] Lỗi gửi:', error.message);
    return false;
  }

  try {
    await recordOrderTelegramDelivery(order.orderCode, 'sent', 'system', sentMessage.message_id);
  } catch (error) {
    console.error(`[TG] Đã gửi đơn ${order.orderCode} nhưng không thể lưu trạng thái:`, error.message);
  }
  console.log(`[TG] Đã báo nhóm đơn ${order.orderCode}`);
  return true;
}

async function notifyAdminNewAutoMxhOrder(order) {
  if (!BOT_TOKEN || !TELEGRAM_GROUP_ID) {
    console.warn(`[TG] Không thể báo đơn API AutoMXH #${order.orderId}: chưa cấu hình TELEGRAM_GROUP_ID.`);
    return;
  }
  const text = [
    '🔔 <b>ĐƠN API AUTOMXH MỚI</b>',
    '',
    `🆔 Mã đơn: <code>AX-${escapeTelegramHtml(order.orderId)}</code>`,
    `👤 Thành viên: <b>${escapeTelegramHtml(order.username)}</b>`,
    `📦 Gói: ${escapeTelegramHtml(order.productName)} — ${escapeTelegramHtml(order.variantName)}`,
    `🔗 Liên kết: <code>${escapeTelegramHtml(order.link)}</code>`,
    `💰 Giá: <b>${fmtMoney(order.amount)}</b>`,
    '📌 Trạng thái: Chờ admin tiếp nhận · đã trừ ví',
    `⏰ ${new Date(order.createdAt || Date.now()).toLocaleString('vi-VN')}`
  ].join('\n');
  try {
    await sendGroupOrderOffer('automxh', order.orderId, text);
    console.log(`[TG] Đã báo nhóm đơn API AutoMXH #${order.orderId}`);
  } catch (error) {
    console.error('[TG] Lỗi gửi thông báo đơn API AutoMXH:', error.message);
  }
}

async function notifyAdminNewTikTokOrder(order) {
  if (!BOT_TOKEN || !TELEGRAM_GROUP_ID) {
    console.warn(`[TG] Không thể báo đơn TikTok ${order.orderCode}: chưa cấu hình TELEGRAM_GROUP_ID.`);
    return;
  }
  const text = [
    '🔔 <b>ĐƠN MUA KÊNH TIKTOK MỚI</b>',
    '',
    `🆔 Mã đơn: <code>${escapeTelegramHtml(order.orderCode)}</code>`,
    `👤 Thành viên: <b>${escapeTelegramHtml(order.username)}</b>`,
    `📦 Kênh: ${escapeTelegramHtml(order.channelTitle)}`,
    `💰 Giá: <b>${fmtMoney(order.amount)}</b>`,
    '📌 Trạng thái: Chờ admin tiếp nhận · đã trừ ví',
    `⏰ ${new Date(order.createdAt || Date.now()).toLocaleString('vi-VN')}`
  ].join('\n');
  try {
    await sendGroupOrderOffer('tiktok', order.id, text);
    console.log(`[TG] Đã báo nhóm đơn TikTok ${order.orderCode}`);
  } catch (error) {
    console.error('[TG] Lỗi gửi thông báo đơn TikTok:', error.message);
  }
}

async function notifyAdminNewEmployeeWithdrawal(withdrawal, chatId = TELEGRAM_GROUP_ID) {
  if (!BOT_TOKEN || !chatId) {
    return { sent: false, error: 'Chưa cấu hình chat nhận thông báo Telegram.' };
  }
  const bank = withdrawal.bankDetails || {};
  const caption = [
    '💸 <b>YÊU CẦU RÚT HOA HỒNG MỚI</b>',
    '',
    `🧾 Mã yêu cầu: <code>${escapeTelegramHtml(withdrawal.withdrawalCode)}</code>`,
    `👤 Nhân viên: <b>${escapeTelegramHtml(withdrawal.username)}</b>`,
    `💰 Số tiền: <b>${fmtMoney(withdrawal.amount)}</b>`,
    `🏦 Ngân hàng: ${escapeTelegramHtml(bank.bankName || '')}`,
    `🔢 Số tài khoản: <code>${escapeTelegramHtml(bank.accountNumber || '')}</code>`,
    `🪪 Chủ tài khoản: ${escapeTelegramHtml(bank.accountHolder || '')}`,
    `📌 Trạng thái: ${withdrawal.status === 'processing'
      ? `Đang xử lý bởi Admin ${escapeTelegramHtml(withdrawal.claimedByTelegramId || '')}`
      : 'Chờ Admin tiếp nhận'}`,
    'QR là hướng dẫn chuyển khoản; không xác nhận giao dịch đã thanh toán.'
  ].join('\n');
  const replyMarkup = withdrawal.status === 'processing'
    ? { inline_keyboard: [[
        { text: '📸 Gửi biên lai', callback_data: `wd:proof:${withdrawal.id}` },
        { text: '✅ Hoàn tất', callback_data: `wd:complete:${withdrawal.id}` }
      ], [{ text: '❌ Từ chối', callback_data: `wd:reject:${withdrawal.id}` }]] }
    : { inline_keyboard: [[{
        text: '✅ Tiếp nhận thanh toán',
        callback_data: `wd:claim:${withdrawal.id}`
      }]] };
  try {
    const message = await bot.telegram.sendPhoto(chatId, withdrawal.qrUrl, {
      caption,
      parse_mode: 'HTML',
      reply_markup: replyMarkup
    });
    return { sent: true, messageId: message.message_id };
  } catch (error) {
    console.error(`[TG] Gửi QR rút tiền ${withdrawal.withdrawalCode} thất bại:`, error.message);
    try {
      const message = await bot.telegram.sendMessage(
        chatId,
        `${caption}\n\nQR: ${escapeTelegramHtml(withdrawal.qrUrl)}`,
        { parse_mode: 'HTML', reply_markup: replyMarkup }
      );
      return { sent: true, messageId: message.message_id, qrImageWarning: error.message };
    } catch (fallbackError) {
      console.error(`[TG] Gửi thông báo rút tiền ${withdrawal.withdrawalCode} thất bại:`, fallbackError.message);
      return { sent: false, error: fallbackError.message };
    }
  }
}

const pendingActions = new Map();
const pendingEmployeeFlows = new Map();
const pendingOrderCancelNotes = new Map();
const pendingWithdrawalProofs = new Map();
const pendingWithdrawalRejections = new Map();

async function getAssignedTelegramOrder(orderCode, telegramId) {
  const result = await callApi('/api/telegram/employee/order-detail', { orderCode, telegramId });
  if (!result || !result.success || !result.data || !result.data.order) {
    throw new Error(result && result.error ? result.error : 'Không tìm thấy đơn được giao.');
  }
  return result.data.order;
}

function telegramEmployeeOrderText(order, { detailsHidden = false } = {}) {
  const value = (raw, sensitive = false, code = false) => {
    if (sensitive && detailsHidden && raw) return '<tg-spoiler>••••••••••</tg-spoiler>';
    const escaped = escapeTelegramHtml(raw || '—');
    return code ? `<code>${escaped}</code>` : escaped;
  };
  const statusLabels = {
    pending: 'Chờ tiếp nhận',
    paid: 'Đã thanh toán',
    processing: 'Đang xử lý',
    completed: 'Đã hoàn thành',
    cancelled: 'Đã hủy',
    rejected: 'Đã từ chối'
  };
  return [
    `📦 <b>ĐƠN ${escapeTelegramHtml(order.orderCode)}</b>`,
    `Gói: ${escapeTelegramHtml(order.planName || order.plan || 'Dịch vụ')}`,
    `Khách: ${value(order.customerName || order.customerUsername, true)}`,
    `Số tiền: <b>${fmtMoney(order.amount)}</b>`,
    `Trạng thái: ${escapeTelegramHtml(statusLabels[order.status] || order.status || 'Đang xử lý')}`,
    `Liên hệ: ${value(order.customerPhone, true)}`,
    `Công cụ: ${escapeTelegramHtml(order.remoteTool || '—')}`,
    `ID truy cập: ${value(order.remoteId, true, true)}`,
    `Mật khẩu: ${value(order.remotePass, true, true)}`
  ].filter(Boolean).join('\n');
}

function telegramCustomerContactUrl(value) {
  const raw = String(value || '').trim();
  const telegramLink = raw.match(/^(?:https?:\/\/)?(?:www\.)?t\.me\/([A-Za-z][A-Za-z0-9_]{4,31})\/?$/i);
  if (telegramLink) return `https://t.me/${telegramLink[1]}`;
  const username = raw.match(/^@?([A-Za-z][A-Za-z0-9_]{4,31})$/);
  if (username) return `https://t.me/${username[1]}`;
  // A phone number is not a Telegram username/deep link; do not fabricate a broken t.me URL.
  return '';
}

function employeeOrderInlineKeyboard(order, startKey = '', detailsHidden = false, backPage = null) {
  const orderCode = String(order && order.orderCode || '');
  const isOrderListDetail = Number.isInteger(backPage);
  const callbackPrefix = isOrderListDetail ? 'empord' : 'ord';
  const keySuffix = isOrderListDetail ? `:${backPage}` : (startKey ? `:${startKey}` : '');
  const rows = [[{
    text: detailsHidden ? '👁 Hiện thông tin' : '🙈 Ẩn thông tin',
    callback_data: `${callbackPrefix}:${detailsHidden ? 'show' : 'hide'}:${orderCode}${keySuffix}`
  }]];
  const contactUrl = detailsHidden ? '' : telegramCustomerContactUrl(order && order.customerPhone);
  if (contactUrl) rows.push([{ text: '📩 Nhắn Telegram khách hàng', url: contactUrl }]);
  if (String(order && order.status || '') === 'processing') {
    rows.push([{ text: '✅ DONE — HOÀN THÀNH ĐƠN', callback_data: `${callbackPrefix}:done:${orderCode}${keySuffix}` }]);
  }
  if (Number.isInteger(backPage)) {
    rows.push([{ text: '⬅️ Về danh sách đơn', callback_data: `emporders:page:${backPage}` }]);
  }
  return { inline_keyboard: rows };
}

const EMPLOYEE_ORDERS_PAGE_SIZE = 5;

function employeeOrderStatusLabel(status) {
  return ({
    paid: 'Đã thanh toán',
    processing: 'Đang xử lý',
    completed: 'Đã hoàn thành',
    cancelled: 'Đã hủy',
    rejected: 'Đã từ chối'
  })[String(status || '').toLowerCase()] || String(status || 'Không rõ');
}

async function fetchTelegramEmployeeOrders(telegramId) {
  const result = await callApi('/api/telegram/employee/orders', { telegramId: String(telegramId) });
  if (!result || !result.success || !Array.isArray(result.data && result.data.orders)) {
    throw new Error(result && result.error ? result.error : 'Không thể tải danh sách đơn.');
  }
  return result.data.orders;
}

function renderTelegramEmployeeOrdersPage(orders, requestedPage = 0) {
  const totalPages = Math.max(1, Math.ceil(orders.length / EMPLOYEE_ORDERS_PAGE_SIZE));
  const page = Math.min(Math.max(0, Number(requestedPage) || 0), totalPages - 1);
  const start = page * EMPLOYEE_ORDERS_PAGE_SIZE;
  const pageOrders = orders.slice(start, start + EMPLOYEE_ORDERS_PAGE_SIZE);
  const text = pageOrders.length
    ? `📦 <b>ĐƠN CỦA BẠN</b> · ${page + 1}/${totalPages}\n\n` + pageOrders.map(order =>
        `• <code>${escapeTelegramHtml(order.orderCode)}</code> — ${escapeTelegramHtml(order.planName || order.plan || 'Dịch vụ')}\n` +
        `  ${fmtMoney(order.amount)} · ${escapeTelegramHtml(employeeOrderStatusLabel(order.status))}`
      ).join('\n\n')
    : '📦 <b>ĐƠN CỦA BẠN</b>\n\nBạn chưa có đơn nào được giao.';
  const keyboard = pageOrders.map(order => {
    const orderCode = String(order.orderCode || '');
    const buttons = [{
      text: `📂 ${orderCode}`.slice(0, 40),
      callback_data: `empord:open:${orderCode}:${page}`
    }];
    if (String(order.status || '').toLowerCase() === 'processing') {
      buttons.push({ text: '✅ Hoàn tất', callback_data: `empord:done:${orderCode}:${page}` });
    }
    return buttons;
  });
  const navigation = [];
  if (page > 0) navigation.push({ text: '⬅️ Trước', callback_data: `emporders:page:${page - 1}` });
  navigation.push({ text: '🔄 Làm mới', callback_data: `emporders:page:${page}` });
  if (page + 1 < totalPages) navigation.push({ text: 'Sau ➡️', callback_data: `emporders:page:${page + 1}` });
  keyboard.push(navigation);
  return { text, reply_markup: { inline_keyboard: keyboard }, page };
}

bot.start(async ctx => {
  if (ctx.chat.type !== 'private') {
    return ctx.reply('Hãy mở chat riêng với bot để nhận thông tin đơn sau khi bấm Tiếp nhận trong group.');
  }
  if (isAdmin(ctx.from.id)) {
    return ctx.reply('✅ Bot đã nhận diện Admin. Dùng /admin hoặc /help để xem chức năng.');
  }
  if (!ctx.state.employee) return;
  return ctx.reply(
    '✅ Bot đã nhận diện bạn là thành viên group nhân viên.\n' +
    'Nút Tiếp nhận nằm trên thông báo đơn trong group; sau khi bấm, chi tiết và nút hoàn tất sẽ gửi vào DM này.\n' +
    'Dùng /help để xem các lệnh nhân viên.'
  );
});

bot.help(async (ctx) => {
  if (!isAdmin(ctx.from.id)) {
    if (!ctx.state.employee) {
      return ctx.reply(`Bot chỉ phục vụ thành viên group nhân viên. Telegram ID: <code>${escapeTelegramHtml(ctx.from.id)}</code>`, {
        parse_mode: 'HTML', reply_markup: telegramContactKeyboard()
      });
    }
    return ctx.reply(
      '👤 <b>HƯỚNG DẪN NHÂN VIÊN</b>\n\n' +
      '<b>Lệnh riêng của bạn</b>\n' +
      '• Quyền bot tự nhận theo Telegram ID khi bạn là thành viên group; không cần Admin cấp thủ công.\n' +
      '/balance — Xem khả dụng, đang giữ, đã rút và tổng hoa hồng\n' +
      '/orders — Xem lịch sử đơn được giao\n' +
      '/history — Xem sổ giao dịch ví\n' +
      '/withdraw — Tạo yêu cầu rút; nhập số tiền, chọn ngân hàng, nhập số tài khoản và tên chủ tài khoản\n' +
      '/cancel — Hủy biểu mẫu đang nhập\n' +
      '/contact — Liên hệ hỗ trợ\n' +
      '/help — Hiển thị hướng dẫn này\n\n' +
      '<b>Xử lý đơn</b>\n' +
      '• Nhấn “Tiếp nhận” trên thông báo group để nhận đơn; bot sẽ gửi đủ thông tin và nút xử lý.\n' +
      '• Chỉ nhân viên đã nhận đơn mới dùng được “Done — Hoàn thành đơn”.\n' +
      '• Hoa hồng được cộng vào ví khi đơn đã thanh toán đủ và hoàn tất.\n' +
      '• Thông tin khách hàng/AnyDesk chỉ hiển thị trong DM riêng của bạn.',
      { parse_mode: 'HTML', reply_markup: telegramContactKeyboard() }
    );
  }
  await ctx.reply(
    '👑 <b>ADMIN CONTROL — DANH SÁCH LỆNH</b>\n\n' +
    '<b>Lệnh Admin (đặt trước)</b>\n' +
    '/admin — Mở menu quản trị\n' +
    '/pending — Xem các đơn đã thanh toán đủ đang chờ tiếp nhận\n' +
    '/employee_report [username] — Báo cáo hoa hồng, số dư, tiền giữ và đã rút\n' +
    '/commission_rate [phần_trăm] — Xem/đổi tỷ lệ cho đơn mới (mặc định 20%)\n' +
    '/withdrawal_settings [tối_thiểu] [tối_đa|0] [on|off] — Xem/cấu hình rút tiền\n' +
    '/withdrawals — Gửi lại các yêu cầu rút đang chờ kèm QR vào chat hiện tại\n' +
    '/wallet_adjust &lt;username&gt; &lt;+/-số_tiền&gt; &lt;lý_do&gt; — Điều chỉnh ví có PIN và nhật ký\n' +
    '/contact — Mở liên hệ hỗ trợ\n' +
    '/cancel — Hủy thao tác nhập PIN/lý do đang chờ\n\n' +
    '<b>Nhân viên</b> — bot tự nhận theo ID thành viên group; rời group sẽ mất quyền.\n' +
    '/balance · /orders · /history · /withdraw · /help\n\n' +
    '<b>Quy trình nút</b>\n' +
    '• Group chỉ có nút “Tiếp nhận”; Admin/nhân viên mở DM để xem và xử lý đơn.\n' +
    '• Chỉ nhân viên được giao mới hoàn tất đơn; Admin có thể tiếp nhận đơn chưa được giao.\n' +
    '• Rút tiền chỉ hoàn tất khi Admin đã tiếp nhận và gửi ảnh biên lai. QR không tự xác nhận thanh toán.\n' +
    '• Không gửi ADMIN_PIN trong group; /wallet_adjust dùng PIN cấu hình phía server.',
    { parse_mode: 'HTML', reply_markup: telegramContactKeyboard() }
  );
});

bot.command('cancel', async (ctx) => {
  if (!isAdmin(ctx.from.id)) {
    const hadEmployeeFlow = pendingEmployeeFlows.delete(ctx.from.id);
    const hadRejectFlow = pendingWithdrawalRejections.delete(ctx.from.id);
    const hadProofFlow = pendingWithdrawalProofs.delete(ctx.from.id);
    const hadFlow = hadEmployeeFlow || hadRejectFlow || hadProofFlow;
    if (hadFlow) return ctx.reply('✅ Đã hủy thao tác đang chờ.');
    if (!ctx.state.employee) return;
    return ctx.reply('ℹ️ Không có thao tác nào đang chờ.');
  }
  if (pendingActions.has(ctx.from.id)) {
    pendingActions.delete(ctx.from.id);
    await ctx.reply('✅ Đã hủy thao tác đang chờ.');
  } else if (pendingOrderCancelNotes.delete(ctx.from.id)) {
    await ctx.reply('✅ Đã hủy thao tác nhập ghi chú hủy đơn. Đơn chưa bị hủy/hoàn tiền.');
  } else {
    await ctx.reply('ℹ️ Không có thao tác nào đang chờ.');
  }
});

bot.command('pending', async (ctx) => {
  if (!isAdmin(ctx.from.id)) return;

  try {
    const data = await callApi('/api/admin/dashboard/orders?status=paid&limit=50', {}, 'GET');
    if (!data || !data.success || !Array.isArray(data.orders)) {
      throw new Error(data && data.error ? data.error : 'API không trả về danh sách đơn hợp lệ.');
    }
    const pending = data.orders.filter(order =>
      order.status === 'paid' && Number(order.paidAmount) >= Number(order.amount)
    );

    if (pending.length === 0) {
      return ctx.reply('✨ Không có đơn nào đang chờ xử lý.');
    }

    const list = pending.slice(0, 10).map(o =>
      `• <code>${escapeTelegramHtml(o.orderCode)}</code> — ${fmtMoney(o.amount)} — ${escapeTelegramHtml(String(o.customerName || 'N/A').replace(/\s+/g, ' ').slice(0, 80))}`
    ).join('\n');

    await ctx.reply(
      `📋 <b>Đơn chờ xử lý (${pending.length}):</b>\n\n${list}`,
      { parse_mode: 'HTML' }
    );
  } catch (err) {
    await ctx.reply('❌ Lỗi kết nối server: ' + err.message);
  }
});

bot.command('id', async ctx => {
  await ctx.reply(`Telegram ID: <code>${escapeTelegramHtml(ctx.from.id)}</code>`, {
    parse_mode: 'HTML', reply_markup: telegramContactKeyboard()
  });
});

bot.command('contact', async ctx => {
  await ctx.reply('💬 Bấm nút bên dưới để liên hệ hỗ trợ TYONCAO.', {
    reply_markup: telegramContactKeyboard()
  });
});

bot.command('balance', async ctx => {
  if (!ctx.state.employee) return ctx.reply('Lệnh này dành cho thành viên group nhân viên.');
  if (ctx.chat.type !== 'private') return ctx.reply('Hãy dùng /balance trong chat riêng với bot để bảo mật số dư.');
  try {
    const result = await callApi('/api/telegram/employee/wallet', { telegramId: String(ctx.from.id) });
    if (!result.success) throw new Error(result.error || 'Không thể tải ví nhân viên.');
    const wallet = result.data.wallet;
    await ctx.reply(
      `💼 <b>VÍ HOA HỒNG — @${escapeTelegramHtml(ctx.state.employee.username)}</b>\n\n` +
      `Khả dụng: <b>${fmtMoney(wallet.available)}</b>\n` +
      `Đang giữ: <b>${fmtMoney(wallet.reserved)}</b>\n` +
      `Đã thanh toán: <b>${fmtMoney(wallet.paid)}</b>\n` +
      `Hoa hồng phát sinh: <b>${fmtMoney(wallet.commissionEarned)}</b>\n` +
      `Đã thu hồi/điều chỉnh: <b>${fmtMoney(wallet.commissionReversed)}</b>`,
      { parse_mode: 'HTML' }
    );
  } catch (error) {
    await ctx.reply(error.message || 'Không thể tải ví nhân viên.');
  }
});

bot.command('orders', async ctx => {
  if (!ctx.state.employee) return ctx.reply('Lệnh này dành cho thành viên group nhân viên.');
  if (ctx.chat.type !== 'private') return ctx.reply('Hãy dùng /orders trong chat riêng với bot để bảo mật thông tin khách hàng.');
  try {
    const orders = await fetchTelegramEmployeeOrders(String(ctx.from.id));
    const page = renderTelegramEmployeeOrdersPage(orders, 0);
    await ctx.reply(page.text, { parse_mode: 'HTML', reply_markup: page.reply_markup });
  } catch (error) {
    await ctx.reply(error.message || 'Không thể tải đơn được giao.');
  }
});

bot.action(/^emporders:page:(\d+)$/i, async ctx => {
  if (!ctx.state.employee || ctx.chat.type !== 'private') {
    return ctx.answerCbQuery('Chỉ nhân viên mới mở được danh sách đơn riêng.');
  }
  try {
    const orders = await fetchTelegramEmployeeOrders(String(ctx.from.id));
    const page = renderTelegramEmployeeOrdersPage(orders, Number(ctx.match[1]));
    await ctx.editMessageText(page.text, { parse_mode: 'HTML', reply_markup: page.reply_markup });
    return ctx.answerCbQuery('Đã làm mới danh sách đơn.');
  } catch (error) {
    return ctx.answerCbQuery(String(error.message || 'Không thể tải danh sách đơn.').slice(0, 180));
  }
});

bot.action(/^empord:(open|hide|show|done):([^:]+):(\d+)$/i, async ctx => {
  if (!ctx.state.employee || ctx.chat.type !== 'private') {
    return ctx.answerCbQuery('Chỉ nhân viên mới thao tác được với đơn riêng.');
  }
  const [, action, orderCode, pageText] = ctx.match;
  const pageNumber = Number(pageText) || 0;

  if (action === 'done') {
    let completion;
    try {
      completion = await completeTelegramEmployeeOrder({
        orderCode,
        telegramId: String(ctx.from.id)
      });
    } catch (error) {
      return ctx.answerCbQuery(String(error.message || 'Không thể hoàn tất đơn.').slice(0, 180));
    }
    try {
      const orders = await fetchTelegramEmployeeOrders(String(ctx.from.id));
      const page = renderTelegramEmployeeOrdersPage(orders, pageNumber);
      await ctx.editMessageText(page.text, { parse_mode: 'HTML', reply_markup: page.reply_markup });
    } catch (refreshError) {
      console.warn(`[TG] Đã hoàn tất đơn ${orderCode} nhưng không làm mới được /orders:`, refreshError.message);
    }
    const commission = completion.data && completion.data.commission;
    return ctx.answerCbQuery(commission
      ? `Đã hoàn tất. Hoa hồng +${fmtMoney(commission.amount)}.`
      : 'Đơn đã hoàn tất trước đó.');
  }

  try {
    const order = await getAssignedTelegramOrder(orderCode, String(ctx.from.id));
    const detailsHidden = action === 'hide';
    await ctx.editMessageText(telegramEmployeeOrderText(order, { detailsHidden }), {
      parse_mode: 'HTML',
      reply_markup: employeeOrderInlineKeyboard(order, '', detailsHidden, pageNumber)
    });
    return ctx.answerCbQuery(action === 'hide'
      ? 'Đã ẩn giá trị thông tin; nhãn dòng được giữ lại.'
      : action === 'show' ? 'Đã hiện đầy đủ thông tin.' : 'Đã mở chi tiết đơn.');
  } catch (error) {
    return ctx.answerCbQuery(String(error.message || 'Không thể mở chi tiết đơn.').slice(0, 180));
  }
});

bot.command('history', async ctx => {
  if (!ctx.state.employee) return ctx.reply('Lệnh này dành cho thành viên group nhân viên.');
  if (ctx.chat.type !== 'private') return ctx.reply('Hãy dùng /history trong chat riêng với bot để bảo mật giao dịch.');
  try {
    const result = await callApi('/api/telegram/employee/wallet-history', { telegramId: String(ctx.from.id) });
    if (!result.success || !Array.isArray(result.data && result.data.transactions)) {
      throw new Error(result.error || 'Không thể tải lịch sử ví.');
    }
    if (!result.data.transactions.length) return ctx.reply('Ví chưa có giao dịch.');
    const lines = result.data.transactions.slice(0, 12).map(item => {
      const description = String(item.description || item.transactionType || '').replace(/\s+/g, ' ').slice(0, 120);
      const changes = [
        Number(item.availableDelta) ? `khả dụng ${Number(item.availableDelta) > 0 ? '+' : ''}${fmtMoney(item.availableDelta)}` : '',
        Number(item.reservedDelta) ? `đang giữ ${Number(item.reservedDelta) > 0 ? '+' : ''}${fmtMoney(item.reservedDelta)}` : '',
        Number(item.paidDelta) ? `đã rút ${Number(item.paidDelta) > 0 ? '+' : ''}${fmtMoney(item.paidDelta)}` : ''
      ].filter(Boolean).join(' · ');
      return `• ${escapeTelegramHtml(description)} — ${changes} — ${new Date(item.createdAt).toLocaleString('vi-VN')}`;
    });
    await ctx.reply(`📜 <b>Lịch sử ví</b>\n\n${lines.join('\n')}`, { parse_mode: 'HTML' });
  } catch (error) {
    await ctx.reply(error.message || 'Không thể tải lịch sử ví.');
  }
});

bot.command('withdraw', async ctx => {
  if (!ctx.state.employee) return ctx.reply('Lệnh này dành cho thành viên group nhân viên.');
  if (ctx.chat.type !== 'private') return ctx.reply('Hãy mở bot riêng rồi dùng /withdraw để nhập thông tin ngân hàng an toàn.');
  try {
    const result = await callApi('/api/telegram/employee/wallet', { telegramId: String(ctx.from.id) });
    if (!result.success) throw new Error(result.error || 'Không thể tải số dư.');
    const wallet = result.data.wallet;
    if (wallet.available <= 0) return ctx.reply('Số dư khả dụng chưa đủ để rút. Dùng /balance để xem chi tiết.');
    pendingEmployeeFlows.set(ctx.from.id, { step: 'amount' });
    await ctx.reply(
      `💸 Số dư khả dụng: <b>${fmtMoney(wallet.available)}</b>\n` +
      `Số tiền rút tối thiểu: <b>${fmtMoney(result.data.withdrawalMinimum)}</b>\n\n` +
      'Nhập số tiền muốn rút bằng số nguyên (VND).',
      { parse_mode: 'HTML' }
    );
  } catch (error) {
    await ctx.reply(error.message || 'Không thể tạo yêu cầu rút tiền.');
  }
});

bot.action(/^empbank:(\d{6})$/, async ctx => {
  if (!ctx.state.employee) return ctx.answerCbQuery('⛔ Chỉ thành viên group nhân viên mới dùng được.');
  const flow = pendingEmployeeFlows.get(ctx.from.id);
  const bank = getTelegramEmployeeBank(ctx.match[1]);
  if (!flow || flow.step !== 'bank' || !bank) return ctx.answerCbQuery('Lựa chọn ngân hàng đã hết hạn. Hãy dùng /withdraw.');
  flow.bankBin = bank.bin;
  flow.bankName = bank.name;
  flow.step = 'accountNumber';
  pendingEmployeeFlows.set(ctx.from.id, flow);
  await ctx.answerCbQuery(`${bank.name} đã chọn.`);
  await ctx.reply(`Nhập số tài khoản ${bank.name} nhận tiền:`);
});

bot.command('wallet_adjust', async ctx => {
  if (!isAdmin(ctx.from.id)) return;
  const parts = String(ctx.message.text || '').trim().split(/\s+/);
  const username = String(parts[1] || '').replace(/^@/, '');
  const amount = parts[2];
  const reason = parts.slice(3).join(' ');
  if (!username || !amount || reason.length < 5) {
    return ctx.reply('Dùng: /wallet_adjust <username> <+/-số_tiền> <lý do tối thiểu 5 ký tự>');
  }
  try {
    const result = await callApi(`/api/admin/telegram/employees/${encodeURIComponent(username)}/adjust`, {
      telegramId: String(ctx.from.id),
      amount,
      reason,
      pin: String(ADMIN_PIN || '')
    });
    if (!result.success) return ctx.reply(result.error || 'Không thể điều chỉnh ví.');
    return ctx.reply(
      `✅ Đã điều chỉnh ví @${escapeTelegramHtml(username)}. Số dư khả dụng mới: <b>${fmtMoney(result.data.wallet.available)}</b>.`,
      { parse_mode: 'HTML' }
    );
  } catch (error) {
    return ctx.reply(error.message || 'Không thể điều chỉnh ví.');
  }
});

bot.command('commission_rate', async ctx => {
  if (!isAdmin(ctx.from.id)) return;
  const [, rawRate] = String(ctx.message.text || '').trim().split(/\s+/);
  if (!rawRate) {
    try {
      const current = await callApi('/api/admin/telegram/settings', {}, 'GET');
      const rate = Number(current.data && current.data.settings && current.data.settings.commission_rate_bps &&
        current.data.settings.commission_rate_bps.value) / 100;
      return ctx.reply(`Tỷ lệ hiện tại: ${Number.isFinite(rate) ? rate : 20}%. Dùng /commission_rate <phần_trăm> để đổi cho đơn mới.`);
    } catch (error) {
      return ctx.reply('Dùng: /commission_rate <phần_trăm>, ví dụ /commission_rate 20');
    }
  }
  const rate = Number(rawRate.replace('%', ''));
  if (!Number.isFinite(rate) || rate <= 0 || rate > 100) return ctx.reply('Tỷ lệ phải lớn hơn 0% và không quá 100%.');
  try {
    const result = await callApi('/api/admin/telegram/settings', { commissionRateBps: Math.round(rate * 100) });
    await ctx.reply(result.success ? `✅ Tỷ lệ hoa hồng cho đơn mới: ${rate}%` : result.error || 'Không cập nhật được cài đặt.');
  } catch (error) {
    await ctx.reply(error.message || 'Không cập nhật được cài đặt.');
  }
});

bot.command('withdrawal_settings', async ctx => {
  if (!isAdmin(ctx.from.id)) return;
  const [, minText, maxText, enabledText] = String(ctx.message.text || '').trim().split(/\s+/);
  if (!minText) {
    try {
      const result = await callApi('/api/admin/telegram/settings', {}, 'GET');
      const settings = result.data && result.data.settings || {};
      return ctx.reply(
        `Mức rút tối thiểu: ${fmtMoney(settings.withdrawal_minimum && settings.withdrawal_minimum.value || 100000)}\n` +
        `Mức rút tối đa: ${Number(settings.withdrawal_maximum && settings.withdrawal_maximum.value || 0) > 0 ? fmtMoney(settings.withdrawal_maximum.value) : 'Không giới hạn'}\n` +
        `Cho phép rút: ${settings.withdrawals_enabled && settings.withdrawals_enabled.value === false ? 'Tắt' : 'Bật'}\n` +
        'Dùng: /withdrawal_settings <tối_thiểu> [tối_đa|0] [on|off]'
      );
    } catch (error) {
      return ctx.reply('Dùng: /withdrawal_settings <tối_thiểu> [tối_đa|0] [on|off]');
    }
  }
  const minimum = Number(minText);
  const maximum = maxText == null ? undefined : Number(maxText);
  const enabled = enabledText == null ? undefined : enabledText.toLowerCase() === 'on';
  const result = await callApi('/api/admin/telegram/settings', {
    withdrawalMinimum: minimum,
    ...(maximum == null ? {} : { withdrawalMaximum: maximum }),
    ...(enabled == null ? {} : { withdrawalsEnabled: enabled })
  });
  await ctx.reply(result.success ? '✅ Đã cập nhật giới hạn rút tiền.' : result.error || 'Không cập nhật được cài đặt.');
});

bot.command('employee_report', async ctx => {
  if (!isAdmin(ctx.from.id)) return;
  const [, username] = String(ctx.message.text || '').trim().split(/\s+/);
  try {
    const endpoint = username
      ? `/api/admin/telegram/employee-report?username=${encodeURIComponent(username.replace(/^@/, ''))}`
      : '/api/admin/telegram/employee-report';
    const result = await callApi(endpoint, {}, 'GET');
    if (!result.success || !result.data) throw new Error(result.error || 'Không thể tải báo cáo.');
    const totals = result.data.totals;
    const lines = result.data.employees.slice(0, 20).map(employee =>
      `• @${escapeTelegramHtml(employee.username)}: phát sinh ${fmtMoney(employee.commissionTotal)}, khả dụng ${fmtMoney(employee.wallet.available)}, đang giữ ${fmtMoney(employee.wallet.reserved)}, đã rút ${fmtMoney(employee.wallet.paid)}`
    );
    await ctx.reply(
      `📊 <b>BÁO CÁO HOA HỒNG NHÂN VIÊN</b>\n\n` +
      `Hoa hồng phát sinh: <b>${fmtMoney(totals.commissionTotal)}</b>\n` +
      `Khả dụng: <b>${fmtMoney(totals.available)}</b> · Đang giữ: <b>${fmtMoney(totals.reserved)}</b> · Đã rút: <b>${fmtMoney(totals.paid)}</b>\n` +
      `Rút đang chờ: <b>${fmtMoney(totals.withdrawalsPending)}</b> · Đã thanh toán: <b>${fmtMoney(totals.withdrawalsCompleted)}</b>\n\n` +
      (lines.length ? lines.join('\n') : 'Chưa có nhân viên.'),
      { parse_mode: 'HTML' }
    );
  } catch (error) {
    await ctx.reply(error.message || 'Không thể tải báo cáo nhân viên.');
  }
});

bot.command('admin', async ctx => {
  if (!isAdmin(ctx.from.id)) return;
  await ctx.reply(
    '🛠 <b>ADMIN CONTROL</b>\n' +
    '/pending — Đơn đã thanh toán đang chờ\n' +
    '/wallet_adjust <username> <+/-amount> <reason> — Điều chỉnh số dư có audit/PIN\n' +
    '/employee_report [username] — Báo cáo hoa hồng/ví\n' +
    '/withdrawals — Xem và gửi lại QR rút tiền\n' +
    '/commission_rate — Xem/đổi tỷ lệ cho đơn mới\n' +
    '/withdrawal_settings — Xem/cấu hình mức rút',
    { parse_mode: 'HTML' }
  );
});

bot.command('withdrawals', async ctx => {
  if (!isAdmin(ctx.from.id)) return;
  try {
    const result = await callApi('/api/admin/telegram/employee-withdrawals', {}, 'GET');
    const withdrawals = result.data && result.data.withdrawals;
    if (!result.success || !Array.isArray(withdrawals)) throw new Error(result.error || 'Không thể tải yêu cầu rút tiền.');
    if (!withdrawals.length) return ctx.reply('Không có yêu cầu rút tiền đang chờ.');
    for (const withdrawal of withdrawals.slice(0, 10)) {
      await notifyAdminNewEmployeeWithdrawal(withdrawal, ctx.chat.id);
    }
    await ctx.reply(`Đã gửi ${Math.min(withdrawals.length, 10)} yêu cầu rút tiền đang chờ kèm QR vào chat này.`);
  } catch (error) {
    await ctx.reply(error.message || 'Không thể tải yêu cầu rút tiền.');
  }
});

bot.action(/^offer:([a-f0-9]{12})$/i, async ctx => {
  let employeeClaimWasCommitted = false;
  try {
    const startKey = ctx.match[1].toLowerCase();
    const offer = await callApi('/api/telegram/order-offer', {
      startKey,
      telegramId: String(ctx.from.id)
    });
    if (!offer || !offer.success || !offer.data) {
      if (offer && offer.code === 'ACTIVE_EMPLOYEE_ORDER') return ctx.answerCbQuery();
      return ctx.answerCbQuery(String(offer && offer.error || 'Không thể mở đơn.').slice(0, 180));
    }
    const data = offer.data;
    const groupMessage = ctx.callbackQuery.message;
    if (data.employeeUsername) {
      if (data.canClaim) {
        let privateMessage;
        try {
          privateMessage = await ctx.telegram.sendMessage(
            ctx.from.id,
            `Đang khóa đơn <code>${escapeTelegramHtml(data.orderCode)}</code> cho bạn…`,
            { parse_mode: 'HTML' }
          );
        } catch (error) {
          console.warn(`[TG] Không gửi được DM tới Telegram ID ${ctx.from.id}:`, error.message);
          return ctx.answerCbQuery('Hãy mở DM với bot và gửi /start, sau đó bấm Tiếp nhận lại.');
        }

        let claimed;
        try {
          // The bot and API share this process; call the claim service directly
          // so a stale API_BASE or self-HTTP failure cannot strand the order.
          claimed = await claimTelegramEmployeeOrder({
            orderCode: data.orderCode,
            telegramId: String(ctx.from.id),
            startKey
          });
        } catch (claimError) {
          const errorText = String(claimError && claimError.message || 'Đơn không còn khả dụng.');
          await ctx.telegram.editMessageText(
            ctx.from.id,
            privateMessage.message_id,
            undefined,
            errorText,
            { reply_markup: { inline_keyboard: [] } }
          ).catch(() => {});
          return ctx.answerCbQuery(errorText.slice(0, 180));
        }

        employeeClaimWasCommitted = true;
        const order = claimed.data.order;
        const employeeText = telegramEmployeeOrderText(order);
        const employeeMarkup = employeeOrderInlineKeyboard({ ...order, orderCode: data.orderCode }, startKey);
        let dmDelivered = false;
        try {
          await ctx.telegram.editMessageText(
            ctx.from.id,
            privateMessage.message_id,
            undefined,
            employeeText,
            { parse_mode: 'HTML', reply_markup: employeeMarkup }
          );
          dmDelivered = true;
        } catch (editError) {
          console.warn(`[TG] Đã nhận đơn ${data.orderCode} nhưng không sửa được tin DM tạm:`, editError.message);
          try {
            await ctx.telegram.sendMessage(ctx.from.id, employeeText, {
              parse_mode: 'HTML',
              reply_markup: employeeMarkup
            });
            dmDelivered = true;
          } catch (sendError) {
            console.error(`[TG] Đã nhận đơn ${data.orderCode} nhưng không gửi được chi tiết DM:`, sendError.message);
          }
        }

        try {
          const groupText = renderTelegramOrderText(data.messageText, {
            detailsHidden: true,
            statusLabel: `✅ Đã tiếp nhận · @${data.employeeUsername} đang xử lý`,
            parseMarkup: true
          });
          await ctx.telegram.editMessageText(
            groupMessage.chat.id,
            groupMessage.message_id,
            undefined,
            groupText,
            { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
          );
        } catch (groupError) {
          console.warn(`[TG] Đã nhận đơn ${data.orderCode} nhưng không cập nhật được tin group:`, groupError.message);
        }
        return ctx.answerCbQuery(dmDelivered
          ? 'Đã tiếp nhận đơn. Chi tiết được gửi vào DM.'
          : 'Đơn đã được nhận. Mở /orders trong DM để xem và hoàn tất.');
      }

      if (data.alreadyAssigned) {
        const detail = await getAssignedTelegramOrder(data.orderCode, ctx.from.id);
        await ctx.telegram.sendMessage(ctx.from.id, telegramEmployeeOrderText(detail), {
          parse_mode: 'HTML',
          reply_markup: employeeOrderInlineKeyboard(detail, startKey)
        });
        return ctx.answerCbQuery('Đơn đang được xử lý trong DM của bạn.');
      }
      return ctx.answerCbQuery();
    }

    if (data.privateChatId) {
      const terminal = ['completed', 'cancelled', 'rejected', 'published', 'expired'].includes(data.status);
      let processing = data.status === 'processing';
      let privateText = data.messageText;

      if (!processing && !terminal) {
        let received;
        if (data.orderType === 'order') {
          received = await callApi('/api/admin/processing-order', { orderCode: data.orderId });
        } else if (data.orderType === 'automxh') {
          received = await callApi(
            `/api/admin/automxh/orders/${encodeURIComponent(data.orderId)}`,
            { status: 'processing', pin: String(ADMIN_PIN || '') },
            'PATCH'
          );
        } else if (data.orderType === 'press') {
          received = await callApi(
            `/api/admin/press/orders/${encodeURIComponent(data.orderId)}`,
            { status: 'processing' },
            'PATCH'
          );
        } else {
          received = await callApi(
            `/api/admin/tiktok/orders/${encodeURIComponent(data.orderId)}`,
            { status: 'processing' },
            'PATCH'
          );
        }

        if (!received || !received.success) {
          return ctx.answerCbQuery(String(received && received.error || 'Không thể tiếp nhận đơn hàng.').slice(0, 180));
        }

        processing = true;
        const statusLabel = '✅ Đã tiếp nhận, đang xử lý';
        privateText = renderTelegramOrderText(data.messageText, { statusLabel, parseMarkup: true });
        try {
          await ctx.telegram.editMessageText(
            groupMessage.chat.id,
            groupMessage.message_id,
            undefined,
            renderTelegramOrderText(data.messageText, { detailsHidden: true, statusLabel, parseMarkup: true }),
            { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
          );
        } catch (groupError) {
          console.warn(`[TG] Không thể cập nhật tin group đơn ${data.orderId} sau khi nhận:`, groupError.message);
        }
      }

      const privateMarkup = orderInlineKeyboard(
        data.orderType,
        data.orderId,
        false,
        processing,
        terminal,
        '',
        startKey,
        false,
        telegramCustomerContactUrl(data.customerPhone)
      );
      await ctx.telegram.sendMessage(data.privateChatId, privateText, {
        parse_mode: 'HTML',
        reply_markup: privateMarkup
      });
      return ctx.answerCbQuery(processing
        ? 'Đã tiếp nhận đơn và gửi chi tiết vào DM của Admin.'
        : 'Đã gửi đơn vào DM của Admin.');
    }

    return ctx.answerCbQuery('Không có chat riêng đã mở cho Admin; hãy xử lý trực tiếp tại group.');
  } catch (error) {
    console.error('[TG] Không thể mở DM từ nút nhận đơn group:', error.message);
    return ctx.answerCbQuery(employeeClaimWasCommitted
      ? 'Đơn đã được nhận. Hãy mở /orders trong DM để xem và hoàn tất.'
      : 'Không thể mở chat riêng lúc này.');
  }
});

bot.action(/^(ord|ax|tk|pr):(hide|show|receive|claim|cancel|done):([^:]+)(?::([a-f0-9]{12}))?$/i, async (ctx) => {
  const employee = ctx.state.employee;
  const admin = isAdmin(ctx.from.id);

  const [, orderType, action, orderId, startKey] = ctx.match;
  if (!admin && (!employee || orderType !== 'ord' || !['hide', 'show', 'receive', 'claim', 'done'].includes(action))) {
    return ctx.answerCbQuery('⛔ Nhân viên chỉ thao tác với đơn được giao cho mình.');
  }
  const telegramMessage = ctx.callbackQuery.message;
  const messageText = telegramMessage && telegramMessage.text;
  if (!messageText) return ctx.answerCbQuery('Không tìm thấy nội dung đơn hàng.');

  const normalizedOrderType = orderType === 'ord' ? 'order'
    : orderType === 'ax' ? 'automxh'
      : orderType === 'pr' ? 'press' : 'tiktok';
  const detailsHidden = Boolean(telegramMessage.entities && telegramMessage.entities.some(entity => entity.type === 'spoiler'));
  const processing = /📌 Trạng thái:.*(?:đã tiếp nhận|đang xử lý)/iu.test(messageText);
  const terminal = /📌 Trạng thái:.*(?:hoàn thành|đăng bài|hủy|từ chối|hết hạn)/iu.test(messageText);

  if (action === 'cancel') {
    if (!admin) return ctx.answerCbQuery('Chỉ Admin mới được hủy đơn và hoàn tiền.');
    if (ctx.chat.type !== 'private') {
      return ctx.answerCbQuery('Mở đơn trong DM với bot để nhập ghi chú hủy/hoàn tiền.');
    }
    pendingOrderCancelNotes.set(ctx.from.id, {
      orderType,
      orderId,
      startKey,
      messageText,
      detailsHidden,
      chatId: telegramMessage.chat.id,
      messageId: telegramMessage.message_id
    });
    await ctx.answerCbQuery();
    return ctx.reply(
      `Nhập ghi chú/lý do hủy và hoàn tiền cho đơn <code>${escapeTelegramHtml(orderId)}</code>.\n` +
      'Ghi chú này sẽ hiển thị với khách trong mục “Ghi chú từ hệ thống” (5–1.000 ký tự).',
      { parse_mode: 'HTML' }
    );
  }

  if (action === 'hide' || action === 'show') {
    const hidden = action === 'hide';
    if (employee && orderType === 'ord') {
      try {
        const assignedOrder = await getAssignedTelegramOrder(orderId, String(ctx.from.id));
        await ctx.editMessageText(telegramEmployeeOrderText(assignedOrder, { detailsHidden: hidden }), {
          parse_mode: 'HTML',
          reply_markup: employeeOrderInlineKeyboard(assignedOrder, startKey, hidden)
        });
        return ctx.answerCbQuery(hidden ? 'Đã ẩn giá trị thông tin.' : 'Đã hiện đầy đủ thông tin.');
      } catch (error) {
        console.error(`[TG] Không thể cập nhật thông tin đơn nhân viên ${orderId}:`, error.message);
        return ctx.answerCbQuery(String(error.message || 'Không thể cập nhật thông tin đơn.').slice(0, 180));
      }
    }
    let sourceText = messageText;
    let parseMarkup = false;
    let statusLabel = null;
    if (startKey && !employee) {
      const storedOffer = await loadTelegramOrderOffer(startKey).catch(() => null);
      if (storedOffer && storedOffer.messageText) {
        sourceText = storedOffer.messageText;
        parseMarkup = true;
        const currentStatusLine = messageText.split('\n').find(line => line.startsWith('📌 Trạng thái:'));
        if (currentStatusLine) statusLabel = currentStatusLine.slice('📌 Trạng thái:'.length).trim();
      }
    }
    try {
      await ctx.editMessageText(renderTelegramOrderText(sourceText, { detailsHidden: hidden, statusLabel, parseMarkup }), {
        parse_mode: 'HTML',
        reply_markup: orderInlineKeyboard(normalizedOrderType, orderId, hidden, processing, terminal, '', startKey, Boolean(employee))
      });
      return ctx.answerCbQuery(hidden ? 'Đã ẩn thông tin khách hàng.' : 'Đã hiện thông tin khách hàng.');
    } catch (error) {
      console.error('[TG] Không thể ẩn/hiện thông tin đơn:', error.message);
      return ctx.answerCbQuery('Không thể cập nhật tin nhắn đơn hàng.');
    }
  }

  if (action === 'claim') {
    if (!employee || orderType !== 'ord' || !startKey || ctx.chat.type !== 'private') {
      return ctx.answerCbQuery('Mở đơn từ tin nhắn riêng của bot để tiếp nhận.');
    }
    let claimWasAccepted = false;
    try {
      const result = await claimTelegramEmployeeOrder({
        orderCode: orderId,
        telegramId: String(ctx.from.id),
        startKey
      });
      claimWasAccepted = true;
      const employeeOrder = result.data && result.data.order ||
        await getAssignedTelegramOrder(orderId, String(ctx.from.id));
      const privateText = telegramEmployeeOrderText(employeeOrder, { detailsHidden: false });
      await ctx.editMessageText(privateText, {
        parse_mode: 'HTML',
        reply_markup: employeeOrderInlineKeyboard(employeeOrder, startKey, false)
      });
      try {
        const groupResult = await callApi('/api/telegram/order-group-message', { startKey });
        if (groupResult && groupResult.success && groupResult.data) {
          const groupText = renderTelegramOrderText(groupResult.data.messageText, {
            detailsHidden: true,
            statusLabel: `✅ Đã tiếp nhận · @${employee.username} đang xử lý`,
            parseMarkup: true
          });
          await ctx.telegram.editMessageText(
            groupResult.data.chatId,
            Number(groupResult.data.messageId),
            undefined,
            groupText,
            { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
          );
        }
      } catch (groupError) {
        console.warn(`[TG] Không thể cập nhật tin group đơn ${orderId} sau khi nhận:`, groupError.message);
      }
      try {
        await ctx.telegram.sendMessage(ctx.from.id, 'Đơn đã được khóa cho bạn. Thông tin đầy đủ và nút Hoàn thành đang hiển thị trong chat này.');
      } catch (_) {}
      return ctx.answerCbQuery('Đã tiếp nhận đơn.');
    } catch (error) {
      console.error(`[TG] Nhân viên tiếp nhận đơn ${orderId} qua DM thất bại:`, error.message);
      return ctx.answerCbQuery(claimWasAccepted
        ? 'Đơn đã được nhận, nhưng không cập nhật được tin nhắn. Dùng /orders để kiểm tra.'
        : String(error && error.message || 'Không thể tiếp nhận đơn lúc này.').slice(0, 180));
    }
  }

  if (action === 'receive') {
    let employeeOrderWasAccepted = false;
    try {
      let result;
      if (orderType === 'ord') {
        result = employee
          ? await claimTelegramEmployeeOrder({
              orderCode: orderId,
              telegramId: String(ctx.from.id),
              startKey
            })
          : await callApi('/api/admin/processing-order', { orderCode: orderId });
      } else if (orderType === 'ax') {
        result = await callApi(
          `/api/admin/automxh/orders/${encodeURIComponent(orderId)}`,
          { status: 'processing', pin: String(ADMIN_PIN || '') },
          'PATCH'
        );
      } else if (orderType === 'pr') {
        result = await callApi(
          `/api/admin/press/orders/${encodeURIComponent(orderId)}`,
          { status: 'processing' },
          'PATCH'
        );
      } else {
        result = await callApi(
          `/api/admin/tiktok/orders/${encodeURIComponent(orderId)}`,
          { status: 'processing' },
          'PATCH'
        );
      }

      if (!result || !result.success) {
        const errorMessage = result && result.error ? String(result.error) : 'Không thể tiếp nhận đơn hàng.';
        return ctx.answerCbQuery(errorMessage.slice(0, 180));
      }
      employeeOrderWasAccepted = Boolean(employee && orderType === 'ord');

      if (startKey) {
        try {
          const groupResult = await callApi('/api/telegram/order-group-message', { startKey });
          if (groupResult && groupResult.success && groupResult.data) {
            const groupText = renderTelegramOrderText(groupResult.data.messageText, {
              detailsHidden: true,
              statusLabel: employee
                ? `✅ Đã tiếp nhận · @${employee.username} đang xử lý`
                : `✅ Đã tiếp nhận · Admin ${ctx.from.username ? '@' + ctx.from.username : ctx.from.id} đang xử lý`,
              parseMarkup: true
            });
            await ctx.telegram.editMessageText(
              groupResult.data.chatId,
              Number(groupResult.data.messageId),
              undefined,
              groupText,
              { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
            );
          }
        } catch (groupError) {
          console.warn(`[TG] Không thể cập nhật tin group đơn ${orderId} sau khi nhận:`, groupError.message);
        }
      }

      const employeeOrder = employee
        ? result.data && result.data.order || await getAssignedTelegramOrder(orderId, String(ctx.from.id))
        : null;
      const receivedText = employee
        ? telegramEmployeeOrderText(employeeOrder, { detailsHidden })
        : renderTelegramOrderText(messageText, {
            detailsHidden,
            statusLabel: '✅ Đã tiếp nhận, đang xử lý'
          });
      await ctx.editMessageText(
        receivedText,
        {
          parse_mode: 'HTML',
          reply_markup: employee
            ? employeeOrderInlineKeyboard(employeeOrder, startKey, detailsHidden)
            : orderInlineKeyboard(normalizedOrderType, orderId, detailsHidden, true, false, '', startKey, false)
        }
      );
      return ctx.answerCbQuery(String(result.message || 'Đã tiếp nhận đơn để xử lý.').slice(0, 180));
    } catch (error) {
      console.error(`[TG] Không thể tiếp nhận đơn ${orderId}:`, error.message);
      return ctx.answerCbQuery(employeeOrderWasAccepted
        ? 'Đơn đã được nhận; dùng /orders trong DM để kiểm tra.'
        : String(error && error.message || 'Lỗi kết nối hoặc không thể tiếp nhận đơn.').slice(0, 180));
    }
  }

  const completed = action === 'done';
  const status = completed ? 'completed' : 'rejected';
  let employeeOrderWasCompleted = false;
  try {
    let result;
    if (orderType === 'ord') {
      result = employee
        ? completed
          ? await completeTelegramEmployeeOrder({
              orderCode: orderId,
              telegramId: String(ctx.from.id)
            })
          : { success: false, error: 'Nhân viên không được tự hủy hoặc hoàn tiền đơn.' }
        : await callApi(
            completed ? '/api/admin/complete-order' : '/api/admin/refund-order',
            { orderCode: orderId, pin: String(ADMIN_PIN || '') }
          );
    } else if (orderType === 'ax') {
      result = await callApi(
        `/api/admin/automxh/orders/${encodeURIComponent(orderId)}`,
        { status, pin: String(ADMIN_PIN || '') },
        'PATCH'
      );
    } else if (orderType === 'pr') {
      result = await callApi(
        `/api/admin/press/orders/${encodeURIComponent(orderId)}`,
        { status: completed ? 'published' : 'rejected' },
        'PATCH'
      );
    } else {
      result = await callApi(
        `/api/admin/tiktok/orders/${encodeURIComponent(orderId)}`,
        { status },
        'PATCH'
      );
    }

    if (!result || !result.success) {
      const errorMessage = result && result.error ? String(result.error) : 'Không thể cập nhật đơn hàng.';
      return ctx.answerCbQuery(errorMessage.slice(0, 180));
    }
    employeeOrderWasCompleted = Boolean(employee && orderType === 'ord' && completed);

    const finalStatus = orderType === 'pr' && completed
      ? 'Đã đăng bài'
      : completed ? 'Đã hoàn thành' : 'Đã hủy và hoàn tiền';
    let updatedText = renderTelegramOrderText(messageText, {
      detailsHidden,
      statusLabel: finalStatus
    });
    if (employee && result.data && result.data.commission) {
      const commission = result.data.commission;
      updatedText += `\n💵 Hoa hồng ${Number(commission.rateBps) / 100}%: <b>+${fmtMoney(commission.amount)}</b>`;
      try {
        await ctx.telegram.sendMessage(
          ctx.from.id,
          `✅ Đơn <code>${escapeTelegramHtml(orderId)}</code> đã hoàn thành. Hoa hồng +<b>${fmtMoney(commission.amount)}</b> đã vào ví khả dụng.`,
          { parse_mode: 'HTML' }
        );
      } catch (messageError) {
        console.warn(`[TG] Không thể gửi tin hoàn tất riêng cho ${employee.username}:`, messageError.message);
      }
    }
    await ctx.editMessageText(updatedText, {
      parse_mode: 'HTML',
      reply_markup: { inline_keyboard: [] }
    });
    if (startKey) {
      try {
        const groupResult = await callApi('/api/telegram/order-group-message', { startKey });
        if (groupResult && groupResult.success && groupResult.data) {
          let groupText = renderTelegramOrderText(groupResult.data.messageText, {
            detailsHidden: true,
            statusLabel: employee
              ? `${completed ? '✅' : '❌'} ${finalStatus} · @${employee.username}`
              : `${completed ? '✅' : '❌'} ${finalStatus} · Admin ${ctx.from.username ? '@' + ctx.from.username : ctx.from.id}`,
            parseMarkup: true
          });
          if (result.data && result.data.commission) {
            groupText += `\n💵 Hoa hồng: <b>+${fmtMoney(result.data.commission.amount)}</b>`;
          }
          await ctx.telegram.editMessageText(
            groupResult.data.chatId,
            Number(groupResult.data.messageId),
            undefined,
            groupText,
            { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
          );
        }
      } catch (groupError) {
        console.warn(`[TG] Không thể cập nhật tin group đơn ${orderId} sau khi hoàn tất:`, groupError.message);
      }
    }
    const successMessage = result.message || (completed ? 'Đơn đã hoàn thành.' : 'Đơn đã hủy và hoàn tiền.');
    return ctx.answerCbQuery(String(successMessage).slice(0, 180));
  } catch (error) {
    console.error(`[TG] Không thể cập nhật đơn ${orderId}:`, error.message);
    return ctx.answerCbQuery(employeeOrderWasCompleted
      ? 'Đơn đã hoàn tất và hoa hồng đã ghi nhận; mở /orders để kiểm tra.'
      : String(error && error.message || 'Lỗi kết nối hoặc cập nhật đơn thất bại.').slice(0, 180));
  }
});

async function editWithdrawalTelegramMessage(ctx, text, replyMarkup) {
  const message = ctx.callbackQuery && ctx.callbackQuery.message;
  if (message && Array.isArray(message.photo) && message.photo.length) {
    return ctx.editMessageCaption(text, { parse_mode: 'HTML', reply_markup: replyMarkup });
  }
  return ctx.editMessageText(text, { parse_mode: 'HTML', reply_markup: replyMarkup });
}

bot.action(/^wd:(claim|proof|complete|reject):(\d{1,18})$/, async ctx => {
  if (!isAdmin(ctx.from.id)) return ctx.answerCbQuery('⛔ Chỉ Admin mới được xử lý yêu cầu rút tiền.');
  const [, action, withdrawalId] = ctx.match;
  const message = ctx.callbackQuery.message;
  const originalText = message && (message.caption || message.text) || '';
  try {
    if (action === 'claim') {
      const result = await callApi(`/api/admin/telegram/employee-withdrawals/${withdrawalId}/claim`, {
        telegramId: String(ctx.from.id)
      });
      if (!result.success) return ctx.answerCbQuery(String(result.error || 'Không thể tiếp nhận yêu cầu.').slice(0, 180));
      const updatedCaption = originalText.replace('Chờ Admin tiếp nhận', `Đang xử lý bởi Admin ${ctx.from.username ? '@' + ctx.from.username : ctx.from.id}`);
      await editWithdrawalTelegramMessage(ctx, updatedCaption, {
        inline_keyboard: [[
          { text: '📸 Gửi ảnh biên lai', callback_data: `wd:proof:${withdrawalId}` },
          { text: '✅ Hoàn tất thanh toán', callback_data: `wd:complete:${withdrawalId}` }
        ], [{ text: '❌ Từ chối', callback_data: `wd:reject:${withdrawalId}` }]]
      });
      return ctx.answerCbQuery('Đã khóa yêu cầu cho bạn xử lý.');
    }

    if (action === 'proof') {
      pendingWithdrawalProofs.set(ctx.from.id, {
        withdrawalId,
        chatId: message.chat.id,
        messageId: message.message_id,
        caption: originalText,
        isPhoto: Array.isArray(message.photo) && message.photo.length > 0
      });
      try {
        await ctx.telegram.sendMessage(
          ctx.from.id,
          `📸 Gửi ảnh biên lai chuyển khoản cho yêu cầu #<code>${withdrawalId}</code> vào khung chat riêng này.`,
          { parse_mode: 'HTML' }
        );
      } catch (error) {
        pendingWithdrawalProofs.delete(ctx.from.id);
        return ctx.answerCbQuery('Không thể mở DM; hãy mở bot riêng trước rồi thử lại.');
      }
      return ctx.answerCbQuery('Đã mở chat riêng để nhận ảnh biên lai.');
    }

    if (action === 'reject') {
      pendingWithdrawalRejections.set(ctx.from.id, {
        withdrawalId,
        chatId: message.chat.id,
        messageId: message.message_id,
        caption: originalText,
        isPhoto: Array.isArray(message.photo) && message.photo.length > 0
      });
      try {
        await ctx.telegram.sendMessage(
          ctx.from.id,
          `Nhập lý do từ chối yêu cầu #${withdrawalId}. Số tiền sẽ được trả lại số dư khả dụng.`
        );
      } catch (error) {
        pendingWithdrawalRejections.delete(ctx.from.id);
        return ctx.answerCbQuery('Không thể mở DM; hãy mở bot riêng trước rồi thử lại.');
      }
      return ctx.answerCbQuery('Đã mở chat riêng để nhập lý do từ chối.');
    }

    const result = await callApi(`/api/admin/telegram/employee-withdrawals/${withdrawalId}/complete`, {
      telegramId: String(ctx.from.id)
    });
    if (!result.success) return ctx.answerCbQuery(String(result.error || 'Không thể hoàn tất thanh toán.').slice(0, 180));
    const payout = result.data.withdrawal;
    if (payout && payout.employeeTelegramId && payout.proofFileId) {
      try {
        await ctx.telegram.sendPhoto(payout.employeeTelegramId, payout.proofFileId, {
          caption: `✅ Yêu cầu rút tiền <b>${escapeTelegramHtml(payout.withdrawalCode)}</b> đã được thanh toán.\nSố tiền: <b>${fmtMoney(payout.amount)}</b>`,
          parse_mode: 'HTML'
        });
      } catch (notifyError) {
        console.error('[TG] Không thể gửi biên lai cho nhân viên:', notifyError.message);
      }
    }
    const completedCaption = originalText.replace(/Trạng thái:.*$/m, 'Trạng thái: ✅ Đã thanh toán');
    await editWithdrawalTelegramMessage(ctx, completedCaption, { inline_keyboard: [] });
    return ctx.answerCbQuery('Đã hoàn tất thanh toán và ghi sổ ví.');
  } catch (error) {
    console.error(`[TG] Xử lý yêu cầu rút ${withdrawalId} thất bại:`, error.message);
    return ctx.answerCbQuery('Lỗi kết nối hoặc xử lý yêu cầu thất bại.');
  }
});

bot.on('photo', async (ctx, next) => {
  if (!isAdmin(ctx.from.id)) return next();
  const proofFlow = pendingWithdrawalProofs.get(ctx.from.id);
  if (!proofFlow) return next();
  const photo = Array.isArray(ctx.message.photo) ? ctx.message.photo[ctx.message.photo.length - 1] : null;
  if (!photo || !photo.file_id) return ctx.reply('Ảnh không hợp lệ. Hãy gửi lại ảnh biên lai.');
  if (Number(photo.file_size) > 10 * 1024 * 1024) return ctx.reply('Ảnh biên lai phải nhỏ hơn 10 MB.');
  try {
    const result = await callApi(`/api/admin/telegram/employee-withdrawals/${proofFlow.withdrawalId}/proof`, {
      telegramId: String(ctx.from.id),
      fileId: photo.file_id
    });
    if (!result.success) return ctx.reply(result.error || 'Không thể lưu ảnh biên lai.');
    pendingWithdrawalProofs.delete(ctx.from.id);
    await ctx.reply(`✅ Đã lưu biên lai cho yêu cầu ${escapeTelegramHtml(result.data.withdrawalCode)}. Bây giờ Admin có thể nhấn Hoàn tất thanh toán trong group.`, { parse_mode: 'HTML' });
    const updatedCaption = `${proofFlow.caption}\n\n📸 Biên lai đã được lưu.`;
    await ctx.telegram.editMessageReplyMarkup(proofFlow.chatId, proofFlow.messageId, undefined, {
      inline_keyboard: [[
        { text: '✅ Hoàn tất thanh toán', callback_data: `wd:complete:${proofFlow.withdrawalId}` },
        { text: '❌ Từ chối', callback_data: `wd:reject:${proofFlow.withdrawalId}` }
      ]]
    }).catch(error => console.warn('[TG] Không thể cập nhật nút biên lai group:', error.message));
    if (proofFlow.isPhoto) {
      await ctx.telegram.editMessageCaption(proofFlow.chatId, proofFlow.messageId, undefined, updatedCaption, { parse_mode: 'HTML' })
        .catch(error => console.warn('[TG] Không thể cập nhật trạng thái biên lai group:', error.message));
    } else {
      await ctx.telegram.editMessageText(proofFlow.chatId, proofFlow.messageId, undefined, updatedCaption, { parse_mode: 'HTML' })
        .catch(error => console.warn('[TG] Không thể cập nhật trạng thái biên lai group:', error.message));
    }
  } catch (error) {
    await ctx.reply(error.message || 'Không thể lưu ảnh biên lai.');
  }
});

bot.action(/^(complete|reject):(.+)$/, async (ctx) => {
  if (!isAdmin(ctx.from.id)) {
    return ctx.answerCbQuery('⛔ Bạn không có quyền.');
  }
  if (ctx.chat.type !== 'private') {
    return ctx.answerCbQuery('Vui lòng xử lý đơn trên trang quản trị; không nhập PIN trong nhóm.');
  }

  const [, action, orderCode] = ctx.match;
  pendingActions.set(ctx.from.id, { action, orderCode });
  const actionName = action === 'complete' ? 'HOÀN THÀNH' : 'TỪ CHỐI';

  await ctx.answerCbQuery();
    await ctx.reply(
    `🔐 Nhập mã PIN admin để <b>${actionName}</b> đơn <code>${orderCode}</code>:`,
    { parse_mode: 'HTML' }
  );
});

bot.action(/^ax:(processing|completed|rejected):(\d{1,18})$/, async (ctx) => {
  if (!isAdmin(ctx.from.id)) return ctx.answerCbQuery('⛔ Bạn không có quyền.');
  if (ctx.chat.type !== 'private') {
    return ctx.answerCbQuery('Vui lòng xử lý đơn trên trang quản trị; không nhập PIN trong nhóm.');
  }
  const [, action, orderId] = ctx.match;
  pendingActions.set(ctx.from.id, { action, orderId, orderType: 'automxh' });
  await ctx.answerCbQuery();
  await ctx.reply(
    `🔐 Nhập mã PIN admin để xác nhận <b>${action.toUpperCase()}</b> đơn AutoMXH <code>#${orderId}</code>:`,
    { parse_mode: 'HTML' }
  );
});

bot.action(/^tk:(processing|completed|rejected):(\d{1,18})$/, async (ctx) => {
  if (!isAdmin(ctx.from.id)) return ctx.answerCbQuery('⛔ Bạn không có quyền.');
  if (ctx.chat.type !== 'private') {
    return ctx.answerCbQuery('Vui lòng xử lý đơn trên trang quản trị; không nhập PIN trong nhóm.');
  }
  const [, action, orderId] = ctx.match;
  pendingActions.set(ctx.from.id, { action, orderId, orderType: 'tiktok' });
  await ctx.answerCbQuery();
  await ctx.reply(
    `🔐 Nhập mã PIN admin để xác nhận <b>${action.toUpperCase()}</b> đơn TikTok #${orderId}:`,
    { parse_mode: 'HTML' }
  );
});

// Admin bot text handler for order confirmation PINs.
bot.on('text', async (ctx, next) => {
    const userId = ctx.from.id;
    const text = String(ctx.message.text || '').trim();
    if (isAdmin(userId)) {
        const pending = pendingActions.get(userId);
        if (pending) {
            pendingActions.delete(userId);
            if (text !== String(ADMIN_PIN)) return ctx.reply('PIN không đúng. Đã hủy thao tác.');
            try {
                let data;
                if (pending.orderType === 'automxh') {
                    data = await callApi(
                        `/api/admin/automxh/orders/${encodeURIComponent(pending.orderId)}`,
                        { status: pending.action, pin: String(ADMIN_PIN) },
                        'PATCH'
                    );
                } else if (pending.orderType === 'tiktok') {
                    data = await callApi(
                        `/api/admin/tiktok/orders/${encodeURIComponent(pending.orderId)}`,
                        { status: pending.action },
                        'PATCH'
                    );
                } else {
                    const endpoint = pending.action === 'complete'
                        ? '/api/admin/complete-order'
                        : '/api/admin/reject-order';
                    data = await callApi(endpoint, { orderCode: pending.orderCode, pin: String(ADMIN_PIN) });
                }
                if (data.success) {
                    const orderId = pending.orderId || pending.orderCode;
                    await ctx.reply(`${data.message || 'Thành công!'}\nĐơn: <code>${escapeTelegramHtml(orderId)}</code>`, { parse_mode: 'HTML' });
                } else {
                    await ctx.reply(data.error || 'Lỗi xử lý');
                }
            } catch (error) {
                await ctx.reply('Lỗi kết nối server: ' + error.message);
            }
            return;
        }

        const refundNoteFlow = pendingOrderCancelNotes.get(userId);
        if (refundNoteFlow) {
            if (text.length < 5 || text.length > 1000) {
                return ctx.reply('Ghi chú cần từ 5 đến 1.000 ký tự. Nhập lại hoặc /cancel để dừng.');
            }
            try {
                let result;
                if (refundNoteFlow.orderType === 'ord') {
                    result = await callApi('/api/admin/refund-order', {
                        orderCode: refundNoteFlow.orderId,
                        pin: String(ADMIN_PIN || ''),
                        note: text
                    });
                } else if (refundNoteFlow.orderType === 'ax') {
                    result = await callApi(
                        `/api/admin/automxh/orders/${encodeURIComponent(refundNoteFlow.orderId)}`,
                        { status: 'rejected', pin: String(ADMIN_PIN || ''), note: text },
                        'PATCH'
                    );
                } else if (refundNoteFlow.orderType === 'tk') {
                    result = await callApi(
                        `/api/admin/tiktok/orders/${encodeURIComponent(refundNoteFlow.orderId)}`,
                        { status: 'rejected', admin_note: text },
                        'PATCH'
                    );
                } else {
                    result = await callApi(
                        `/api/admin/press/orders/${encodeURIComponent(refundNoteFlow.orderId)}`,
                        { status: 'rejected', admin_note: text },
                        'PATCH'
                    );
                }
                if (!result || !result.success) return ctx.reply(result && result.error || 'Không thể hủy/hoàn tiền đơn.');
                pendingOrderCancelNotes.delete(userId);
                const reasonLine = `📝 Ghi chú từ hệ thống: ${text}`;
                const finalText = renderTelegramOrderText(refundNoteFlow.messageText, {
                    detailsHidden: refundNoteFlow.detailsHidden,
                    statusLabel: refundNoteFlow.orderType === 'pr' ? 'Đã từ chối và hoàn tiền' : 'Đã hủy và hoàn tiền'
                }) + `\n${escapeTelegramHtml(reasonLine)}`;
                await ctx.telegram.editMessageText(
                    refundNoteFlow.chatId,
                    refundNoteFlow.messageId,
                    undefined,
                    finalText,
                    { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
                );
                if (refundNoteFlow.startKey) {
                    const groupResult = await callApi('/api/telegram/order-group-message', { startKey: refundNoteFlow.startKey });
                    if (groupResult && groupResult.success && groupResult.data) {
                        const groupText = renderTelegramOrderText(groupResult.data.messageText, {
                            detailsHidden: true,
                            statusLabel: refundNoteFlow.orderType === 'pr' ? 'Đã từ chối và hoàn tiền' : 'Đã hủy và hoàn tiền',
                            parseMarkup: true
                        });
                        await ctx.telegram.editMessageText(
                            groupResult.data.chatId,
                            Number(groupResult.data.messageId),
                            undefined,
                            groupText,
                            { parse_mode: 'HTML', reply_markup: { inline_keyboard: [] } }
                        );
                    }
                }
                return ctx.reply(`${result.message || 'Đã hủy/hoàn tiền đơn.'}\nGhi chú đã lưu trong “Ghi chú từ hệ thống”.`);
            } catch (error) {
                return ctx.reply(error.message || 'Không thể hủy/hoàn tiền đơn.');
            }
        }

        const rejection = pendingWithdrawalRejections.get(userId);
        if (rejection) {
            if (text.length < 5 || text.length > 1000) {
                return ctx.reply('Lý do từ chối cần từ 5 đến 1.000 ký tự.');
            }
            try {
                const result = await callApi(`/api/admin/telegram/employee-withdrawals/${rejection.withdrawalId}/reject`, {
                    telegramId: String(userId),
                    reason: text
                });
                if (!result.success) return ctx.reply(result.error || 'Không thể từ chối yêu cầu.');
                pendingWithdrawalRejections.delete(userId);
                const rejectedCaption = rejection.caption.replace(
                    /📌 Trạng thái:.*$/m,
                    '📌 Trạng thái: ❌ Đã từ chối · tiền đã trả về ví khả dụng.'
                );
                if (rejection.isPhoto) {
                    await ctx.telegram.editMessageCaption(rejection.chatId, rejection.messageId, undefined, rejectedCaption, {
                        parse_mode: 'HTML', reply_markup: { inline_keyboard: [] }
                    });
                } else {
                    await ctx.telegram.editMessageText(rejection.chatId, rejection.messageId, undefined, rejectedCaption, {
                        parse_mode: 'HTML', reply_markup: { inline_keyboard: [] }
                    });
                }
                return ctx.reply(`✅ Đã từ chối yêu cầu ${escapeTelegramHtml(result.data.withdrawalCode)} và giải phóng tiền giữ.`, { parse_mode: 'HTML' });
            } catch (error) {
                return ctx.reply(error.message || 'Không thể từ chối yêu cầu.');
            }
        }
    }

    const employee = ctx.state.employee;
    const flow = employee && pendingEmployeeFlows.get(userId);
    if (!flow) return next();

    if (flow.step === 'amount') {
        if (!/^\d+$/.test(text) || !Number.isSafeInteger(Number(text)) || Number(text) <= 0) {
            return ctx.reply('Số tiền cần là số nguyên VND dương. Hãy nhập lại hoặc /cancel.');
        }
        flow.amount = Number(text);
        flow.step = 'bank';
        pendingEmployeeFlows.set(userId, flow);
        const rows = [];
        for (let index = 0; index < TELEGRAM_EMPLOYEE_BANKS.length; index += 2) {
            rows.push(TELEGRAM_EMPLOYEE_BANKS.slice(index, index + 2).map(bank => ({
                text: bank.name,
                callback_data: `empbank:${bank.bin}`
            })));
        }
        return ctx.reply('Chọn ngân hàng sẽ nhận tiền:', { reply_markup: { inline_keyboard: rows } });
    }
    if (flow.step === 'accountNumber') {
        const accountNumber = text.replace(/\s+/g, '');
        if (!/^[A-Za-z0-9]{6,19}$/.test(accountNumber)) return ctx.reply('Số tài khoản cần gồm 6–19 ký tự chữ/số. Hãy nhập lại.');
        flow.accountNumber = accountNumber;
        flow.step = 'accountHolder';
        pendingEmployeeFlows.set(userId, flow);
        return ctx.reply('Nhập tên chủ tài khoản đúng như ngân hàng lưu (có thể nhập tiếng Việt có dấu):');
    }
    if (flow.step === 'accountHolder') {
        const accountHolder = normalizeBankAccountHolder(text);
        if (!/^[A-Z0-9 ]{2,100}$/.test(accountHolder)) return ctx.reply('Tên chủ tài khoản không hợp lệ. Hãy nhập lại.');
        try {
            const result = await callApi('/api/telegram/employee/withdrawals', {
                telegramId: String(userId),
                amount: flow.amount,
                bankBin: flow.bankBin,
                accountNumber: flow.accountNumber,
                accountHolder
            });
            if (!result.success) return ctx.reply(result.error || 'Không thể tạo yêu cầu rút tiền.');
            pendingEmployeeFlows.delete(userId);
            const withdrawal = result.data.withdrawal;
            const notifyStatus = result.warning
                ? `\n⚠️ ${result.warning} Admin có thể dùng /withdrawals để xem lại.`
                : '\nQR chuyển khoản đã được gửi cho Admin.';
            return ctx.reply(
                `✅ Đã tạo yêu cầu <code>${escapeTelegramHtml(withdrawal.withdrawalCode)}</code>\n` +
                `Số tiền: <b>${fmtMoney(withdrawal.amount)}</b>\n` +
                `Số dư khả dụng còn: <b>${fmtMoney(withdrawal.wallet.available)}</b>\n` +
                `${notifyStatus}\nQR không xác nhận tiền đã chuyển.`,
                { parse_mode: 'HTML' }
            );
        } catch (error) {
            return ctx.reply(error.message || 'Không thể tạo yêu cầu rút tiền.');
        }
    }
});
function setupTelegramWebhook(app) {
  if (!TELEGRAM_ENABLED || !TELEGRAM_ADMIN_IDS.size) {
    console.warn('⚠️ Bỏ qua setup webhook (thiếu cấu hình bot, webhook secret hoặc admin)');
    return;
  }
  app.use(bot.webhookCallback('/api/telegram/webhook', {
    secretToken: TELEGRAM_WEBHOOK_SECRET
  }));
}

module.exports = {
  bot,
  notifyAdminNewPaidOrder,
  setupTelegramWebhook
};

if (!TELEGRAM_ENABLED) {
    console.warn('⚠️ Telegram Bot chưa cấu hình đầy đủ');
}

const BAND_SCHEDULES_TABLE = 'band_schedules';
const BAND_APPEALS_TABLE = 'band_appeals';
const BAND_DURATION_DAYS = 7;
const BAND_DURATION_MS = BAND_DURATION_DAYS * 24 * 60 * 60 * 1000;

const BCRYPT_ROUNDS = 10;
const PORT = process.env.PORT || 3000;
const IS_PRODUCTION = String(process.env.NODE_ENV || '').toLowerCase() === 'production';
const METRICS_BEARER_TOKEN = String(process.env.METRICS_BEARER_TOKEN || '').trim();
if (METRICS_BEARER_TOKEN &&
    (Buffer.byteLength(METRICS_BEARER_TOKEN, 'utf8') < 32 || isPlaceholderSecret(METRICS_BEARER_TOKEN) ||
        METRICS_BEARER_TOKEN === String(JWT_SECRET || '').trim())) {
    throw new Error('METRICS_BEARER_TOKEN must be a non-placeholder value of at least 32 bytes and independent of JWT_SECRET.');
}
const KHOAHOC_URL = process.env.KHOAHOC_URL || 'https://caoquangtuan.net';
const FRONTEND_URL = (process.env.FRONTEND_URL || 'https://tyoncaommo.vn').trim().replace(/\/+$/, '');

const KEY_EXPIRE_HOURS = 24;
const KEY_EXPIRE_MS = KEY_EXPIRE_HOURS * 60 * 60 * 1000;
const CLEANUP_INTERVAL_MS = 60 * 60 * 1000;
const SESSION_IDLE_TIMEOUT_MS = 60 * 60 * 1000;
const SESSION_ABSOLUTE_TIMEOUT_MS = 7 * 24 * 60 * 60 * 1000;
const SHOP_GOOGLE_CHALLENGE_TTL_MS = 5 * 60 * 1000;

const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const REGISTRATION_ACCOUNT_LIMIT = 5;
const REGISTRATION_IP_LOCK_MESSAGE = 'IP này đã tạo nhiều tài khoản trong thời gian ngắn. Vui lòng thử lại sau hoặc liên hệ admin.';
const PASSWORD_RESET_TOKEN_TTL_MS = 15 * 60 * 1000;

const TG_OTP_TTL_MS = 5 * 60 * 1000;
const TG_OTP_MAX_ATTEMPTS = 5;
const TIER_CONFIG = {
    Member: {
        name: 'Member',
        displayName: 'MEMBER',
        tierLevel: 1,
        color: '#3b82f6',
        colorSecondary: '#1d4ed8',
        colorLight: '#dbeafe',
        metallicGradient: 'linear-gradient(135deg, #60a5fa 0%, #3b82f6 35%, #1d4ed8 70%, #1e3a8a 100%)',
        iconSvg: `<svg width="52" height="52" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 2L4 6V12C4 17 7.5 21.5 12 22C16.5 21.5 20 17 20 12V6L12 2Z" stroke="#ffffff" stroke-width="1.8" stroke-linejoin="round" fill="rgba(255,255,255,0.15)"/><path d="M9 12L11 14L15 10" stroke="#ffffff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
        tagline: 'Khởi đầu hành trình tối ưu hóa',
        minDeposit: 0,
        benefits: [
            'Mở toàn bộ module cơ bản',
            'Hỗ trợ qua Telegram/Zalo 24/7',
            'Truy cập shop file cơ bản'
        ]
    },
    Silver: {
        name: 'Silver',
        displayName: 'BẠC',
        tierLevel: 2,
        color: '#94a3b8',
        colorSecondary: '#64748b',
        colorLight: '#f1f5f9',
        metallicGradient: 'linear-gradient(135deg, #f8fafc 0%, #e2e8f0 25%, #94a3b8 55%, #64748b 80%, #475569 100%)',
        iconSvg: `<svg width="52" height="52" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 2L3 7V12C3 17 7.5 21.5 12 22C16.5 21.5 21 17 21 12V7L12 2Z" stroke="#ffffff" stroke-width="1.8" stroke-linejoin="round" fill="rgba(255,255,255,0.2)"/><path d="M12 7L9 10L12 13L15 10L12 7Z" fill="#ffffff"/></svg>`,
        tagline: 'Đẳng cấp Bạc - Ưu tiên trải nghiệm',
        minDeposit: 500000,
        benefits: [
            'Tất cả quyền lợi Member',
            'Ưu tiên hỗ trợ',
            'Badge "Silver" trên hồ sơ'
        ]
    },
    Gold: {
        name: 'Gold',
        displayName: 'VÀNG',
        tierLevel: 3,
        color: '#f59e0b',
        colorSecondary: '#d97706',
        colorLight: '#fef3c7',
        metallicGradient: 'linear-gradient(135deg, #fef3c7 0%, #fcd34d 25%, #f59e0b 50%, #d97706 75%, #92400e 100%)',
        iconSvg: `<svg width="52" height="52" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M3 7L6 11L9 6L12 11L15 6L18 11L21 7L19 19H5L3 7Z" stroke="#ffffff" stroke-width="1.8" stroke-linejoin="round" fill="rgba(255,255,255,0.25)"/><circle cx="7" cy="15" r="1.2" fill="#ffffff"/><circle cx="12" cy="15" r="1.2" fill="#ffffff"/><circle cx="17" cy="15" r="1.2" fill="#ffffff"/></svg>`,
        tagline: 'Đẳng cấp Vàng - Ưu tiên tuyệt đối',
        minDeposit: 2000000,
        benefits: [
            'Tất cả quyền lợi Silver',
            'Ưu tiên duyệt bài/forum',
            'Badge "Gold" hiển thị nổi bật với viền vàng',
            'Tỉ tệ thưởng Voucher',
            'Hỗ trợ qua kênh riêng Telegram/Zalo'
        ]
    },
    Diamond: {
        name: 'Diamond',
        displayName: 'KIM CƯƠNG',
        tierLevel: 4,
        color: '#8b5cf6',
        colorSecondary: '#7c3aed',
        colorLight: '#ede9fe',
        metallicGradient: 'linear-gradient(135deg, #f5f3ff 0%, #ddd6fe 20%, #c4b5fd 40%, #a78bfa 60%, #8b5cf6 80%, #4c1d95 100%)',
        iconSvg: `<svg width="52" height="52" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M6 3H18L22 9L12 22L2 9L6 3Z" stroke="#ffffff" stroke-width="1.8" stroke-linejoin="round" fill="rgba(255,255,255,0.25)"/><path d="M2 9H22M12 22L6 3M12 22L18 3" stroke="#ffffff" stroke-width="1.2" opacity="0.7"/></svg>`,
        tagline: 'Đẳng cấp Kim Cương - Đặc quyền tối thượng',
        minDeposit: 10000000,
        benefits: [
            'Tất cả quyền lợi Gold',
            'Ưu tiên xử lý đơn lớn (VIP 24/7)',
            'Badge "Diamond" phát sáng độc quyền',
            'Support riêng',
            'Tham gia nhóm VIP Discord/Telegram',
            'Ưu tiên nhận khuyến mãi sớm nhất'
        ]
    }
};

// Public Supabase Root 2021 CA (valid to 2031-04-26), distributed by Supabase at:
// https://supabase-downloads.s3-ap-southeast-1.amazonaws.com/prod/ssl/prod-ca-2021.crt
// The embedded certificate is integrity-pinned; DATABASE_SSL_CA may add a
// project-specific/rotated CA without disabling TLS.
const SUPABASE_ROOT_CA_SHA256 = '700723581420dd1ac98fd7e9ac529f0ef210eadcaf87fc868a3ad7d114c2f3b7';
const SUPABASE_ROOT_CA_BASE64 = [
    'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUR4RENDQXF5Z0F3SUJBZ0lVYkx4TW9kNjJQMmt0Q2lBa3huS0p3dEU5',
    'VlBZd0RRWUpLb1pJaHZjTkFRRUwKQlFBd2F6RUxNQWtHQTFVRUJoTUNWVk14RURBT0JnTlZCQWdNQjBSbGJIZGhjbVV4RXpB',
    'UkJnTlZCQWNNQ2s1bApkeUJEWVhOMGJHVXhGVEFUQmdOVkJBb01ERk4xY0dGaVlYTmxJRWx1WXpFZU1Cd0dBMVVFQXd3VlUz',
    'VndZV0poCmMyVWdVbTl2ZENBeU1ESXhJRU5CTUI0WERUSXhNRFF5T0RFd05UWTFNMW9YRFRNeE1EUXlOakV3TlRZMU0xb3cK',
    'YXpFTE1Ba0dBMVVFQmhNQ1ZWTXhFREFPQmdOVkJBZ01CMFJsYkhkaGNtVXhFekFSQmdOVkJBY01DazVsZHlCRApZWE4wYkdV',
    'eEZUQVRCZ05WQkFvTURGTjFjR0ZpWVhObElFbHVZekVlTUJ3R0ExVUVBd3dWVTNWd1lXSmhjMlVnClVtOXZkQ0F5TURJeElF',
    'TkJNSUlCSWpBTkJna3Foa2lHOXcwQkFRRUZBQU9DQVE4QU1JSUJDZ0tDQVFFQXFRWFcKUXlIT0IrcVIyR0pvYkNxL0NCbVE0',
    'MEcwb0RtQ0MzbXpWbm44c3Y0WE5lV3RFNVhjRUwwdVZpaDdKbzREa3gxUQpEbUdIQkgxekRmZ3MycVhpTGI2eHB3L0NLUVB5',
    'cFpXMUpzc09UTUlmUXBwTlE4N0s3NVlhMHAyNVkzZVBTMnQyCkd0dkh4TmpVVjZrak9aakVuMnlXRWNCZHBPVkNVWUJWRkJO',
    'TUI0WUJIa05SRGEvK1M0dXl3QW9hVFduQ0pMVWkKY3ZUbEhtTXc2eFNRUW4xVWZSUUhrNTBETUNFSjdDeTFSeHJaSnJrWFhS',
    'UDNMcVFMMmlqSjZGNHlNZmgrR3liNApPNFhham9Wai8rUjRHd3l3S1lyclM4UHJTTnR3eHI1U3RsUU84eklRVVNNaXEyNndN',
    'OG1nRUxGbFMvMzJVY2x0Ck5hUTF4QlJpemt6cFpjdDlEd0lEQVFBQm8yQXdYakFMQmdOVkhROEVCQU1DQVFZd0hRWURWUjBP',
    'QkJZRUZLalgKdVhZMzJDenRraEltbmc0eUpOVXRhVVlzTUI4R0ExVWRJd1FZTUJhQUZLalh1WFkzMkN6dGtoSW1uZzR5Sk5V',
    'dAphVVlzTUE4R0ExVWRFd0VCL3dRRk1BTUJBZjh3RFFZSktvWklodmNOQVFFTEJRQURnZ0VCQUI4c3B6Tm4rNFZVCnRWeGJk',
    'TWFYKzM5WjUwc2M3dUFUbXVzMTZqbW1IamhJSHorbC85R2xKNUtxQU1PeDI2bVBaZ2Z6RzdvbmVMMmIKVlcrV2dZVWtUVDNY',
    'RVBGV25UcDJSSndRYW84L3RZUFhXRUpEYzBXVlFIcnBtbldPRktVL2QzTXFCZ0JtNXkrNgpqQjgxVFUvUkcyclZlclBEV1Ar',
    'MU1NY05OeTA0OTFDVEw1WFFaN0pmREpKOUNDbVhTZHRUbDR1VVFuU3V2L1F4CkNlYTEzQlgyWmdKYzdBdTMwdmloTGh1YjUy',
    'RGU0UC80Z29uS3NOSFlkYldqZzdPV0t3TnYveml0R0RWREI5WTIKQ01UeVpLRzNYRXU1R2hsMUxFbkkzUW1FS3NxYUNMdjEy',
    'Qm5WamJrU2Vac01uZXZKUHMxWWU2VGpqSndkaWs1UApvL2JLaUl6K0ZxOD0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo='
].join('');
const SUPABASE_ROOT_CA_PEM = Buffer.from(SUPABASE_ROOT_CA_BASE64, 'base64').toString('utf8');
if (crypto.createHash('sha256').update(SUPABASE_ROOT_CA_PEM).digest('hex') !== SUPABASE_ROOT_CA_SHA256) {
    throw new Error('Bundled Supabase TLS trust certificate failed its integrity check.');
}

function getPostgresConnectionOptions(connectionString) {
    const connectionUrl = String(connectionString || '').trim();
    if (!connectionUrl) {
        return { connectionString: connectionUrl, ssl: { rejectUnauthorized: true } };
    }

    let parsedUrl;
    try {
        parsedUrl = new URL(connectionUrl);
    } catch {
        throw new Error('DATABASE_URL must be a valid PostgreSQL connection URL.');
    }
    if (!['postgres:', 'postgresql:'].includes(parsedUrl.protocol)) {
        throw new Error('DATABASE_URL must use the PostgreSQL protocol.');
    }

    const ssl = {
        rejectUnauthorized: true,
        ca: [...tls.rootCertificates, SUPABASE_ROOT_CA_PEM]
    };
    const configuredCa = String(process.env.DATABASE_SSL_CA || '').trim();
    if (configuredCa) {
        if (!/-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(configuredCa)) {
            throw new Error('DATABASE_SSL_CA must contain a PEM-encoded CA certificate.');
        }
        ssl.ca.push(configuredCa);
    }

    const sslPathOptions = [
        ['sslrootcert', 'ca'],
        ['sslcert', 'cert'],
        ['sslkey', 'key']
    ];
    for (const [parameter, option] of sslPathOptions) {
        const certificatePath = parsedUrl.searchParams.get(parameter);
        if (!certificatePath) continue;
        if (parameter === 'sslrootcert' && configuredCa) continue;
        if (certificatePath.toLowerCase() === 'system' && parameter === 'sslrootcert') continue;
        try {
            const fileContents = fs.readFileSync(certificatePath, 'utf8');
            if (option === 'ca') ssl.ca.push(fileContents);
            else ssl[option] = fileContents;
        } catch {
            throw new Error(`Unable to read PostgreSQL TLS file configured by ${parameter}.`);
        }
    }
    const keyPassphrase = parsedUrl.searchParams.get('sslpassword');
    if (keyPassphrase) ssl.passphrase = keyPassphrase;

    // node-postgres replaces the `ssl` object when SSL parameters remain in
    // the URL. Translate them above, then remove them and always require
    // verified TLS; a URL's sslmode must never silently disable verification.
    for (const parameter of ['sslmode', 'sslrootcert', 'sslcert', 'sslkey', 'sslpassword']) {
        parsedUrl.searchParams.delete(parameter);
    }
    return { connectionString: parsedUrl.toString(), ssl };
}

const pool = new Pool({
    ...getPostgresConnectionOptions(process.env.DATABASE_URL),
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
});
pool.on('error', (err) => console.error('❌ Pool error:', err.message));

async function recordOrderTelegramDelivery(orderCode, status, attemptedBy, messageId, errorMessage) {
    const normalizedCode = String(orderCode || '').trim().slice(0, 100);
    if (!normalizedCode) throw new Error('Thiếu mã đơn hàng khi ghi trạng thái Telegram.');
    await pool.query(
        `INSERT INTO public.admin_order_telegram_status
            (order_code, status, attempted_by, attempted_at, telegram_message_id, sent_at, last_error, updated_at)
         VALUES ($1, $2, $3, NOW(), $4, CASE WHEN $2 = 'sent' THEN NOW() ELSE NULL END, $5, NOW())
         ON CONFLICT (order_code) DO UPDATE SET
            status = EXCLUDED.status,
            attempted_by = EXCLUDED.attempted_by,
            attempted_at = NOW(),
            telegram_message_id = COALESCE(EXCLUDED.telegram_message_id, admin_order_telegram_status.telegram_message_id),
            sent_at = CASE WHEN EXCLUDED.status = 'sent' THEN EXCLUDED.sent_at ELSE admin_order_telegram_status.sent_at END,
            last_error = EXCLUDED.last_error,
            updated_at = NOW()`,
        [
            normalizedCode,
            status,
            String(attemptedBy || 'system').slice(0, 100),
            messageId == null ? null : Number(messageId),
            errorMessage ? String(errorMessage).slice(0, 500) : null
        ]
    );
}

const emailLogPool = new Pool({
    ...getPostgresConnectionOptions(process.env.EMAIL_LOG_DATABASE_URL || process.env.DATABASE_URL),
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
});
emailLogPool.on('error', (err) => console.error('❌ Email Log Pool error:', err.message));

const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || '').trim();
const GOOGLE_CLIENT_SECRET = (process.env.GOOGLE_CLIENT_SECRET || '').trim();
if (!GOOGLE_CLIENT_ID) {
    console.warn('⚠️ Thiếu GOOGLE_CLIENT_ID - Google login admin/legacy sẽ không hoạt động');
}

const SHOP_GOOGLE_CLIENT_ID = GOOGLE_CLIENT_ID;
const SHOP_GOOGLE_CLIENT_SECRET = GOOGLE_CLIENT_SECRET;
if (!SHOP_GOOGLE_CLIENT_ID) {
    console.warn('⚠️ Thiếu GOOGLE_CLIENT_ID - Google login shop sẽ không hoạt động');
}
const shopGoogleClient = SHOP_GOOGLE_CLIENT_ID
    ? new OAuth2Client(SHOP_GOOGLE_CLIENT_ID)
    : null;
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

const gmailOAuth2Client = new OAuth2Client(
    process.env.GMAIL_CLIENT_ID,
    process.env.GMAIL_CLIENT_SECRET,
    'https://developers.google.com/oauthplayground'
);

if (process.env.GMAIL_REFRESH_TOKEN) {
    gmailOAuth2Client.setCredentials({
        refresh_token: process.env.GMAIL_REFRESH_TOKEN
    });
}

const ALLOWED_ADMIN_EMAILS = (process.env.ALLOWED_ADMIN_EMAILS || '')
    .split(',').map(e => e.trim().toLowerCase()).filter(Boolean);

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 5: CLOUDFLARE R2
   ═══════════════════════════════════════════════════════════════════════════ */

const s3Client = new S3Client({
    region: 'auto',
    endpoint: `https://${process.env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
    credentials: {
        accessKeyId: process.env.R2_ACCESS_KEY_ID,
        secretAccessKey: process.env.R2_SECRET_ACCESS_KEY,
    },
});

async function streamToBuffer(stream) {
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    return Buffer.concat(chunks);
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 6: ADMIN CREDENTIALS
   ═══════════════════════════════════════════════════════════════════════════ */

const ADMIN_USERNAME = String(process.env.ADMIN_TK_TYONCAOMMO || process.env.ADMIN_USERNAME || '').trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD_TYONCAOMMO || process.env.ADMIN_PASSWORD;

if (!ADMIN_USERNAME || !ADMIN_PASSWORD || !ADMIN_PIN || !JWT_SECRET) {
    console.error('❌ LỖI BẢO MẬT: Thiếu ADMIN_TK_TYONCAOMMO / ADMIN_PASSWORD_TYONCAOMMO (hoặc ADMIN_USERNAME / ADMIN_PASSWORD cũ) / ADMIN_PIN / JWT_SECRET');
    process.exit(1);
}
if (Buffer.byteLength(String(JWT_SECRET), 'utf8') < 32 || isPlaceholderSecret(JWT_SECRET)) {
    console.error('❌ LỖI BẢO MẬT: JWT_SECRET phải là giá trị ngẫu nhiên riêng, tối thiểu 32 byte; không dùng placeholder trong .env.example.');
    process.exit(1);
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 7: PAYMENT GATEWAYS
   ═══════════════════════════════════════════════════════════════════════════ */

const SEPAY_WEBHOOK_SECRET = (process.env.SEPAY_WEBHOOK_SECRET || '').trim();
const SEPAY_BANK_ACCOUNT = process.env.SEPAY_BANK_ACCOUNT;
const SEPAY_BANK_CODE = process.env.SEPAY_BANK_CODE;
const SEPAY_ACCOUNT_HOLDER = process.env.SEPAY_ACCOUNT_HOLDER;
const SEPAY_MERCHANT_ID = (process.env.SEPAY_MERCHANT_ID || '').trim();
const SEPAY_MERCHANT_SECRET = (process.env.SEPAY_MERCHANT_SECRET || '').trim();
const SEPAY_PG_IPN_SECRET = (process.env.SEPAY_PG_IPN_SECRET || '').trim();
const SEPAY_SECRET_ENV = /^spsk_test_/i.test(SEPAY_MERCHANT_SECRET)
    ? 'sandbox'
    : /^spsk_live_/i.test(SEPAY_MERCHANT_SECRET)
        ? 'production'
        : '';
const SEPAY_CHECKOUT_ENV_SETTING = (process.env.SEPAY_CHECKOUT_ENV || '').trim().toLowerCase();
const SEPAY_CHECKOUT_ENV = SEPAY_SECRET_ENV || SEPAY_CHECKOUT_ENV_SETTING || 'production';
const SEPAY_CHECKOUT_CONFIGURED = Boolean(
    SEPAY_MERCHANT_ID &&
    SEPAY_MERCHANT_SECRET &&
    SEPAY_PG_IPN_SECRET &&
    ['sandbox', 'production'].includes(SEPAY_CHECKOUT_ENV)
);
const SEPAY_CHECKOUT_SIGNATURE_FIELDS = [
    'merchant',
    'env',
    'operation',
    'payment_method',
    'order_amount',
    'currency',
    'order_invoice_number',
    'order_description',
    'customer_id',
    'agreement_id',
    'agreement_name',
    'agreement_type',
    'agreement_payment_frequency',
    'agreement_amount_per_payment',
    'success_url',
    'error_url',
    'cancel_url',
    'order_id'
];
const SEPAY_ORDER_CODE_PATTERN = /^(?:NAP[A-F0-9]{16}|SEP\d+T\d{13}|SEP\d+TI\d{12})$/;
const SEPAY_PAYMENT_CODE_PATTERN = /^PAY[A-F0-9]{17}$/;
const SEPAY_BANK_WEBHOOK_CONFIGURED = Boolean(
    SEPAY_WEBHOOK_SECRET &&
    /^[A-Z0-9]{2,20}$/i.test(SEPAY_BANK_CODE || '') &&
    /^\d{6,20}$/.test(SEPAY_BANK_ACCOUNT || '') &&
    SEPAY_ACCOUNT_HOLDER
);
const SEPAY_CONFIGURED = SEPAY_CHECKOUT_CONFIGURED;

if (!SEPAY_WEBHOOK_SECRET) {
    console.warn('SePay webhook disabled until SEPAY_WEBHOOK_SECRET is configured.');
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 8: GIST STORAGE (Keys / Feedbacks)
   ═══════════════════════════════════════════════════════════════════════════ */

const GITHUB_TOKEN = (process.env.GITHUB_TOKEN || '').trim();
const GIST_ID = (process.env.GIST_ID || '').trim();
const GIST_FILENAME = 'database.json';
const USE_GIST = !!(GITHUB_TOKEN && GIST_ID);

const LOCAL_DB_FILE = path.join(__dirname, 'database.json');
const LOCAL_BACKUP_DIR = path.join(__dirname, 'backups');

console.log(USE_GIST ? `☁️  Storage: GitHub Gist (${GIST_ID})` : `⚠️  Storage: FILE LOCAL`);

try {
    if (!fs.existsSync(LOCAL_BACKUP_DIR)) fs.mkdirSync(LOCAL_BACKUP_DIR, { recursive: true });
} catch (err) {
    console.error('❌ Không tạo được thư mục backup:', err.message);
}

const EMPTY_DB = () => ({ keys: [], confirmedKeys: [], feedbackKeys: [], feedbacks: [] });

let gistLock = Promise.resolve();
function withGistLock(fn) {
    const next = gistLock.then(fn, fn);
    gistLock = next.catch(() => {});
    return next;
}

function gistRequest(method, body) {
    return new Promise((resolve, reject) => {
        const options = {
            hostname: 'api.github.com',
            path: `/gists/${GIST_ID}`,
            method,
            headers: {
                'Authorization': `token ${GITHUB_TOKEN}`,
                'User-Agent': 'TyonOptimizer',
                'Accept': 'application/vnd.github+json',
                'Content-Type': 'application/json'
            }
        };
        const req = https.request(options, (res) => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                if (res.statusCode >= 200 && res.statusCode < 300) {
                    try { resolve(JSON.parse(data)); } catch { resolve(data); }
                } else {
                    reject(new Error(`Gist API ${res.statusCode}: ${data.substring(0, 200)}`));
                }
            });
        });
        req.on('error', reject);
        req.setTimeout(15000, () => req.destroy(new Error('Gist request timeout')));
        if (body) req.write(JSON.stringify(body));
        req.end();
    });
}

function fetchRaw(url) {
    return new Promise((resolve, reject) => {
        https.get(url, { headers: { 'User-Agent': 'TyonOptimizer' } }, (res) => {
            let data = '';
            res.on('data', c => data += c);
            res.on('end', () => resolve(data));
        }).on('error', reject);
    });
}

async function loadFromGist() {
    if (!USE_GIST) return null;
    try {
        const gist = await gistRequest('GET');
        const file = gist.files && gist.files[GIST_FILENAME];
        if (!file) return EMPTY_DB();
        let content;
        if (file.truncated && file.raw_url) content = await fetchRaw(file.raw_url);
        else content = file.content;
        const parsed = JSON.parse(content || '{}');
        const result = EMPTY_DB();
        for (const k of ['keys', 'confirmedKeys', 'feedbackKeys', 'feedbacks']) {
            if (Array.isArray(parsed[k])) result[k] = parsed[k];
        }
        return result;
    } catch (err) {
        console.error('❌ Lỗi load Gist:', err.message);
        return null;
    }
}

function buildGistData(db) {
    return {
        keys: db.keys || [],
        confirmedKeys: db.confirmedKeys || [],
        feedbackKeys: db.feedbackKeys || [],
        feedbacks: db.feedbacks || [],
    };
}

async function saveToGist(data) {
    if (!USE_GIST) return false;
    try {
        const gistData = buildGistData(data);
        await gistRequest('PATCH', {
            files: { [GIST_FILENAME]: { content: JSON.stringify(gistData, null, 2) } }
        });
        return true;
    } catch (err) {
        console.error('❌ Lỗi save Gist:', err.message);
        return false;
    }
}

function saveLocal(data) {
    try {
        const tmp = LOCAL_DB_FILE + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
        fs.renameSync(tmp, LOCAL_DB_FILE);
        const ts = new Date().toISOString().replace(/[:.]/g, '-');
        fs.copyFileSync(LOCAL_DB_FILE, path.join(LOCAL_BACKUP_DIR, `db-${ts}.json`));
        const backups = fs.readdirSync(LOCAL_BACKUP_DIR)
            .filter(f => f.startsWith('db-')).sort().reverse();
        backups.slice(5).forEach(f => { try { fs.unlinkSync(path.join(LOCAL_BACKUP_DIR, f)); } catch (_) {} });
    } catch (err) {
        console.error('❌ Lỗi save local:', err.message);
    }
}

function loadLocal() {
    try {
        if (!fs.existsSync(LOCAL_DB_FILE)) return null;
        const data = JSON.parse(fs.readFileSync(LOCAL_DB_FILE, 'utf8'));
        const result = EMPTY_DB();
        for (const k of ['keys', 'confirmedKeys', 'feedbackKeys', 'feedbacks']) {
            if (Array.isArray(data[k])) result[k] = data[k];
        }
        return result;
    } catch { return null; }
}

async function readStorage() {
    if (USE_GIST) {
        const data = await loadFromGist();
        if (data) return data;
        return loadLocal() || EMPTY_DB();
    }
    return loadLocal() || EMPTY_DB();
}

async function writeStorage(data, { strictGist = false } = {}) {
    if (USE_GIST) {
        return withGistLock(async () => {
            const ok = await saveToGist(data);
            if (!ok && strictGist) throw new Error('Không thể ghi lên Gist');
            saveLocal(data);
            return ok;
        });
    }
    saveLocal(data);
    return true;
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 9: IN-MEMORY STORES
   ═══════════════════════════════════════════════════════════════════════════ */

const telegramOtpStore = new Map();
const registerOtpStore = new Map();
const passwordResetTokens = new Map();

setInterval(() => {
    const now = Date.now();
    for (const [k, v] of telegramOtpStore.entries()) {
        if (now > v.expiresAt) telegramOtpStore.delete(k);
    }
    for (const [k, v] of registerOtpStore.entries()) {
        if (now > v.expiresAt) registerOtpStore.delete(k);
    }
    for (const [k, v] of passwordResetTokens.entries()) {
        if (now > v.expiresAt) passwordResetTokens.delete(k);
    }
}, 5 * 60 * 1000).unref();

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 10: UTILITY FUNCTIONS
   ═══════════════════════════════════════════════════════════════════════════ */

function generateOtp() {
    return crypto.randomInt(100000, 1000000).toString();
}

function isValidEmail(email) {
    return typeof email === 'string' && /^\S+@\S+\.\S+$/.test(email);
}

function isValidUsername(username) {
    return typeof username === 'string' && username.length >= 4 && /^[a-zA-Z0-9_]+$/.test(username);
}

function escapeHtml(s) {
    if (s == null) return '';
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

function hashPasswordResetToken(token) {
    return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

function escapeHtmlTg(s) {
    return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function stripHtml(html) {
    return String(html || '')
        .replace(/<style[\s\S]*?<\/style>/gi, '')
        .replace(/<script[\s\S]*?<\/script>/gi, '')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function safeParseJSON(value, fallback = []) {
    if (Array.isArray(value)) return value;
    if (typeof value === 'string') {
        try { return JSON.parse(value) || fallback; } catch { return fallback; }
    }
    return fallback;
}

function hashShopGoogleValue(value) {
    return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function hashRegistrationIp(ipAddress) {
    const ip = String(ipAddress || '').trim().toLowerCase();
    if (!ip) throw new Error('Không xác định được IP đăng ký.');
    return crypto.createHmac('sha256', JWT_SECRET).update(ip, 'utf8').digest('hex');
}

function timingSafeHashEquals(left, right) {
    if (typeof left !== 'string' || typeof right !== 'string' ||
        !/^[a-f0-9]{64}$/.test(left) || !/^[a-f0-9]{64}$/.test(right)) {
        return false;
    }
    return crypto.timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}

function calculateTier(totalDeposit) {
    if (totalDeposit >= 10000000) return 'Diamond';
    if (totalDeposit >= 2000000) return 'Gold';
    if (totalDeposit >= 500000) return 'Silver';
    return 'Member';
}

function getTierLevel(tierName) {
    return TIER_CONFIG[tierName]?.tierLevel || 1;
}

function calcRemainingTime(createdAt, status) {
    if (status !== 'pending') return null;
    const diffMs = (new Date(createdAt).getTime() + KEY_EXPIRE_MS) - Date.now();
    if (diffMs <= 0) return { hours: 0, minutes: 0, totalHours: 0, isExpired: true };
    return {
        hours: Math.floor(diffMs / 3600000),
        minutes: Math.floor((diffMs % 3600000) / 60000),
        totalHours: diffMs / 3600000,
        isExpired: false
    };
}

function generateOrderCode() {
    const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    return `VC-${generateSecureRandomToken(8, alphabet)}-${generateSecureRandomToken(6, alphabet)}`;
}

function safeCompareToken(input, expected) {
    if (!input || !expected) return false;
    try {
        const a = Buffer.from(input);
        const b = Buffer.from(expected);
        if (a.length !== b.length) return false;
        return crypto.timingSafeEqual(a, b);
    } catch { return false; }
}

function verifyAdmin(username, password) {
    if (username !== ADMIN_USERNAME) return false;
    try {
        const a = Buffer.from(password || '');
        const b = Buffer.from(ADMIN_PASSWORD || '');
        if (a.length !== b.length) return false;
        return crypto.timingSafeEqual(a, b);
    } catch { return false; }
}

function verifyPin(pin) {
    if (!pin || !ADMIN_PIN || pin.length !== ADMIN_PIN.length) return false;
    try {
        const a = Buffer.from(pin);
        const b = Buffer.from(ADMIN_PIN);
        return crypto.timingSafeEqual(a, b);
    } catch { return false; }
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 11: TELEGRAM API
   ═══════════════════════════════════════════════════════════════════════════ */

async function telegramApiCall(method, payload) {
    if (!TELEGRAM_ENABLED) throw new Error('Telegram chưa cấu hình');
    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/${method}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!data.ok) throw new Error(`Telegram API ${method}: ${data.description || 'unknown'}`);
    return data.result;
}

async function registerTelegramWebhook(baseUrl) {
    if (!TELEGRAM_ENABLED) return;
    try {
        await telegramApiCall('setWebhook', {
            url: `${baseUrl}/api/telegram/webhook`,
            secret_token: TELEGRAM_WEBHOOK_SECRET,
            allowed_updates: ['message', 'callback_query'],
            drop_pending_updates: false
        });
        console.log(`✅ Đã đăng ký Telegram Webhook`);
    } catch (err) {
        console.error('❌ Lỗi đăng ký Telegram Webhook:', err.message);
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 12: DB HELPERS
   ═══════════════════════════════════════════════════════════════════════════ */

async function getUserByUsername(username) {
    if (!username) return null;
    const { rows } = await pool.query(
        'SELECT * FROM users WHERE LOWER(username) = LOWER($1)',
        [username.trim()]
    );
    return rows[0] || null;
}

async function getOrdersFromSupabase() {
    try {
        const { rows } = await pool.query('SELECT * FROM orders ORDER BY created_at DESC');
        return rows.map(o => ({
            orderCode: o.order_code, key: o.key, plan: o.plan, planName: o.plan_name,
            customerName: o.customer_name, amount: Number(o.amount), status: o.status,
            createdAt: o.created_at, paidAt: o.paid_at, paidAmount: Number(o.paid_amount || 0),
            transactionId: o.transaction_id, sepayTransactionId: o.sepay_transaction_id,
            confirmedBy: o.confirmed_by, note: o.note || '',
            customerUsername: o.customer_username,
            customerPhone: o.customer_phone,
            remoteTool: o.remote_tool,
            remoteId: o.remote_id,
            remotePass: o.remote_pass
        }));
    } catch (err) {
        console.error('❌ Lỗi đọc orders:', err.message);
        return [];
    }
}

async function upsertOrderToSupabase(order) {
    try {
        await pool.query(`
            INSERT INTO orders (order_code, key, plan, plan_name, customer_name, amount,
                                status, created_at, paid_at, paid_amount, transaction_id,
                                sepay_transaction_id, confirmed_by, note,
                                customer_username, customer_phone, remote_tool, remote_id, remote_pass)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
            ON CONFLICT (order_code) DO UPDATE SET
                status = EXCLUDED.status,
                paid_at = EXCLUDED.paid_at,
                paid_amount = EXCLUDED.paid_amount,
                transaction_id = EXCLUDED.transaction_id,
                sepay_transaction_id = EXCLUDED.sepay_transaction_id,
                confirmed_by = EXCLUDED.confirmed_by,
                note = EXCLUDED.note,
                customer_username = EXCLUDED.customer_username,
                customer_phone = EXCLUDED.customer_phone,
                remote_tool = EXCLUDED.remote_tool,
                remote_id = EXCLUDED.remote_id,
                remote_pass = EXCLUDED.remote_pass;
        `, [
            order.orderCode, order.key, order.plan, order.planName || null,
            order.customerName || null, order.amount, order.status || 'pending',
            order.createdAt || new Date().toISOString(), order.paidAt || null,
            order.paidAmount || 0, order.transactionId || null,
            order.sepayTransactionId || null, order.confirmedBy || null, order.note || '',
            order.customerUsername || null, order.customerPhone || null,
            order.remoteTool || null, order.remoteId || null, order.remotePass || null
        ]);
        return true;
    } catch (err) {
        console.error('❌ Lỗi upsert order:', err.message);
        return false;
    }
}

async function checkAndSendTierUpgrade(username, oldDepositHistory) {
    try {
        const dbUser = await getUserByUsername(username);
        if (!dbUser) return;
        const newDeposits = safeParseJSON(dbUser.deposit_history);
        const newTotalDeposit = newDeposits.reduce((sum, item) => {
            if (item.method === 'refund_rejected_order' || item.method === 'admin_refund') return sum;
            return sum + (Number(item.amount) || 0);
        }, 0);
        const oldDeposits = oldDepositHistory || [];
        const oldTotalDeposit = oldDeposits.reduce((sum, item) => {
            if (item.method === 'refund_rejected_order' || item.method === 'admin_refund') return sum;
            return sum + (Number(item.amount) || 0);
        }, 0);

        const oldTier = calculateTier(oldTotalDeposit);
        const newTier = calculateTier(newTotalDeposit);
        if (getTierLevel(newTier) <= getTierLevel(oldTier)) {
            console.log(`ℹ️ [Tier] ${username}: ${oldTier} → ${newTier} (skip)`);
            return;
        }

        console.log(`🎉 [Tier] ${username} THĂNG HẠNG: ${oldTier} → ${newTier}`);
        const tier = TIER_CONFIG[newTier];
        if (!tier) return;
        const title = `Chúc mừng! Bạn đã lên hạng ${tier.displayName}`;
        const message = `Tổng nạp của bạn đạt ${newTotalDeposit.toLocaleString('vi-VN')}đ. Hạng thành viên mới: ${tier.displayName}.`;
        await createUserNotification({
            username: dbUser.username,
            title,
            contentHtml: `<p>${escapeHtml(message)}</p>`,
            contentText: message,
            type: 'account',
            targetUrl: '/user/profile.html'
        });
    } catch (err) {
        console.error('❌ checkAndSendTierUpgrade error:', err.message);
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 13: INIT & MIGRATE DB
   ═══════════════════════════════════════════════════════════════════════════ */

async function initDB() {
    if (!pool) return;
    try {
        const { rows } = await pool.query('SELECT COUNT(*) FROM users');
        console.log(`✅ Đã kết nối Supabase. Tổng số Users: ${rows[0].count}`);
    } catch (err) {
        console.error('❌ Lỗi kết nối Supabase:', err.message);
        if (['SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'CERT_HAS_EXPIRED'].includes(err.code)) {
            console.error('TLS của PostgreSQL vẫn được xác minh. Tải CA certificate trong Supabase > Database > SSL Configuration và cấu hình biến DATABASE_SSL_CA trên Render.');
        }
        throw err;
    }
}

async function initSePayPaymentIndexes() {
    if (!pool) return;
    try {
        await pool.query(
            `ALTER TABLE public.payment_events
             ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
        );
        await pool.query(
            `CREATE UNIQUE INDEX IF NOT EXISTS payment_events_gateway_transaction_uidx
             ON public.payment_events (gateway, provider_transaction_id)`
        );
        await pool.query(
            `CREATE INDEX IF NOT EXISTS payment_events_created_at_idx
             ON public.payment_events (created_at)`
        );
        await pool.query(
            `CREATE UNIQUE INDEX IF NOT EXISTS payment_intents_gateway_order_code_uidx
             ON public.payment_intents (gateway, order_code)`
        );
        await pool.query(
            `ALTER TABLE public.payment_intents
             ADD COLUMN IF NOT EXISTS reconciliation_checked_at TIMESTAMPTZ`
        );
        await pool.query(
            `ALTER TABLE public.payment_intents
             ADD COLUMN IF NOT EXISTS payment_code TEXT`
        );
        await pool.query(
            `CREATE UNIQUE INDEX IF NOT EXISTS payment_intents_gateway_payment_code_uidx
             ON public.payment_intents (gateway, payment_code)
             WHERE payment_code IS NOT NULL`
        );
        await pool.query(
            `CREATE INDEX IF NOT EXISTS payment_intents_sepay_reconciliation_idx
             ON public.payment_intents (reconciliation_checked_at, created_at, id)
             WHERE gateway = 'sepay' AND status = 'pending'`
        );
        console.log('✅ SePay idempotency indexes are ready.');
    } catch (error) {
        console.error('❌ Không thể khởi tạo index chống cộng trùng SePay:', error.message);
        throw error;
    }
}

function normalizeAdminIp(value) {
    const candidate = String(value || '').trim().toLowerCase();
    if (net.isIP(candidate) === 0) return null;
    const mappedIpv4 = candidate.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
    return mappedIpv4 && net.isIP(mappedIpv4[1]) === 4 ? mappedIpv4[1] : candidate;
}

function parseIpCidrs(value, settingName) {
    return String(value || '').split(',').map(entry => entry.trim()).filter(Boolean).map(entry => {
        const parts = entry.split('/');
        const address = normalizeAdminIp(parts[0]);
        const family = address && net.isIP(address);
        const maxPrefix = family === 4 ? 32 : family === 6 ? 128 : -1;
        const prefix = parts.length === 1 ? maxPrefix : Number(parts[1]);
        if (parts.length > 2 || maxPrefix < 0 || !Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
            throw new Error(`Giá trị ${settingName} không hợp lệ: ${entry}`);
        }
        return { address, prefix, family };
    });
}

function createIpBlockList(cidrs) {
    const blockList = new net.BlockList();
    cidrs.forEach(({ address, prefix, family }) => {
        blockList.addSubnet(address, prefix, family === 4 ? 'ipv4' : 'ipv6');
    });
    return blockList;
}

function ipMatchesBlockList(value, blockList) {
    const address = normalizeAdminIp(value);
    if (!address) return false;
    return blockList.check(address, net.isIP(address) === 4 ? 'ipv4' : 'ipv6');
}

const CLOUDFLARE_IP_CIDRS = parseIpCidrs(process.env.CLOUDFLARE_IP_CIDRS, 'CLOUDFLARE_IP_CIDRS');
const TRUSTED_PROXY_CIDRS = [
    ...parseIpCidrs(process.env.TRUSTED_PROXY_CIDRS, 'TRUSTED_PROXY_CIDRS'),
    ...CLOUDFLARE_IP_CIDRS
];
const trustedProxyIpBlockList = createIpBlockList(TRUSTED_PROXY_CIDRS);
const cloudflareIpBlockList = createIpBlockList(CLOUDFLARE_IP_CIDRS);

function getClientIp(req) {
    const cloudflareClientIp = normalizeAdminIp(req.get('CF-Connecting-IP'));
    const trustedCloudflareHop = ipMatchesBlockList(req.socket.remoteAddress, cloudflareIpBlockList) ||
        (Array.isArray(req.ips) && req.ips.some(address => ipMatchesBlockList(address, cloudflareIpBlockList)));
    if (cloudflareClientIp && trustedCloudflareHop) return cloudflareClientIp;
    return normalizeAdminIp(req.ip);
}

async function refreshAdminIpBlockSet() {
    const { rows } = await pool.query(
        'SELECT ip_address FROM public.admin_ip_blocks WHERE active = TRUE'
    );
    activeAdminIpBlocks.clear();
    rows.forEach(row => {
        const address = normalizeAdminIp(row.ip_address);
        if (address) activeAdminIpBlocks.add(address);
    });
}

async function recordAdminActivity(db, adminUsername, ipAddress, action, entityType, entityId, details) {
    await db.query(
        `INSERT INTO public.admin_activity_logs
            (admin_username, ip_address, action, entity_type, entity_id, details)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
        [
            adminUsername,
            normalizeAdminIp(ipAddress),
            action,
            entityType,
            entityId == null ? null : String(entityId),
            JSON.stringify(details || {})
        ]
    );
}

async function recordAdminActivityAfterChange(adminUsername, ipAddress, action, entityType, entityId, details) {
    try {
        await recordAdminActivity(pool, adminUsername, ipAddress, action, entityType, entityId, details);
        return null;
    } catch (error) {
        console.error(`Không thể ghi nhật ký admin (${action}):`, error.message);
        return 'Thao tác đã thực hiện nhưng không thể ghi nhật ký kiểm toán.';
    }
}

async function initAdminDashboardTables() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.admin_order_archives (
                order_code VARCHAR(100) PRIMARY KEY,
                archived_by VARCHAR(100) NOT NULL,
                archived_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reason TEXT NOT NULL DEFAULT ''
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.admin_order_telegram_status (
                order_code VARCHAR(100) PRIMARY KEY,
                status VARCHAR(16) NOT NULL CHECK (status IN ('sending', 'sent', 'failed')),
                attempted_by VARCHAR(100) NOT NULL,
                attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                telegram_message_id BIGINT,
                sent_at TIMESTAMPTZ,
                last_error VARCHAR(500),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.admin_activity_logs (
                id BIGSERIAL PRIMARY KEY,
                admin_username VARCHAR(100) NOT NULL,
                ip_address VARCHAR(64),
                action VARCHAR(80) NOT NULL,
                entity_type VARCHAR(80) NOT NULL,
                entity_id VARCHAR(160),
                details JSONB NOT NULL DEFAULT '{}'::jsonb,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS admin_activity_logs_created_idx
            ON public.admin_activity_logs (created_at DESC, id DESC)
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.admin_ip_blocks (
                ip_address VARCHAR(64) PRIMARY KEY,
                reason TEXT NOT NULL DEFAULT '',
                blocked_by VARCHAR(100) NOT NULL,
                blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                active BOOLEAN NOT NULL DEFAULT TRUE
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.admin_sessions (
                jti VARCHAR(64) PRIMARY KEY,
                admin_username VARCHAR(255) NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL,
                revoked_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS admin_sessions_expiry_idx
            ON public.admin_sessions (expires_at)
        `);
        await refreshAdminIpBlockSet();
    } catch (error) {
        console.error('Không thể khởi tạo các bảng admin dashboard:', error.message);
        throw error;
    }
}

async function initEmployeeTelegramTables() {
    if (!pool) return;
    try {
        await pool.query(`
            ALTER TABLE public.orders
                ADD COLUMN IF NOT EXISTS assigned_employee VARCHAR(100),
                ADD COLUMN IF NOT EXISTS assigned_employee_telegram_id BIGINT,
                ADD COLUMN IF NOT EXISTS employee_claimed_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS employee_completed_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS employee_commission_rate_bps INTEGER,
            ADD COLUMN IF NOT EXISTS employee_commission_amount BIGINT,
            ADD COLUMN IF NOT EXISTS system_note TEXT NOT NULL DEFAULT ''
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.telegram_employees (
                telegram_id BIGINT PRIMARY KEY CHECK (telegram_id > 0),
                username VARCHAR(100) NOT NULL,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                approved_by VARCHAR(100) NOT NULL,
                private_chat_id BIGINT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`ALTER TABLE public.telegram_employees ADD COLUMN IF NOT EXISTS private_chat_id BIGINT`);
        await pool.query(`
            UPDATE public.orders order_row
            SET assigned_employee_telegram_id = employee.telegram_id
            FROM public.telegram_employees employee
            WHERE order_row.assigned_employee_telegram_id IS NULL
              AND order_row.assigned_employee IS NOT NULL
              AND LOWER(order_row.assigned_employee) = LOWER(employee.username)
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.telegram_admin_chats (
                telegram_id BIGINT PRIMARY KEY CHECK (telegram_id > 0),
                chat_id BIGINT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.telegram_order_messages (
                start_key VARCHAR(16) PRIMARY KEY,
                order_type VARCHAR(16) NOT NULL CHECK (order_type IN ('order', 'automxh', 'tiktok', 'press')),
                order_id VARCHAR(100) NOT NULL,
                chat_id BIGINT NOT NULL,
                message_id BIGINT,
                message_text_encrypted TEXT NOT NULL,
                message_text_iv VARCHAR(24) NOT NULL,
                message_text_tag VARCHAR(24) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS telegram_order_messages_lookup_idx
            ON public.telegram_order_messages (order_type, order_id, created_at DESC)
        `);
        await pool.query(`
            CREATE UNIQUE INDEX IF NOT EXISTS telegram_employees_active_username_uidx
            ON public.telegram_employees (LOWER(username)) WHERE active = TRUE
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.employee_system_settings (
                setting_key VARCHAR(80) PRIMARY KEY,
                setting_value JSONB NOT NULL,
                updated_by VARCHAR(100) NOT NULL DEFAULT 'system',
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            INSERT INTO public.employee_system_settings (setting_key, setting_value)
            VALUES
                ('commission_rate_bps', '2000'::jsonb),
                ('withdrawal_minimum', '100000'::jsonb),
                ('withdrawal_maximum', '0'::jsonb),
                ('withdrawals_enabled', 'true'::jsonb),
                ('withdrawal_proof_required', 'true'::jsonb)
            ON CONFLICT (setting_key) DO NOTHING
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.employee_commissions (
                id BIGSERIAL PRIMARY KEY,
                order_code VARCHAR(100) NOT NULL UNIQUE,
                employee_username VARCHAR(100) NOT NULL,
                employee_telegram_id BIGINT,
                gross_amount BIGINT NOT NULL CHECK (gross_amount > 0),
                rate_bps INTEGER NOT NULL CHECK (rate_bps BETWEEN 0 AND 10000),
                amount BIGINT NOT NULL CHECK (amount > 0),
                status VARCHAR(16) NOT NULL DEFAULT 'available'
                    CHECK (status IN ('available', 'reversed')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reversed_at TIMESTAMPTZ
            )
        `);
        await pool.query(`ALTER TABLE public.employee_commissions ADD COLUMN IF NOT EXISTS employee_telegram_id BIGINT`);
        await pool.query(`CREATE INDEX IF NOT EXISTS employee_commissions_telegram_created_idx ON public.employee_commissions (employee_telegram_id, created_at DESC)`);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS employee_commissions_employee_created_idx
            ON public.employee_commissions (LOWER(employee_username), created_at DESC)
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.employee_wallet_transactions (
                id BIGSERIAL PRIMARY KEY,
                username VARCHAR(100) NOT NULL,
                transaction_type VARCHAR(32) NOT NULL,
                available_delta BIGINT NOT NULL DEFAULT 0,
                reserved_delta BIGINT NOT NULL DEFAULT 0,
                paid_delta BIGINT NOT NULL DEFAULT 0,
                reference_key VARCHAR(180) NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                created_by VARCHAR(100) NOT NULL DEFAULT 'system',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT employee_wallet_transactions_nonzero
                    CHECK (available_delta <> 0 OR reserved_delta <> 0 OR paid_delta <> 0)
            )
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS employee_wallet_transactions_user_date_idx
            ON public.employee_wallet_transactions (LOWER(username), created_at DESC, id DESC)
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.employee_withdrawals (
                id BIGSERIAL PRIMARY KEY,
                withdrawal_code VARCHAR(24) UNIQUE,
                username VARCHAR(100) NOT NULL,
                amount BIGINT NOT NULL CHECK (amount > 0),
                bank_details_encrypted TEXT NOT NULL,
                bank_details_iv VARCHAR(24) NOT NULL,
                bank_details_tag VARCHAR(24) NOT NULL,
                qr_url TEXT,
                status VARCHAR(16) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'processing', 'completed', 'rejected')),
                claimed_by_telegram_id BIGINT,
                claimed_at TIMESTAMPTZ,
                proof_file_id TEXT,
                proof_uploaded_at TIMESTAMPTZ,
                completed_at TIMESTAMPTZ,
                rejected_at TIMESTAMPTZ,
                rejection_reason VARCHAR(1000),
                telegram_chat_id BIGINT,
                telegram_message_id BIGINT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            ALTER TABLE public.employee_withdrawals
                ADD COLUMN IF NOT EXISTS withdrawal_code VARCHAR(24),
                ADD COLUMN IF NOT EXISTS bank_details_encrypted TEXT,
                ADD COLUMN IF NOT EXISTS bank_details_iv VARCHAR(24),
                ADD COLUMN IF NOT EXISTS bank_details_tag VARCHAR(24),
                ADD COLUMN IF NOT EXISTS qr_url TEXT,
                ADD COLUMN IF NOT EXISTS claimed_by_telegram_id BIGINT,
                ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS proof_file_id TEXT,
                ADD COLUMN IF NOT EXISTS proof_uploaded_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS rejected_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS rejection_reason VARCHAR(1000),
                ADD COLUMN IF NOT EXISTS telegram_chat_id BIGINT,
                ADD COLUMN IF NOT EXISTS telegram_message_id BIGINT,
                ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        `);
        await pool.query(`ALTER TABLE public.employee_withdrawals ALTER COLUMN qr_url DROP NOT NULL`);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS employee_withdrawals_status_created_idx
            ON public.employee_withdrawals (status, created_at DESC)
        `);
    } catch (error) {
        console.error('Không thể khởi tạo hệ thống nhân viên Telegram/hoa hồng:', error.message);
        throw error;
    }
}

const TELEGRAM_EMPLOYEE_BANKS = Object.freeze([
    { bin: '970422', name: 'MB Bank', shortName: 'MB' },
    { bin: '970436', name: 'Vietcombank', shortName: 'VCB' },
    { bin: '970415', name: 'VietinBank', shortName: 'ICB' },
    { bin: '970418', name: 'BIDV', shortName: 'BIDV' },
    { bin: '970407', name: 'Techcombank', shortName: 'TCB' },
    { bin: '970432', name: 'VPBank', shortName: 'VPB' },
    { bin: '970423', name: 'TPBank', shortName: 'TPB' },
    { bin: '970416', name: 'ACB', shortName: 'ACB' },
    { bin: '970403', name: 'Sacombank', shortName: 'STB' },
    { bin: '970429', name: 'SCB', shortName: 'SCB' },
    { bin: '970441', name: 'VIB', shortName: 'VIB' },
    { bin: '970437', name: 'HDBank', shortName: 'HDB' },
    { bin: '970426', name: 'MSB', shortName: 'MSB' },
    { bin: '970405', name: 'Agribank', shortName: 'VBA' },
    { bin: '970448', name: 'OCB', shortName: 'OCB' },
    { bin: '970400', name: 'SaigonBank', shortName: 'SGB' },
    { bin: '970427', name: 'VietABank', shortName: 'VAB' },
    { bin: '970428', name: 'NamABank', shortName: 'NAB' },
    { bin: '970425', name: 'ABBank', shortName: 'ABB' },
    { bin: '970412', name: 'PVcomBank', shortName: 'PVCB' },
    { bin: '970409', name: 'BacABank', shortName: 'BAB' },
    { bin: '970419', name: 'NCB', shortName: 'NCB' },
    { bin: '970431', name: 'Eximbank', shortName: 'EIB' },
    { bin: '970433', name: 'VietBank', shortName: 'VBB' },
    { bin: '970438', name: 'BaoVietBank', shortName: 'BVB' },
    { bin: '970440', name: 'SeABank', shortName: 'SEAB' },
    { bin: '970443', name: 'SHB', shortName: 'SHB' },
    { bin: '970449', name: 'LPBank', shortName: 'LPB' },
    { bin: '970452', name: 'KienlongBank', shortName: 'KLB' },
    { bin: '970430', name: 'PGBank', shortName: 'PGB' },
    { bin: '970446', name: 'CoopBank', shortName: 'COOPBANK' },
    { bin: '970454', name: 'VietCapitalBank', shortName: 'VCCB' }
]);

function getTelegramEmployeeBank(bankBin) {
    return TELEGRAM_EMPLOYEE_BANKS.find(bank => bank.bin === String(bankBin || '').trim()) || null;
}

function normalizeBankAccountHolder(value) {
    return String(value || '').trim().normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/[đĐ]/g, 'D')
        .toUpperCase()
        .replace(/[^A-Z0-9 ]/g, ' ')
        .replace(/\s+/g, ' ');
}

function buildEmployeeWithdrawalQrUrl(bank, accountNumber, accountHolder, withdrawalCode, amount) {
    const base = `https://img.vietqr.io/image/${encodeURIComponent(bank.bin)}-${encodeURIComponent(accountNumber)}-compact2.png`;
    const query = new URLSearchParams({
        amount: String(amount),
        addInfo: `TYON ${withdrawalCode}`,
        accountName: accountHolder
    });
    return `${base}?${query.toString()}`;
}

async function getTelegramEmployee(client, telegramId) {
    const normalizedId = String(telegramId == null ? '' : telegramId).trim();
    if (!/^\d{1,20}$/.test(normalizedId)) return null;
    // Membership is the access-control source of truth; stale DB records do not grant access.
    if (!await isTelegramGroupMember(normalizedId)) return null;

    const { rows } = await client.query(
        `SELECT employee.telegram_id, employee.username, employee.active, employee.private_chat_id
         FROM public.telegram_employees employee
         WHERE employee.telegram_id = $1 AND employee.active = TRUE`,
        [normalizedId]
    );
    if (rows[0]) return rows[0];

    // Tạo bản ghi lần đầu theo Telegram ID để ví/hoa hồng/rút tiền có khóa ổn định.
    // Admin không cần gán tài khoản nhân viên thủ công.
    try {
        const { rows: createdRows } = await client.query(
            `INSERT INTO public.telegram_employees
                 (telegram_id, username, active, approved_by, updated_at)
             VALUES ($1, $2, TRUE, 'group-auto', NOW())
             ON CONFLICT (telegram_id) DO UPDATE SET active = TRUE, updated_at = NOW()
             RETURNING telegram_id, username, active, private_chat_id`,
            [normalizedId, `tg_${normalizedId}`]
        );
        if (createdRows[0]) return createdRows[0];
    } catch (error) {
        console.warn('[TG] Không thể đồng bộ nhân viên theo group:', error.message);
    }
    return {
            telegram_id: normalizedId,
            username: `tg_${normalizedId}`,
            active: true,
            private_chat_id: null,
            virtual: true
    };
}

async function getEmployeeWalletSummary(client, username) {
    const [{ rows }, { rows: commissions }] = await Promise.all([
        client.query(
        `SELECT COALESCE(SUM(available_delta), 0)::BIGINT AS available,
                COALESCE(SUM(reserved_delta), 0)::BIGINT AS reserved,
                COALESCE(SUM(paid_delta), 0)::BIGINT AS paid
         FROM public.employee_wallet_transactions
         WHERE LOWER(username) = LOWER($1)`,
        [username]
        ),
        client.query(
            `SELECT COALESCE(SUM(amount), 0)::BIGINT AS earned,
                    COALESCE(SUM(amount) FILTER (WHERE status = 'reversed'), 0)::BIGINT AS reversed
             FROM public.employee_commissions WHERE LOWER(employee_username) = LOWER($1)`,
            [username]
        )
    ]);
    return {
        available: Number(rows[0].available) || 0,
        reserved: Number(rows[0].reserved) || 0,
        paid: Number(rows[0].paid) || 0,
        commissionEarned: Number(commissions[0].earned) || 0,
        commissionReversed: Number(commissions[0].reversed) || 0
    };
}

async function lockEmployeeAccount(client, username) {
    const { rows } = await client.query(
        `SELECT telegram_id, username, active
         FROM public.telegram_employees
         WHERE LOWER(username) = LOWER($1) AND active = TRUE
         FOR UPDATE`,
        [username]
    );
    return rows[0] || null;
}

async function getEmployeeSetting(client, key, fallback) {
    const { rows } = await client.query(
        `SELECT setting_value FROM public.employee_system_settings WHERE setting_key = $1`,
        [key]
    );
    if (!rows.length) return fallback;
    const value = rows[0].setting_value;
    return value == null ? fallback : value;
}

async function writeEmployeeWalletTransaction(client, {
    username,
    type,
    availableDelta = 0,
    reservedDelta = 0,
    paidDelta = 0,
    referenceKey,
    description = '',
    createdBy = 'system'
}) {
    const { rows } = await client.query(
        `INSERT INTO public.employee_wallet_transactions
             (username, transaction_type, available_delta, reserved_delta, paid_delta,
              reference_key, description, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (reference_key) DO NOTHING
         RETURNING id`,
        [username, type, availableDelta, reservedDelta, paidDelta, referenceKey, description, createdBy]
    );
    return rows.length > 0;
}

async function reverseEmployeeCommissionForOrder(client, orderCode, actor) {
    const { rows } = await client.query(
        `SELECT id, employee_username, amount, status
         FROM public.employee_commissions WHERE order_code = $1 FOR UPDATE`,
        [orderCode]
    );
    const commission = rows[0];
    if (!commission || commission.status === 'reversed') return null;
    const { rows: employeeRows } = await client.query(
        `SELECT telegram_id FROM public.telegram_employees
         WHERE LOWER(username) = LOWER($1) FOR UPDATE`,
        [commission.employee_username]
    );
    const { rows: pendingWithdrawals } = await client.query(
        `SELECT id, withdrawal_code, amount
         FROM public.employee_withdrawals
         WHERE LOWER(username) = LOWER($1) AND status = 'pending'
         ORDER BY id FOR UPDATE`,
        [commission.employee_username]
    );
    for (const withdrawal of pendingWithdrawals) {
        await client.query(
            `UPDATE public.employee_withdrawals
             SET status = 'rejected', rejected_at = NOW(),
                 rejection_reason = $1, updated_at = NOW()
             WHERE id = $2`,
            [`Tự động hủy vì đơn nguồn ${orderCode} được hoàn tiền.`, withdrawal.id]
        );
        const released = await writeEmployeeWalletTransaction(client, {
            username: commission.employee_username,
            type: 'withdrawal_released',
            availableDelta: Number(withdrawal.amount),
            reservedDelta: -Number(withdrawal.amount),
            referenceKey: `withdrawal:${withdrawal.withdrawal_code}:refund-release:${orderCode}`,
            description: `Giải phóng yêu cầu ${withdrawal.withdrawal_code} do hoàn đơn ${orderCode}`,
            createdBy: actor || 'system'
        });
        if (!released) throw new Error(`Không thể giải phóng yêu cầu rút ${withdrawal.withdrawal_code}.`);
        const withdrawalNotice = `Yêu cầu rút ${withdrawal.withdrawal_code} đã bị hủy tự động do hoàn tiền đơn ${orderCode}; số dư đã được giải phóng.`;
        await insertUserNotification(client, {
            username: commission.employee_username,
            title: 'Yêu cầu rút tiền đã được hủy',
            contentHtml: `<p>${escapeHtml(withdrawalNotice)}</p>`,
            contentText: withdrawalNotice,
            type: 'account',
            targetUrl: '/user/home.html'
        });
    }
    await client.query(
        `UPDATE public.employee_commissions SET status = 'reversed', reversed_at = NOW() WHERE id = $1`,
        [commission.id]
    );
    const reversed = await writeEmployeeWalletTransaction(client, {
        username: commission.employee_username,
        type: 'commission_reversed',
        availableDelta: -Number(commission.amount),
        referenceKey: `commission:${orderCode}:reversal`,
        description: `Thu hồi hoa hồng đơn ${orderCode} do hoàn tiền`,
        createdBy: actor || 'system'
    });
    if (!reversed) throw new Error(`Hoa hồng đơn ${orderCode} đã có giao dịch thu hồi.`);
    const commissionNotice = `Hoa hồng ${Number(commission.amount).toLocaleString('vi-VN')}đ từ đơn ${orderCode} đã được thu hồi do đơn hoàn tiền. Nếu hoa hồng đã rút, khoản đối soát được ghi vào số dư ví.`;
    await insertUserNotification(client, {
        username: commission.employee_username,
        title: 'Điều chỉnh hoa hồng do hoàn tiền',
        contentHtml: `<p>${escapeHtml(commissionNotice)}</p>`,
        contentText: commissionNotice,
        type: 'account',
        targetUrl: '/user/home.html'
    });
    return {
        employeeUsername: commission.employee_username,
        employeeTelegramId: employeeRows[0] ? String(employeeRows[0].telegram_id) : null,
        amount: Number(commission.amount)
    };
}

async function initRegistrationIpLimits() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS registration_ip_limits (
                ip_hash VARCHAR(64) PRIMARY KEY,
                registration_date DATE NOT NULL DEFAULT CURRENT_DATE,
                daily_registrations SMALLINT NOT NULL DEFAULT 0,
                locked_at TIMESTAMPTZ,
                successful_registrations SMALLINT NOT NULL DEFAULT 0,
                registration_window_started_at TIMESTAMPTZ,
                blocked_until TIMESTAMPTZ
            )
        `);
        await pool.query(`
            ALTER TABLE registration_ip_limits
                ADD COLUMN IF NOT EXISTS successful_registrations SMALLINT NOT NULL DEFAULT 0,
                ADD COLUMN IF NOT EXISTS registration_window_started_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS blocked_until TIMESTAMPTZ
        `);
        await pool.query(`
            UPDATE registration_ip_limits
            SET blocked_until = locked_at + INTERVAL '7 days'
            WHERE locked_at IS NOT NULL AND blocked_until IS NULL
        `);
        await pool.query(`
            UPDATE registration_ip_limits
            SET successful_registrations = LEAST(daily_registrations, $1),
                registration_window_started_at = NOW()
            WHERE successful_registrations = 0
              AND registration_window_started_at IS NULL
              AND registration_date = CURRENT_DATE
              AND daily_registrations > 0
        `, [REGISTRATION_ACCOUNT_LIMIT - 1]);
        await pool.query(`
            DELETE FROM registration_ip_limits
            WHERE (blocked_until IS NULL OR blocked_until <= NOW())
              AND COALESCE(registration_window_started_at, registration_date::timestamptz)
                    < NOW() - INTERVAL '7 days'
        `);
        if (TRUSTED_PROXY_CIDRS.length === 0) {
            console.warn('⚠️ Chưa cấu hình TRUSTED_PROXY_CIDRS/CLOUDFLARE_IP_CIDRS — bỏ qua mọi forwarded IP header.');
        }
        if (CLOUDFLARE_IP_CIDRS.length === 0) {
            console.warn('⚠️ Chưa cấu hình CLOUDFLARE_IP_CIDRS — CF-Connecting-IP sẽ không được tin cậy.');
        }
    } catch (error) {
        console.error('❌ Không thể khởi tạo giới hạn đăng ký theo IP:', error.message);
        throw error;
    }
}

async function initTuTienCheckinHistory() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS user_cultivation_checkins (
                username VARCHAR(100) NOT NULL,
                checkin_date DATE NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (username, checkin_date)
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS user_cultivation_daily_missions (
                username VARCHAR(100) NOT NULL,
                mission_date DATE NOT NULL,
                bonus_awarded BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (username, mission_date)
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS user_cultivation_reward_events (
                id BIGSERIAL PRIMARY KEY,
                username VARCHAR(100) NOT NULL,
                event_type VARCHAR(40) NOT NULL,
                event_key VARCHAR(160) NOT NULL,
                points INTEGER NOT NULL CHECK (points > 0),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (event_key)
            )
        `);
    } catch (error) {
        console.error('❌ Không thể khởi tạo lịch sử điểm danh tu vi:', error.message);
        throw error;
    }
}

async function initVideoTasksTable() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.video_tasks (
                id BIGSERIAL PRIMARY KEY,
                username VARCHAR(100) NOT NULL,
                video_url TEXT NOT NULL,
                platform VARCHAR(40) NOT NULL DEFAULT 'Khác',
                note VARCHAR(300) NOT NULL DEFAULT '',
                status VARCHAR(20) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'rejected')),
                amount BIGINT NOT NULL DEFAULT 25000 CHECK (amount > 0),
                reviewed_at TIMESTAMPTZ,
                reviewed_by VARCHAR(100),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            ALTER TABLE public.video_tasks
                ADD COLUMN IF NOT EXISTS platform VARCHAR(40) NOT NULL DEFAULT 'Khác',
                ADD COLUMN IF NOT EXISTS note VARCHAR(300) NOT NULL DEFAULT '',
                ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'pending',
                ADD COLUMN IF NOT EXISTS amount BIGINT NOT NULL DEFAULT 25000,
                ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS reviewed_by VARCHAR(100),
                ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS video_tasks_user_created_idx
            ON public.video_tasks (LOWER(username), created_at DESC)
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS video_tasks_status_created_idx
            ON public.video_tasks (status, created_at DESC)
        `);
    } catch (error) {
        console.error('Không thể khởi tạo bảng duyệt video sự kiện:', error.message);
        throw error;
    }
}

async function initPressTables() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.press_orders (
                id BIGSERIAL PRIMARY KEY,
                order_code VARCHAR(40) NOT NULL UNIQUE,
                customer_username VARCHAR(100) NOT NULL,
                publication_id INTEGER NOT NULL,
                publication_key VARCHAR(100) NOT NULL,
                publication_name VARCHAR(180) NOT NULL,
                publication_url TEXT,
                title VARCHAR(240) NOT NULL,
                contact VARCHAR(180) NOT NULL,
                customer_note TEXT NOT NULL DEFAULT '',
                price_vnd BIGINT NOT NULL CHECK (price_vnd > 0),
                docx_object_key TEXT,
                docx_filename VARCHAR(255),
                status VARCHAR(20) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'processing', 'published', 'rejected')),
                admin_note TEXT NOT NULL DEFAULT '',
                refunded_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT press_orders_docx_pair CHECK (
                    (docx_object_key IS NULL AND docx_filename IS NULL)
                    OR (docx_object_key IS NOT NULL AND docx_filename IS NOT NULL)
                )
            )
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS press_orders_customer_created_idx
            ON public.press_orders (LOWER(customer_username), created_at DESC)
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS press_orders_status_created_idx
            ON public.press_orders (status, created_at DESC)
        `);
    } catch (error) {
        console.error('❌ Không thể khởi tạo đơn dịch vụ lên báo:', error.message);
        throw error;
    }
}

async function initSmmTables() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.smm_service_catalog (
                id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                platform VARCHAR(40) NOT NULL,
                name VARCHAR(160) NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                price_per_1000_vnd BIGINT NOT NULL CHECK (price_per_1000_vnd > 0),
                min_quantity INTEGER NOT NULL CHECK (min_quantity > 0),
                max_quantity INTEGER NOT NULL CHECK (max_quantity >= min_quantity),
                display_order INTEGER NOT NULL DEFAULT 0 CHECK (display_order >= 0),
                status VARCHAR(20) NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'inactive')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.smm_orders (
                id BIGSERIAL PRIMARY KEY,
                order_code VARCHAR(40) NOT NULL UNIQUE,
                customer_username VARCHAR(100) NOT NULL,
                request_key VARCHAR(64),
                request_hash VARCHAR(64),
                service_id INTEGER NOT NULL REFERENCES public.smm_service_catalog(id),
                platform VARCHAR(40) NOT NULL,
                service_name VARCHAR(160) NOT NULL,
                target_url TEXT NOT NULL,
                quantity INTEGER NOT NULL CHECK (quantity > 0),
                price_per_1000_vnd BIGINT NOT NULL CHECK (price_per_1000_vnd > 0),
                charge_vnd BIGINT NOT NULL CHECK (charge_vnd > 0),
                status VARCHAR(20) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'processing', 'completed', 'rejected')),
                admin_note TEXT NOT NULL DEFAULT '',
                refunded_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS smm_orders_customer_created_idx
            ON public.smm_orders (LOWER(customer_username), created_at DESC)
        `);
        await pool.query(`
            ALTER TABLE public.smm_orders
            ADD COLUMN IF NOT EXISTS request_key VARCHAR(64)
        `);
        await pool.query(`
            ALTER TABLE public.smm_orders
            ADD COLUMN IF NOT EXISTS request_hash VARCHAR(64)
        `);
        await pool.query(`
            CREATE UNIQUE INDEX IF NOT EXISTS smm_orders_request_key_idx
            ON public.smm_orders (LOWER(customer_username), request_key)
            WHERE request_key IS NOT NULL
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS smm_orders_status_created_idx
            ON public.smm_orders (status, created_at DESC)
        `);
        await pool.query(`
            ALTER TABLE public.smm_service_catalog ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.smm_orders ENABLE ROW LEVEL SECURITY
        `);
    } catch (error) {
        console.error('Không thể khởi tạo catalog/đơn SMM:', error.message);
        throw error;
    }
}

async function initBlogTables() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.blog_posts (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                slug VARCHAR(180) NOT NULL UNIQUE,
                title VARCHAR(200) NOT NULL,
                excerpt VARCHAR(600) NOT NULL DEFAULT '',
                content_markdown TEXT NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft', 'published', 'archived')),
                published_at TIMESTAMPTZ,
                created_by VARCHAR(100) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS blog_posts_publication_idx
            ON public.blog_posts (published_at DESC)
            WHERE status = 'published'
        `);
        await pool.query('ALTER TABLE public.blog_posts ENABLE ROW LEVEL SECURITY');
    } catch (error) {
        console.error('Không thể khởi tạo CMS Blog:', error.message);
        throw error;
    }
}

async function initTikTokChannelTables() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.tiktok_channel_orders (
                id BIGSERIAL PRIMARY KEY,
                order_code VARCHAR(40) NOT NULL UNIQUE,
                customer_username VARCHAR(100) NOT NULL,
                channel_id INTEGER NOT NULL,
                channel_title VARCHAR(180) NOT NULL,
                channel_username VARCHAR(100) NOT NULL,
                category VARCHAR(60) NOT NULL DEFAULT '',
                market VARCHAR(12) NOT NULL DEFAULT 'VN',
                followers BIGINT NOT NULL DEFAULT 0 CHECK (followers >= 0),
                likes BIGINT NOT NULL DEFAULT 0 CHECK (likes >= 0),
                price_vnd BIGINT NOT NULL CHECK (price_vnd > 0),
                status VARCHAR(20) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'processing', 'completed', 'rejected')),
                admin_note TEXT NOT NULL DEFAULT '',
                refunded_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE UNIQUE INDEX IF NOT EXISTS tiktok_channel_orders_active_channel_idx
            ON public.tiktok_channel_orders (channel_id)
            WHERE status IN ('pending', 'processing', 'completed')
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS tiktok_channel_orders_customer_created_idx
            ON public.tiktok_channel_orders (LOWER(customer_username), created_at DESC)
        `);
        await pool.query(`
            CREATE INDEX IF NOT EXISTS tiktok_channel_orders_status_created_idx
            ON public.tiktok_channel_orders (status, created_at DESC)
        `);
    } catch (error) {
        console.error('❌ Không thể khởi tạo đơn Kênh TikTok:', error.message);
        throw error;
    }
}

async function initAdminResourceTables() {
    if (!pool) return;
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.tiktok_channel_catalog (
                id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                title VARCHAR(180) NOT NULL,
                username VARCHAR(100) NOT NULL,
                tags JSONB NOT NULL DEFAULT '[]'::jsonb,
                market VARCHAR(12) NOT NULL DEFAULT 'VN',
                followers BIGINT NOT NULL DEFAULT 0 CHECK (followers >= 0),
                likes BIGINT NOT NULL DEFAULT 0 CHECK (likes >= 0),
                price_vnd BIGINT NOT NULL DEFAULT 0 CHECK (price_vnd >= 0),
                shop_status VARCHAR(20) NOT NULL DEFAULT 'none',
                live_status VARCHAR(20) NOT NULL DEFAULT 'normal',
                views JSONB NOT NULL DEFAULT '[]'::jsonb,
                videos INTEGER NOT NULL DEFAULT 0 CHECK (videos >= 0),
                preview_key VARCHAR(40) NOT NULL DEFAULT 'content',
                description TEXT NOT NULL DEFAULT '',
                purchasable BOOLEAN NOT NULL DEFAULT FALSE,
                status VARCHAR(20) NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'inactive')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.ai_agent_categories (
                id VARCHAR(64) PRIMARY KEY,
                name VARCHAR(120) NOT NULL,
                icon_image TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                sort_order INTEGER NOT NULL DEFAULT 0,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS public.press_publication_catalog (
                id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                publication_key VARCHAR(100) NOT NULL UNIQUE,
                name VARCHAR(180) NOT NULL,
                url TEXT,
                price_vnd BIGINT NOT NULL DEFAULT 0 CHECK (price_vnd >= 0),
                note TEXT NOT NULL DEFAULT '',
                display_order INTEGER NOT NULL DEFAULT 0 CHECK (display_order >= 0),
                status VARCHAR(20) NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'inactive')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
        await pool.query(`
            ALTER TABLE public.tiktok_channel_catalog ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.ai_agent_categories ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.press_publication_catalog ENABLE ROW LEVEL SECURITY
        `);
    } catch (error) {
        console.error('Không thể khởi tạo kho tài nguyên admin:', error.message);
        throw error;
    }
}

async function initForumTables() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_threads (
            id BIGSERIAL PRIMARY KEY,
            title VARCHAR(160) NOT NULL,
            body_html TEXT NOT NULL,
            category VARCHAR(80) NOT NULL,
            author_username VARCHAR(100) NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'rejected', 'hidden', 'deleted')),
            moderation_note TEXT,
            reviewed_by VARCHAR(100),
            reviewed_at TIMESTAMPTZ,
            is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
            is_locked BOOLEAN NOT NULL DEFAULT FALSE,
            views_count BIGINT NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            deleted_at TIMESTAMPTZ
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_replies (
            id BIGSERIAL PRIMARY KEY,
            thread_id BIGINT NOT NULL REFERENCES public.forum_threads(id) ON DELETE CASCADE,
            body_html TEXT NOT NULL,
            author_username VARCHAR(100) NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'approved'
                CHECK (status IN ('approved', 'hidden', 'deleted')),
            moderation_note TEXT,
            reviewed_by VARCHAR(100),
            reviewed_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            deleted_at TIMESTAMPTZ
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_reactions (
            id BIGSERIAL PRIMARY KEY,
            target_type VARCHAR(10) NOT NULL CHECK (target_type IN ('thread', 'reply')),
            target_id BIGINT NOT NULL,
            username VARCHAR(100) NOT NULL,
            emoji VARCHAR(16) NOT NULL DEFAULT '👍',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`ALTER TABLE public.forum_threads
        ADD COLUMN IF NOT EXISTS moderation_note TEXT,
        ADD COLUMN IF NOT EXISTS reviewed_by VARCHAR(100),
        ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ`);
    await pool.query(`ALTER TABLE public.forum_replies
        ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'approved',
        ADD COLUMN IF NOT EXISTS moderation_note TEXT,
        ADD COLUMN IF NOT EXISTS reviewed_by VARCHAR(100),
        ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ`);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_notifications (
            id BIGSERIAL PRIMARY KEY,
            recipient_username VARCHAR(100) NOT NULL,
            actor_username VARCHAR(100),
            thread_id BIGINT REFERENCES public.forum_threads(id) ON DELETE CASCADE,
            reply_id BIGINT REFERENCES public.forum_replies(id) ON DELETE CASCADE,
            notification_type VARCHAR(24) NOT NULL
                CHECK (notification_type IN ('reply', 'reaction', 'approved', 'rejected', 'hidden')),
            message TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            read_at TIMESTAMPTZ
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_reports (
            id BIGSERIAL PRIMARY KEY,
            target_type VARCHAR(10) NOT NULL CHECK (target_type IN ('thread', 'reply')),
            target_id BIGINT NOT NULL,
            thread_id BIGINT REFERENCES public.forum_threads(id) ON DELETE CASCADE,
            reporter_username VARCHAR(100) NOT NULL,
            reason TEXT NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'reviewed', 'dismissed')),
            admin_note TEXT,
            reviewed_by VARCHAR(100),
            reviewed_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_ads (
            id BIGSERIAL PRIMARY KEY,
            username VARCHAR(100) NOT NULL,
            target_url TEXT NOT NULL,
            banner_url TEXT,
            days INTEGER NOT NULL CHECK (days BETWEEN 1 AND 365),
            status VARCHAR(20) NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
            admin_note TEXT,
            reviewed_by VARCHAR(100),
            reviewed_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_moderation_log (
            id BIGSERIAL PRIMARY KEY,
            target_type VARCHAR(10) NOT NULL CHECK (target_type IN ('thread', 'reply', 'ad', 'report')),
            target_id BIGINT NOT NULL,
            action VARCHAR(24) NOT NULL,
            note TEXT,
            admin_username VARCHAR(100) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.forum_member_settings (
            username VARCHAR(100) PRIMARY KEY,
            cover_image_url TEXT NOT NULL DEFAULT '',
            updated_by VARCHAR(100) NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.admin_financial_entries (
            id BIGSERIAL PRIMARY KEY,
            entry_date DATE NOT NULL,
            kind VARCHAR(16) NOT NULL CHECK (kind IN ('input', 'other', 'tax')),
            amount NUMERIC(16, 0) NOT NULL CHECK (amount > 0),
            description VARCHAR(500) NOT NULL DEFAULT '',
            created_by VARCHAR(100) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_by VARCHAR(100),
            updated_at TIMESTAMPTZ,
            deleted_by VARCHAR(100),
            deleted_at TIMESTAMPTZ
        )
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS admin_financial_entries_period_idx
        ON public.admin_financial_entries (entry_date DESC, id DESC)
        WHERE deleted_at IS NULL`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_threads_feed_idx
        ON public.forum_threads (status, category, is_pinned DESC, last_activity_at DESC)
        WHERE deleted_at IS NULL`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_threads_author_idx
        ON public.forum_threads (LOWER(author_username), created_at DESC)
        WHERE deleted_at IS NULL`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_replies_thread_idx
        ON public.forum_replies (thread_id, created_at ASC)
        WHERE deleted_at IS NULL`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_replies_author_idx
        ON public.forum_replies (LOWER(author_username), created_at DESC)
        WHERE deleted_at IS NULL`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_replies_moderation_idx
        ON public.forum_replies (status, created_at DESC)
        WHERE deleted_at IS NULL`);
    await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS forum_reactions_one_per_user_idx
        ON public.forum_reactions (target_type, target_id, LOWER(username))`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_notifications_unread_idx
        ON public.forum_notifications (LOWER(recipient_username), read_at, created_at DESC)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_reports_queue_idx
        ON public.forum_reports (status, created_at DESC)`);
    await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS forum_reports_one_open_report_idx
        ON public.forum_reports (target_type, target_id, LOWER(reporter_username))
        WHERE status = 'open'`);
    await pool.query(`CREATE INDEX IF NOT EXISTS forum_ads_queue_idx
        ON public.forum_ads (status, created_at DESC)`);
}

async function migratePlaintextPasswords() {
    try {
        const batchSize = 100;
        let count = 0;
        while (true) {
            const { rows } = await pool.query(
                `SELECT username, password FROM users
                 WHERE password IS NOT NULL AND password NOT LIKE '$2%'
                 ORDER BY username
                 LIMIT $1`,
                [batchSize]
            );
            if (!rows.length) break;

            const updates = [];
            for (const row of rows) {
                try {
                    updates.push({ username: row.username, oldPassword: row.password, passwordHash: await bcrypt.hash(row.password, BCRYPT_ROUNDS) });
                } catch (error) {
                    console.error('Không thể migrate một mật khẩu legacy:', error.code || error.name || 'unknown');
                }
            }
            if (!updates.length) break;
            if (updates.length) {
                const values = [];
                const placeholders = updates.map((update, index) => {
                    const first = index * 3 + 1;
                    values.push(update.passwordHash, update.username, update.oldPassword);
                    return `($${first}, $${first + 1}, $${first + 2})`;
                });
                const { rowCount } = await pool.query(
                    `UPDATE users AS target
                     SET password = updates.password_hash
                     FROM (VALUES ${placeholders.join(', ')}) AS updates(password_hash, username, old_password)
                     WHERE target.username = updates.username
                       AND target.password = updates.old_password`,
                    values
                );
                count += rowCount;
            }
        }
        if (count > 0) console.log(`🔐 [MIGRATE] Đã hash ${count} mật khẩu plaintext cũ`);
    } catch (err) {
        console.error('❌ Lỗi migrate password:', err.message);
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 14: CLEANUP EXPIRED KEYS
   ═══════════════════════════════════════════════════════════════════════════ */

async function cleanupExpiredKeys() {
    let deletedCount = 0;
    try {
        const db = await readStorage();
        if (db && Array.isArray(db.keys)) {
            const before = db.keys.length;
            db.keys = db.keys.filter(k => {
                if (k.status !== 'pending') return true;
                const age = Date.now() - new Date(k.createdAt).getTime();
                return age <= KEY_EXPIRE_MS;
            });
            
            const keysDeleted = before - db.keys.length;
            if (keysDeleted > 0) {
                await writeStorage(db);
                console.log(`🧹 Đã xóa ${keysDeleted} key pending hết hạn.`);
                deletedCount += keysDeleted;
            }
        }
    } catch (err) {
        console.error('❌ Lỗi dọn dẹp keys:', err.message);
    }
    if (pool) {
        try {
            const { rowCount: orderCount } = await pool.query(
                `DELETE FROM public.orders
                 WHERE status IN (
                     'pending', 'underpaid', 'cancelled', 'rejected', 'expired',
                     'paid', 'completed', 'refunded'
                 )
                   AND created_at < NOW() - INTERVAL '5 years'`
            );
            if (orderCount > 0) {
                console.log(`🧹 Đã xóa ${orderCount} đơn cũ quá 5 năm.`);
                deletedCount += orderCount;
            }

            const { rowCount: sepayEventCount } = await pool.query(
                `DELETE FROM public.payment_events
                 WHERE gateway = 'sepay'
                   AND created_at < NOW() - INTERVAL '5 years'`
            );
            if (sepayEventCount > 0) {
                console.log(`🧹 Đã xóa ${sepayEventCount} sự kiện SePay cũ quá 5 năm.`);
                deletedCount += sepayEventCount;
            }

            const { rowCount: sepayIntentCount } = await pool.query(
                `DELETE FROM public.payment_intents
                 WHERE gateway = 'sepay'
                   AND created_at < NOW() - INTERVAL '5 years'`
            );
            if (sepayIntentCount > 0) {
                console.log(`🧹 Đã xóa ${sepayIntentCount} lệnh nạp SePay cũ quá 5 năm.`);
                deletedCount += sepayIntentCount;
            }
        } catch (err) {
            console.error('❌ Lỗi dọn dẹp orders/payment intents:', err.message);
        }
    }

    return { deletedCount };
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 15: EMAIL SYSTEM (Gmail API)
   ═══════════════════════════════════════════════════════════════════════════ */

async function writeEmailLogToDB(to, subject, status, errorMessage = null) {
    try {
        await emailLogPool.query(
            `INSERT INTO email_logs (recipient, subject, status, error_message, created_at)
             VALUES ($1, $2, $3, $4, NOW())`,
            [to, subject, status, errorMessage]
        );
    } catch (err) {
        console.error('❌ Không thể ghi log email vào DB:', err.message);
    }
}

async function sendEmailCore(to, subject, htmlContent, retries = 3, purpose = '') {
    if (!['otp', 'password-reset'].includes(purpose)) {
        const error = 'Chỉ cho phép gửi email OTP hoặc xác thực đặt lại mật khẩu.';
        console.warn(`[Email] Đã chặn email không thuộc luồng xác thực: ${subject}`);
        await writeEmailLogToDB(to, subject, 'SKIPPED', error);
        return false;
    }

    if (!process.env.GMAIL_CLIENT_ID || !process.env.GMAIL_CLIENT_SECRET || !process.env.GMAIL_REFRESH_TOKEN) {
        console.warn('⚠️ Chưa cấu hình GMAIL_API, không thể gửi mail.');
        await writeEmailLogToDB(to, subject, 'FAILED', 'Missing GMAIL Config');
        return false;
    }

    for (let attempt = 1; attempt <= retries; attempt++) {
        try {
            const { token } = await gmailOAuth2Client.getAccessToken();
            
            const utf8Subject = `=?utf-8?B?${Buffer.from(subject).toString('base64')}?=`;
            const messageParts = [
                `To: ${to}`,
                'Content-Type: text/html; charset=utf-8',
                'MIME-Version: 1.0',
                `Subject: ${utf8Subject}`,
                '',
                htmlContent
            ];
            const message = messageParts.join('\n');
            const encodedMessage = Buffer.from(message)
                .toString('base64')
                .replace(/\+/g, '-')
                .replace(/\//g, '_')
                .replace(/=+$/, '');

            const response = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
                method: 'POST',
                headers: {
                    'Authorization': `Bearer ${token}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ raw: encodedMessage })
            });

            if (!response.ok) {
                const errData = await response.json();
                throw new Error(errData.error?.message || 'Gmail API error');
            }

            console.log(` [Email] Đã gửi đến ${to}: ${subject} (Lần thử: ${attempt})`);
            await writeEmailLogToDB(to, subject, 'SUCCESS');
            return true;
        } catch (error) {
            console.error(`❌ [Email] Lỗi gửi (Lần ${attempt}/${retries}):`, error.message);
            if (attempt === retries) {
                await writeEmailLogToDB(to, subject, 'FAILED', error.message);
                return false;
            }
            await new Promise(resolve => setTimeout(resolve, 2000));
        }
    }
    return false;
}

async function sendEmailImmediate(to, subject, htmlContent, purpose) {
    return await sendEmailCore(to, subject, htmlContent, 3, purpose);
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 16: EMAIL TEMPLATES
   ═══════════════════════════════════════════════════════════════════════════ */

const emailTemplates = {
    welcome: (fullName, username) => `
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="margin:0; padding:0; background-color:#0f172a; font-family:'Helvetica Neue', Helvetica, Arial, sans-serif;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#0f172a; padding:40px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="600" cellspacing="0" cellpadding="0" border="0" style="max-width:600px; width:100%; background-color:#ffffff; border-radius:16px; overflow:hidden; box-shadow:0 20px 60px rgba(0,0,0,0.35);">
          <tr>
            <td style="background:linear-gradient(135deg, #0f172a 0%, #1e293b 45%, #0e7490 100%); padding:48px 40px 40px; text-align:center;">
              <div style="display:inline-block; padding:10px 22px; border:1px solid rgba(212,175,55,0.5); border-radius:50px; margin-bottom:20px;">
                <span style="color:#d4af37; font-size:11px; letter-spacing:3px; font-weight:600; text-transform:uppercase;">Premium Membership</span>
              </div>
              <h1 style="margin:0; color:#ffffff; font-size:26px; font-weight:300; letter-spacing:4px; text-transform:uppercase;">TYONCAOMMO.VN</h1>
              <div style="width:60px; height:2px; background:linear-gradient(90deg, transparent, #d4af37, transparent); margin:24px auto 0;"></div>
            </td>
          </tr>
          <tr>
            <td style="padding:48px 44px 32px; background-color:#ffffff;">
              <p style="margin:0 0 8px; color:#0e7490; font-size:12px; letter-spacing:2px; font-weight:600; text-transform:uppercase;">Kính gửi Quý khách</p>
              <h2 style="margin:0 0 24px; color:#0f172a; font-size:24px; font-weight:600; line-height:1.3;">${escapeHtml(fullName)}</h2>
              <p style="margin:0 0 18px; color:#475569; font-size:15px; line-height:1.8;">
                Thay mặt <strong style="color:#0f172a;">TYONCAOMMO.VN</strong>, chúng tôi trân trọng gửi đến Quý khách lời chào mừng nồng nhiệt nhất.
              </p>
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin:28px 0;">
                <tr>
                  <td style="background:linear-gradient(135deg, #f8fafc 0%, #f1f5f9 100%); border-left:3px solid #d4af37; border-radius:8px; padding:24px 28px;">
                    <p style="margin:0 0 6px; color:#64748b; font-size:11px; letter-spacing:1.5px; font-weight:600; text-transform:uppercase;">Tài khoản đã được kích hoạt</p>
                    <p style="margin:0; color:#0f172a; font-size:18px; font-weight:600; font-family:'Courier New', monospace;">${escapeHtml(username)}</p>
                  </td>
                </tr>
              </table>
              <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin:0 auto 32px;">
                <tr>
                  <td align="center" style="border-radius:50px; background:linear-gradient(135deg, #0e7490 0%, #0891b2 100%);">
                    <a href="https://t.me/tyoncao_support" style="display:inline-block; padding:14px 40px; color:#ffffff; font-size:14px; font-weight:600; text-decoration:none; border-radius:50px;">Liên hệ qua Telegram</a>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="background-color:#0f172a; padding:32px 40px; text-align:center;">
              <p style="margin:0; color:#d4af37; font-size:12px; letter-spacing:3px; font-weight:600; text-transform:uppercase;">TYONCAOMMO.VN</p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
    `,

    tierUpgrade: (fullName, tierName, tierDisplayName, tierColor, tierColorSecondary, tierColorLight, metallicGradient, tierIconSvg, tagline, totalDeposit, benefits) => `
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Chúc mừng bạn đã thăng hạng ${escapeHtml(tierDisplayName)}</title>
</head>
<body style="margin:0; padding:0; background:#0a0e1a; font-family:'Segoe UI',Tahoma,Geneva,Verdana,Arial,sans-serif;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:linear-gradient(135deg,#0a0e1a 0%,#0f172a 50%,#0a0e1a 100%); padding:40px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="620" cellpadding="0" cellspacing="0" style="max-width:620px; width:100%; background:#ffffff; border-radius:24px; overflow:hidden; box-shadow:0 30px 80px rgba(0,0,0,0.6);">
          <tr>
            <td style="background:${metallicGradient}; padding:48px 40px 40px; text-align:center;">
              <div style="margin-bottom:20px;">
                <svg width="70" height="35" viewBox="0 0 70 35" fill="none"><path d="M5 30L12 8L24 20L35 3L46 20L58 8L65 30H5Z" stroke="#ffffff" stroke-width="1.8" fill="rgba(255,255,255,0.25)" stroke-linejoin="round"/></svg>
              </div>
              <div style="display:inline-block; padding:9px 26px; background:rgba(255,255,255,0.18); border:1px solid rgba(255,255,255,0.45); border-radius:50px; margin-bottom:20px;">
                <span style="color:#ffffff; font-size:11px; letter-spacing:4px; font-weight:700; text-transform:uppercase;">✦ CHÚC MỪNG THĂNG HẠNG ✦</span>
              </div>
              <h1 style="margin:0; color:#ffffff; font-size:22px; font-weight:300; letter-spacing:7px; text-transform:uppercase;">TYONCAOMMO.VN</h1>
            </td>
          </tr>
          <tr>
            <td style="text-align:center; padding:0; background:#ffffff;">
              <div style="margin:-52px auto 0; width:104px; height:104px; background:${metallicGradient}; border-radius:50%; display:flex; align-items:center; justify-content:center; box-shadow:0 15px 45px ${tierColor}80, 0 0 0 6px #ffffff; position:relative; z-index:2;">${tierIconSvg}</div>
            </td>
          </tr>
          <tr>
            <td style="padding:32px 44px 8px; text-align:center; background:#ffffff;">
              <p style="margin:0 0 6px; color:#94a3b8; font-size:11px; letter-spacing:3px; font-weight:600; text-transform:uppercase;">Kính gửi Quý khách ${escapeHtml(fullName)}</p>
              <h2 style="margin:0 0 10px; color:#0f172a; font-size:13px; font-weight:600; letter-spacing:4px; text-transform:uppercase;">Bạn đã chính thức trở thành</h2>
              <h1 style="margin:0 0 16px; font-size:44px; font-weight:900; letter-spacing:3px; line-height:1.05; background:${metallicGradient}; -webkit-background-clip:text; background-clip:text; -webkit-text-fill-color:transparent; text-transform:uppercase;">${escapeHtml(tierDisplayName)}</h1>
              <p style="margin:0 0 4px; color:${tierColorSecondary}; font-size:14px; font-weight:600; font-style:italic;">"${escapeHtml(tagline)}"</p>
            </td>
          </tr>
          <tr>
            <td style="padding:20px 44px; text-align:center; background:#ffffff;">
              <p style="margin:0; color:#475569; font-size:15px; line-height:1.8;">
                Với tổng nạp tích lũy <strong style="color:${tierColorSecondary};">${new Intl.NumberFormat('vi-VN').format(totalDeposit)} VNĐ</strong>, Quý khách đã chính thức bước vào hàng ngũ <strong style="color:${tierColorSecondary};">${escapeHtml(tierDisplayName)}</strong>.
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 44px 24px; background:#ffffff;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${metallicGradient}; border-radius:16px 16px 0 0;">
                <tr>
                  <td style="padding:18px 24px; text-align:center;">
                    <span style="color:#ffffff; font-size:12px; font-weight:800; letter-spacing:3px; text-transform:uppercase;">ĐẶC QUYỀN CỦA BẠN</span>
                  </td>
                </tr>
              </table>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:linear-gradient(180deg, ${tierColorLight} 0%, #ffffff 100%); border:1px solid ${tierColor}40; border-top:none; border-radius:0 0 16px 16px;">
                <tr>
                  <td style="padding:20px 24px;">
                    ${benefits.map((b, i) => `
                      <div style="margin-bottom:${i === benefits.length - 1 ? '0' : '12px'}; color:#1e293b; font-size:14px; line-height:1.6; font-weight:600;">
                        ✓ ${escapeHtml(b)}
                      </div>
                    `).join('')}
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="background:linear-gradient(135deg,#0f172a 0%,#1e293b 100%); padding:32px 40px; text-align:center;">
              <p style="margin:0; color:${tierColor}; font-size:11px; letter-spacing:4px; font-weight:700; text-transform:uppercase;">TYONCAOMMO.VN</p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
`,

    kycSuccess: (fullName) => `
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="UTF-8"><title>Xác thực danh tính thành công</title></head>
<body style="margin: 0; padding: 0; background-color: #0f172a; font-family: 'Segoe UI', Arial, sans-serif;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background: linear-gradient(135deg, #0f172a 0%, #1e293b 50%, #0f172a 100%); padding: 40px 15px;">
        <tr>
            <td align="center">
                <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width: 600px; width: 100%; background: #ffffff; border-radius: 16px; overflow: hidden; box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);">
                    <tr>
                        <td style="background: linear-gradient(135deg, #1e3a8a 0%, #2563eb 50%, #3b82f6 100%); padding: 40px 30px; text-align: center;">
                            <h1 style="margin: 0; font-size: 22px; font-weight: 700; color: #ffffff; letter-spacing: 1.5px; text-transform: uppercase;">TYONCAOMMO.VN</h1>
                        </td>
                    </tr>
                    <tr>
                        <td style="padding: 40px;">
                            <h2 style="margin: 0 0 8px; font-size: 24px; font-weight: 700; color: #0f172a;">Xác thực danh tính thành công</h2>
                            <p style="margin: 0 0 24px; font-size: 15px; line-height: 1.7; color: #334155;">
                                Xin chào <strong>${escapeHtml(fullName)}</strong>, yêu cầu xác minh danh tính (KYC) của bạn đã được <strong style="color: #059669;">phê duyệt thành công</strong>.
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <td style="background: #f8fafc; padding: 24px 40px; border-top: 1px solid #e2e8f0; text-align: center;">
                            <p style="margin: 0; font-size: 12px; color: #94a3b8;">© ${new Date().getFullYear()} TYONCAOMMO.VN</p>
                        </td>
                    </tr>
                </table>
            </td>
        </tr>
    </table>
</body>
</html>
`,

    forgotPassword: (fullName, resetUrl, token) => `
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Đặt lại mật khẩu</title></head>
<body style="margin:0;padding:0;background:#f4f7fb;font-family:Arial,Helvetica,sans-serif;color:#14213d;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f7fb;padding:36px 12px;">
    <tr><td align="center">
      <table role="presentation" width="560" cellpadding="0" cellspacing="0" style="width:100%;max-width:560px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;overflow:hidden;">
        <tr><td style="padding:28px 24px;background:linear-gradient(120deg,#13234a,#2459de);color:#fff;">
          <div style="font-size:11px;font-weight:700;letter-spacing:2px;text-transform:uppercase;">Password reset</div>
          <h1 style="margin:8px 0 0;font-size:25px;line-height:1.25;">Đặt lại mật khẩu</h1>
        </td></tr>
        <tr><td style="padding:28px 24px 20px;font-size:14px;line-height:1.7;">
          <p style="margin:0 0 12px;">Xin chào <strong>${escapeHtml(fullName || 'bạn')}</strong>,</p>
          <p style="margin:0 0 18px;">Bạn vừa yêu cầu đặt lại mật khẩu cho tài khoản <strong>TYONCAOMMO.VN</strong>. Liên kết có hiệu lực trong 15 phút.</p>
          <p style="margin:0 0 22px;"><a href="${escapeHtml(resetUrl)}" style="display:inline-block;padding:12px 20px;border-radius:9px;background:#2563eb;color:#fff;text-decoration:none;font-weight:700;">Mở trang đặt lại mật khẩu</a></p>
          <div style="padding:14px;border:1px solid #e2e8f0;border-radius:11px;background:#f8fafc;">
            <div style="margin-bottom:7px;color:#64748b;font-size:10px;font-weight:700;letter-spacing:1.5px;">LINK TRỰC TIẾP</div>
            <a href="${escapeHtml(resetUrl)}" style="color:#2563eb;word-break:break-all;font-size:12px;">${escapeHtml(resetUrl)}</a>
          </div>
          <div style="margin-top:12px;padding:14px;border:1px solid #e2e8f0;border-radius:11px;background:#f8fafc;">
            <div style="margin-bottom:7px;color:#64748b;font-size:10px;font-weight:700;letter-spacing:1.5px;">TOKEN THỦ CÔNG</div>
            <code style="font-size:13px;word-break:break-all;color:#14213d;">${escapeHtml(token)}</code>
          </div>
          <p style="margin:20px 0 0;color:#64748b;font-size:12px;">Nếu bạn không yêu cầu thao tác này, hãy bỏ qua email này.</p>
        </td></tr>
        <tr><td style="padding:18px 24px;border-top:1px solid #e2e8f0;text-align:center;color:#94a3b8;font-size:11px;">© ${new Date().getFullYear()} TYONCAOMMO.VN</td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>
`,

    purchaseInvoice: (order) => `
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="UTF-8"><title>Xác nhận đơn hàng</title></head>
<body style="margin:0; padding:0; background:#eef2f7; font-family: 'Segoe UI', Arial, sans-serif;">
  <div style="max-width:620px; margin:0 auto; padding:32px 16px;">
    <div style="text-align:center; padding:8px 0 28px;">
      <h1 style="margin:14px 0 4px; font-size:19px; font-weight:800; letter-spacing:2px; color:#1e3a5f;">TYONCAOMMO.VN</h1>
    </div>
    <div style="background:#ffffff; border-radius:18px; overflow:hidden; box-shadow:0 10px 40px rgba(15,23,42,0.08); border:1px solid #e2e8f0;">
      <div style="background:linear-gradient(135deg,#0f2744 0%,#1e3a5f 50%,#2c5282 100%); padding:32px 24px; text-align:center;">
        <h2 style="margin:0 0 6px; color:#ffffff; font-size:21px; font-weight:700;">GIAO DỊCH THÀNH CÔNG</h2>
        <p style="margin:0; color:#cbd5e1; font-size:13px;">Cảm ơn Quý khách đã tin tưởng TYONCAOMMO.VN</p>
      </div>
      <div style="padding:28px 24px;">
        <div style="background:#f8fafc; border:1px dashed #cbd5e1; border-radius:12px; padding:14px 18px; text-align:center; margin-bottom:24px;">
          <p style="margin:0 0 4px; font-size:10px; text-transform:uppercase; color:#64748b; font-weight:600;">Mã đơn hàng</p>
          <p style="margin:0; font-size:18px; font-weight:800; color:#1e3a5f;">#${escapeHtml(order.orderCode)}</p>
        </div>
        <table style="width:100%; border-collapse:separate; border-spacing:0; font-size:14px; border:1px solid #e2e8f0; border-radius:12px; overflow:hidden;">
          <tr>
            <td style="padding:13px 16px; background:#f8fafc; color:#64748b; font-weight:600; width:42%;">Tên khách hàng</td>
            <td style="padding:13px 16px; color:#0f172a; font-weight:600;">${escapeHtml(order.customerName)}</td>
          </tr>
          <tr>
            <td style="padding:13px 16px; background:#f8fafc; color:#64748b; font-weight:600;">Gói dịch vụ</td>
            <td style="padding:13px 16px; color:#0f172a; font-weight:600;">${escapeHtml(order.planName)}</td>
          </tr>
          <tr>
            <td style="padding:13px 16px; background:#f8fafc; color:#64748b; font-weight:600;">Số tiền</td>
            <td style="padding:13px 16px;">
              <span style="color:#dc2626; font-weight:800; font-size:16px;">${new Intl.NumberFormat('vi-VN').format(order.amount)}</span> VNĐ
            </td>
          </tr>
          <tr>
            <td style="padding:13px 16px; background:#f8fafc; color:#64748b; font-weight:600;">Key kích hoạt</td>
            <td style="padding:13px 16px;">
              <span style="display:inline-block; background:#eff6ff; color:#1d4ed8; font-family:'Courier New',monospace; font-weight:700; padding:6px 12px; border-radius:8px;">${escapeHtml(order.key)}</span>
            </td>
          </tr>
        </table>
      </div>
    </div>
  </div>
</body>
</html>
`
};

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 17: EXPRESS SETUP
   ═══════════════════════════════════════════════════════════════════════════ */

const app = express();
app.set('trust proxy', address => ipMatchesBlockList(address, trustedProxyIpBlockList));
const activeAdminIpBlocks = new Set();
const API_METRIC_LATENCY_BUCKETS_SECONDS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];
const API_METRIC_ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const API_METRIC_ALLOWED_STATUSES = new Set([
    200, 201, 202, 204, 301, 302, 304, 400, 401, 403, 404, 405, 408, 409,
    410, 413, 415, 422, 423, 429, 500, 501, 502, 503, 504
]);
const apiRequestMetrics = new Map();

function normalizeApiMetricMethod(method) {
    const normalizedMethod = String(method || '').toUpperCase();
    return normalizedMethod.length <= 7 && API_METRIC_ALLOWED_METHODS.has(normalizedMethod)
        ? normalizedMethod
        : 'OTHER';
}

function normalizeApiMetricStatus(status) {
    const numericStatus = Number(status);
    return API_METRIC_ALLOWED_STATUSES.has(numericStatus) ? String(numericStatus) : 'other';
}

app.use((req, res, next) => {
    req.requestId = crypto.randomBytes(16).toString('hex');
    res.setHeader('X-Request-ID', req.requestId);
    if (String(req.path || '').toLowerCase() === '/metrics') return next();
    const startedAt = process.hrtime.bigint();
    res.once('finish', () => {
        const durationSeconds = Number(process.hrtime.bigint() - startedAt) / 1e9;
        const routePath = req.route && typeof req.route.path === 'string' ? req.route.path : 'unmatched';
        const method = normalizeApiMetricMethod(req.method);
        const status = normalizeApiMetricStatus(res.statusCode);
        const metricKey = JSON.stringify([method, routePath, status]);
        let metric = apiRequestMetrics.get(metricKey);
        if (!metric) {
            metric = { method, routePath, status, count: 0, errors: 0, durationSum: 0, buckets: Array(API_METRIC_LATENCY_BUCKETS_SECONDS.length).fill(0) };
            apiRequestMetrics.set(metricKey, metric);
        }
        metric.count += 1;
        if (res.statusCode >= 500) metric.errors += 1;
        metric.durationSum += durationSeconds;
        API_METRIC_LATENCY_BUCKETS_SECONDS.forEach((bound, index) => {
            if (durationSeconds <= bound) metric.buckets[index] += 1;
        });
        if (res.statusCode >= 500) {
            const failureLog = {
                timestamp: new Date().toISOString(),
                level: 'error',
                event: 'http_request_failed',
                requestId: req.requestId,
                method,
                route: routePath,
                status: Number(res.statusCode),
                durationMs: Number((durationSeconds * 1000).toFixed(2))
            };
            if (req.apiErrorName) failureLog.errorName = req.apiErrorName;
            if (req.apiErrorCode) failureLog.errorCode = req.apiErrorCode;
            console.error(JSON.stringify(failureLog));
        }
    });
    return next();
});

app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            scriptSrc: ["'none'"],
            objectSrc: ["'none'"],
            baseUri: ["'self'"],
            frameAncestors: ["'none'"],
            styleSrc: ["'self'", "'unsafe-inline'"]
        }
    },
    crossOriginEmbedderPolicy: false
}));

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 18: RATE LIMITERS
   ═══════════════════════════════════════════════════════════════════════════ */

async function initApiRateLimitTables() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.api_rate_limit_buckets (
            bucket_hash CHAR(64) PRIMARY KEY,
            window_started_at TIMESTAMPTZ NOT NULL,
            hit_count INTEGER NOT NULL CHECK (hit_count > 0),
            expires_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`
        CREATE INDEX IF NOT EXISTS api_rate_limit_buckets_expiry_idx
        ON public.api_rate_limit_buckets (expires_at)
    `);
    await pool.query('DELETE FROM public.api_rate_limit_buckets WHERE expires_at <= NOW()');
}

function createDistributedRateLimiter({ scope, maxRequests, windowMs, keyResolver, message }) {
    return async function distributedRateLimiter(req, res, next) {
        try {
            const identity = String(await keyResolver(req) || 'unknown').trim().slice(0, 512) || 'unknown';
            const bucketHash = crypto.createHmac('sha256', JWT_SECRET)
                .update(`${scope}\0${identity}`, 'utf8')
                .digest('hex');
            const now = Date.now();
            const windowStartedAt = new Date(Math.floor(now / windowMs) * windowMs);
            const expiresAt = new Date(windowStartedAt.getTime() + windowMs * 2);
            const { rows } = await pool.query(
                `INSERT INTO public.api_rate_limit_buckets AS current_bucket
                    (bucket_hash, window_started_at, hit_count, expires_at, updated_at)
                 VALUES ($1, $2, 1, $3, NOW())
                 ON CONFLICT (bucket_hash) DO UPDATE SET
                    window_started_at = GREATEST(current_bucket.window_started_at, EXCLUDED.window_started_at),
                    hit_count = CASE
                        WHEN current_bucket.window_started_at < EXCLUDED.window_started_at THEN 1
                        ELSE current_bucket.hit_count + 1
                    END,
                    expires_at = GREATEST(current_bucket.expires_at, EXCLUDED.expires_at),
                    updated_at = NOW()
                 RETURNING hit_count, window_started_at`,
                [bucketHash, windowStartedAt, expiresAt]
            );
            const hitCount = Number(rows[0] && rows[0].hit_count);
            const actualWindowStart = new Date(rows[0] && rows[0].window_started_at).getTime();
            const retryAfterSeconds = Number.isFinite(actualWindowStart)
                ? Math.max(1, Math.ceil((actualWindowStart + windowMs - now) / 1000))
                : Math.ceil(windowMs / 1000);
            res.set('RateLimit-Limit', String(maxRequests));
            res.set('RateLimit-Remaining', String(Math.max(0, maxRequests - hitCount)));
            res.set('RateLimit-Reset', String(retryAfterSeconds));
            if (hitCount > maxRequests) {
                res.set('Retry-After', String(retryAfterSeconds));
                res.set('Cache-Control', 'no-store');
                return res.status(429).json({ success: false, error: message });
            }
            return next();
        } catch (error) {
            // Fail closed: an unavailable shared limiter must not silently
            // disable brute-force or global API controls on one instance.
            console.error(`[SECURITY] Distributed rate limiter unavailable (${scope}):`, error.code || error.name || 'unknown');
            res.set('Cache-Control', 'no-store');
            return res.status(503).json({ success: false, error: 'Bộ điều khiển lưu lượng tạm thời không khả dụng.' });
        }
    };
}

const getRateLimitClientIdentity = req =>
    getClientIp(req) || normalizeAdminIp(req.socket && req.socket.remoteAddress) || 'unresolved-client';
const globalApiRateLimiter = createDistributedRateLimiter({
    scope: 'api-global-ip',
    maxRequests: IS_PRODUCTION ? 600 : 1800,
    windowMs: 60 * 1000,
    keyResolver: req => getRateLimitClientIdentity(req),
    message: 'Quá nhiều yêu cầu từ địa chỉ mạng này. Vui lòng thử lại sau.'
});
const distributedUserLoginIpLimiter = createDistributedRateLimiter({
    scope: 'user-login-ip', maxRequests: 10, windowMs: 15 * 60 * 1000,
    keyResolver: req => getRateLimitClientIdentity(req),
    message: 'Quá nhiều lần đăng nhập. Vui lòng thử lại sau 15 phút.'
});
const distributedUserLoginAccountLimiter = createDistributedRateLimiter({
    scope: 'user-login-account', maxRequests: 10, windowMs: 15 * 60 * 1000,
    keyResolver: async req => {
        const identifier = typeof req.body?.username === 'string'
            ? req.body.username.trim().toLowerCase().slice(0, 254)
            : '';
        if (!identifier) return 'missing-identifier';
        const { rows } = await pool.query(
            `SELECT username FROM public.users
             WHERE LOWER(username) = $1 OR LOWER(email) = $1 LIMIT 1`,
            [identifier]
        );
        return `account:${String(rows[0]?.username || identifier).toLowerCase()}`;
    },
    message: 'Tài khoản đã vượt quá số lần đăng nhập cho phép. Vui lòng thử lại sau 15 phút.'
});
const distributedAdminLoginIpLimiter = createDistributedRateLimiter({
    scope: 'admin-login-ip', maxRequests: 5, windowMs: 15 * 60 * 1000,
    keyResolver: req => getRateLimitClientIdentity(req),
    message: 'Quá nhiều lần xác thực quản trị. Vui lòng thử lại sau 15 phút.'
});
const distributedAdminLoginAccountLimiter = createDistributedRateLimiter({
    scope: 'admin-login-account', maxRequests: 5, windowMs: 15 * 60 * 1000,
    keyResolver: req => req.path === '/api/admin/login'
        ? `password:${ADMIN_USERNAME.toLowerCase()}`
        : 'google-admin-authentication',
    message: 'Tài khoản quản trị đã vượt quá số lần xác thực cho phép. Vui lòng thử lại sau 15 phút.'
});
const distributedRegistrationEmailLimiter = createDistributedRateLimiter({
    scope: 'registration-otp-email', maxRequests: 5, windowMs: 15 * 60 * 1000,
    keyResolver: req => typeof req.body?.email === 'string'
        ? req.body.email.trim().toLowerCase().slice(0, 254)
        : 'missing-email',
    message: 'Email đã vượt quá số lần yêu cầu hoặc kiểm tra OTP cho phép. Vui lòng thử lại sau 15 phút.'
});
const distributedPasswordChangeLimiter = createDistributedRateLimiter({
    scope: 'password-change-account', maxRequests: 5, windowMs: 15 * 60 * 1000,
    keyResolver: req => `account:${String(req.username || 'unknown').toLowerCase()}`,
    message: 'Quá nhiều lần đổi mật khẩu. Vui lòng thử lại sau 15 phút.'
});
let apiRateLimitCleanupInterval = null;

const adminLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, max: 2400,
    message: { error: 'Quá nhiều request admin. Vui lòng thử lại sau.' }
});
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, max: 5, skipSuccessfulRequests: true,
    message: { error: 'Sai mật khẩu quá 5 lần. Vui lòng thử lại sau 15 phút.' }
});
const passwordResetRequestLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Quá nhiều yêu cầu khôi phục mật khẩu. Vui lòng thử lại sau.' }
});
const passwordResetApplyLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Quá nhiều lần thử đặt mật khẩu. Vui lòng thử lại sau.' }
});
const registrationOtpLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        success: false,
        code: 'REGISTRATION_IP_LIMIT',
        error: REGISTRATION_IP_LOCK_MESSAGE
    }
});
async function checkRegistrationIpLock(req, res, next) {
    try {
        const ipHash = hashRegistrationIp(getClientIp(req));
        const { rowCount } = await pool.query(
            'SELECT 1 FROM registration_ip_limits WHERE ip_hash = $1 AND blocked_until > NOW()',
            [ipHash]
        );
        if (rowCount > 0) {
            return res.status(403).json({
                success: false,
                code: 'REGISTRATION_IP_LOCKED',
                error: REGISTRATION_IP_LOCK_MESSAGE
            });
        }
        return next();
    } catch (error) {
        return next(error);
    }
}
const shopGoogleChallengeLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Quá nhiều yêu cầu đăng nhập Google. Vui lòng thử lại sau.' }
});
const shopGoogleLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Quá nhiều lần xác thực Google. Vui lòng thử lại sau.' }
});
const pollingLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, max: 500,
    message: { error: 'Quá nhiều request. Vui lòng thử lại sau.' }
});
const notificationLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, max: 1000,
    message: { error: 'Quá nhiều request thông báo. Vui lòng thử lại sau.' }
});
const publicKeyLookupLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Quá nhiều lượt kiểm tra mã. Vui lòng thử lại sau.' }
});

app.use('/api/order-status/', pollingLimiter);
app.use('/api/user/notifications', notificationLimiter);
app.use('/api/admin/', adminLimiter);

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 19: CORS
   ═══════════════════════════════════════════════════════════════════════════ */

function normalizeCorsOrigin(value) {
    try {
        const parsed = new URL(String(value || '').trim());
        const isLocalhost = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname.toLowerCase());
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password ||
            (IS_PRODUCTION && (parsed.protocol !== 'https:' || isLocalhost)) ||
            (!IS_PRODUCTION && parsed.protocol === 'http:' && !isLocalhost)) {
            return null;
        }
        return parsed.origin;
    } catch (_) {
        return null;
    }
}

const CORS_ALLOWED_ORIGIN_VALUES = [
    FRONTEND_URL,
    ...(process.env.CORS_ALLOWED_ORIGINS || '').split(',').map(origin => origin.trim()),
    'https://buyoptimizertc.infinityfreeapp.com',
    'https://tcgmmo.infinityfreeapp.com',
    'https://buyoptimizertyoncao.onrender.com',
    'https://dashboardtc.infinityfreeapp.com',
    'https://tyoncaommo.vn',
    ...(!IS_PRODUCTION ? [
        'http://localhost:3000', 'http://127.0.0.1:3000',
        'http://localhost:5500', 'http://127.0.0.1:5500',
        'http://localhost:8765', 'http://127.0.0.1:8765'
    ] : [])
].map(normalizeCorsOrigin).filter(Boolean);
const CORS_ALLOWED_ORIGINS = [...new Set(CORS_ALLOWED_ORIGIN_VALUES)];
const CORS_ALLOWED_ORIGIN_SET = new Set(CORS_ALLOWED_ORIGINS);

app.use(cors({
    origin: CORS_ALLOWED_ORIGINS,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With', 'X-API-Key', 'Idempotency-Key'],
    exposedHeaders: ['X-Request-ID']
}));

app.use((req, res, next) => {
    const requestIp = getClientIp(req);
    if (requestIp && activeAdminIpBlocks.has(requestIp)) {
        return res.status(403).json({ success: false, error: 'Địa chỉ IP này đã bị chặn bởi quản trị viên.' });
    }
    return next();
});

app.use((req, res, next) => {
    if (req.method === 'OPTIONS') return next();
    const requestPath = String(req.path || '').toLowerCase();
    if (requestPath === '/api' || requestPath.startsWith('/api/') ||
        (requestPath === '/' && req.method === 'POST')) {
        return globalApiRateLimiter(req, res, next);
    }
    return next();
});

app.post(['/api/sepay-webhook', '/'], express.raw({ type: 'application/json', limit: '256kb' }), handleSePayWebhook);

// Keep normal API requests small. The few endpoints that accept validated
// base64 attachments receive explicit, bounded parsers before this default.
app.use('/api/user/submit-kyc', express.json({ limit: '11mb' }));
app.use('/api/press/orders', express.json({ limit: '14mb' }));
app.use('/api/admin/forum/members', express.json({ limit: '7mb' }));
app.use(express.json({ limit: '4mb' }));
setupTelegramWebhook(app);

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 20: AUTH MIDDLEWARES
   ═══════════════════════════════════════════════════════════════════════════ */

async function requireUserSession(req, res, next) {
    try {
        const authHeader = req.headers['authorization'];
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ success: false, error: 'Chưa đăng nhập', code: 'NO_TOKEN' });
        }
        const token = authHeader.substring(7);
        const tokenHash = hashSessionToken(token);
        const { rows } = await pool.query(`
            SELECT s.*, u.status AS user_status
            FROM sessions s
            LEFT JOIN users u ON LOWER(s.username) = LOWER(u.username)
            WHERE s.token = $1 OR s.token = $2
        `, [tokenHash, token]);

        if (rows.length === 0) {
            return res.status(401).json({ success: false, error: 'Phiên không hợp lệ', code: 'INVALID_TOKEN' });
        }
        const session = rows[0];
        const now = Date.now();
        const lastActivity = new Date(session.last_activity).getTime();
        const createdAt = new Date(session.created_at).getTime();
        const expiresAt = session.expires_at ? new Date(session.expires_at).getTime() : null;
        if (session.last_activity == null || session.created_at == null ||
            !Number.isFinite(lastActivity) || !Number.isFinite(createdAt) ||
            !Number.isFinite(expiresAt) || createdAt > now || lastActivity > now + 5 * 60 * 1000 ||
            now >= expiresAt) {
            await pool.query('DELETE FROM sessions WHERE token = $1 OR token = $2', [tokenHash, token]);
            return res.status(401).json({ success: false, error: 'Phiên đã hết hạn hoặc không hợp lệ.', code: 'ABSOLUTE_TIMEOUT' });
        }
        const isRememberedSession = expiresAt - createdAt > 2 * 24 * 60 * 60 * 1000;

        if (!isRememberedSession && (now - lastActivity > SESSION_IDLE_TIMEOUT_MS)) {
            return res.status(401).json({ success: false, error: 'Phiên đã hết hạn do không hoạt động quá 60 phút.', code: 'IDLE_TIMEOUT' });
        }
        if (session.token === token) {
            await pool.query(
                'UPDATE sessions SET token = $1, last_activity = NOW() WHERE token = $2',
                [tokenHash, token]
            );
            session.token = tokenHash;
        } else {
            pool.query('UPDATE sessions SET last_activity = NOW() WHERE token = $1', [session.token])
                .catch(err => console.error('Heartbeat failed:', err.message));
        }

        req.session = session;
        req.username = session.username;
        next();
    } catch (err) {
        console.error('Session middleware error:', err);
        return res.status(500).json({ success: false, error: 'Lỗi server' });
    }
}

async function requireAuthOnly(req, res, next) {
    try {
        const authHeader = req.headers['authorization'];
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ success: false, error: 'Chưa đăng nhập', code: 'NO_TOKEN' });
        }
        const token = authHeader.substring(7);
        const tokenHash = hashSessionToken(token);

        const { rows } = await pool.query(`
            SELECT s.*, u.status AS user_status
            FROM sessions s
            LEFT JOIN users u ON LOWER(s.username) = LOWER(u.username)
            WHERE s.token = $1 OR s.token = $2
        `, [tokenHash, token]);

        if (rows.length === 0) {
            return res.status(401).json({ success: false, error: 'Phiên không hợp lệ', code: 'INVALID_TOKEN' });
        }
        
        const session = rows[0];
        const now = Date.now();
        const expiresAt = session.expires_at ? new Date(session.expires_at).getTime() : null;
        const createdAt = new Date(session.created_at).getTime();
        const lastActivity = new Date(session.last_activity).getTime();
        if (session.created_at == null || session.last_activity == null ||
            !Number.isFinite(expiresAt) || !Number.isFinite(createdAt) ||
            !Number.isFinite(lastActivity) || createdAt > now ||
            lastActivity > now + 5 * 60 * 1000 || now >= expiresAt) {
            await pool.query('DELETE FROM sessions WHERE token = $1 OR token = $2', [tokenHash, token]);
            return res.status(401).json({ success: false, error: 'Phiên đã hết hạn hoặc không hợp lệ.', code: 'ABSOLUTE_TIMEOUT' });
        }
        if (session.token === token) {
            await pool.query(
                'UPDATE sessions SET token = $1, last_activity = NOW() WHERE token = $2',
                [tokenHash, token]
            );
            session.token = tokenHash;
        } else {
            pool.query('UPDATE sessions SET last_activity = NOW() WHERE token = $1', [session.token])
                .catch(err => console.error('Heartbeat failed:', err.message));
        }

        req.session = session;
        req.username = session.username;
        next();
    } catch (err) {
        console.error('Auth Only middleware error:', err);
        return res.status(500).json({ success: false, error: 'Lỗi server' });
    }
}

async function requireActiveUser(req, res, next) {
    try {
        const { rows } = await pool.query('SELECT status FROM users WHERE LOWER(username) = LOWER($1)', [req.username]);
        
        if (rows.length > 0 && rows[0].status === 'banned') {
            return res.status(403).json({ 
                success: false, 
                error: 'Tài khoản của bạn đang bị khóa. Không thể thực hiện giao dịch!', 
                code: 'ACCOUNT_RESTRICTED' 
            });
        }
        next();
    } catch (err) {
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
}

async function issueAdminToken(payload, expiresIn) {
    const jti = crypto.randomBytes(24).toString('hex');
    const token = jwt.sign({ ...payload, jti }, JWT_SECRET, {
        algorithm: 'HS256',
        expiresIn,
        issuer: ADMIN_JWT_ISSUER,
        audience: ADMIN_JWT_AUDIENCE
    });
    const claims = jwt.decode(token);
    if (!claims || !Number.isFinite(claims.exp)) throw new Error('Admin token has no expiration.');
    await pool.query(
        `INSERT INTO public.admin_sessions (jti, admin_username, expires_at)
         VALUES ($1, $2, TO_TIMESTAMP($3))`,
        [jti, String(payload.username), claims.exp]
    );
    return token;
}

async function requireAdminToken(req, res, next) {
    let token;
    try {
        const authHeader = req.headers['authorization'];
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'Từ chối truy cập: Thiếu token' });
        }
        token = authHeader.substring(7);
    } catch {
        return res.status(401).json({ error: 'Token không hợp lệ hoặc đã hết hạn' });
    }

    let untrustedClaims;
    try {
        untrustedClaims = jwt.decode(token);
    } catch {
        return res.status(401).json({ error: 'Token không hợp lệ hoặc đã hết hạn' });
    }
    if (untrustedClaims && untrustedClaims.method === 'telegram-internal') {
        let internalClaims;
        try {
            internalClaims = jwt.verify(token, TELEGRAM_INTERNAL_SECRET, {
                algorithms: ['HS256'],
                issuer: TELEGRAM_JWT_ISSUER,
                audience: TELEGRAM_JWT_AUDIENCE,
                clockTolerance: 5
            });
        } catch {
            return res.status(401).json({ error: 'Token nội bộ không hợp lệ hoặc đã hết hạn.' });
        }

        const expectedScope = `${String(req.method || '').toUpperCase()}:${req.path}`;
        const hasValidLifetime = Number.isFinite(internalClaims.iat) &&
            Number.isFinite(internalClaims.exp) &&
            internalClaims.exp > internalClaims.iat &&
            internalClaims.exp - internalClaims.iat <= 30;
        if (internalClaims.username !== 'telegram-bot' ||
            internalClaims.role !== 'telegram-service' ||
            typeof internalClaims.jti !== 'string' || !/^[a-f0-9]{48}$/i.test(internalClaims.jti) ||
            internalClaims.scope !== expectedScope ||
            !isAllowedTelegramInternalRoute(req.method, req.path) ||
            !hasValidLifetime) {
            return res.status(403).json({ error: 'Token nội bộ không có quyền cho thao tác này.' });
        }

        try {
            // Re-use the persistent session table's unique JTI constraint for
            // atomic, cross-instance replay prevention; the token is one-use.
            const { rows } = await pool.query(
                `INSERT INTO public.admin_sessions (jti, admin_username, expires_at)
                 VALUES ($1, 'telegram-bot', TO_TIMESTAMP($2))
                 ON CONFLICT (jti) DO NOTHING
                 RETURNING jti`,
                [internalClaims.jti, internalClaims.exp]
            );
            if (!rows.length) {
                return res.status(401).json({ error: 'Token nội bộ đã được sử dụng.' });
            }
            req.admin = internalClaims;
            return next();
        } catch (error) {
            console.error('Không thể xác thực token Telegram nội bộ:', error.message);
            return res.status(503).json({ error: 'Không thể xác thực phiên Telegram lúc này.' });
        }
    }

    let decoded;
    try {
        decoded = jwt.verify(token, JWT_SECRET, {
            algorithms: ['HS256'],
            issuer: ADMIN_JWT_ISSUER,
            audience: ADMIN_JWT_AUDIENCE
        });
    } catch {
        return res.status(401).json({ error: 'Token không hợp lệ hoặc đã hết hạn' });
    }
    if (decoded.role !== 'admin') return res.status(403).json({ error: 'Không có quyền admin' });
    if (typeof decoded.jti !== 'string' || !/^[a-f0-9]{48}$/i.test(decoded.jti)) {
        return res.status(401).json({ error: 'Phiên quản trị không hợp lệ hoặc đã bị thu hồi.' });
    }
    try {
        const { rows } = await pool.query(
            `SELECT 1 FROM public.admin_sessions
             WHERE jti = $1 AND admin_username = $2
               AND revoked_at IS NULL AND expires_at > NOW()`,
            [decoded.jti, String(decoded.username || '')]
        );
        if (!rows.length) {
            return res.status(401).json({ error: 'Phiên quản trị không hợp lệ hoặc đã bị thu hồi.' });
        }
        req.admin = decoded;
        return next();
    } catch (error) {
        console.error('Không thể xác thực phiên quản trị:', error.message);
        return res.status(503).json({ error: 'Không thể xác thực phiên quản trị lúc này.' });
    }
}

function requireTelegramInternalBot(req, res, next) {
    if (!req.admin || req.admin.method !== 'telegram-internal' ||
        req.admin.role !== 'telegram-service' || req.admin.username !== 'telegram-bot') {
        return res.status(403).json({ success: false, error: 'Thao tác này chỉ được gọi bởi Telegram Bot.' });
    }
    return next();
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 21: TELEGRAM WEBHOOK
   ═══════════════════════════════════════════════════════════════════════════ */
app.post('/api/verify-telegram-otp', async (req, res) => {
    try {
        const { otp } = req.body;
        if (!otp) return res.status(400).json({ success: false, error: 'Thiếu mã OTP' });

        const record = telegramOtpStore.get(String(otp).trim());
        if (!record) {
            return res.status(400).json({ success: false, error: 'Mã không đúng hoặc đã hết hạn' });
        }
        if (Date.now() > record.expiresAt) {
            telegramOtpStore.delete(String(otp).trim());
            return res.status(400).json({ success: false, error: 'Mã đã hết hạn.' });
        }
        if (record.attempts >= TG_OTP_MAX_ATTEMPTS) {
            telegramOtpStore.delete(String(otp).trim());
            return res.status(400).json({ success: false, error: 'Nhập sai quá nhiều lần.' });
        }

        telegramOtpStore.delete(String(otp).trim());

        return res.json({
            success: true,
            message: 'Xác minh Telegram thành công',
            telegram: {
                chatId: record.chatId,
                username: record.telegramUsername
            }
        });
    } catch (err) {
        console.error('Verify Telegram OTP error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 22: CONFIG & ADMIN LOGIN
   ═══════════════════════════════════════════════════════════════════════════ */

app.get('/api/config', (req, res) => {
    res.json({
        googleClientId: SHOP_GOOGLE_CLIENT_ID,
        telegramBotUsername: TELEGRAM_BOT_USERNAME || '',
        telegramAvailable: TELEGRAM_ENABLED
    });
});

app.post('/api/admin/google-login', loginLimiter, distributedAdminLoginIpLimiter, distributedAdminLoginAccountLimiter, async (req, res) => {
    try {
        const { credential } = req.body;
        if (!credential) return res.status(400).json({ success: false, error: 'Thiếu credential' });

        const ticket = await googleClient.verifyIdToken({ idToken: credential, audience: GOOGLE_CLIENT_ID });
        const payload = ticket.getPayload();
        const email = (payload.email || '').toLowerCase();

        if (!payload.email_verified) return res.status(401).json({ success: false, error: 'Email chưa xác thực' });
        if (!ALLOWED_ADMIN_EMAILS.includes(email)) {
            console.warn(`🚫 [Admin] Từ chối email: ${email}`);
            return res.status(403).json({ success: false, error: `Email ${email} không có quyền admin` });
        }

        const token = await issueAdminToken(
            { username: email, email, name: payload.name, picture: payload.picture, role: 'admin', method: 'google' },
            '8h'
        );
        console.log(`✅ [Admin Login] ${email}`);
        res.json({ success: true, token, email });
    } catch (err) {
        console.error('❌ Google login error:', err.message);
        res.status(401).json({ success: false, error: 'Xác thực Google thất bại' });
    }
});

app.post('/api/admin/login', loginLimiter, distributedAdminLoginIpLimiter, distributedAdminLoginAccountLimiter, async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) return res.status(400).json({ error: 'Thiếu thông tin đăng nhập' });
        if (!verifyAdmin(username, password)) {
            console.log(`🚫 [Login Failed] IP=${getClientIp(req)}`);
            await recordAdminActivityAfterChange(
                ADMIN_USERNAME,
                getClientIp(req),
                'admin_login_failed',
                'admin_auth',
                ADMIN_USERNAME,
                { method: 'password', usernameMatched: String(username).trim() === ADMIN_USERNAME }
            );
            return res.status(401).json({ error: 'Sai tài khoản hoặc mật khẩu' });
        }
        const token = await issueAdminToken(
            { username: ADMIN_USERNAME, role: 'admin', method: 'password' },
            JWT_EXPIRES_IN
        );
        await recordAdminActivityAfterChange(
            ADMIN_USERNAME,
            getClientIp(req),
            'admin_login_success',
            'admin_auth',
            ADMIN_USERNAME,
            { method: 'password' }
        );
        console.log(`✅ [Login Success] admin="${username}"`);
        res.json({ success: true, token, expiresIn: JWT_EXPIRES_IN });
    } catch {
        res.status(500).json({ error: 'Lỗi server' });
    }
});

app.post('/api/admin/verify-token', requireAdminToken, (req, res) => {
    res.json({ success: true, admin: { username: req.admin.username }, valid: true });
});

app.post('/api/admin/logout', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `UPDATE public.admin_sessions SET revoked_at = NOW()
             WHERE jti = $1 AND admin_username = $2 AND revoked_at IS NULL
             RETURNING jti`,
            [req.admin.jti, String(req.admin.username || '')]
        );
        if (!rows.length) {
            return res.status(401).json({ success: false, error: 'Phiên đã hết hạn hoặc đã được đăng xuất.' });
        }
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'session_revoked',
            'admin_session',
            req.admin.jti,
            {}
        );
        return res.json({ success: true, message: 'Đã thu hồi phiên quản trị trên máy chủ.', auditWarning });
    } catch (error) {
        console.error('Không thể thu hồi phiên quản trị:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể thu hồi phiên trên máy chủ.' });
    }
});

app.post('/api/admin/google-token', loginLimiter, distributedAdminLoginIpLimiter, distributedAdminLoginAccountLimiter, async (req, res) => {
    try {
        const { code, redirectUri } = req.body;
        if (!code) return res.status(400).json({ success: false, error: 'Thiếu code' });

        const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                code: code,
                client_id: GOOGLE_CLIENT_ID,
                client_secret: (process.env.GOOGLE_CLIENT_SECRET || '').trim(),
                redirect_uri: redirectUri,
                grant_type: 'authorization_code'
            })
        });
        const tokenData = await tokenRes.json();

        if (tokenData.error) {
            return res.status(400).json({ success: false, error: tokenData.error_description || tokenData.error });
        }

        const userRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
            headers: { Authorization: `Bearer ${tokenData.access_token}` }
        });
        const userData = await userRes.json();
        const email = (userData.email || '').toLowerCase();

        if (!userData.verified_email) {
            return res.status(401).json({ success: false, error: 'Email chưa xác thực' });
        }
        if (!ALLOWED_ADMIN_EMAILS.includes(email)) {
            console.warn(`🚫 [Admin] Từ chối email: ${email}`);
            return res.status(403).json({ success: false, error: `Email ${email} không có quyền admin` });
        }

        const token = await issueAdminToken(
            { username: email, email, name: userData.name, picture: userData.picture, role: 'admin', method: 'google' },
            '8h'
        );

        console.log(`✅ [Admin Login Redirect] ${email}`);
        res.json({ success: true, token, email });
    } catch (err) {
        console.error('❌ Lỗi đổi token Google:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 23: ADMIN STATS & REVENUE
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/admin/stats', requireAdminToken, async (req, res) => {
    try {
        const { rows: kycRows } = await pool.query("SELECT COUNT(*) FROM users WHERE kyc_status = 'pending'");
        const kycPending = Number(kycRows[0].count);
        const { rows: allUsers } = await pool.query(`
            SELECT username, full_name, status, balance, deposit_history, purchase_history
            FROM users
        `);
        const totalUsers = allUsers.length;
        const bannedUsers = allUsers.filter(u => String(u.status || 'active').toLowerCase() === 'banned').length;
        const activeUsers = Math.max(totalUsers - bannedUsers, 0);
        const totalBalance = allUsers.reduce((sum, user) => sum + (Number(user.balance) || 0), 0);

        let cashIn = 0, actualRevenue = 0, totalIncurred = 0;
        let monthlyRevenue = 0, monthlyIncurred = 0;
        const monthStart = new Date();
        monthStart.setUTCDate(1);
        monthStart.setUTCHours(0, 0, 0, 0);
        const spenderMap = new Map();

        allUsers.forEach(u => {
            const deposits = safeParseJSON(u.deposit_history);
            deposits.forEach(d => {
                const amt = Number(d.amount);
                const at = d.at || d.createdAt;
                const timestamp = at ? new Date(at).getTime() : NaN;
                if (d.method === 'refund_rejected_order' || d.method === 'admin_refund') {
                    if (Number.isFinite(amt) && amt > 0) {
                        totalIncurred += amt;
                        if (Number.isFinite(timestamp) && timestamp >= monthStart.getTime()) monthlyIncurred += amt;
                    }
                } else if ((d.status === 'success' || !d.status) && Number.isFinite(amt) && amt > 0) {
                    cashIn += amt;
                }
            });
            const purchases = safeParseJSON(u.purchase_history);
            const spent = purchases.reduce((s, p) => {
                const price = Number(p.price);
                if (!Number.isFinite(price) || price <= 0) return s;
                actualRevenue += price; 
                const at = p.purchasedAt || p.createdAt;
                const timestamp = at ? new Date(at).getTime() : NaN;
                if (Number.isFinite(timestamp) && timestamp >= monthStart.getTime()) {
                    monthlyRevenue += price;
                }
                return s + price;
            }, 0);
            spenderMap.set(u.username, { username: u.username, fullName: u.full_name, totalSpent: spent });
        });
        const { rows: orderRows } = await pool.query(`
            SELECT order_code, customer_name, customer_username, plan_name, amount, paid_amount,
                   status, created_at, paid_at
            FROM orders
        `);
        const { rows: walletServiceOrders } = await pool.query(`
            SELECT price_vnd, created_at, refunded_at, status
            FROM public.tiktok_channel_orders
            UNION ALL
            SELECT price_vnd, created_at, refunded_at, status
            FROM public.press_orders
            UNION ALL
            SELECT charge_vnd AS price_vnd, created_at, refunded_at, status
            FROM public.smm_orders
        `);
        const { rows: smmLedgerRows } = await pool.query(`
            SELECT COUNT(*) AS order_count,
                   COALESCE(SUM(CASE WHEN status <> 'rejected' THEN charge_vnd ELSE 0 END), 0) AS collected_vnd
            FROM public.smm_orders
        `);
        let walletServiceRevenue = 0;
        walletServiceOrders.forEach(order => {
            const amount = Number(order.price_vnd);
            if (!Number.isFinite(amount) || amount <= 0) return;
            const createdTimestamp = order.created_at ? new Date(order.created_at).getTime() : NaN;
            if (Number.isFinite(createdTimestamp)) {
                walletServiceRevenue += amount;
                if (createdTimestamp >= monthStart.getTime()) monthlyRevenue += amount;
            }
            const refundedTimestamp = order.refunded_at ? new Date(order.refunded_at).getTime() : NaN;
            if (Number.isFinite(refundedTimestamp)) {
                totalIncurred += amount;
                if (refundedTimestamp >= monthStart.getTime()) monthlyIncurred += amount;
            }
        });
        const totalOrders = orderRows.length + walletServiceOrders.length;
        const paidOrdersList = orderRows.filter(o => o.status === 'paid' || o.status === 'completed');
        const pendingOrdersList = orderRows.filter(o => o.status === 'pending');
        const underpaidOrdersList = orderRows.filter(o => o.status === 'underpaid');
        const rejectedOrdersList = orderRows.filter(o => o.status === 'rejected' || o.status === 'cancelled');
        const pendingAmount = pendingOrdersList.reduce((sum, o) => sum + Number(o.amount), 0);
        const completedServiceOrders = walletServiceOrders.filter(order =>
            ['completed', 'published'].includes(String(order.status || '').toLowerCase())
        ).length;
        const rejectedServiceOrders = walletServiceOrders.filter(order =>
            String(order.status || '').toLowerCase() === 'rejected'
        ).length;
        const pendingServiceOrders = walletServiceOrders.filter(order =>
            String(order.status || '').toLowerCase() === 'pending'
        ).length;
        const totalProcessedOrders = paidOrdersList.length + rejectedOrdersList.length +
            completedServiceOrders + rejectedServiceOrders;
        const successOrders = paidOrdersList.length + completedServiceOrders;
        const actualPerformance = totalProcessedOrders > 0
            ? Number(((successOrders / totalProcessedOrders) * 100).toFixed(1))
            : null;

        let orderRevenue = 0;
        paidOrdersList.forEach(o => {
            const amount = Number(o.paid_amount) > 0 ? Number(o.paid_amount) : Number(o.amount);
            if (!Number.isFinite(amount) || amount <= 0) return;
            orderRevenue += amount;
            const paidAt = o.paid_at || o.created_at;
            const timestamp = paidAt ? new Date(paidAt).getTime() : NaN;
            if (Number.isFinite(timestamp) && timestamp >= monthStart.getTime()) {
                monthlyRevenue += amount;
            }
        });
        const dailyRevenue = new Map();
        walletServiceOrders.forEach(order => {
            const at = order.created_at;
            if (!at) return;
            const date = new Date(at);
            const diffDays = (Date.now() - date.getTime()) / (1000 * 60 * 60 * 24);
            if (diffDays <= 7) {
                const key = date.toISOString().slice(0, 10);
                dailyRevenue.set(key, (dailyRevenue.get(key) || 0) + Number(order.price_vnd || 0));
            }
        });

        allUsers.forEach(u => {
            const purchases = safeParseJSON(u.purchase_history);
            purchases.forEach(p => {
                const at = p.purchasedAt || p.createdAt;
                if (!at) return;
                const date = new Date(at);
                const diffDays = (Date.now() - date.getTime()) / (1000 * 60 * 60 * 24);
                if (diffDays <= 7) {
                    const key = date.toISOString().slice(0, 10);
                    dailyRevenue.set(key, (dailyRevenue.get(key) || 0) + Number(p.price || 0));
                }
            });
        });
        paidOrdersList.forEach(o => {
            const at = o.paid_at || o.created_at;
            if (!at) return;
            const date = new Date(at);
            const diffDays = (Date.now() - date.getTime()) / (1000 * 60 * 60 * 24);
            if (diffDays <= 7) {
                const key = date.toISOString().slice(0, 10);
                const amount = Number(o.paid_amount) > 0 ? Number(o.paid_amount) : Number(o.amount);
                dailyRevenue.set(key, (dailyRevenue.get(key) || 0) + (Number(amount) || 0));
            }
        });
        const revenue7d = [];
        for (let i = 6; i >= 0; i--) {
            const d = new Date();
            d.setDate(d.getDate() - i);
            const key = d.toISOString().slice(0, 10);
            revenue7d.push({
                date: d.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit' }),
                revenue: dailyRevenue.get(key) || 0
            });
        }
        const recentOrders = orderRows
            .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
            .slice(0, 5)
            .map(o => ({
                orderCode: o.order_code, customerName: o.customer_name,
                planName: o.plan_name, amount: Number(o.amount), status: o.status
            }));
        const topSpenders = [...spenderMap.values()].sort((a, b) => b.totalSpent - a.totalSpent).slice(0, 5);
        let totalFeedbacks = null;
        try {
            const db = await readStorage();
            totalFeedbacks = Array.isArray(db.feedbacks) ? db.feedbacks.length : 0;
        } catch (feedbackError) {
            console.error('Không thể tải tổng phản hồi admin:', feedbackError.message);
        }
        const configuredCost = process.env.MONTHLY_FIXED_COST;
        const parsedInputCost = Number(configuredCost);
        const inputCostConfigured = configuredCost != null &&
            String(configuredCost).trim() !== '' &&
            Number.isFinite(parsedInputCost) &&
            parsedInputCost >= 0;
        const inputCost = inputCostConfigured ? parsedInputCost : null;
        const totalRealRevenue = actualRevenue + orderRevenue + walletServiceRevenue;
        const netProfit = inputCostConfigured ? monthlyRevenue - parsedInputCost - monthlyIncurred : null;
        const { rows: blockedIpCount } = await pool.query(
            'SELECT COUNT(*) FROM public.admin_ip_blocks WHERE active = TRUE'
        );
        res.json({
            success: true, 
            totalUsers, 
            activeUsers,
            bannedUsers,
            totalBalance,
            kycPending, 
            totalFeedbacks,
            totalFeedbacksAvailable: totalFeedbacks !== null,
            totalRevenue: totalRealRevenue,
            monthlyRevenue,
            cashIn, 
            incurred: totalIncurred,
            monthlyIncurred,
            netProfit, 
            inputCost, 
            inputCostConfigured,
            pendingAmount, 
            totalOrders,
            smmOrderCount: Number(smmLedgerRows[0].order_count) || 0,
            smmCollected: Number(smmLedgerRows[0].collected_vnd) || 0,
            blockedIps: Number(blockedIpCount[0].count) || 0,
            pendingOrders: pendingOrdersList.length,
            paidOrders: paidOrdersList.length,
            underpaidOrdersList: underpaidOrdersList.length,
            revenue7d,
            performance: actualPerformance,
            orderStatus: {
                paid: orderRows.filter(o => o.status === 'paid').length, 
                completed: orderRows.filter(o => o.status === 'completed').length + completedServiceOrders,
                pending: pendingOrdersList.length + pendingServiceOrders,
                underpaid: underpaidOrdersList.length, 
                rejected: rejectedOrdersList.length + rejectedServiceOrders,
                other: Math.max(0, totalOrders -
                    orderRows.filter(o => o.status === 'paid').length -
                    orderRows.filter(o => o.status === 'completed').length -
                    pendingOrdersList.length -
                    underpaidOrdersList.length -
                    rejectedOrdersList.length -
                    pendingServiceOrders -
                    completedServiceOrders -
                    rejectedServiceOrders)
            },
            recentOrders, topSpenders
        });
    } catch (err) {
        console.error('Admin stats error:', err);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra khi tính toán số liệu.' });
    }
});

function vietnamBusinessDate(date = new Date()) {
    return new Intl.DateTimeFormat('sv-SE', {
        timeZone: 'Asia/Ho_Chi_Minh',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
    }).format(date);
}

function parseAdminFinancialEntry(body) {
    const entryDate = String(body && body.entryDate || '').trim();
    const kind = String(body && body.kind || '').trim();
    const amount = Number(body && body.amount);
    const description = String(body && body.description || '').trim();
    const validDate = /^\d{4}-\d{2}-\d{2}$/.test(entryDate) &&
        !Number.isNaN(new Date(`${entryDate}T00:00:00.000Z`).getTime()) &&
        new Date(`${entryDate}T00:00:00.000Z`).toISOString().slice(0, 10) === entryDate;

    if (!validDate || entryDate > vietnamBusinessDate()) {
        throw new Error('Ngày phát sinh không hợp lệ hoặc nằm trong tương lai.');
    }
    if (!['input', 'other', 'tax'].includes(kind)) {
        throw new Error('Loại khoản chi không hợp lệ.');
    }
    if (!Number.isSafeInteger(amount) || amount <= 0) {
        throw new Error('Số tiền phải là số nguyên dương hợp lệ.');
    }
    if (description.length > 500) {
        throw new Error('Diễn giải không được vượt quá 500 ký tự.');
    }

    return { entryDate, kind, amount, description };
}

function serializeAdminFinancialEntry(row) {
    return {
        id: String(row.id),
        entryDate: row.entry_date instanceof Date
            ? row.entry_date.toISOString().slice(0, 10)
            : String(row.entry_date).slice(0, 10),
        kind: row.kind,
        amount: Number(row.amount),
        description: row.description || '',
        createdAt: row.created_at,
        updatedAt: row.updated_at || null
    };
}

app.post('/api/admin/accounting/expenses', requireAdminToken, async (req, res) => {
    let entry;
    try {
        entry = parseAdminFinancialEntry(req.body);
    } catch (error) {
        return res.status(400).json({ success: false, error: error.message });
    }

    try {
        const { rows } = await pool.query(
            `INSERT INTO public.admin_financial_entries
                (entry_date, kind, amount, description, created_by)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, entry_date, kind, amount, description, created_at, updated_at`,
            [entry.entryDate, entry.kind, entry.amount, entry.description, req.admin.username]
        );
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'financial_entry_created',
            'admin_financial_entry',
            String(rows[0].id),
            { entryDate: entry.entryDate, kind: entry.kind, amount: entry.amount }
        );
        res.status(201).json({
            success: true,
            entry: serializeAdminFinancialEntry(rows[0]),
            message: 'Đã lưu khoản phát sinh.',
            auditWarning
        });
    } catch (error) {
        console.error('Admin accounting expense create error:', error);
        res.status(500).json({ success: false, error: 'Không thể lưu khoản phát sinh.' });
    }
});

app.put('/api/admin/accounting/expenses/:id', requireAdminToken, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ success: false, error: 'Mã khoản phát sinh không hợp lệ.' });
    }

    let entry;
    try {
        entry = parseAdminFinancialEntry(req.body);
    } catch (error) {
        return res.status(400).json({ success: false, error: error.message });
    }

    try {
        const { rows } = await pool.query(
            `UPDATE public.admin_financial_entries
             SET entry_date = $2, kind = $3, amount = $4, description = $5,
                 updated_by = $6, updated_at = NOW()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, entry_date, kind, amount, description, created_at, updated_at`,
            [id, entry.entryDate, entry.kind, entry.amount, entry.description, req.admin.username]
        );
        if (!rows.length) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy khoản phát sinh.' });
        }
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'financial_entry_updated',
            'admin_financial_entry',
            String(id),
            { entryDate: entry.entryDate, kind: entry.kind, amount: entry.amount }
        );
        res.json({
            success: true,
            entry: serializeAdminFinancialEntry(rows[0]),
            message: 'Đã cập nhật khoản phát sinh.',
            auditWarning
        });
    } catch (error) {
        console.error('Admin accounting expense update error:', error);
        res.status(500).json({ success: false, error: 'Không thể cập nhật khoản phát sinh.' });
    }
});

app.delete('/api/admin/accounting/expenses/:id', requireAdminToken, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ success: false, error: 'Mã khoản phát sinh không hợp lệ.' });
    }

    try {
        const { rows } = await pool.query(
            `UPDATE public.admin_financial_entries
             SET deleted_by = $2, deleted_at = NOW()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, entry_date, kind, amount`,
            [id, req.admin.username]
        );
        if (!rows.length) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy khoản phát sinh.' });
        }
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'financial_entry_deleted',
            'admin_financial_entry',
            String(id),
            {
                entryDate: serializeAdminFinancialEntry(rows[0]).entryDate,
                kind: rows[0].kind,
                amount: Number(rows[0].amount)
            }
        );
        res.json({ success: true, message: 'Đã xóa khoản phát sinh khỏi báo cáo.', auditWarning });
    } catch (error) {
        console.error('Admin accounting expense delete error:', error);
        res.status(500).json({ success: false, error: 'Không thể xóa khoản phát sinh.' });
    }
});

app.post('/api/admin/revenue', requireAdminToken, async (req, res) => {
    try {
        const period = req.body && req.body.period ? String(req.body.period) : '7d';
        const periodDays = { '7d': 7, '30d': 30, '60d': 60, '90d': 90, all: 99999 };
        if (!Object.prototype.hasOwnProperty.call(periodDays, period)) {
            return res.status(400).json({ success: false, error: 'Khoảng thời gian không hợp lệ.' });
        }

        const cutoff = Date.now() - periodDays[period] * 24 * 60 * 60 * 1000;

        let purchaseRevenue = 0;
        let orderRevenue = 0;
        let tiktokRevenue = 0;
        let pressRevenue = 0;
        let smmRevenue = 0;
        let depositTotal = 0;
        let refundTotal = 0;
        const revenueByDay = new Map();
        const depositsByDay = new Map();
        const transactions = [];
        const cutoffIso = new Date(cutoff).toISOString();
        const addDailyAmount = (map, timestamp, amount) => {
            const key = new Date(timestamp).toISOString().slice(0, 10);
            map.set(key, (map.get(key) || 0) + amount);
        };

        const { rows: allUsers } = await pool.query(
            'SELECT username, deposit_history, purchase_history FROM users'
        );
        
        allUsers.forEach(u => {
            const deposits = safeParseJSON(u.deposit_history);
            deposits.forEach(d => {
                const at = d.at || d.createdAt;
                const timestamp = at ? new Date(at).getTime() : NaN;
                const method = String(d.method || '').toLowerCase();
                if (!Number.isFinite(timestamp) || timestamp < cutoff) return;

                const amt = Number(d.amount) || 0;
                if (!Number.isFinite(amt) || amt <= 0) return;

                if (method === 'refund_rejected_order' || method === 'admin_refund') {
                    refundTotal += amt;
                    transactions.push({
                        time: at,
                        username: u.username,
                        type: 'refund',
                        amount: amt,
                        desc: d.method === 'admin_refund' ? 'Hoàn đơn bởi quản trị' : 'Hoàn đơn bị từ chối'
                    });
                    return;
                }
                if (d.status && d.status !== 'success') return;
                depositTotal += amt;
                transactions.push({
                    time: at,
                    username: u.username,
                    type: 'deposit',
                    amount: amt,
                    desc: d.method || 'Nạp tiền vào ví'
                });
                addDailyAmount(depositsByDay, at, amt);
            });
            const purchases = safeParseJSON(u.purchase_history);
            purchases.forEach(p => {
                const at = p.purchasedAt || p.createdAt;
                const timestamp = at ? new Date(at).getTime() : NaN;
                if (!Number.isFinite(timestamp) || timestamp < cutoff) return;
                
                const amt = Number(p.price) || 0;
                if (!Number.isFinite(amt) || amt <= 0) return;
                purchaseRevenue += amt;
                
                transactions.push({ 
                    time: at, 
                    username: u.username, 
                    type: 'purchase', 
                    amount: amt, 
                    desc: p.productName || 'mua file' 
                });
                addDailyAmount(revenueByDay, at, amt);
            });
        });
        const { rows: orderRows } = await pool.query(
            `SELECT order_code, customer_username, customer_name, plan_name, amount, paid_amount,
                    COALESCE(paid_at, created_at) AS paid_at
             FROM public.orders
             WHERE status IN ('paid', 'completed')
               AND COALESCE(paid_at, created_at) >= $1`,
            [cutoffIso]
        );

        orderRows.forEach(o => {
            const amt = Number(o.paid_amount) > 0 ? Number(o.paid_amount) : Number(o.amount);
            if (!Number.isFinite(amt) || amt <= 0 || !o.paid_at) return;
            const at = o.paid_at; 
            
            orderRevenue += amt;
            
            transactions.push({ 
                time: at, 
                username: o.customer_username || o.customer_name || 'Khách', 
                type: 'order', 
                amount: amt, 
                desc: `Thanh toán ${o.order_code}: ${o.plan_name || 'Đơn dịch vụ'}` 
            });
            addDailyAmount(revenueByDay, at, amt);
        });

        const { rows: walletServiceOrders } = await pool.query(
            `SELECT 'tiktok'::text AS source, order_code, channel_title AS title,
                    customer_username, price_vnd, status, created_at, refunded_at
             FROM public.tiktok_channel_orders
             WHERE created_at >= $1 OR refunded_at >= $1
             UNION ALL
             SELECT 'press'::text AS source, order_code, publication_name AS title,
                    customer_username, price_vnd, status, created_at, refunded_at
             FROM public.press_orders
             WHERE created_at >= $1 OR refunded_at >= $1
             UNION ALL
             SELECT 'smm'::text AS source, order_code, service_name AS title,
                    customer_username, charge_vnd AS price_vnd, status, created_at, refunded_at
             FROM public.smm_orders
             WHERE created_at >= $1 OR refunded_at >= $1`,
            [cutoffIso]
        );
        walletServiceOrders.forEach(order => {
            const amount = Number(order.price_vnd);
            if (!Number.isFinite(amount) || amount <= 0) return;
            const createdAt = new Date(order.created_at).getTime();
            if (Number.isFinite(createdAt) && createdAt >= cutoff) {
                if (order.source === 'tiktok') tiktokRevenue += amount;
                else if (order.source === 'press') pressRevenue += amount;
                else smmRevenue += amount;
                transactions.push({
                    time: order.created_at,
                    username: order.customer_username,
                    type: order.source,
                    amount,
                    desc: `${order.order_code}: ${order.title || 'Đơn dịch vụ'} (${order.status})`
                });
                addDailyAmount(revenueByDay, order.created_at, amount);
            }
            const refundedAt = order.refunded_at ? new Date(order.refunded_at).getTime() : NaN;
            if (Number.isFinite(refundedAt) && refundedAt >= cutoff) {
                refundTotal += amount;
                transactions.push({
                    time: order.refunded_at,
                    username: order.customer_username,
                    type: 'refund',
                    amount,
                    desc: `Hoàn đơn ${order.order_code}`
                });
            }
        });

        const buildChart = map => {
            if (period === '7d' || period === '30d' || period === '60d') {
                const count = periodDays[period];
                const result = [];
                for (let index = count - 1; index >= 0; index--) {
                    const date = new Date();
                    date.setUTCHours(0, 0, 0, 0);
                    date.setUTCDate(date.getUTCDate() - index);
                    const key = date.toISOString().slice(0, 10);
                    result.push({
                        label: date.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit', timeZone: 'UTC' }),
                        value: map.get(key) || 0
                    });
                }
                return result;
            }
            if (period === '90d') {
                const today = new Date();
                today.setUTCHours(0, 0, 0, 0);
                today.setUTCDate(today.getUTCDate() - ((today.getUTCDay() + 6) % 7));
                const weeks = new Map();
                map.forEach((value, key) => {
                    const date = new Date(`${key}T00:00:00Z`);
                    date.setUTCDate(date.getUTCDate() - ((date.getUTCDay() + 6) % 7));
                    const weekKey = date.toISOString().slice(0, 10);
                    weeks.set(weekKey, (weeks.get(weekKey) || 0) + value);
                });
                const result = [];
                for (let index = 12; index >= 0; index--) {
                    const date = new Date(today);
                    date.setUTCDate(date.getUTCDate() - index * 7);
                    const key = date.toISOString().slice(0, 10);
                    result.push({
                        label: date.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit', timeZone: 'UTC' }),
                        value: weeks.get(key) || 0
                    });
                }
                return result;
            }
            const months = new Map();
            map.forEach((value, key) => {
                const month = key.slice(0, 7);
                months.set(month, (months.get(month) || 0) + value);
            });
            return [...months.entries()].sort((left, right) => left[0].localeCompare(right[0])).slice(-24).map(([month, value]) => {
                const date = new Date(`${month}-01T00:00:00Z`);
                return {
                    label: date.toLocaleDateString('vi-VN', { month: '2-digit', year: '2-digit', timeZone: 'UTC' }),
                    value
                };
            });
        };
        const totalRevenue = purchaseRevenue + orderRevenue + tiktokRevenue + pressRevenue + smmRevenue;
        const periodOrderCount = transactions.filter(transaction =>
            ['purchase', 'order', 'tiktok', 'press', 'smm'].includes(transaction.type)
        ).length;
        const expenseFromDate = vietnamBusinessDate(new Date(cutoff));
        const expenseToDate = vietnamBusinessDate();
        const [expenseTotalsResult, expenseEntriesResult] = await Promise.all([
            pool.query(
                `SELECT kind, COALESCE(SUM(amount), 0)::text AS total
                 FROM public.admin_financial_entries
                 WHERE entry_date BETWEEN $1::date AND $2::date
                   AND deleted_at IS NULL
                 GROUP BY kind`,
                [expenseFromDate, expenseToDate]
            ),
            pool.query(
                `SELECT id, entry_date, kind, amount, description, created_at, updated_at
                 FROM public.admin_financial_entries
                 WHERE entry_date BETWEEN $1::date AND $2::date
                   AND deleted_at IS NULL
                 ORDER BY entry_date DESC, id DESC
                 LIMIT 200`,
                [expenseFromDate, expenseToDate]
            )
        ]);
        const expenseTotals = { input: 0, other: 0, tax: 0 };
        expenseTotalsResult.rows.forEach(row => {
            if (Object.prototype.hasOwnProperty.call(expenseTotals, row.kind)) {
                expenseTotals[row.kind] = Number(row.total) || 0;
            }
        });
        const incurredTotal = expenseTotals.other + expenseTotals.tax;
        transactions.sort((a, b) => new Date(b.time) - new Date(a.time));

        res.json({
            success: true,
            totalRevenue,
            netRevenue: totalRevenue - refundTotal,
            periodOrderCount,
            purchaseRevenue,
            orderRevenue,
            tiktokRevenue,
            pressRevenue,
            smmRevenue,
            depositTotal,
            refundTotal,
            inputCostTotal: expenseTotals.input,
            otherCostTotal: expenseTotals.other,
            taxTotal: expenseTotals.tax,
            incurredTotal,
            financialEntries: expenseEntriesResult.rows.map(serializeAdminFinancialEntry),
            chartData: buildChart(revenueByDay),
            depositChartData: buildChart(depositsByDay),
            chartScope: period === '7d' ? '7 ngày' : period === '30d' ? '30 ngày' : period === '60d' ? '60 ngày' : period === '90d' ? '13 tuần' : '24 tháng gần nhất',
            transactions: transactions.slice(0, 500)
        });
    } catch (err) {
        console.error('Admin revenue error:', err);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra khi tải dữ liệu doanh thu.' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 24: ORDERS
   ═══════════════════════════════════════════════════════════════════════════ */

const PCMB_ORDER_PLANS = Object.freeze({
    basic: Object.freeze({ name: 'TỐI ƯU CƠ BẢN', amount: 250000 }),
    advanced: Object.freeze({ name: 'TỐI ƯU NÂNG CAO', amount: 450000 }),
    pro: Object.freeze({ name: 'TỐI ƯU CHUYÊN SÂU', amount: 550000 })
});

app.get('/api/public/packages', (req, res) => {
    const packages = Object.entries(PCMB_ORDER_PLANS).map(([id, plan]) => ({
        id,
        name: plan.name,
        description: 'Tối ưu hóa PC, thanh toán bằng ví chính sau khi nhập thông tin thiết bị.',
        price: plan.amount,
        type: 'optimizer'
    }));
    return res.json({ success: true, data: packages });
});

const PCMB_ORDER_OPTIONS = Object.freeze({
    default: Object.freeze({ name: 'Mặc định', extras: Object.freeze({ basic: 0, advanced: 0, pro: 0 }) }),
    tool: Object.freeze({ name: 'Kèm tool', extras: Object.freeze({ basic: 50000, advanced: 100000, pro: 150000 }) }),
    tutorial: Object.freeze({ name: 'Kèm tool + TUT/HDSD', extras: Object.freeze({ basic: 75000, advanced: 150000, pro: 200000 }) })
});

async function createPcmbOrder(req, res) {
    let client;
    let transactionOpen = false;
    try {
        const { plan } = req.body || {};
        const packageOption = String((req.body && req.body.packageOption) || 'default');
        const customerPhone = String((req.body && req.body.customerPhone) || '').trim();
        const remoteTool = String((req.body && req.body.remoteTool) || '').trim();
        const remoteId = String((req.body && req.body.remoteId) || '').trim();
        const remotePass = String((req.body && req.body.remotePass) || '').trim();

        const selectedPlan = typeof plan === 'string' && Object.prototype.hasOwnProperty.call(PCMB_ORDER_PLANS, plan)
            ? PCMB_ORDER_PLANS[plan]
            : null;
        if (!selectedPlan) {
            return res.status(400).json({ success: false, error: 'Gói dịch vụ không hợp lệ' });
        }
        const selectedOption = Object.prototype.hasOwnProperty.call(PCMB_ORDER_OPTIONS, packageOption)
            ? PCMB_ORDER_OPTIONS[packageOption]
            : null;
        if (!selectedOption) {
            return res.status(400).json({ success: false, error: 'Tùy chọn gói không hợp lệ' });
        }
        const optionExtra = selectedOption.extras[plan];
        if (!Number.isSafeInteger(optionExtra) || optionExtra < 0) {
            return res.status(400).json({ success: false, error: 'Tùy chọn gói không hợp lệ' });
        }
        const totalAmount = selectedPlan.amount + optionExtra;
        const planName = `${selectedPlan.name} · ${selectedOption.name}`;

        if (!customerPhone || !remoteTool || !remoteId || !remotePass) {
            return res.status(400).json({ success: false, error: 'Thiếu thông tin đơn hàng' });
        }

        const phoneClean = customerPhone.replace(/[^0-9]/g, '');
        const telegramUsername = /^@?[A-Za-z][A-Za-z0-9_]{4,31}$/.test(customerPhone);
        if ((phoneClean.length < 10 || phoneClean.length > 11) && !telegramUsername) {
            return res.status(400).json({ success: false, error: 'Nhập số điện thoại 10-11 số hoặc username Telegram hợp lệ.' });
        }

        if (remoteTool === 'UltraView') {
            if (!/^[0-9]{9,12}$/.test(remoteId)) {
                return res.status(400).json({ success: false, error: 'UltraView ID không hợp lệ' });
            }
            if (String(remotePass).length < 4) {
                return res.status(400).json({ success: false, error: 'UltraView Password quá ngắn' });
            }
        } else if (remoteTool === 'AnyDesk') {
            const adIdClean = String(remoteId).replace(/\s/g, '');
            if (!/^[0-9]{9,10}$/.test(adIdClean)) {
                return res.status(400).json({ success: false, error: 'AnyDesk ID không hợp lệ' });
            }
            if (remotePass && remotePass !== 'Không có' && String(remotePass).length < 4) {
                return res.status(400).json({ success: false, error: 'AnyDesk Password quá ngắn' });
            }
        } else {
            return res.status(400).json({ success: false, error: 'Ứng dụng hỗ trợ không hợp lệ' });
        }

        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        const { rows: users } = await client.query(
            `SELECT username, full_name, balance
             FROM users
             WHERE LOWER(username) = LOWER($1)
             FOR UPDATE`,
            [req.username]
        );
        const dbUser = users[0];
        if (!dbUser) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });
        }

        const { rows: updatedUsers } = await client.query(
            `UPDATE users
             SET balance = balance - $1
             WHERE LOWER(username) = LOWER($2) AND balance >= $1
             RETURNING balance`,
            [totalAmount, dbUser.username]
        );
        if (!updatedUsers.length) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Số dư ví không đủ để thanh toán gói này' });
        }

        const orderCode = generateOrderCode();
        const randomPart = generateSecureRandomToken(6, '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ');
        const key = `TYON-${plan.toUpperCase()}-${randomPart}-${orderCode.slice(-6)}`;
        const paidAt = new Date().toISOString();
        const transactionId = `WALLET_${orderCode}`;
        const newOrder = {
            orderCode,
            key,
            plan,
            planName,
            customerName: dbUser.full_name || dbUser.username,
            amount: totalAmount,
            status: 'paid',
            createdAt: paidAt,
            paidAt,
            paidAmount: totalAmount,
            transactionId,
            sepayTransactionId: null,
            confirmedBy: 'wallet',
            note: `Thanh toán bằng ví chính · ${selectedOption.name}.`,
            customerUsername: dbUser.username,
            customerPhone,
            remoteTool,
            remoteId,
            remotePass
        };

        await client.query(`
            INSERT INTO orders (order_code, key, plan, plan_name, customer_name, amount,
                                status, created_at, paid_at, paid_amount, transaction_id,
                                sepay_transaction_id, confirmed_by, note,
                                customer_username, customer_phone, remote_tool, remote_id, remote_pass)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
        `, [
            newOrder.orderCode, newOrder.key, newOrder.plan, newOrder.planName,
            newOrder.customerName, newOrder.amount, newOrder.status, newOrder.createdAt,
            newOrder.paidAt, newOrder.paidAmount, newOrder.transactionId,
            newOrder.sepayTransactionId, newOrder.confirmedBy, newOrder.note,
            newOrder.customerUsername, newOrder.customerPhone, newOrder.remoteTool,
            newOrder.remoteId, newOrder.remotePass
        ]);

        await recordAffiliateCommission(client, {
            buyerUsername: dbUser.username,
            sourceOrderId: `optimizer:${orderCode}`,
            category: 'optimizer',
            grossAmount: totalAmount
        });

        await client.query('COMMIT');
        transactionOpen = false;

        void notifyAdminNewPaidOrder(newOrder).catch(error => {
            console.error(`[TG] Không thể thông báo đơn ví ${orderCode}:`, error.message);
        });
        return res.json({
            success: true,
            orderCode,
            amount: totalAmount,
            packageOption,
            planName,
            balanceAfter: Number(updatedUsers[0].balance),
            transactionId
        });
    } catch (err) {
        if (transactionOpen && client) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Lỗi rollback thanh toán gói tối ưu:', rollbackError.message);
            }
        }
        console.error('Lỗi thanh toán gói tối ưu bằng ví:', err);
        return res.status(500).json({ success: false, error: 'Không thể thanh toán gói bằng ví lúc này' });
    } finally {
        if (client) client.release();
    }
}

app.post('/api/create-order', requireUserSession, requireActiveUser, createPcmbOrder);
app.post('/api/create-optimizer-order', requireUserSession, requireActiveUser, createPcmbOrder);

app.get('/api/order-status/:orderCode', requireUserSession, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const { orderCode } = req.params;
        const { rows } = await pool.query(
            `SELECT order_code, status, key, amount, paid_amount, paid_at, plan_name, note
             FROM orders
             WHERE order_code = $1 AND LOWER(customer_username) = LOWER($2)
             LIMIT 1`,
            [orderCode, req.username]
        );
        if (rows.length === 0) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng' });
        }
        const o = rows[0];
        
        res.json({
            success: true, 
            orderCode: o.order_code, 
            status: o.status,
            key: (o.status === 'paid' || o.status === 'completed') ? o.key : null,
            amount: Number(o.amount), 
            paidAmount: Number(o.paid_amount || 0),
            paidAt: o.paid_at, 
            planName: o.plan_name,
            note: o.note || ''
        });
    } catch (err) {
        console.error('Lỗi check order:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.get('/api/user/orders', requireUserSession, async (req, res) => {
    try {
        res.set('Cache-Control', 'no-store');
        const maxOrderHistory = 120;
        const orderType = String(req.query.type || '');
        const loadAllOrders = String(req.query.all || '').toLowerCase() === 'true';
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const limit = loadAllOrders
            ? maxOrderHistory
            : Number.isFinite(requestedLimit)
                ? Math.min(Math.max(requestedLimit, 1), maxOrderHistory)
                : maxOrderHistory;
        const planFilter = orderType === 'optimizer'
            ? "AND plan IN ('basic', 'advanced', 'pro')"
            : '';
        if (orderType === 'optimizer') {
            const { rows } = await pool.query(
                `SELECT order_code, key, plan, plan_name, amount, status, created_at, system_note,
                        customer_phone, remote_tool, remote_id
                 FROM orders
                 WHERE LOWER(customer_username) = LOWER($1)
                 ${planFilter}
                 ORDER BY created_at DESC
                 LIMIT $2`,
                [req.username, limit]
            );
            return res.json({
                success: true,
                data: rows.map(order => ({
                    orderCode: order.order_code,
                    plan: order.plan,
                    key: order.key || '',
                    planName: order.plan_name,
                    amount: Number(order.amount) || 0,
                    status: order.status,
                    createdAt: order.created_at,
                    systemNote: order.system_note || '',
                    canViewDetails: Boolean(order.key),
                    customerPhone: order.customer_phone || '',
                    remoteTool: order.remote_tool || '',
                    remoteId: order.remote_id || ''
                }))
            });
        }

        const [accountOrders, tiktokOrders, pressOrders, smmOrders, autoMxhOrders, userRows] = await Promise.all([
            pool.query(
                `WITH order_numbers AS (
                    SELECT order_code,
                           ROW_NUMBER() OVER (ORDER BY created_at ASC, order_code ASC) AS order_number
                    FROM public.orders
                 )
                 SELECT order_numbers.order_number, order_row.order_code, order_row.key,
                        order_row.plan, order_row.system_note,
                        order_row.plan_name, order_row.amount, order_row.status, order_row.created_at,
                        order_row.customer_phone, order_row.remote_tool, order_row.remote_id
                 FROM public.orders AS order_row
                 LEFT JOIN order_numbers ON order_numbers.order_code = order_row.order_code
                 WHERE LOWER(order_row.customer_username) = LOWER($1)
                 ORDER BY order_row.created_at DESC, order_row.order_code DESC
                 LIMIT $2`,
                [req.username, limit]
            ),
            pool.query(
                `SELECT id, order_code, channel_title, category, followers, likes,
                        price_vnd, status, admin_note, refunded_at, created_at
                 FROM public.tiktok_channel_orders
                 WHERE LOWER(customer_username) = LOWER($1)
                 ORDER BY created_at DESC
                 LIMIT $2`,
                [req.username, limit]
            ),
            pool.query(
                `SELECT id, order_code, publication_name, title, price_vnd,
                        status, admin_note, refunded_at, created_at
                 FROM public.press_orders
                 WHERE LOWER(customer_username) = LOWER($1)
                 ORDER BY created_at DESC
                 LIMIT $2`,
                [req.username, limit]
            ),
            pool.query(
                `SELECT id, order_code, platform, service_name, target_url, quantity,
                        charge_vnd, status, admin_note, refunded_at, created_at
                 FROM public.smm_orders
                 WHERE LOWER(customer_username) = LOWER($1)
                 ORDER BY created_at DESC
                 LIMIT $2`,
                [req.username, limit]
            ),
            pool.query(
                `SELECT id, product_name, variant_name, amount, status, admin_note,
                        refunded_at, created_at
                 FROM public.automxh_api_orders
                 WHERE LOWER(username) = LOWER($1)
                 ORDER BY created_at DESC
                 LIMIT $2`,
                [req.username, limit]
            ),
            pool.query(
                `SELECT purchase_history FROM public.users
                 WHERE LOWER(username) = LOWER($1)
                 LIMIT 1`,
                [req.username]
            )
        ]);

        const data = [];
        const knownOrderCodes = new Set();
        const autoMxhOrderIds = new Set(autoMxhOrders.rows.map(order => String(order.id)));
        const addOrder = order => {
            const code = String(order.orderCode || '').trim();
            if (code) {
                const normalizedCode = code.toLowerCase();
                if (knownOrderCodes.has(normalizedCode)) return;
                knownOrderCodes.add(normalizedCode);
            }
            data.push(order);
        };

        accountOrders.rows.forEach(order => addOrder({
            orderCode: String(order.order_code || ''),
            displayCode: String(order.order_code || ''),
            key: order.key || '',
            canViewDetails: Boolean(order.key),
            systemNote: order.system_note || '',
            plan: order.plan,
            planName: order.plan_name,
            amount: Number(order.amount) || 0,
            status: order.status,
            createdAt: order.created_at,
            customerPhone: order.customer_phone || '',
            remoteTool: order.remote_tool || '',
            remoteId: order.remote_id || '',
            type: ['basic', 'advanced', 'pro'].includes(String(order.plan || '').toLowerCase()) ? 'optimizer' : 'order',
            source: ['basic', 'advanced', 'pro'].includes(String(order.plan || '').toLowerCase()) ? 'optimizer' : 'order',
            category: ['basic', 'advanced', 'pro'].includes(String(order.plan || '').toLowerCase()) ? 'Tối ưu hóa máy tính' : 'Dịch vụ'
        }));

        tiktokOrders.rows.forEach(order => addOrder({
            orderCode: String(order.order_code || ''),
            displayCode: String(order.order_code || ''),
            planName: order.channel_title || 'Kênh TikTok',
            amount: Number(order.price_vnd) || 0,
            status: order.refunded_at ? 'refunded' : order.status,
            systemNote: order.admin_note || '',
            createdAt: order.created_at,
            refundedAt: order.refunded_at || null,
            type: 'tiktok',
            source: 'tiktok',
            category: 'Kênh TikTok',
            followers: Number(order.followers) || 0,
            likes: Number(order.likes) || 0
        }));

        pressOrders.rows.forEach(order => addOrder({
            orderCode: String(order.order_code || ''),
            displayCode: String(order.order_code || ''),
            planName: [order.publication_name, order.title].filter(Boolean).join(' · ') || 'Dịch vụ lên báo',
            amount: Number(order.price_vnd) || 0,
            status: order.refunded_at ? 'refunded' : order.status,
            systemNote: order.admin_note || '',
            createdAt: order.created_at,
            refundedAt: order.refunded_at || null,
            type: 'press',
            source: 'press',
            category: 'Dịch vụ lên báo'
        }));

        smmOrders.rows.forEach(order => addOrder({
            orderCode: String(order.order_code || ''),
            displayCode: String(order.order_code || ''),
            planName: [order.platform, order.service_name].filter(Boolean).join(' · ') || 'Đơn tăng tương tác',
            amount: Number(order.charge_vnd) || 0,
            status: order.refunded_at ? 'refunded' : order.status,
            systemNote: order.admin_note || '',
            createdAt: order.created_at,
            refundedAt: order.refunded_at || null,
            type: 'smm',
            source: 'smm',
            category: 'Tăng tương tác',
            quantity: Number(order.quantity) || 0,
            targetUrl: order.target_url || ''
        }));

        autoMxhOrders.rows.forEach(order => addOrder({
            orderCode: `AX-${order.id}`,
            displayCode: `AX-${order.id}`,
            planName: [order.product_name, order.variant_name].filter(Boolean).join(' — ') || 'Đơn API AutoMXH',
            amount: Number(order.amount) || 0,
            status: order.refunded_at ? 'refunded' : order.status,
            systemNote: order.admin_note || '',
            createdAt: order.created_at,
            refundedAt: order.refunded_at || null,
            type: 'automxh',
            source: 'automxh',
            category: 'Auto MXH'
        }));

        const purchaseHistory = userRows.length
            ? safeParseJSON(userRows[0].purchase_history, [])
            : [];
        if (Array.isArray(purchaseHistory)) {
            purchaseHistory.forEach((purchase, index) => {
                if (!purchase || typeof purchase !== 'object') return;
                const source = String(purchase.source || purchase.serviceType || '').toLowerCase();
                const productId = String(purchase.productId || '').toLowerCase();
                const linkedAutoMxhId = String(purchase.orderId || purchase.order_id || '');
                if (linkedAutoMxhId && autoMxhOrderIds.has(linkedAutoMxhId)) return;

                const orderCode = String(
                    purchase.orderCode || purchase.order_code || purchase.purchaseId ||
                    (linkedAutoMxhId && (source.includes('automxh') || productId.startsWith('automxh-')) ? `AX-${linkedAutoMxhId}` : '') ||
                    `PUR-${index + 1}`
                );
                const isTyonShopPurchase = source.includes('tyon-shop') || source.includes('tyon_shop') || productId.startsWith('tyon-shop');
                const purchaseKey = String(purchase.key || purchase.licenseKey || purchase.license_key || '');
                const isVibeCodePurchase = /vibe[\s_-]*code|^VC[-_]/i.test(
                    `${source} ${purchase.productName || ''} ${purchase.planName || ''} ${orderCode}`
                );
                const hasProfessionalCodeFormat = /^[A-Z0-9]{2,4}-[A-Z0-9]{8}-[A-Z0-9]{6}$/i.test(orderCode);
                const codeSeed = String(purchase.purchaseId || orderCode);
                const codeHash = isTyonShopPurchase && !hasProfessionalCodeFormat
                    ? crypto.createHash('sha256').update(`tyon-shop:${codeSeed}`).digest('hex').toUpperCase()
                    : '';
                const displayCode = codeHash
                    ? `TC-${codeHash.slice(0, 8)}-${codeHash.slice(8, 14)}`
                    : orderCode;
                addOrder({
                    orderCode,
                    displayCode,
                    key: purchaseKey,
                    canViewDetails: Boolean(purchaseKey) || isTyonShopPurchase || isVibeCodePurchase,
                    planName: purchase.productName || purchase.planName || 'Mua hàng',
                    amount: Number(purchase.price ?? purchase.amount ?? purchase.charge_vnd) || 0,
                    status: purchase.status || 'completed',
                    createdAt: purchase.purchasedAt || purchase.createdAt || purchase.created_at || null,
                    type: source || 'purchase',
                    source: source || 'purchase',
                    category: source.includes('tyon-shop') ? 'TyonCao Shop' :
                        (source.includes('automxh') || productId.startsWith('automxh-') ? 'Auto MXH' :
                            (productId.includes('blue-tick') ? 'Tài khoản' : (purchase.category || 'Mua hàng')))
                });
            });
        }

        data.sort((left, right) => new Date(right.createdAt || 0).getTime() - new Date(left.createdAt || 0).getTime());
        const latestOrders = data.slice(0, limit);
        return res.json({
            success: true,
            data: latestOrders,
            total: latestOrders.length,
            maxOrders: maxOrderHistory
        });
    } catch (err) {
        console.error('Lỗi lấy đơn hàng người dùng:', err.message);
        return res.status(500).json({ success: false, error: 'Không thể tải đơn hàng.' });
    }
});

const claudeUsageCheckLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 12,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Bạn kiểm tra quá nhiều lần. Vui lòng thử lại sau.' }
});

async function requestAnthropicAccountApi(pathname, apiKey, params = {}, beta = false) {
    const url = new URL(`https://api.anthropic.com${pathname}`);
    for (const [name, value] of Object.entries(params)) {
        if (Array.isArray(value)) value.forEach(item => url.searchParams.append(name, String(item)));
        else if (value !== undefined && value !== null && value !== '') url.searchParams.set(name, String(value));
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 20000);
    try {
        const response = await fetch(url, {
            method: 'GET',
            headers: {
                'Accept': 'application/json',
                'anthropic-version': '2026-10-21',
                'x-api-key': apiKey,
                ...(beta ? { 'anthropic-beta': 'analytics-usage-cost-2026-08-24' } : {})
            },
            signal: controller.signal
        });
        const text = await response.text();
        let data = {};
        try { data = text ? JSON.parse(text) : {}; } catch (_) { data = {}; }
        if (!response.ok) {
            const error = new Error('Anthropic API request failed.');
            error.status = response.status;
            error.providerErrorType = data && data.error && data.error.type;
            throw error;
        }
        return data;
    } finally {
        clearTimeout(timeoutId);
    }
}

function anthropicKeyHintMatches(secret, hint) {
    if (typeof secret !== 'string' || typeof hint !== 'string' || !hint.includes('...')) return false;
    const [prefix, suffix] = hint.split('...');
    return Boolean(prefix && suffix && secret.startsWith(prefix) && secret.endsWith(suffix));
}

async function findAnthropicKeyMetadata(apiKey) {
    const records = [];
    let afterId = '';
    for (let page = 0; page < 5; page += 1) {
        const params = { limit: 1000 };
        if (afterId) params.after_id = afterId;
        const data = await requestAnthropicAccountApi('/v1/organizations/api_keys', apiKey, params);
        const pageRecords = Array.isArray(data.data) ? data.data : [];
        records.push(...pageRecords);
        const matched = pageRecords.find(record => anthropicKeyHintMatches(apiKey, record.partial_key_hint));
        if (matched) return { available: true, matched, records };
        if (!data.has_more || !data.last_id) break;
        afterId = String(data.last_id);
    }
    return { available: true, matched: null, records };
}

function claudeAnalyticsRange() {
    const ending = new Date();
    ending.setUTCHours(0, 0, 0, 0);
    ending.setUTCDate(ending.getUTCDate() + 1);
    const starting = new Date(ending);
    starting.setUTCDate(starting.getUTCDate() - 30);
    return { starting_at: starting.toISOString(), ending_at: ending.toISOString() };
}

function anthropicAnalyticsDaily(usageReport, costReport) {
    const byDay = new Map();
    const getDay = date => {
        const day = String(date || '').slice(0, 10);
        if (!byDay.has(day)) byDay.set(day, {
            date: day,
            requests: 0,
            inputTokens: 0,
            outputTokens: 0,
            totalTokens: 0,
            costUsd: 0
        });
        return byDay.get(day);
    };

    for (const item of (Array.isArray(usageReport.data) ? usageReport.data : [])) {
        const row = getDay(item.starting_at);
        const usage = item.usage || {};
        const cacheCreation = usage.cache_creation || {};
        const cacheTokens = Object.values(cacheCreation).reduce((sum, value) => sum + (Number(value) || 0), 0);
        const inputTokens = (Number(usage.uncached_input_tokens) || 0) +
            (Number(usage.cache_read_input_tokens) || 0) + cacheTokens;
        const outputTokens = Number(usage.output_tokens) || 0;
        row.requests += Number(usage.requests) || 0;
        row.inputTokens += inputTokens;
        row.outputTokens += outputTokens;
        row.totalTokens += Number(usage.total_tokens) || (inputTokens + outputTokens);
    }

    for (const item of (Array.isArray(costReport.data) ? costReport.data : [])) {
        const row = getDay(item.starting_at);
        const amount = Number(item.cost && item.cost.amount) || 0;
        row.costUsd += amount / 100;
    }

    return [...byDay.values()].sort((a, b) => a.date.localeCompare(b.date));
}

function legacyAnthropicUsageDaily(report) {
    const byDay = new Map();
    for (const bucket of (Array.isArray(report.data) ? report.data : [])) {
        const date = String(bucket.starting_at || '').slice(0, 10);
        if (!date) continue;
        const row = byDay.get(date) || { date, requests: 0, inputTokens: 0, outputTokens: 0, totalTokens: 0, costUsd: 0 };
        for (const usage of (Array.isArray(bucket.results) ? bucket.results : [])) {
            const cacheCreation = usage.cache_creation || {};
            const cacheTokens = Object.values(cacheCreation).reduce((sum, value) => sum + (Number(value) || 0), 0);
            const inputTokens = (Number(usage.uncached_input_tokens) || 0) + (Number(usage.cache_read_input_tokens) || 0) + cacheTokens;
            const outputTokens = Number(usage.output_tokens) || 0;
            row.inputTokens += inputTokens;
            row.outputTokens += outputTokens;
            row.totalTokens += inputTokens + outputTokens;
        }
        byDay.set(date, row);
    }
    return [...byDay.values()].sort((a, b) => a.date.localeCompare(b.date));
}

app.post('/api/ai-agent/claude-usage', requireUserSession, requireActiveUser, claudeUsageCheckLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const apiKey = String(req.body && req.body.apiKey || '').trim();
    if (!/^sk-ant-[A-Za-z0-9_-]{16,}$/.test(apiKey) || apiKey.length > 300) {
        return res.status(400).json({ success: false, error: 'API Key Claude không đúng định dạng.' });
    }

    try {
        // Validate the exact key first. It is never written to logs or persistent storage.
        await requestAnthropicAccountApi('/v1/models', apiKey, { limit: 1 });
    } catch (error) {
        if (error.status === 401) {
            return res.status(401).json({ success: false, error: 'API Key không hợp lệ, đã bị thu hồi hoặc hết hạn.' });
        }
        if (error.status === 429) {
            return res.status(429).json({ success: false, error: 'Anthropic đang giới hạn yêu cầu. Vui lòng thử lại sau.' });
        }
        if (error.name === 'AbortError') {
            return res.status(504).json({ success: false, error: 'Anthropic phản hồi quá thời gian chờ.' });
        }
        return res.status(502).json({ success: false, error: 'Không thể kết nối Anthropic để xác thực API Key.' });
    }

    let metadata = { available: false, matched: null, records: [] };
    try {
        metadata = await findAnthropicKeyMetadata(apiKey);
    } catch (_) {
        // A valid workspace-scoped key may not have organization key-list permissions.
    }

    const matchedKey = metadata.matched;
    const keyId = matchedKey && typeof matchedKey.id === 'string' ? matchedKey.id : '';
    const keyStatus = String(matchedKey && matchedKey.status || 'active');
    if (keyStatus !== 'active') {
        const message = keyStatus === 'expired' ? 'API Key đã hết hạn.' : 'API Key đang bị vô hiệu hóa hoặc đã lưu trữ.';
        return res.status(401).json({ success: false, error: message });
    }

    const range = claudeAnalyticsRange();
    if (keyId) {
        const analyticsParams = {
            ...range,
            time_bucket_width: '1d',
            order_by: 'time',
            order: 'asc',
            limit: 1000,
            'api_key_ids[]': [keyId]
        };
        try {
            const [usageReport, costReport] = await Promise.all([
                requestAnthropicAccountApi('/v1/organizations/analytics/usage', apiKey, analyticsParams, true),
                requestAnthropicAccountApi('/v1/organizations/analytics/cost', apiKey, analyticsParams, true)
            ]);
            const daily = anthropicAnalyticsDaily(usageReport, costReport);
            const summary = daily.reduce((total, day) => ({
                requests: total.requests + day.requests,
                inputTokens: total.inputTokens + day.inputTokens,
                outputTokens: total.outputTokens + day.outputTokens,
                totalTokens: total.totalTokens + day.totalTokens,
                costUsd: total.costUsd + day.costUsd
            }), { requests: 0, inputTokens: 0, outputTokens: 0, totalTokens: 0, costUsd: 0 });
            return res.json({
                success: true,
                data: {
                    key: { valid: true, status: keyStatus, expiresAt: matchedKey.expires_at || null, metadataAvailable: true },
                    summary: { ...summary, requestsAvailable: true, costAvailable: true },
                    daily,
                    refreshedAt: usageReport.data_refreshed_at || null,
                    message: 'Kiểm tra thành công: key, Usage, Cost.'
                }
            });
        } catch (error) {
            if (error.name === 'AbortError') {
                return res.status(504).json({ success: false, error: 'Báo cáo Usage/Cost phản hồi quá thời gian chờ.' });
            }
            if (error.status === 429) {
                return res.status(429).json({ success: false, error: 'Anthropic đang giới hạn truy vấn Usage/Cost. Vui lòng thử lại sau.' });
            }
            if (error.status !== 403 && error.status !== 400) {
                return res.status(502).json({ success: false, error: 'Không thể tải báo cáo Usage/Cost từ Anthropic.' });
            }
        }
    }

    // The legacy Usage API accepts organization-scoped personal/service keys and can filter by key ID.
    // It does not provide per-key request counts or per-key cost, so those values remain explicitly unavailable.
    if (keyId) {
        try {
            const legacyUsage = await requestAnthropicAccountApi('/v1/organizations/usage_report/messages', apiKey, {
                ...range,
                bucket_width: '1d',
                limit: 31,
                'api_key_ids[]': [keyId]
            });
            const daily = legacyAnthropicUsageDaily(legacyUsage);
            const summary = daily.reduce((total, day) => ({
                inputTokens: total.inputTokens + day.inputTokens,
                outputTokens: total.outputTokens + day.outputTokens,
                totalTokens: total.totalTokens + day.totalTokens
            }), { inputTokens: 0, outputTokens: 0, totalTokens: 0 });
            return res.json({
                success: true,
                data: {
                    key: { valid: true, status: keyStatus, expiresAt: matchedKey.expires_at || null, metadataAvailable: true },
                    summary: { requests: 0, costUsd: 0, ...summary, requestsAvailable: false, costAvailable: false },
                    daily,
                    refreshedAt: null,
                    message: 'Key còn hoạt động. Anthropic chỉ trả token usage cho key này; quyền hiện tại chưa cho xem request/cost.'
                }
            });
        } catch (error) {
            if (error.status === 429) {
                return res.status(429).json({ success: false, error: 'Anthropic đang giới hạn truy vấn Usage. Vui lòng thử lại sau.' });
            }
            if (error.status === 401) {
                return res.status(401).json({ success: false, error: 'API Key không còn quyền truy cập báo cáo Usage.' });
            }
        }
    }

    return res.json({
        success: true,
        data: {
            key: {
                valid: true,
                status: 'active',
                expiresAt: matchedKey && matchedKey.expires_at || null,
                metadataAvailable: Boolean(matchedKey)
            },
            summary: { requests: 0, inputTokens: 0, outputTokens: 0, totalTokens: 0, costUsd: 0, requestsAvailable: false, costAvailable: false },
            daily: [],
            refreshedAt: null,
            message: 'Key đang hoạt động. Key hiện tại chưa có quyền xem báo cáo Usage/Cost theo key.'
        }
    });
});

const assistantChatLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 12,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Bạn gửi tin nhắn quá nhanh. Vui lòng chờ một chút.' }
});

const ASSISTANT_SYSTEM_INSTRUCTIONS = [
    'Bạn là trợ lý tư vấn dịch vụ của TYON CAO MMO. Trả lời bằng tiếng Việt, ngắn gọn, thân thiện và thực tế.',
    'Tư vấn các dịch vụ: Tăng Tương Tác, Auto MXH, Tick Xanh, Kênh TikTok, Quản lý Zalo, VPS, Proxy Cloud, Proxy Ngoại, Đấu API, AI Agent, Web Service, Dịch vụ lên báo, Forum MMO, Việc Làm, khóa học MMO, khóa học Code, Tài Nguyên.',
    'Hỏi thêm nền tảng, mục tiêu, số lượng, khu vực và ngân sách nếu thông tin chưa đủ. Chỉ báo giá hoặc tồn kho khi dữ liệu được cung cấp trong cuộc trò chuyện; không tự tạo giá, số dư, trạng thái đơn hay cam kết kết quả.',
    'Không yêu cầu người dùng gửi mật khẩu, OTP, cookie hoặc API key. Không tự đặt hàng, thanh toán hay thay đổi tài khoản. Dẫn người dùng tới trang dịch vụ hoặc hỗ trợ khi cần xác nhận thông tin riêng.',
    'Nếu câu hỏi yêu cầu kiểm tra đơn hàng hoặc số dư cá nhân, hướng dẫn người dùng mở mục tương ứng trong tài khoản; không đoán dữ liệu cá nhân.'
].join(' ');

app.post('/api/assistant/chat', requireUserSession, requireActiveUser, assistantChatLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const apiKey = String(process.env.AI_ASSISTANT_API_KEY || '').trim();
    if (!apiKey) {
        return res.status(503).json({ success: false, code: 'AI_NOT_CONFIGURED', error: 'Trợ lý đang dùng chế độ tư vấn dự phòng.' });
    }

    const rawMessages = req.body && req.body.messages;
    if (!Array.isArray(rawMessages) || rawMessages.length === 0) {
        return res.status(400).json({ success: false, error: 'Hãy nhập nội dung cần tư vấn.' });
    }
    const messages = rawMessages.slice(-12).map(item => ({
        role: item && item.role === 'assistant' ? 'assistant' : 'user',
        content: String(item && item.content || '').trim().slice(0, 2000)
    })).filter(item => item.content);
    if (!messages.length || messages.reduce((sum, item) => sum + item.content.length, 0) > 9000) {
        return res.status(400).json({ success: false, error: 'Nội dung trò chuyện quá dài. Hãy rút gọn rồi thử lại.' });
    }

    const baseUrl = String(process.env.AI_ASSISTANT_BASE_URL || 'https://api.openai.com/v1').trim().replace(/\/+$/, '');
    const model = String(process.env.AI_ASSISTANT_MODEL || 'gpt-6.2-sol').trim();
    let parsedBase;
    try { parsedBase = new URL(baseUrl); } catch (_) {
        return res.status(500).json({ success: false, error: 'Cấu hình địa chỉ AI không hợp lệ.' });
    }
    if (parsedBase.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(parsedBase.hostname)) {
        return res.status(500).json({ success: false, error: 'Địa chỉ AI phải dùng HTTPS.' });
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 25000);
    try {
        const providerResponse = await fetch(`${baseUrl}/responses`, {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${apiKey}`,
                'Content-Type': 'application/json',
                'Accept': 'application/json'
            },
            body: JSON.stringify({
                model,
                instructions: ASSISTANT_SYSTEM_INSTRUCTIONS,
                input: messages,
                max_output_tokens: 700,
                store: false
            }),
            signal: controller.signal
        });
        const providerText = await providerResponse.text();
        let providerData = {};
        try { providerData = providerText ? JSON.parse(providerText) : {}; } catch (_) { providerData = {}; }
        if (!providerResponse.ok) {
            const status = providerResponse.status === 429 ? 503 : 502;
            return res.status(status).json({ success: false, code: 'AI_PROVIDER_UNAVAILABLE', error: 'Trợ lý AI đang tạm bận; đã bật tư vấn dự phòng.' });
        }

        const reply = typeof providerData.output_text === 'string'
            ? providerData.output_text.trim()
            : (Array.isArray(providerData.output) ? providerData.output : [])
                .filter(item => item && item.type === 'message')
                .flatMap(item => Array.isArray(item.content) ? item.content : [])
                .filter(item => item && item.type === 'output_text' && typeof item.text === 'string')
                .map(item => item.text)
                .join('\n')
                .trim();
        if (!reply) return res.status(502).json({ success: false, code: 'AI_EMPTY_REPLY', error: 'Trợ lý chưa tạo được câu trả lời; đã bật tư vấn dự phòng.' });
        return res.json({ success: true, reply });
    } catch (error) {
        const timeout = error && error.name === 'AbortError';
        return res.status(timeout ? 504 : 503).json({
            success: false,
            code: timeout ? 'AI_TIMEOUT' : 'AI_PROVIDER_UNAVAILABLE',
            error: timeout ? 'Trợ lý phản hồi chậm; đã bật tư vấn dự phòng.' : 'Không kết nối được trợ lý AI; đã bật tư vấn dự phòng.'
        });
    } finally {
        clearTimeout(timeoutId);
    }
});

function serializePressOrder(order) {
    return {
        id: Number(order.id),
        order_code: order.order_code,
        customer_username: order.customer_username || null,
        publication_id: Number(order.publication_id),
        publication_key: order.publication_key,
        publication_name: order.publication_name,
        publication_url: order.publication_url || null,
        title: order.title,
        contact: order.contact,
        customer_note: order.customer_note || '',
        docx_filename: order.docx_filename || null,
        has_docx: Boolean(order.docx_object_key),
        price_vnd: Number(order.price_vnd) || 0,
        status: order.status,
        admin_note: order.admin_note || '',
        refunded_at: order.refunded_at || null,
        created_at: order.created_at,
        updated_at: order.updated_at
    };
}

function serializeTikTokChannelOrder(order) {
    return {
        id: String(order.id),
        order_code: String(order.order_code || ''),
        channel_id: Number(order.channel_id),
        channel_title: String(order.channel_title || ''),
        channel_username: String(order.channel_username || ''),
        category: String(order.category || ''),
        market: String(order.market || 'VN'),
        followers: Number(order.followers) || 0,
        likes: Number(order.likes) || 0,
        price_vnd: Number(order.price_vnd) || 0,
        status: String(order.status || 'pending'),
        admin_note: String(order.admin_note || ''),
        created_at: order.created_at,
        updated_at: order.updated_at
    };
}

function serializeSmmService(service) {
    return {
        id: Number(service.id),
        platform: String(service.platform || ''),
        name: String(service.name || ''),
        description: String(service.description || ''),
        price_per_1000_vnd: Number(service.price_per_1000_vnd) || 0,
        min_quantity: Number(service.min_quantity) || 0,
        max_quantity: Number(service.max_quantity) || 0,
        display_order: Number(service.display_order) || 0,
        status: String(service.status || 'active')
    };
}

function serializeSmmOrder(order) {
    return {
        id: String(order.id),
        order_code: String(order.order_code || ''),
        customer_username: String(order.customer_username || ''),
        service_id: Number(order.service_id),
        platform: String(order.platform || ''),
        service_name: String(order.service_name || ''),
        target_url: String(order.target_url || ''),
        quantity: Number(order.quantity) || 0,
        price_per_1000_vnd: Number(order.price_per_1000_vnd) || 0,
        charge_vnd: Number(order.charge_vnd) || 0,
        status: String(order.status || 'pending'),
        admin_note: String(order.admin_note || ''),
        refunded_at: order.refunded_at || null,
        created_at: order.created_at,
        updated_at: order.updated_at
    };
}

function serializeBlogPost(post) {
    return {
        id: String(post.id),
        slug: String(post.slug || ''),
        title: String(post.title || ''),
        excerpt: String(post.excerpt || ''),
        content_markdown: String(post.content_markdown || ''),
        status: String(post.status || 'draft'),
        created_by: String(post.created_by || ''),
        published_at: post.published_at || null,
        created_at: post.created_at,
        updated_at: post.updated_at
    };
}

function serializeBlogPreview(post) {
    return {
        id: String(post.id),
        slug: String(post.slug || ''),
        title: String(post.title || ''),
        excerpt: String(post.excerpt || ''),
        published_at: post.published_at || null
    };
}

function parseBlogPostInput(body) {
    const slug = String(body && body.slug || '').trim().toLowerCase();
    const title = String(body && body.title || '').trim();
    const excerpt = String(body && body.excerpt || '').trim();
    const content = String(body && body.content_markdown || '').trim();
    const status = String(body && body.status || 'draft').trim();
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug) || slug.length > 180) {
        return { error: 'Đường dẫn bài viết chỉ gồm chữ thường không dấu, số và dấu gạch ngang.' };
    }
    if (title.length < 5 || title.length > 200 || excerpt.length > 600 ||
        content.length < 20 || content.length > 50000 ||
        !['draft', 'published', 'archived'].includes(status)) {
        return { error: 'Tiêu đề, mô tả, nội dung hoặc trạng thái bài viết không hợp lệ.' };
    }
    if (status === 'published' && !excerpt) {
        return { error: 'Bài viết cần có mô tả ngắn trước khi xuất bản.' };
    }
    return { value: { slug, title, excerpt, content, status } };
}

app.get('/api/blog/posts', async (req, res) => {
    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const limit = Number.isFinite(requestedLimit) ? Math.min(Math.max(requestedLimit, 1), 100) : 30;
    try {
        const { rows } = await pool.query(
            `SELECT id, slug, title, excerpt, published_at
             FROM public.blog_posts
             WHERE status = 'published'
             ORDER BY published_at DESC
             LIMIT $1`,
            [limit]
        );
        res.set('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
        return res.json({ success: true, data: rows.map(serializeBlogPreview) });
    } catch (error) {
        console.error('Không thể tải bài viết blog:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải bài viết.' });
    }
});

app.get('/api/blog/posts/:slug', async (req, res) => {
    const slug = String(req.params.slug || '').trim().toLowerCase();
    try {
        const { rows } = await pool.query(
            `SELECT id, slug, title, excerpt, content_markdown, status,
                    created_by, published_at, created_at, updated_at
             FROM public.blog_posts
             WHERE slug = $1 AND status = 'published'
             LIMIT 1`,
            [slug]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy bài viết.' });
        res.set('Cache-Control', 'public, max-age=60, stale-while-revalidate=300');
        return res.json({ success: true, data: serializeBlogPost(rows[0]) });
    } catch (error) {
        console.error('Không thể tải chi tiết bài viết:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải bài viết.' });
    }
});

app.get('/api/admin/blog/posts', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, slug, title, excerpt, content_markdown, status,
                    created_by, published_at, created_at, updated_at
             FROM public.blog_posts
             ORDER BY updated_at DESC
             LIMIT 200`
        );
        return res.json({ success: true, data: rows.map(serializeBlogPost) });
    } catch (error) {
        console.error('Không thể tải bài viết CMS:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách bài viết.' });
    }
});

app.post('/api/admin/blog/posts', requireAdminToken, async (req, res) => {
    const parsed = parseBlogPostInput(req.body);
    if (parsed.error) return res.status(400).json({ success: false, error: parsed.error });
    try {
        const { rows } = await pool.query(
            `INSERT INTO public.blog_posts (slug, title, excerpt, content_markdown, status, published_at, created_by)
             VALUES ($1,$2,$3,$4,$5,CASE WHEN $5='published' THEN NOW() ELSE NULL END,$6)
             RETURNING id, slug, title, excerpt, content_markdown, status,
                       created_by, published_at, created_at, updated_at`,
            [
                parsed.value.slug, parsed.value.title, parsed.value.excerpt,
                parsed.value.content, parsed.value.status, req.admin.username
            ]
        );
        return res.status(201).json({ success: true, data: serializeBlogPost(rows[0]) });
    } catch (error) {
        if (error.code === '23505') return res.status(409).json({ success: false, error: 'Đường dẫn bài viết đã được sử dụng.' });
        console.error('Không thể tạo bài viết CMS:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo bài viết.' });
    }
});

app.patch('/api/admin/blog/posts/:postId', requireAdminToken, async (req, res) => {
    const postId = Number(req.params.postId);
    const parsed = parseBlogPostInput(req.body);
    if (!Number.isSafeInteger(postId) || postId < 1 || parsed.error) {
        return res.status(400).json({ success: false, error: parsed.error || 'Mã bài viết không hợp lệ.' });
    }
    try {
        const { rows } = await pool.query(
            `UPDATE public.blog_posts
             SET slug=$1, title=$2, excerpt=$3, content_markdown=$4, status=$5,
                 published_at=CASE
                    WHEN $5='published' THEN COALESCE(published_at, NOW())
                    ELSE NULL
                 END,
                 updated_at=NOW()
             WHERE id=$6
             RETURNING id, slug, title, excerpt, content_markdown, status,
                       created_by, published_at, created_at, updated_at`,
            [
                parsed.value.slug, parsed.value.title, parsed.value.excerpt,
                parsed.value.content, parsed.value.status, postId
            ]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy bài viết.' });
        return res.json({ success: true, data: serializeBlogPost(rows[0]) });
    } catch (error) {
        if (error.code === '23505') return res.status(409).json({ success: false, error: 'Đường dẫn bài viết đã được sử dụng.' });
        console.error('Không thể cập nhật bài viết CMS:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật bài viết.' });
    }
});

const blogDraftLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 6,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Đã tạo quá nhiều bản nháp AI. Vui lòng thử lại sau.' }
});

app.post('/api/admin/blog/generate-draft', requireAdminToken, blogDraftLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const apiKey = String(process.env.AI_ASSISTANT_API_KEY || '').trim();
    if (!apiKey) return res.status(503).json({ success: false, error: 'Chưa cấu hình nhà cung cấp AI trên máy chủ.' });
    const topic = String(req.body && req.body.topic || '').trim();
    const keywords = String(req.body && req.body.keywords || '').trim();
    if (topic.length < 5 || topic.length > 300 || keywords.length > 500) {
        return res.status(400).json({ success: false, error: 'Chủ đề cần từ 5–300 ký tự; từ khóa tối đa 500 ký tự.' });
    }
    const baseUrl = String(process.env.AI_ASSISTANT_BASE_URL || 'https://api.openai.com/v1').trim().replace(/\/+$/, '');
    const model = String(process.env.AI_ASSISTANT_MODEL || 'gpt-6.2-sol').trim();
    let parsedBase;
    try { parsedBase = new URL(baseUrl); } catch (_) {
        return res.status(500).json({ success: false, error: 'Cấu hình địa chỉ AI không hợp lệ.' });
    }
    if (parsedBase.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(parsedBase.hostname)) {
        return res.status(500).json({ success: false, error: 'Địa chỉ AI phải dùng HTTPS.' });
    }
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 45000);
    try {
        const providerResponse = await fetch(`${baseUrl}/responses`, {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${apiKey}`,
                'Content-Type': 'application/json',
                Accept: 'application/json'
            },
            body: JSON.stringify({
                model,
                instructions: 'Viết bản nháp blog tiếng Việt hữu ích, trung thực, không bịa số liệu, giá, kết quả hoặc nguồn trích dẫn. Chỉ trả JSON hợp lệ với các trường title, excerpt, content_markdown. Nội dung Markdown thuần, không HTML, gồm tiêu đề và các mục rõ ràng. Trả lời độc lập, không bao gồm markdown code fence.',
                input: `Chủ đề: ${topic}\nTừ khóa gợi ý: ${keywords || 'không có'}`,
                max_output_tokens: 2400,
                store: false
            }),
            signal: controller.signal
        });
        const text = await providerResponse.text();
        let providerData = {};
        try { providerData = text ? JSON.parse(text) : {}; } catch (_) { providerData = {}; }
        if (!providerResponse.ok) {
            const status = providerResponse.status === 429 ? 503 : 502;
            return res.status(status).json({ success: false, error: 'Nhà cung cấp AI không thể tạo bản nháp lúc này.' });
        }
        const outputText = typeof providerData.output_text === 'string'
            ? providerData.output_text.trim()
            : (Array.isArray(providerData.output) ? providerData.output : [])
                .filter(item => item && item.type === 'message')
                .flatMap(item => Array.isArray(item.content) ? item.content : [])
                .filter(item => item && item.type === 'output_text' && typeof item.text === 'string')
                .map(item => item.text)
                .join('\n')
                .trim();
        let draft;
        try {
            draft = JSON.parse(outputText);
        } catch (_) {
            return res.status(502).json({ success: false, error: 'AI trả về bản nháp sai định dạng. Hãy thử lại.' });
        }
        const result = {
            title: String(draft.title || '').trim().slice(0, 200),
            excerpt: String(draft.excerpt || '').trim().slice(0, 600),
            content_markdown: String(draft.content_markdown || '').trim().slice(0, 50000)
        };
        if (result.title.length < 5 || result.excerpt.length < 10 || result.content_markdown.length < 20) {
            return res.status(502).json({ success: false, error: 'AI trả về nội dung chưa đầy đủ. Hãy thử lại.' });
        }
        return res.json({ success: true, data: result });
    } catch (error) {
        const timeout = error && error.name === 'AbortError';
        console.error('Không thể tạo bản nháp blog bằng AI:', timeout ? 'timeout' : error.message);
        return res.status(timeout ? 504 : 503).json({
            success: false,
            error: timeout ? 'AI phản hồi quá thời gian chờ.' : 'Không thể kết nối dịch vụ AI.'
        });
    } finally {
        clearTimeout(timeoutId);
    }
});

app.get('/api/smm/services', async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, platform, name, description, price_per_1000_vnd,
                    min_quantity, max_quantity, display_order, status
             FROM public.smm_service_catalog
             WHERE status = 'active'
             ORDER BY display_order, platform, name`
        );
        res.set('Cache-Control', 'no-store');
        return res.json({ success: true, data: rows.map(serializeSmmService) });
    } catch (error) {
        console.error('Không thể tải catalog SMM:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách dịch vụ SMM.' });
    }
});

app.get('/api/smm/orders', requireUserSession, async (req, res) => {
    try {
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const limit = Number.isFinite(requestedLimit) ? Math.min(Math.max(requestedLimit, 1), 50) : 30;
        const { rows } = await pool.query(
            `SELECT id, order_code, customer_username, service_id, platform, service_name,
                    target_url, quantity, price_per_1000_vnd, charge_vnd, status,
                    admin_note, refunded_at, created_at, updated_at
             FROM public.smm_orders
             WHERE LOWER(customer_username) = LOWER($1)
             ORDER BY created_at DESC
             LIMIT $2`,
            [req.username, limit]
        );
        return res.json({ success: true, data: rows.map(serializeSmmOrder) });
    } catch (error) {
        console.error('Không thể tải đơn SMM:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải lịch sử đơn SMM.' });
    }
});

app.post('/api/smm/orders', requireUserSession, requireActiveUser, async (req, res) => {
    const serviceId = Number(req.body && req.body.service_id);
    const quantity = Number(req.body && req.body.quantity);
    const targetUrl = typeof (req.body && req.body.target_url) === 'string'
        ? req.body.target_url.trim()
        : '';
    const requestKey = typeof (req.body && req.body.request_key) === 'string'
        ? req.body.request_key.trim()
        : '';
    if (!Number.isSafeInteger(serviceId) || serviceId <= 0 ||
        !Number.isSafeInteger(quantity) || quantity <= 0 ||
        targetUrl.length > 2048 ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(requestKey)) {
        return res.status(400).json({ success: false, error: 'Thông tin dịch vụ, số lượng, liên kết hoặc mã yêu cầu không hợp lệ.' });
    }
    let parsedTarget;
    try {
        parsedTarget = new URL(targetUrl);
    } catch (_) {
        return res.status(400).json({ success: false, error: 'Hãy nhập liên kết mục tiêu hợp lệ.' });
    }
    if (!['http:', 'https:'].includes(parsedTarget.protocol) || parsedTarget.username || parsedTarget.password) {
        return res.status(400).json({ success: false, error: 'Liên kết mục tiêu phải dùng HTTP/HTTPS và không chứa thông tin đăng nhập.' });
    }
    const requestHash = crypto.createHash('sha256')
        .update(JSON.stringify({ serviceId, quantity, targetUrl }))
        .digest('hex');

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        await client.query(
            'SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))',
            [String(req.username).toLowerCase(), requestKey]
        );
        const { rows: previousOrders } = await client.query(
            `SELECT id, order_code, customer_username, service_id, platform, service_name,
                    target_url, quantity, price_per_1000_vnd, charge_vnd, status,
                    admin_note, refunded_at, request_hash, created_at, updated_at
             FROM public.smm_orders
             WHERE LOWER(customer_username) = LOWER($1) AND request_key = $2
             FOR UPDATE`,
            [req.username, requestKey]
        );
        if (previousOrders.length) {
            if (previousOrders[0].request_hash !== requestHash) {
                const error = new Error('Mã yêu cầu đã được sử dụng cho nội dung khác.');
                error.statusCode = 409;
                throw error;
            }
            const { rows: balanceRows } = await client.query(
                'SELECT balance FROM users WHERE LOWER(username) = LOWER($1)',
                [req.username]
            );
            await client.query('COMMIT');
            transactionOpen = false;
            return res.json({
                success: true,
                repeated: true,
                message: 'Yêu cầu này đã được ghi nhận trước đó.',
                data: {
                    balance_after: balanceRows.length ? Number(balanceRows[0].balance) : null,
                    order: serializeSmmOrder(previousOrders[0])
                }
            });
        }

        const { rows: serviceRows } = await client.query(
            `SELECT id, platform, name, price_per_1000_vnd, min_quantity, max_quantity
             FROM public.smm_service_catalog
             WHERE id = $1 AND status = 'active'
             FOR SHARE`,
            [serviceId]
        );
        const service = serviceRows[0];
        if (!service) {
            const error = new Error('Dịch vụ không tồn tại hoặc đã tạm ngưng.');
            error.statusCode = 404;
            throw error;
        }
        if (quantity < Number(service.min_quantity) || quantity > Number(service.max_quantity)) {
            const error = new Error(`Số lượng phải từ ${service.min_quantity} đến ${service.max_quantity}.`);
            error.statusCode = 400;
            throw error;
        }
        const rate = BigInt(service.price_per_1000_vnd);
        const charge = (BigInt(quantity) * rate + 999n) / 1000n;
        if (charge <= 0n || charge > BigInt(Number.MAX_SAFE_INTEGER)) {
            const error = new Error('Giá đơn vượt giới hạn hỗ trợ.');
            error.statusCode = 400;
            throw error;
        }

        const { rows: userRows } = await client.query(
            `SELECT username, balance FROM users
             WHERE LOWER(username) = LOWER($1)
             FOR UPDATE`,
            [req.username]
        );
        const user = userRows[0];
        if (!user) {
            const error = new Error('Không tìm thấy tài khoản.');
            error.statusCode = 404;
            throw error;
        }
        const { rows: updatedUsers } = await client.query(
            `UPDATE users SET balance = balance - $1
             WHERE LOWER(username) = LOWER($2) AND balance >= $1
             RETURNING balance`,
            [charge.toString(), user.username]
        );
        if (!updatedUsers.length) {
            const error = new Error('Số dư ví không đủ. Vui lòng nạp thêm tiền.');
            error.statusCode = 400;
            throw error;
        }

        const orderCode = `SMM-${generateOrderCode().slice(3)}`;
        const { rows: inserted } = await client.query(
            `INSERT INTO public.smm_orders (
                order_code, customer_username, request_key, request_hash, service_id, platform,
                service_name, target_url, quantity, price_per_1000_vnd, charge_vnd, status
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'pending')
             RETURNING id, order_code, customer_username, service_id, platform,
                       service_name, target_url, quantity, price_per_1000_vnd, charge_vnd,
                       status, admin_note, refunded_at, created_at, updated_at`,
            [
                orderCode, user.username, requestKey, requestHash, service.id, service.platform,
                service.name, targetUrl, quantity, service.price_per_1000_vnd, charge.toString()
            ]
        );
        const notice = `Đơn SMM ${orderCode} đã thanh toán và đang chờ admin xử lý thủ công.`;
        await insertUserNotification(client, {
            username: user.username,
            title: 'Đã tạo đơn SMM — đang chờ xử lý',
            contentHtml: `<p>${escapeHtml(notice)}</p>`,
            contentText: notice,
            type: 'order',
            targetUrl: '/user/orders.html'
        });
        await client.query('COMMIT');
        transactionOpen = false;

        return res.status(201).json({
            success: true,
            message: 'Đã tạo đơn SMM và trừ tiền ví. Đơn sẽ được admin xử lý thủ công.',
            data: {
                balance_after: Number(updatedUsers[0].balance),
                order: serializeSmmOrder(inserted[0])
            }
        });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); }
            catch (rollbackError) { console.error('Rollback đơn SMM thất bại:', rollbackError.message); }
        }
        if (error.statusCode) return res.status(error.statusCode).json({ success: false, error: error.message });
        if (error.code === '23505') {
            return res.status(409).json({ success: false, error: 'Mã yêu cầu đã được sử dụng. Hãy tải lại lịch sử đơn.' });
        }
        console.error('Lỗi tạo đơn SMM:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo đơn SMM. Vui lòng thử lại.' });
    } finally {
        if (client) client.release();
    }
});

function parseSmmServiceInput(body) {
    const platform = String(body && body.platform || '').trim();
    const name = String(body && body.name || '').trim();
    const description = String(body && body.description || '').trim();
    const price = Number(body && body.price_per_1000_vnd);
    const minQuantity = Number(body && body.min_quantity);
    const maxQuantity = Number(body && body.max_quantity);
    const displayOrder = Number(body && body.display_order || 0);
    const status = String(body && body.status || 'active').trim();
    if (platform.length < 2 || platform.length > 40 ||
        name.length < 3 || name.length > 160 ||
        description.length > 2000 ||
        !Number.isSafeInteger(price) || price <= 0 ||
        !Number.isSafeInteger(minQuantity) || minQuantity < 1 ||
        !Number.isSafeInteger(maxQuantity) || maxQuantity < minQuantity || maxQuantity > 10000000 ||
        !Number.isSafeInteger(displayOrder) || displayOrder < 0 ||
        !['active', 'inactive'].includes(status)) {
        return { error: 'Thông tin dịch vụ không hợp lệ. Kiểm tra giá, số lượng, thứ tự và trạng thái.' };
    }
    return {
        value: {
            platform,
            name,
            description,
            price_per_1000_vnd: price,
            min_quantity: minQuantity,
            max_quantity: maxQuantity,
            display_order: displayOrder,
            status
        }
    };
}

app.get('/api/admin/smm/services', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, platform, name, description, price_per_1000_vnd,
                    min_quantity, max_quantity, display_order, status
             FROM public.smm_service_catalog
             ORDER BY display_order, platform, name`
        );
        return res.json({ success: true, data: rows.map(serializeSmmService) });
    } catch (error) {
        console.error('Không thể tải catalog SMM admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải catalog SMM.' });
    }
});

app.post('/api/admin/smm/services', requireAdminToken, async (req, res) => {
    const parsed = parseSmmServiceInput(req.body);
    if (parsed.error) return res.status(400).json({ success: false, error: parsed.error });
    try {
        const { rows } = await pool.query(
            `INSERT INTO public.smm_service_catalog (
                platform, name, description, price_per_1000_vnd,
                min_quantity, max_quantity, display_order, status
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             RETURNING id, platform, name, description, price_per_1000_vnd,
                       min_quantity, max_quantity, display_order, status`,
            [
                parsed.value.platform, parsed.value.name, parsed.value.description,
                parsed.value.price_per_1000_vnd, parsed.value.min_quantity,
                parsed.value.max_quantity, parsed.value.display_order, parsed.value.status
            ]
        );
        return res.status(201).json({ success: true, data: serializeSmmService(rows[0]) });
    } catch (error) {
        console.error('Không thể tạo dịch vụ SMM:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo dịch vụ SMM.' });
    }
});

app.patch('/api/admin/smm/services/:serviceId', requireAdminToken, async (req, res) => {
    const serviceId = Number(req.params.serviceId);
    const parsed = parseSmmServiceInput(req.body);
    if (!Number.isSafeInteger(serviceId) || serviceId <= 0 || parsed.error) {
        return res.status(400).json({ success: false, error: parsed.error || 'Mã dịch vụ không hợp lệ.' });
    }
    try {
        const { rows } = await pool.query(
            `UPDATE public.smm_service_catalog
             SET platform=$1, name=$2, description=$3, price_per_1000_vnd=$4,
                 min_quantity=$5, max_quantity=$6, display_order=$7, status=$8, updated_at=NOW()
             WHERE id=$9
             RETURNING id, platform, name, description, price_per_1000_vnd,
                       min_quantity, max_quantity, display_order, status`,
            [
                parsed.value.platform, parsed.value.name, parsed.value.description,
                parsed.value.price_per_1000_vnd, parsed.value.min_quantity,
                parsed.value.max_quantity, parsed.value.display_order, parsed.value.status,
                serviceId
            ]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy dịch vụ SMM.' });
        return res.json({ success: true, data: serializeSmmService(rows[0]) });
    } catch (error) {
        console.error('Không thể cập nhật dịch vụ SMM:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật dịch vụ SMM.' });
    }
});

app.get('/api/admin/smm/orders', requireAdminToken, async (req, res) => {
    const status = String(req.query.status || '');
    const allowedStatuses = ['pending', 'processing', 'completed', 'rejected'];
    try {
        const { rows } = await pool.query(
            `SELECT id, order_code, customer_username, service_id, platform, service_name,
                    target_url, quantity, price_per_1000_vnd, charge_vnd, status,
                    admin_note, refunded_at, created_at, updated_at
             FROM public.smm_orders
             WHERE ($1 = '' OR status = $1)
             ORDER BY created_at DESC
             LIMIT 200`,
            [allowedStatuses.includes(status) ? status : '']
        );
        return res.json({ success: true, data: rows.map(serializeSmmOrder) });
    } catch (error) {
        console.error('Không thể tải hàng đợi SMM:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải hàng đợi SMM.' });
    }
});

app.patch('/api/admin/smm/orders/:orderId', requireAdminToken, async (req, res) => {
    const orderId = Number(req.params.orderId);
    const nextStatus = String(req.body && req.body.status || '').trim();
    const adminNote = String(req.body && req.body.admin_note || '').trim();
    if (!Number.isSafeInteger(orderId) || orderId < 1 ||
        !['processing', 'completed', 'rejected'].includes(nextStatus) ||
        adminNote.length > 2000) {
        return res.status(400).json({ success: false, error: 'Trạng thái, mã đơn hoặc ghi chú không hợp lệ.' });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows } = await client.query(
            `SELECT id, order_code, customer_username, charge_vnd, status
             FROM public.smm_orders
             WHERE id=$1
             FOR UPDATE`,
            [orderId]
        );
        const order = rows[0];
        if (!order) {
            const error = new Error('Không tìm thấy đơn SMM.');
            error.statusCode = 404;
            throw error;
        }
        if (['completed', 'rejected'].includes(order.status) && nextStatus !== order.status) {
            const error = new Error('Đơn đã kết thúc và không thể đổi trạng thái.');
            error.statusCode = 409;
            throw error;
        }
        if (nextStatus === 'completed' && order.status === 'pending') {
            const error = new Error('Hãy chuyển đơn sang đang xử lý trước khi hoàn thành.');
            error.statusCode = 409;
            throw error;
        }

        let refundedAt = null;
        if (nextStatus === 'rejected' && order.status !== 'rejected') {
            const { rowCount } = await client.query(
                `UPDATE users SET balance = balance + $1
                 WHERE LOWER(username) = LOWER($2)`,
                [order.charge_vnd, order.customer_username]
            );
            if (!rowCount) {
                const error = new Error('Không tìm thấy tài khoản để hoàn tiền cho đơn.');
                error.statusCode = 409;
                throw error;
            }
            refundedAt = new Date().toISOString();
        }

        const { rows: updated } = await client.query(
            `UPDATE public.smm_orders
             SET status=$1, admin_note=$2, refunded_at=COALESCE($3, refunded_at), updated_at=NOW()
             WHERE id=$4
             RETURNING id, order_code, customer_username, service_id, platform, service_name,
                       target_url, quantity, price_per_1000_vnd, charge_vnd, status,
                       admin_note, refunded_at, created_at, updated_at`,
            [nextStatus, adminNote, refundedAt, orderId]
        );
        if (nextStatus !== order.status) {
            const message = nextStatus === 'processing'
                ? `Đơn SMM ${order.order_code} đang được xử lý thủ công.`
                : nextStatus === 'completed'
                    ? `Đơn SMM ${order.order_code} đã hoàn thành.`
                    : `Đơn SMM ${order.order_code} bị từ chối; ${fmtMoney(Number(order.charge_vnd))} đã được hoàn vào ví.`;
            await insertUserNotification(client, {
                username: order.customer_username,
                title: nextStatus === 'rejected' ? 'Đơn SMM bị từ chối — đã hoàn tiền' : 'Cập nhật đơn SMM',
                contentHtml: `<p>${escapeHtml(message)}</p>`,
                contentText: message,
                type: 'order',
                targetUrl: '/user/orders.html'
            });
        }
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json({ success: true, data: serializeSmmOrder(updated[0]) });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); }
            catch (rollbackError) { console.error('Rollback cập nhật đơn SMM thất bại:', rollbackError.message); }
        }
        if (error.statusCode) return res.status(error.statusCode).json({ success: false, error: error.message });
        console.error('Không thể cập nhật đơn SMM:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật đơn SMM.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/tiktok/channels', async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT c.id, c.title, c.username, c.tags, c.market, c.followers, c.likes,
                    c.price_vnd, c.shop_status, c.live_status, c.views, c.videos,
                    c.preview_key, c.description, c.purchasable, c.status
             FROM public.tiktok_channel_catalog c
             WHERE c.status = 'active'
               AND NOT EXISTS (
                   SELECT 1 FROM public.tiktok_channel_orders o
                   WHERE o.channel_id = c.id
                     AND o.status IN ('pending', 'processing', 'completed')
               )
             ORDER BY c.id`
        );
        const data = rows.map(channel => ({
            ...channel,
            id: Number(channel.id),
            followers: Number(channel.followers) || 0,
            likes: Number(channel.likes) || 0,
            price_vnd: Number(channel.price_vnd) || 0,
            videos: Number(channel.videos) || 0,
            tags: Array.isArray(channel.tags) ? channel.tags : [],
            views: Array.isArray(channel.views) ? channel.views : []
        }));
        res.set('Cache-Control', 'no-store');
        return res.json({ success: true, data });
    } catch (error) {
        console.error('Không thể tải danh sách Kênh TikTok:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách kênh.' });
    }
});

app.get('/api/ai-agent/categories', async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, name, icon_image AS "iconImage", description
             FROM public.ai_agent_categories
             WHERE active = TRUE
             ORDER BY sort_order, name`
        );
        res.set('Cache-Control', 'no-store');
        return res.json({ success: true, data: rows });
    } catch (error) {
        console.error('Không thể tải danh mục AI Agent:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh mục AI Agent.' });
    }
});

app.get('/api/tiktok/orders', requireUserSession, async (req, res) => {
    try {
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const limit = Number.isFinite(requestedLimit)
            ? Math.min(Math.max(requestedLimit, 1), 50)
            : 30;
        const { rows } = await pool.query(
            `SELECT id, order_code, channel_id, channel_title, channel_username,
                    category, market, followers, likes, price_vnd, status, admin_note,
                    created_at, updated_at
             FROM public.tiktok_channel_orders
             WHERE LOWER(customer_username) = LOWER($1)
             ORDER BY created_at DESC
             LIMIT $2`,
            [req.username, limit]
        );
        return res.json({ success: true, data: rows.map(serializeTikTokChannelOrder) });
    } catch (error) {
        console.error('Không thể tải đơn Kênh TikTok:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải đơn Kênh TikTok.' });
    }
});

app.post('/api/tiktok/orders', requireUserSession, requireActiveUser, async (req, res) => {
    const channelId = Number(req.body && req.body.channel_id);
    if (!Number.isSafeInteger(channelId) || channelId <= 0) {
        return res.status(400).json({ success: false, error: 'Kênh TikTok không hợp lệ.' });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        await client.query('SELECT pg_advisory_xact_lock($1)', [channelId]);
        const { rows: channelRows } = await client.query(
            `SELECT id, title, username, tags, market, followers, likes, price_vnd,
                    purchasable, status
             FROM public.tiktok_channel_catalog
             WHERE id = $1 AND status = 'active'
             FOR SHARE`,
            [channelId]
        );
        const channel = channelRows[0];
        if (!channel) {
            const error = new Error('Kênh TikTok không tồn tại hoặc đã được ẩn.');
            error.statusCode = 404;
            throw error;
        }
        if (!channel.purchasable) {
            const error = new Error('Kênh tham khảo chưa được mở bán.');
            error.statusCode = 409;
            throw error;
        }
        const price = Number(channel.price_vnd);
        if (!Number.isSafeInteger(price) || price <= 0) {
            const error = new Error('Giá kênh chưa sẵn sàng.');
            error.statusCode = 503;
            throw error;
        }
        const { rows: existingOrders } = await client.query(
            `SELECT id FROM public.tiktok_channel_orders
             WHERE channel_id = $1 AND status IN ('pending', 'processing', 'completed')
             LIMIT 1`,
            [channelId]
        );
        if (existingOrders.length) {
            const error = new Error('Kênh này vừa được người khác mua. Vui lòng chọn kênh khác.');
            error.statusCode = 409;
            throw error;
        }

        const { rows: users } = await client.query(
            `SELECT username, full_name, balance FROM users
             WHERE LOWER(username) = LOWER($1) FOR UPDATE`,
            [req.username]
        );
        const user = users[0];
        if (!user) {
            const error = new Error('Không tìm thấy tài khoản.');
            error.statusCode = 404;
            throw error;
        }
        const { rows: updatedUsers } = await client.query(
            `UPDATE users SET balance = balance - $1
             WHERE LOWER(username) = LOWER($2) AND balance >= $1
             RETURNING balance`,
            [price, user.username]
        );
        if (!updatedUsers.length) {
            const error = new Error('Số dư ví không đủ. Vui lòng nạp thêm tiền.');
            error.statusCode = 400;
            throw error;
        }

        const orderCode = `TIKTOK-${generateOrderCode().slice(3)}`;
        const category = Array.isArray(channel.tags) ? String(channel.tags[0] || '') : '';
        const { rows: inserted } = await client.query(
            `INSERT INTO public.tiktok_channel_orders (
                order_code, customer_username, channel_id, channel_title,
                channel_username, category, market, followers, likes, price_vnd, status
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending')
             RETURNING id, order_code, channel_id, channel_title, channel_username,
                       category, market, followers, likes, price_vnd, status, admin_note,
                       created_at, updated_at`,
            [
                orderCode,
                user.username,
                channelId,
                String(channel.title || 'Kênh TikTok'),
                String(channel.username || ''),
                category,
                String(channel.market || 'VN'),
                Number(channel.followers) || 0,
                Number(channel.likes) || 0,
                price
            ]
        );
        await client.query('COMMIT');
        transactionOpen = false;

        const order = serializeTikTokChannelOrder(inserted[0]);
        const orderNotice = `Đơn mua kênh TikTok ${order.order_code} đã được thanh toán và đang chờ admin xử lý.`;
        createUserNotification({
            username: user.username,
            title: 'Đã tạo đơn mua kênh — đang chờ xử lý',
            contentHtml: `<p>${escapeHtml(orderNotice)}</p>`,
            contentText: orderNotice,
            type: 'order',
            targetUrl: '/user/history.html'
        }).catch(error => console.error('Không thể tạo thông báo đơn TikTok:', error.message));
        notifyAdminNewTikTokOrder({
            id: order.id,
            orderCode: order.order_code,
            username: user.username,
            channelTitle: order.channel_title,
            amount: price,
            createdAt: order.created_at
        }).catch(error => console.error('[TG] TikTok order notification failed:', error.message));
        return res.status(201).json({
            success: true,
            message: 'Đã thanh toán và tạo đơn mua kênh.',
            data: { balance_after: Number(updatedUsers[0].balance), order }
        });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); }
            catch (rollbackError) { console.error('Rollback đơn TikTok thất bại:', rollbackError.message); }
        }
        if (error.statusCode) return res.status(error.statusCode).json({ success: false, error: error.message });
        if (error.code === '23505') {
            return res.status(409).json({ success: false, error: 'Kênh này vừa được người khác mua. Vui lòng chọn kênh khác.' });
        }
        console.error('Lỗi tạo đơn Kênh TikTok:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo đơn mua kênh. Vui lòng thử lại.' });
    } finally {
        if (client) client.release();
    }
});

function serializeTikTokChannelResource(channel) {
    return {
        id: Number(channel.id),
        title: String(channel.title || ''),
        username: String(channel.username || ''),
        tags: Array.isArray(channel.tags) ? channel.tags : [],
        market: String(channel.market || 'VN'),
        followers: Number(channel.followers) || 0,
        likes: Number(channel.likes) || 0,
        price_vnd: Number(channel.price_vnd) || 0,
        shop_status: String(channel.shop_status || 'none'),
        live_status: String(channel.live_status || 'normal'),
        views: Array.isArray(channel.views) ? channel.views : [],
        videos: Number(channel.videos) || 0,
        preview_key: String(channel.preview_key || 'content'),
        description: String(channel.description || ''),
        purchasable: channel.purchasable === true,
        status: String(channel.status || 'active'),
        updated_at: channel.updated_at
    };
}

app.get('/api/admin/resources/tiktok', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, title, username, tags, market, followers, likes, price_vnd,
                    shop_status, live_status, views, videos, preview_key,
                    description, purchasable, status, updated_at
             FROM public.tiktok_channel_catalog
             ORDER BY id`
        );
        res.set('Cache-Control', 'no-store');
        return res.json({ success: true, data: rows.map(serializeTikTokChannelResource) });
    } catch (error) {
        console.error('Không thể tải kho kênh TikTok admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải tài nguyên TikTok.' });
    }
});

app.post('/api/admin/resources/tiktok', requireAdminToken, async (req, res) => {
    const body = req.body || {};
    if (!verifyPin(String(body.pin || ''))) {
        return res.status(403).json({ success: false, error: 'Mã PIN quản trị không chính xác.' });
    }

    const id = body.id == null || body.id === '' ? null : Number(body.id);
    const title = String(body.title || '').trim();
    const username = String(body.username || '').trim();
    const market = String(body.market || '').trim().toUpperCase();
    const tags = Array.isArray(body.tags)
        ? body.tags
        : String(body.tags || '').split(',');
    const rawViews = Array.isArray(body.views)
        ? body.views
        : String(body.views || '').trim()
            ? String(body.views).split(',')
            : [];
    const followers = Number(body.followers);
    const likes = Number(body.likes);
    const price = Number(body.price_vnd);
    const videos = Number(body.videos);
    const shopStatus = String(body.shop_status || '');
    const liveStatus = String(body.live_status || '');
    const previewKey = String(body.preview_key || '').trim();
    const description = String(body.description || '').trim();
    const status = String(body.status || '');
    const purchasable = body.purchasable === true || body.purchasable === 'true';
    const cleanTags = tags.map(tag => String(tag).trim()).filter(Boolean);
    const cleanViews = rawViews.map(value => Number(String(value).trim()));

    if ((id !== null && (!Number.isSafeInteger(id) || id <= 0)) ||
        !title || title.length > 180 ||
        !username || username.length > 100 ||
        !market || market.length > 12 ||
        !cleanTags.length || cleanTags.length > 12 || cleanTags.some(tag => tag.length > 40) ||
        !Number.isSafeInteger(followers) || followers < 0 ||
        !Number.isSafeInteger(likes) || likes < 0 ||
        !Number.isSafeInteger(price) || price < 0 ||
        !Number.isSafeInteger(videos) || videos < 0 ||
        cleanViews.length > 12 || cleanViews.some(value => !Number.isSafeInteger(value) || value < 0) ||
        !['open', 'none', 'error'].includes(shopStatus) ||
        !['normal', 'unavailable'].includes(liveStatus) ||
        !/^[a-z0-9-]{1,40}$/i.test(previewKey) ||
        description.length > 2000 ||
        !['active', 'inactive'].includes(status) ||
        (purchasable && price <= 0)) {
        return res.status(400).json({ success: false, error: 'Thông tin kênh TikTok không hợp lệ.' });
    }

    const values = [
        title,
        username,
        JSON.stringify(cleanTags),
        market,
        followers,
        likes,
        price,
        shopStatus,
        liveStatus,
        JSON.stringify(cleanViews),
        videos,
        previewKey,
        description,
        purchasable,
        status
    ];
    try {
        let rows;
        if (id === null) {
            ({ rows } = await pool.query(
                `INSERT INTO public.tiktok_channel_catalog (
                    title, username, tags, market, followers, likes, price_vnd,
                    shop_status, live_status, views, videos, preview_key,
                    description, purchasable, status
                 ) VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13,$14,$15)
                 RETURNING id, title, username, tags, market, followers, likes,
                           price_vnd, shop_status, live_status, views, videos,
                           preview_key, description, purchasable, status, updated_at`,
                values
            ));
        } else {
            ({ rows } = await pool.query(
                `UPDATE public.tiktok_channel_catalog SET
                    title = $1, username = $2, tags = $3::jsonb, market = $4,
                    followers = $5, likes = $6, price_vnd = $7, shop_status = $8,
                    live_status = $9, views = $10::jsonb, videos = $11,
                    preview_key = $12, description = $13, purchasable = $14,
                    status = $15, updated_at = NOW()
                 WHERE id = $16
                 RETURNING id, title, username, tags, market, followers, likes,
                           price_vnd, shop_status, live_status, views, videos,
                           preview_key, description, purchasable, status, updated_at`,
                [...values, id]
            ));
            if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy tài nguyên TikTok.' });
        }

        const resource = serializeTikTokChannelResource(rows[0]);
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            id === null ? 'resource_created' : 'resource_updated',
            'tiktok_channel',
            resource.id,
            { title: resource.title, status: resource.status, purchasable: resource.purchasable }
        );
        return res.json({
            success: true,
            message: id === null ? 'Đã thêm kênh TikTok vào kho tài nguyên.' : 'Đã cập nhật tài nguyên TikTok.',
            data: resource,
            auditWarning
        });
    } catch (error) {
        console.error('Không thể lưu tài nguyên TikTok:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể lưu tài nguyên TikTok.' });
    }
});

app.get('/api/admin/resources/ai-agent', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, name, icon_image AS "iconImage", description,
                    sort_order AS "sortOrder", active, updated_at AS "updatedAt"
             FROM public.ai_agent_categories
             ORDER BY sort_order, name`
        );
        res.set('Cache-Control', 'no-store');
        return res.json({ success: true, data: rows });
    } catch (error) {
        console.error('Không thể tải kho AI Agent admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải tài nguyên AI Agent.' });
    }
});

app.post('/api/admin/resources/ai-agent', requireAdminToken, async (req, res) => {
    const body = req.body || {};
    if (!verifyPin(String(body.pin || ''))) {
        return res.status(403).json({ success: false, error: 'Mã PIN quản trị không chính xác.' });
    }

    const id = String(body.id || '').trim().toLowerCase();
    const name = String(body.name || '').trim();
    const iconImage = String(body.iconImage || '').trim();
    const description = String(body.description || '').trim();
    const sortOrder = Number(body.sortOrder);
    const active = body.active === true || body.active === 'true';
    const isSafeImagePath = iconImage === '' ||
        (iconImage.startsWith('/') && !iconImage.startsWith('//') && !iconImage.includes('..') && !iconImage.includes('\\')) ||
        /^https:\/\/[^/]+(?:\/.*)?$/i.test(iconImage);
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id) || id.length > 64 ||
        !name || name.length > 120 || !isSafeImagePath ||
        description.length > 2000 || !Number.isSafeInteger(sortOrder) || sortOrder < 0) {
        return res.status(400).json({ success: false, error: 'Thông tin danh mục AI Agent không hợp lệ.' });
    }

    try {
        const { rows: existing } = await pool.query(
            'SELECT id FROM public.ai_agent_categories WHERE id = $1',
            [id]
        );
        const { rows } = await pool.query(
            `INSERT INTO public.ai_agent_categories
                (id, name, icon_image, description, sort_order, active, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,NOW())
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                icon_image = EXCLUDED.icon_image,
                description = EXCLUDED.description,
                sort_order = EXCLUDED.sort_order,
                active = EXCLUDED.active,
                updated_at = NOW()
             RETURNING id, name, icon_image AS "iconImage", description,
                       sort_order AS "sortOrder", active, updated_at AS "updatedAt"`,
            [id, name, iconImage, description, sortOrder, active]
        );
        const resource = rows[0];
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            existing.length ? 'resource_updated' : 'resource_created',
            'ai_agent_category',
            id,
            { name: resource.name, active: resource.active }
        );
        return res.json({
            success: true,
            message: existing.length ? 'Đã cập nhật danh mục AI Agent.' : 'Đã thêm danh mục AI Agent.',
            data: resource,
            auditWarning
        });
    } catch (error) {
        console.error('Không thể lưu tài nguyên AI Agent:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể lưu tài nguyên AI Agent.' });
    }
});

app.get('/api/admin/resources/press', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, publication_key AS "publicationKey", name, url,
                    price_vnd AS "priceVnd", note, display_order AS "displayOrder",
                    status, updated_at AS "updatedAt"
             FROM public.press_publication_catalog
             ORDER BY display_order, id`
        );
        return res.json({
            success: true,
            data: rows.map(row => ({ ...row, id: Number(row.id), priceVnd: Number(row.priceVnd), displayOrder: Number(row.displayOrder) }))
        });
    } catch (error) {
        console.error('Không thể tải kho đầu báo admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách đầu báo.' });
    }
});

app.post('/api/admin/resources/press', requireAdminToken, async (req, res) => {
    const body = req.body || {};
    if (!verifyPin(String(body.pin || ''))) {
        return res.status(403).json({ success: false, error: 'Mã PIN quản trị không chính xác.' });
    }

    const id = body.id == null || body.id === '' ? null : Number(body.id);
    const publicationKey = String(body.publicationKey || '').trim().toLowerCase();
    const name = String(body.name || '').trim();
    const url = String(body.url || '').trim();
    const note = String(body.note || '').trim();
    const priceVnd = Number(body.priceVnd);
    const displayOrder = Number(body.displayOrder);
    const status = String(body.status || '');
    let safeUrl = null;
    if (url) {
        try {
            const parsedUrl = new URL(url);
            if (parsedUrl.protocol !== 'https:') throw new Error('URL must use HTTPS');
            safeUrl = parsedUrl.toString();
        } catch {
            return res.status(400).json({ success: false, error: 'Đường dẫn đầu báo phải là URL HTTPS hợp lệ.' });
        }
    }
    if ((id !== null && (!Number.isSafeInteger(id) || id <= 0)) ||
        !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(publicationKey) || publicationKey.length > 100 ||
        !name || name.length > 180 || note.length > 2000 ||
        !Number.isSafeInteger(priceVnd) || priceVnd < 0 ||
        !Number.isSafeInteger(displayOrder) || displayOrder < 0 ||
        !['active', 'inactive'].includes(status)) {
        return res.status(400).json({ success: false, error: 'Thông tin đầu báo không hợp lệ.' });
    }

    try {
        const values = [publicationKey, name, safeUrl, priceVnd, note, displayOrder, status];
        let rows;
        if (id === null) {
            ({ rows } = await pool.query(
                `INSERT INTO public.press_publication_catalog
                    (publication_key, name, url, price_vnd, note, display_order, status)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)
                 RETURNING id, publication_key AS "publicationKey", name, url,
                           price_vnd AS "priceVnd", note, display_order AS "displayOrder",
                           status, updated_at AS "updatedAt"`,
                values
            ));
        } else {
            ({ rows } = await pool.query(
                `UPDATE public.press_publication_catalog SET
                    publication_key = $1, name = $2, url = $3, price_vnd = $4,
                    note = $5, display_order = $6, status = $7, updated_at = NOW()
                 WHERE id = $8
                 RETURNING id, publication_key AS "publicationKey", name, url,
                           price_vnd AS "priceVnd", note, display_order AS "displayOrder",
                           status, updated_at AS "updatedAt"`,
                [...values, id]
            ));
            if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy đầu báo.' });
        }
        const resource = rows[0];
        resource.id = Number(resource.id);
        resource.priceVnd = Number(resource.priceVnd);
        resource.displayOrder = Number(resource.displayOrder);
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            id === null ? 'resource_created' : 'resource_updated',
            'press_publication',
            resource.id,
            { name: resource.name, status: resource.status, priceVnd: resource.priceVnd }
        );
        return res.json({
            success: true,
            message: id === null ? 'Đã thêm đầu báo vào Supabase.' : 'Đã cập nhật đầu báo.',
            data: resource,
            auditWarning
        });
    } catch (error) {
        if (error.code === '23505') {
            return res.status(409).json({ success: false, error: 'Mã đầu báo này đã được sử dụng.' });
        }
        console.error('Không thể lưu tài nguyên đầu báo:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể lưu đầu báo.' });
    }
});

app.get('/api/admin/tiktok/orders', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, order_code, customer_username, channel_id, channel_title,
                    channel_username, category, market, followers, likes, price_vnd,
                    status, admin_note, created_at, updated_at
             FROM public.tiktok_channel_orders ORDER BY created_at DESC LIMIT 200`
        );
        return res.json({ success: true, data: rows.map(row => ({
            ...serializeTikTokChannelOrder(row),
            customer_username: String(row.customer_username || '')
        })) });
    } catch (error) {
        console.error('Không thể tải đơn TikTok cho admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải đơn Kênh TikTok.' });
    }
});

app.patch('/api/admin/tiktok/orders/:orderId', requireAdminToken, async (req, res) => {
    const orderId = String(req.params.orderId || '').trim();
    const nextStatus = String(req.body && req.body.status || '').trim();
    const adminNote = typeof (req.body && req.body.admin_note) === 'string' ? req.body.admin_note.trim() : '';
    if (!/^\d{1,18}$/.test(orderId) || !['processing', 'completed', 'rejected'].includes(nextStatus)) {
        return res.status(400).json({ success: false, error: 'Trạng thái đơn TikTok không hợp lệ.' });
    }
    if (adminNote.length > 2000) return res.status(400).json({ success: false, error: 'Ghi chú tối đa 2.000 ký tự.' });

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows } = await client.query(
            `SELECT id, customer_username, price_vnd, status
             FROM public.tiktok_channel_orders WHERE id = $1 FOR UPDATE`,
            [orderId]
        );
        const order = rows[0];
        if (!order) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn Kênh TikTok.' });
        }
        if (order.status === 'rejected' || order.status === 'completed') {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(409).json({ success: false, error: 'Đơn này đã kết thúc và không thể đổi trạng thái.' });
        }
        if (order.status === 'processing' && nextStatus === 'processing') {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(409).json({ success: false, error: 'Đơn đang được xử lý.' });
        }
        if (nextStatus === 'rejected') {
            await client.query(
                `UPDATE users SET balance = balance + $1 WHERE LOWER(username) = LOWER($2)`,
                [Number(order.price_vnd), order.customer_username]
            );
        }
        const { rows: updated } = await client.query(
            `UPDATE public.tiktok_channel_orders
             SET status = $1, admin_note = $2,
                 refunded_at = CASE WHEN $1 = 'rejected' THEN NOW() ELSE refunded_at END,
                 updated_at = NOW()
             WHERE id = $3
             RETURNING id, order_code, channel_id, channel_title, channel_username,
                       category, market, followers, likes, price_vnd, status, admin_note,
                       created_at, updated_at`,
            [nextStatus, adminNote, orderId]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        const statusMessage = nextStatus === 'processing'
            ? 'Đơn mua kênh TikTok của bạn đang được admin xử lý.'
            : nextStatus === 'completed'
                ? 'Đơn mua kênh TikTok của bạn đã được hoàn thành.'
                : 'Đơn mua kênh TikTok bị từ chối và tiền đã được hoàn vào ví.';
        await createUserNotification({
            username: order.customer_username,
            title: nextStatus === 'completed' ? 'Đơn hàng đã hoàn thành' : 'Cập nhật trạng thái đơn hàng',
            contentHtml: `<p>${escapeHtml(statusMessage)}</p>`,
            contentText: statusMessage,
            type: 'order',
            targetUrl: '/user/orders.html'
        }).catch(error => console.error('Không thể tạo thông báo trạng thái đơn TikTok:', error.message));
        return res.json({ success: true, data: serializeTikTokChannelOrder(updated[0]) });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); }
            catch (rollbackError) { console.error('Rollback trạng thái đơn TikTok thất bại:', rollbackError.message); }
        }
        console.error('Không thể cập nhật đơn TikTok:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật đơn Kênh TikTok.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/press/publications', async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, publication_key, name, url, price_vnd, note, display_order, status
             FROM public.press_publication_catalog
             WHERE status = 'active' AND price_vnd > 0
             ORDER BY display_order, id`
        );
        const data = rows.map(publication => ({
            ...publication,
            id: Number(publication.id),
            price_vnd: Number(publication.price_vnd),
            display_order: Number(publication.display_order) || 0
        }));
        res.set('Cache-Control', 'no-store');
        return res.json({ success: true, data, sample_docx: '/uploads/press/kinhdoanhnews.docx' });
    } catch (error) {
        console.error('Không thể tải danh sách đầu báo:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách đầu báo.' });
    }
});

app.get('/api/press/orders', requireUserSession, async (req, res) => {
    try {
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const limit = Number.isFinite(requestedLimit)
            ? Math.min(Math.max(requestedLimit, 1), 50)
            : 20;
        const { rows } = await pool.query(
            `SELECT id, order_code, publication_id, publication_key, publication_name,
                    publication_url, title, contact, docx_object_key, docx_filename,
                    price_vnd, status, admin_note, created_at, updated_at
             FROM public.press_orders
             WHERE LOWER(customer_username) = LOWER($1)
             ORDER BY created_at DESC
             LIMIT $2`,
            [req.username, limit]
        );
        return res.json({ success: true, data: rows.map(serializePressOrder) });
    } catch (error) {
        console.error('Không thể tải đơn lên báo:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải đơn lên báo.' });
    }
});

app.post('/api/press/orders', requireUserSession, requireActiveUser, async (req, res) => {
    const publicationId = Number(req.body && req.body.publication_id);
    if (!Number.isSafeInteger(publicationId) || publicationId <= 0) {
        return res.status(400).json({ success: false, error: 'Đầu báo không hợp lệ.' });
    }
    let publication;
    try {
        const { rows } = await pool.query(
            `SELECT id, publication_key, name, url, price_vnd
             FROM public.press_publication_catalog
             WHERE id = $1 AND status = 'active'`,
            [publicationId]
        );
        publication = rows[0];
    } catch (error) {
        console.error('Không thể kiểm tra đầu báo đặt hàng:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể kiểm tra đầu báo.' });
    }
    if (!publication) {
        return res.status(400).json({ success: false, error: 'Đầu báo không tồn tại hoặc đã được ẩn.' });
    }

    const title = typeof req.body.title === 'string' ? req.body.title.trim() : '';
    const contact = typeof req.body.contact === 'string' ? req.body.contact.trim() : '';
    const note = typeof req.body.note === 'string' ? req.body.note.trim() : '';
    if (title.length < 5 || title.length > 240) {
        return res.status(400).json({ success: false, error: 'Tiêu đề bài viết cần từ 5 đến 240 ký tự.' });
    }
    if (contact.length < 3 || contact.length > 180) {
        return res.status(400).json({ success: false, error: 'Thông tin liên hệ cần từ 3 đến 180 ký tự.' });
    }
    if (note.length > 4000) {
        return res.status(400).json({ success: false, error: 'Ghi chú tối đa 4.000 ký tự.' });
    }

    let docx;
    try {
        docx = parsePressDocxAttachment(req.body && req.body.docx_file);
    } catch (error) {
        return res.status(400).json({ success: false, error: error.message });
    }
    if (docx && !process.env.R2_BUCKET_NAME) {
        return res.status(503).json({ success: false, error: 'Chưa cấu hình lưu trữ tệp DOCX.' });
    }

    const price = Number(publication.price_vnd);
    if (!Number.isSafeInteger(price) || price <= 0) {
        return res.status(503).json({ success: false, error: 'Giá đầu báo chưa sẵn sàng.' });
    }

    const orderCode = `PRESS-${generateOrderCode().slice(3)}`;
    let docxObjectKey = null;
    let docxUploaded = false;
    let client;
    let transactionOpen = false;

    try {
        if (docx) {
            docxObjectKey = `press-orders/${orderCode}/${crypto.randomBytes(16).toString('hex')}.docx`;
            try {
                await s3Client.send(new PutObjectCommand({
                    Bucket: process.env.R2_BUCKET_NAME,
                    Key: docxObjectKey,
                    Body: docx.buffer,
                    ContentType: docx.mimeType
                }));
                docxUploaded = true;
            } catch (uploadError) {
                console.error('Không thể lưu DOCX đơn lên báo:', uploadError.message);
                return res.status(503).json({ success: false, error: 'Không tải được tệp DOCX lên hệ thống.' });
            }
        }

        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows: users } = await client.query(
            `SELECT username, full_name, balance
             FROM users
             WHERE LOWER(username) = LOWER($1)
             FOR UPDATE`,
            [req.username]
        );
        const user = users[0];
        if (!user) {
            const error = new Error('Không tìm thấy tài khoản.');
            error.statusCode = 404;
            throw error;
        }

        const { rows: updatedUsers } = await client.query(
            `UPDATE users
             SET balance = balance - $1
             WHERE LOWER(username) = LOWER($2) AND balance >= $1
             RETURNING balance`,
            [price, user.username]
        );
        if (!updatedUsers.length) {
            const error = new Error('Số dư ví không đủ. Vui lòng nạp thêm tiền.');
            error.statusCode = 400;
            throw error;
        }

        const { rows: inserted } = await client.query(
            `INSERT INTO public.press_orders (
                order_code, customer_username, publication_id, publication_key,
                publication_name, publication_url, title, contact, customer_note,
                price_vnd, docx_object_key, docx_filename, status
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending')
             RETURNING id, order_code, customer_username, publication_id, publication_key, publication_name,
                       publication_url, title, contact, customer_note, docx_object_key, docx_filename,
                       price_vnd, status, admin_note, refunded_at, created_at, updated_at`,
            [
                orderCode,
                user.username,
                publicationId,
                publication.publication_key,
                publication.name,
                publication.url || null,
                title,
                contact,
                note,
                price,
                docxObjectKey,
                docx ? docx.name : null
            ]
        );

        await client.query('COMMIT');
        transactionOpen = false;
        docxUploaded = false;

        const order = serializePressOrder(inserted[0]);
        const orderNotice = `Đơn lên báo ${order.order_code} đã được thanh toán và đang chờ admin xử lý.`;
        createUserNotification({
            username: user.username,
            title: 'Đã tạo đơn lên báo — đang chờ xử lý',
            contentHtml: `<p>${escapeHtml(orderNotice)}</p>`,
            contentText: orderNotice,
            type: 'order',
            targetUrl: '/user/orders.html'
        }).catch(error => console.error('Không thể tạo thông báo đơn lên báo:', error.message));

        if (TELEGRAM_ENABLED && bot && TELEGRAM_GROUP_ID) {
            const message = [
                '🔔 <b>ĐƠN LÊN BÁO MỚI</b>',
                `🆔 Mã đơn: <code>${escapeTelegramHtml(order.order_code)}</code>`,
                `👤 Khách: ${escapeTelegramHtml(user.full_name || user.username)} (@${escapeTelegramHtml(user.username)})`,
                `📰 Đầu báo: ${escapeTelegramHtml(publication.name)}`,
                `💰 Giá: <b>${fmtMoney(price)}</b>`,
                `📝 Tiêu đề: ${escapeTelegramHtml(title)}`,
                `📲 Liên hệ: ${escapeTelegramHtml(contact)}`,
                `📎 DOCX: ${escapeTelegramHtml(docx ? docx.name : 'chưa đính kèm')}`,
                '📌 Trạng thái: Chờ admin tiếp nhận'
            ].join('\n');
            sendGroupOrderOffer('press', order.id, message)
                .catch(error => console.error('Không thể gửi Telegram đơn báo chí:', error.message));
        } else if (TELEGRAM_ENABLED && !TELEGRAM_GROUP_ID) {
            console.warn(`Không gửi thông báo đơn báo chí ${order.order_code}: chưa cấu hình TELEGRAM_GROUP_ID.`);
        }

        return res.status(201).json({
            success: true,
            message: 'Đã thanh toán và tạo đơn lên báo.',
            data: {
                balance_after: Number(updatedUsers[0].balance),
                order
            }
        });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback đơn lên báo thất bại:', rollbackError.message);
            }
        }
        if (docxUploaded && docxObjectKey) {
            try {
                await s3Client.send(new DeleteObjectCommand({
                    Bucket: process.env.R2_BUCKET_NAME,
                    Key: docxObjectKey
                }));
            } catch (cleanupError) {
                console.error('Không thể dọn DOCX đơn lên báo chưa lưu:', cleanupError.message);
            }
        }
        if (error.statusCode) {
            return res.status(error.statusCode).json({ success: false, error: error.message });
        }
        console.error('Lỗi tạo đơn lên báo:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo đơn lên báo. Vui lòng thử lại.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/admin/press/orders', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, order_code, customer_username, publication_id, publication_key,
                    publication_name, publication_url, title, contact, customer_note,
                    docx_object_key, docx_filename, price_vnd, status, admin_note,
                    refunded_at, created_at, updated_at
             FROM public.press_orders
             ORDER BY created_at DESC
             LIMIT 200`
        );
        return res.json({ success: true, data: rows.map(serializePressOrder) });
    } catch (error) {
        console.error('Không thể tải đơn báo chí cho admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải đơn báo chí.' });
    }
});

app.patch('/api/admin/press/orders/:orderId', requireAdminToken, async (req, res) => {
    const orderId = Number(req.params.orderId);
    const nextStatus = typeof req.body.status === 'string' ? req.body.status.trim() : '';
    const adminNote = typeof req.body.admin_note === 'string' ? req.body.admin_note.trim() : '';
    if (!Number.isSafeInteger(orderId) || orderId < 1 ||
        !['processing', 'published', 'rejected'].includes(nextStatus) || adminNote.length > 2000) {
        return res.status(400).json({ success: false, error: 'Trạng thái hoặc ghi chú không hợp lệ.' });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows } = await client.query(
            `SELECT id, order_code, customer_username, price_vnd, status
             FROM public.press_orders
             WHERE id = $1
             FOR UPDATE`,
            [orderId]
        );
        const order = rows[0];
        if (!order) {
            const error = new Error('Không tìm thấy đơn lên báo.');
            error.statusCode = 404;
            throw error;
        }
        if (order.status === 'rejected' && nextStatus !== 'rejected') {
            const error = new Error('Đơn đã bị từ chối và hoàn tiền, không thể mở lại.');
            error.statusCode = 409;
            throw error;
        }
        if (order.status === 'published' && nextStatus !== 'published') {
            const error = new Error('Đơn đã đăng bài, không thể đổi trạng thái.');
            error.statusCode = 409;
            throw error;
        }

        let refundedAt = null;
        if (nextStatus === 'rejected' && order.status !== 'rejected') {
            const { rowCount } = await client.query(
                `UPDATE users
                 SET balance = balance + $1
                 WHERE LOWER(username) = LOWER($2)`,
                [Number(order.price_vnd), order.customer_username]
            );
            if (!rowCount) {
                const error = new Error('Không tìm thấy tài khoản để hoàn tiền cho đơn.');
                error.statusCode = 409;
                throw error;
            }
            refundedAt = new Date().toISOString();
        }

        const { rows: updated } = await client.query(
            `UPDATE public.press_orders
             SET status = $1,
                 admin_note = $2,
                 refunded_at = COALESCE($3, refunded_at),
                 updated_at = NOW()
             WHERE id = $4
             RETURNING id, order_code, customer_username, publication_id, publication_key, publication_name,
                       publication_url, title, contact, customer_note, docx_object_key, docx_filename,
                       price_vnd, status, admin_note, refunded_at, created_at, updated_at`,
            [nextStatus, adminNote, refundedAt, orderId]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        const statusMessage = nextStatus === 'processing'
            ? 'Đơn lên báo của bạn đang được admin xử lý.'
            : nextStatus === 'published'
                ? 'Bài viết của bạn đã được đăng.'
                : 'Đơn lên báo bị từ chối và tiền đã được hoàn vào ví.';
        createUserNotification({
            username: order.customer_username,
            title: nextStatus === 'published' ? 'Bài viết đã được đăng' : 'Cập nhật trạng thái đơn lên báo',
            contentHtml: `<p>${escapeHtml(statusMessage)}</p>`,
            contentText: statusMessage,
            type: 'order',
            targetUrl: '/user/orders.html'
        }).catch(error => console.error('Không thể tạo thông báo trạng thái đơn lên báo:', error.message));
        return res.json({ success: true, data: serializePressOrder(updated[0]) });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); } catch (rollbackError) {
                console.error('Rollback cập nhật đơn báo chí thất bại:', rollbackError.message);
            }
        }
        if (error.statusCode) {
            return res.status(error.statusCode).json({ success: false, error: error.message });
        }
        console.error('Không thể cập nhật đơn báo chí:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật đơn báo chí.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/admin/press/orders/:orderId/document', requireAdminToken, async (req, res) => {
    const orderId = Number(req.params.orderId);
    if (!Number.isSafeInteger(orderId) || orderId < 1) {
        return res.status(400).json({ success: false, error: 'Mã đơn không hợp lệ.' });
    }
    try {
        const { rows } = await pool.query(
            `SELECT docx_object_key, docx_filename
             FROM public.press_orders WHERE id = $1`,
            [orderId]
        );
        if (!rows.length || !rows[0].docx_object_key) {
            return res.status(404).json({ success: false, error: 'Đơn này không có tệp DOCX.' });
        }
        if (!process.env.R2_BUCKET_NAME) {
            return res.status(503).json({ success: false, error: 'Chưa cấu hình lưu trữ DOCX.' });
        }
        const object = await s3Client.send(new GetObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: rows[0].docx_object_key
        }));
        if (!object.Body) return res.status(404).json({ success: false, error: 'Không tìm thấy tệp DOCX.' });
        const buffer = await streamToBuffer(object.Body);
        const filename = String(rows[0].docx_filename || 'press-release.docx').replace(/[\r\n"\\]/g, '_');
        res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
        res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
        return res.send(buffer);
    } catch (error) {
        console.error('Không thể tải DOCX đơn báo chí:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải DOCX đơn báo chí.' });
    }
});

app.post('/api/admin/orders', requireAdminToken, async (req, res) => {
    try {
        const orders = await getOrdersFromSupabase();
        res.json({ success: true, orders });
    } catch (err) {
        console.error('❌ Lỗi lấy danh sách đơn hàng admin:', err.message);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra.' });
    }
});

app.get('/api/admin/dashboard/orders', requireAdminToken, async (req, res) => {
    try {
        const archived = req.query.archived === 'true';
        const status = String(req.query.status || 'all').trim().toLowerCase();
        const allowedStatuses = new Set(['all', 'pending', 'underpaid', 'paid', 'processing', 'completed', 'cancelled', 'rejected', 'expired']);
        if (!allowedStatuses.has(status)) {
            return res.status(400).json({ success: false, error: 'Trạng thái đơn hàng không hợp lệ.' });
        }
        const search = String(req.query.search || '').trim().slice(0, 100);
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const requestedOffset = Number.parseInt(req.query.offset, 10);
        const limit = Number.isFinite(requestedLimit) ? Math.min(Math.max(requestedLimit, 1), 100) : 50;
        const offset = Number.isFinite(requestedOffset) ? Math.max(requestedOffset, 0) : 0;
        const orderNumbersCte = `WITH order_numbers AS (
            SELECT order_code,
                   ROW_NUMBER() OVER (ORDER BY created_at ASC, order_code ASC) AS order_number
            FROM orders
        )`;
        const values = [archived];
        const filters = ['(archive.order_code IS NOT NULL) = $1'];
        if (['all', 'paid', 'processing', 'completed'].includes(status)) {
            filters.push(
                "order_row.status NOT IN ('pending', 'underpaid')",
                'COALESCE(order_row.paid_amount, 0) >= order_row.amount'
            );
        }
        if (status !== 'all') {
            values.push(status);
            filters.push(`order_row.status = $${values.length}`);
        }
        if (search) {
            values.push(`%${search}%`);
            const searchPlaceholder = values.length;
            const searchConditions = [
                `order_row.order_code ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.customer_name, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.customer_username, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.customer_phone, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.plan_name, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.key, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.remote_tool, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.remote_id, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.remote_pass, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.transaction_id, '') ILIKE $${searchPlaceholder}`,
                `COALESCE(order_row.sepay_transaction_id, '') ILIKE $${searchPlaceholder}`,
                `order_row.amount::text ILIKE $${searchPlaceholder}`
            ];
            if (/^#?\d+$/.test(search)) {
                values.push(search.replace(/^#/, '').replace(/^0+(?=\d)/, ''));
                searchConditions.push(`order_numbers.order_number::text = $${values.length}`);
            }
            filters.push(`(${searchConditions.join(' OR ')})`);
        }
        const whereClause = filters.join(' AND ');
        const countResult = await pool.query(
            `${orderNumbersCte}
             SELECT COUNT(*)
             FROM orders AS order_row
             LEFT JOIN order_numbers ON order_numbers.order_code = order_row.order_code
             LEFT JOIN public.admin_order_archives AS archive ON archive.order_code = order_row.order_code
             WHERE ${whereClause}`,
            values
        );
        const listValues = [...values, limit, offset];
        const { rows } = await pool.query(
            `${orderNumbersCte}
             SELECT order_numbers.order_number, order_row.order_code, order_row.key, order_row.plan, order_row.customer_name, order_row.customer_username,
                    order_row.customer_phone, order_row.plan_name, order_row.amount,
                    order_row.paid_amount, order_row.status, order_row.created_at,
                    order_row.paid_at, order_row.confirmed_by, order_row.note,
                    order_row.transaction_id, order_row.sepay_transaction_id,
                    order_row.remote_tool, order_row.remote_id, order_row.remote_pass,
                     COALESCE(order_row.assigned_employee, employee_assignment.username) AS assigned_employee,
                    archive.archived_by, archive.archived_at, archive.reason AS archive_reason,
                    CASE
                        WHEN telegram.status = 'sending'
                             AND telegram.attempted_at < NOW() - INTERVAL '2 minutes' THEN 'failed'
                        ELSE COALESCE(telegram.status, 'not_sent')
                    END AS telegram_status,
                    telegram.attempted_at AS telegram_attempted_at,
                    telegram.sent_at AS telegram_sent_at,
                    CASE
                        WHEN telegram.status = 'sending'
                             AND telegram.attempted_at < NOW() - INTERVAL '2 minutes'
                            THEN 'Lần gửi trước bị gián đoạn, hãy thử lại.'
                        ELSE COALESCE(telegram.last_error, '')
                    END AS telegram_error
             FROM orders AS order_row
             LEFT JOIN order_numbers ON order_numbers.order_code = order_row.order_code
             LEFT JOIN public.admin_order_archives AS archive ON archive.order_code = order_row.order_code
             LEFT JOIN public.admin_order_telegram_status AS telegram ON telegram.order_code = order_row.order_code
             LEFT JOIN public.telegram_employees AS employee_assignment
                    ON employee_assignment.telegram_id = order_row.assigned_employee_telegram_id
             WHERE ${whereClause}
             ORDER BY CASE
                          WHEN order_row.status = 'processing' THEN 0
                          WHEN order_row.status = 'paid' THEN 1
                          WHEN order_row.status = 'completed' THEN 2
                          ELSE 1
                      END ASC,
                      order_row.created_at DESC,
                      order_row.order_code DESC
             LIMIT $${listValues.length - 1} OFFSET $${listValues.length}`,
            listValues
        );
        return res.json({
            success: true,
            orders: rows.map(order => ({
                orderNumber: Number(order.order_number) || 0,
                packageCode: order.order_code,
                orderCode: order.order_code,
                key: order.key || '',
                plan: order.plan || '',
                customerName: order.customer_name || '',
                customerUsername: order.customer_username || '',
                customerPhone: order.customer_phone || '',
                remoteTool: order.remote_tool || '',
                remoteId: order.remote_id || '',
                remotePass: order.remote_pass || '',
                assignedEmployee: order.assigned_employee || '',
                planName: order.plan_name || '',
                amount: Number(order.amount) || 0,
                paidAmount: Number(order.paid_amount) || 0,
                status: order.status,
                createdAt: order.created_at,
                paidAt: order.paid_at,
                transactionId: order.transaction_id || '',
                sepayTransactionId: order.sepay_transaction_id || '',
                confirmedBy: order.confirmed_by || '',
                note: order.note || '',
                archived: !!order.archived_at,
                archivedBy: order.archived_by || '',
                archivedAt: order.archived_at,
                archiveReason: order.archive_reason || '',
                telegramStatus: order.telegram_status,
                telegramAttemptedAt: order.telegram_attempted_at,
                telegramSentAt: order.telegram_sent_at,
                telegramError: order.telegram_error || ''
            })),
            total: Number(countResult.rows[0].count) || 0,
            limit,
            offset,
            archived
        });
    } catch (error) {
        console.error('Lỗi lấy đơn hàng admin dashboard:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách đơn hàng.' });
    }
});

app.post('/api/admin/dashboard/orders/:orderCode/telegram', requireAdminToken, async (req, res) => {
    const orderCode = String(req.params.orderCode || '').trim().slice(0, 100);
    if (!orderCode) {
        return res.status(400).json({ success: false, error: 'Thiếu mã đơn hàng.' });
    }
    if (!BOT_TOKEN || !TELEGRAM_GROUP_ID || !TELEGRAM_BOT_USERNAME) {
        return res.status(503).json({ success: false, error: 'Cần cấu hình Telegram bot, username và group trên máy chủ.' });
    }

    try {
        const { rows: orderRows } = await pool.query(
            `SELECT order_code, customer_name, customer_username, customer_phone,
                    plan_name, amount, paid_amount, status, created_at, paid_at, note
             FROM public.orders
             WHERE order_code = $1`,
            [orderCode]
        );
        if (!orderRows.length) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng.' });
        }
        const order = orderRows[0];
        if (['pending', 'underpaid'].includes(order.status) || Number(order.paid_amount) < Number(order.amount)) {
            return res.status(409).json({ success: false, error: 'Đơn chưa được thanh toán đủ nên không thể gửi thông báo Telegram.' });
        }

        const { rows: lockRows } = await pool.query(
            `INSERT INTO public.admin_order_telegram_status
                (order_code, status, attempted_by, attempted_at, updated_at)
             VALUES ($1, 'sending', $2, NOW(), NOW())
             ON CONFLICT (order_code) DO UPDATE SET
                status = 'sending',
                attempted_by = EXCLUDED.attempted_by,
                attempted_at = NOW(),
                last_error = NULL,
                updated_at = NOW()
             WHERE admin_order_telegram_status.status <> 'sending'
                OR admin_order_telegram_status.attempted_at < NOW() - INTERVAL '2 minutes'
             RETURNING order_code`,
            [orderCode, req.admin.username]
        );
        if (!lockRows.length) {
            return res.status(409).json({ success: false, error: 'Thông báo Telegram cho đơn này đang được gửi.' });
        }

        const statusLabels = {
            pending: 'Đang chờ xác nhận',
            underpaid: 'Thiếu tiền',
            paid: 'Đã thanh toán',
            completed: 'Hoàn thành',
            cancelled: 'Đã hủy',
            rejected: 'Từ chối',
            expired: 'Hết hạn'
        };
        const createdAtLabel = order.created_at
            ? new Date(order.created_at).toLocaleString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' })
            : '—';
        const text = [
            '📦 <b>CẬP NHẬT TRẠNG THÁI ĐƠN HÀNG</b>',
            '',
            `🆔 Mã đơn: <code>${escapeTelegramHtml(order.order_code)}</code>`,
            `👤 Khách hàng: ${escapeTelegramHtml(order.customer_name || order.customer_username || 'Khách hàng')}`,
            order.customer_username ? `Tài khoản: <code>${escapeTelegramHtml(order.customer_username)}</code>` : '',
            order.customer_phone ? `📲 Liên hệ (SĐT/Telegram): ${escapeTelegramHtml(order.customer_phone)}` : '',
            `📦 Gói dịch vụ: ${escapeTelegramHtml(order.plan_name || '—')}`,
            `💰 Giá trị: <b>${fmtMoney(Number(order.amount) || 0)}</b>`,
            `✅ Đã thanh toán: ${fmtMoney(Number(order.paid_amount) || 0)}`,
            `📌 Trạng thái: <b>${escapeTelegramHtml(statusLabels[order.status] || order.status || 'Không rõ')}</b>`,
            `🕒 Ngày tạo: ${escapeTelegramHtml(createdAtLabel)}`,
            order.note ? `📝 Ghi chú: ${escapeTelegramHtml(order.note)}` : ''
        ].filter(Boolean).join('\n');

        let telegramMessage;
        try {
            const terminal = ['completed', 'cancelled', 'rejected', 'expired'].includes(order.status);
            telegramMessage = await sendGroupOrderOffer('order', orderCode, text, { terminal });
        } catch (error) {
            try {
                await recordOrderTelegramDelivery(orderCode, 'failed', req.admin.username, null, error.message);
            } catch (statusError) {
                console.error(`Không thể lưu trạng thái Telegram lỗi của đơn ${orderCode}:`, statusError.message);
            }
            console.error(`Không thể gửi trạng thái Telegram đơn ${orderCode}:`, error.message);
            return res.status(502).json({
                success: false,
                error: `Telegram không gửi được thông báo: ${String(error.message || 'Lỗi không xác định').slice(0, 250)}`
            });
        }

        let statusWarning = null;
        try {
            await recordOrderTelegramDelivery(orderCode, 'sent', req.admin.username, telegramMessage.message_id);
        } catch (error) {
            console.error(`Đã gửi Telegram đơn ${orderCode} nhưng không thể lưu trạng thái:`, error.message);
            statusWarning = 'Tin nhắn đã gửi nhưng máy chủ không lưu được trạng thái Telegram.';
        }
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'order_telegram_sent',
            'order',
            orderCode,
            { status: order.status, telegramMessageId: telegramMessage.message_id }
        );
        return res.json({
            success: true,
            message: `Đã gửi trạng thái đơn ${orderCode} tới Telegram.`,
            telegramStatus: 'sent',
            telegramSentAt: new Date().toISOString(),
            statusWarning,
            auditWarning
        });
    } catch (error) {
        console.error(`Lỗi gửi trạng thái Telegram đơn ${orderCode}:`, error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật trạng thái Telegram cho đơn hàng.' });
    }
});

app.get('/api/admin/notifications', requireAdminToken, async (req, res) => {
    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const limit = Number.isFinite(requestedLimit) ? Math.min(Math.max(requestedLimit, 1), 30) : 15;
    try {
        const orderResult = await pool.query(
            `SELECT source, order_code, title, customer, amount, status, created_at
             FROM (
                 SELECT 'order'::text AS source, order_code, COALESCE(plan_name, 'Đơn hàng') AS title,
                        COALESCE(customer_name, customer_username, 'Khách hàng') AS customer,
                        amount::numeric AS amount, status, created_at
                 FROM public.orders
                 UNION ALL
                 SELECT 'tiktok'::text AS source, order_code, channel_title AS title,
                        customer_username AS customer, price_vnd::numeric AS amount,
                        status, created_at
                 FROM public.tiktok_channel_orders
                 UNION ALL
                 SELECT 'press'::text AS source, order_code, publication_name AS title,
                        customer_username AS customer, price_vnd::numeric AS amount,
                        status, created_at
                 FROM public.press_orders
                 UNION ALL
                 SELECT 'automxh'::text AS source, ('AX-' || id::text) AS order_code,
                        product_name || ' — ' || variant_name AS title,
                        username AS customer, amount::numeric AS amount, status, created_at
                 FROM public.automxh_api_orders
             ) AS new_orders
             ORDER BY created_at DESC
             LIMIT $1`,
            [limit]
        );
        const rows = orderResult.rows;
        return res.json({
            success: true,
            data: rows.map(row => ({
                id: `${row.source}:${row.order_code}`,
                type: row.source,
                source: row.source === 'tiktok' ? 'Kênh TikTok' :
                    row.source === 'press' ? 'Dịch vụ lên báo' :
                        row.source === 'automxh' ? 'API AutoMXH' :
                            'Đơn hàng',
                orderCode: String(row.order_code || ''),
                title: String(row.title || 'Đơn hàng'),
                customer: String(row.customer || 'Khách hàng'),
                amount: Number(row.amount) || 0,
                status: String(row.status || ''),
                createdAt: row.created_at
            }))
        });
    } catch (error) {
        console.error('Không thể tải thông báo admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải thông báo đơn hàng.' });
    }
});

app.post('/api/admin/dashboard/orders', requireAdminToken, async (req, res) => {
    const {
        pin,
        customerUsername: rawUsername,
        customerName: rawCustomerName,
        customerPhone: rawPhone,
        planName: rawPlanName,
        amount: rawAmount,
        note: rawNote
    } = req.body;
    if (!verifyPin(pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
    const customerUsername = typeof rawUsername === 'string' ? rawUsername.trim().slice(0, 100) : '';
    const customerName = typeof rawCustomerName === 'string' ? rawCustomerName.trim().slice(0, 150) : '';
    const customerPhone = typeof rawPhone === 'string' ? rawPhone.trim().slice(0, 40) : '';
    const planName = typeof rawPlanName === 'string' ? rawPlanName.trim().slice(0, 150) : '';
    const note = typeof rawNote === 'string' ? rawNote.trim().slice(0, 1000) : '';
    const amount = Number(rawAmount);
    if (!planName || (!customerUsername && !customerName)) {
        return res.status(400).json({ success: false, error: 'Cần nhập tên gói và username hoặc tên khách hàng.' });
    }
    if (!Number.isSafeInteger(amount) || amount <= 0) {
        return res.status(400).json({ success: false, error: 'Số tiền phải là số nguyên dương hợp lệ.' });
    }

    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        let account = null;
        if (customerUsername) {
            const userResult = await client.query(
                'SELECT username, full_name FROM users WHERE LOWER(username) = LOWER($1) FOR SHARE',
                [customerUsername]
            );
            if (userResult.rows.length === 0) {
                await client.query('ROLLBACK');
                return res.status(404).json({ success: false, error: 'Không tìm thấy thành viên theo username.' });
            }
            account = userResult.rows[0];
        }
        const orderCode = generateOrderCode();
        const createdAt = new Date().toISOString();
        const safeCustomerName = customerName || account.full_name || account.username;
        const orderNote = [
            `Đơn thủ công tạo bởi admin ${req.admin.username}. Chờ xác nhận; chưa trừ tiền.`,
            note
        ].filter(Boolean).join(' | ');
        const { rows } = await client.query(
            `INSERT INTO orders (
                order_code, key, plan, plan_name, customer_name, amount, status,
                created_at, paid_at, paid_amount, confirmed_by, note,
                customer_username, customer_phone, remote_tool, remote_id, remote_pass
             ) VALUES ($1, NULL, 'manual_admin', $2, $3, $4, 'pending',
                       $5, NULL, 0, NULL, $6, $7, $8, NULL, NULL, NULL)
             RETURNING order_code, customer_name, customer_username, customer_phone,
                       plan_name, amount, status, created_at, note`,
            [orderCode, planName, safeCustomerName, amount, createdAt, orderNote, account ? account.username : null, customerPhone || null]
        );
        await recordAdminActivity(
            client,
            req.admin.username,
            getClientIp(req),
            'order_created_pending',
            'order',
            orderCode,
            { amount, customerUsername: account ? account.username : null, planName }
        );
        await client.query('COMMIT');
        const order = rows[0];
        return res.status(201).json({
            success: true,
            message: 'Đã tạo đơn ở trạng thái chờ xác nhận; chưa trừ tiền.',
            order: {
                orderCode: order.order_code,
                customerName: order.customer_name,
                customerUsername: order.customer_username || '',
                customerPhone: order.customer_phone || '',
                planName: order.plan_name,
                amount: Number(order.amount),
                status: order.status,
                createdAt: order.created_at,
                note: order.note
            }
        });
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) {
            console.error('Không thể rollback tạo đơn admin:', rollbackError.message);
        }
        console.error('Lỗi tạo đơn thủ công admin:', error.message);
        if (error.code === '23505') {
            return res.status(409).json({ success: false, error: 'Mã đơn bị trùng, vui lòng thử tạo lại.' });
        }
        return res.status(500).json({ success: false, error: 'Không thể tạo đơn hàng.' });
    } finally {
        client.release();
    }
});

app.post('/api/admin/dashboard/orders/:orderCode/archive', requireAdminToken, async (req, res) => {
    const orderCode = String(req.params.orderCode || '').trim().slice(0, 100);
    const reason = typeof req.body.reason === 'string' ? req.body.reason.trim().slice(0, 500) : '';
    if (!verifyPin(req.body.pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
    if (!orderCode) return res.status(400).json({ success: false, error: 'Thiếu mã đơn hàng.' });

    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const { rows: orderRows } = await client.query(
            'SELECT order_code, status FROM orders WHERE order_code = $1 FOR UPDATE',
            [orderCode]
        );
        if (orderRows.length === 0) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng.' });
        }
        if (!['completed', 'cancelled', 'rejected', 'expired'].includes(orderRows[0].status)) {
            await client.query('ROLLBACK');
            return res.status(409).json({
                success: false,
                error: 'Chỉ có thể lưu trữ đơn đã hoàn tất, đã hủy, đã từ chối hoặc hết hạn.'
            });
        }
        const { rows } = await client.query(
            `INSERT INTO public.admin_order_archives (order_code, archived_by, reason)
             VALUES ($1, $2, $3)
             ON CONFLICT (order_code) DO NOTHING
             RETURNING order_code, archived_by, archived_at, reason`,
            [orderCode, req.admin.username, reason]
        );
        if (rows.length === 0) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Đơn này đã được lưu trữ.' });
        }
        await recordAdminActivity(
            client,
            req.admin.username,
            getClientIp(req),
            'order_archived',
            'order',
            orderCode,
            { reason, status: orderRows[0].status }
        );
        await client.query('COMMIT');
        return res.json({ success: true, message: `Đã lưu trữ đơn ${orderCode}; dữ liệu gốc vẫn được giữ.` });
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) {
            console.error('Không thể rollback lưu trữ đơn:', rollbackError.message);
        }
        console.error('Lỗi lưu trữ đơn admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể lưu trữ đơn hàng.' });
    } finally {
        client.release();
    }
});

app.post('/api/admin/dashboard/orders/:orderCode/restore', requireAdminToken, async (req, res) => {
    const orderCode = String(req.params.orderCode || '').trim().slice(0, 100);
    if (!verifyPin(req.body.pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
    if (!orderCode) return res.status(400).json({ success: false, error: 'Thiếu mã đơn hàng.' });

    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const oldThread = await client.query(
            'SELECT author_username, status, is_pinned FROM public.forum_threads WHERE id = $1 FOR UPDATE',
            [threadId]
        );
        if (!oldThread.rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy chủ đề cần duyệt.' });
        }
        const { rows } = await client.query(
            `DELETE FROM public.admin_order_archives
             WHERE order_code = $1
             RETURNING order_code`,
            [orderCode]
        );
        if (rows.length === 0) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn đã lưu trữ.' });
        }
        await recordAdminActivity(
            client,
            req.admin.username,
            getClientIp(req),
            'order_restored',
            'order',
            orderCode,
            {}
        );
        await client.query('COMMIT');
        return res.json({ success: true, message: `Đã khôi phục đơn ${orderCode}.` });
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) {
            console.error('Không thể rollback khôi phục đơn:', rollbackError.message);
        }
        console.error('Lỗi khôi phục đơn admin:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể khôi phục đơn hàng.' });
    } finally {
        client.release();
    }
});

app.post('/api/admin/confirm-order', requireAdminToken, async (req, res) => {
    let client;
    try {
        const { pin, orderCode } = req.body;
        if (!orderCode || typeof orderCode !== 'string') {
            return res.status(400).json({ success: false, error: 'Thiếu mã đơn hàng' });
        }
        if (!verifyPin(pin)) {
            console.warn(`🚫 [ADMIN CONFIRM] Sai PIN từ admin="${req.admin.username}" đơn=${orderCode}`);
            return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
        }
        client = await pool.connect();
        await client.query('BEGIN');
        const { rows } = await client.query(
            'SELECT * FROM orders WHERE order_code = $1 FOR UPDATE',
            [orderCode]
        );

        if (rows.length === 0) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng' });
        }

        const order = rows[0];
        if (order.status === 'paid' || order.status === 'completed') {
            await client.query('ROLLBACK');
            return res.status(400).json({
                success: false,
                error: `Đơn này đã ở trạng thái "${order.status}" rồi`,
                currentStatus: order.status
            });
        }

        if (order.status === 'cancelled' || order.status === 'rejected') {
            await client.query('ROLLBACK');
            return res.status(400).json({
                success: false,
                error: 'Đơn đã bị hủy/từ chối, không thể xác nhận'
            });
        }
        if (order.status !== 'pending' && order.status !== 'underpaid') {
            await client.query('ROLLBACK');
            return res.status(400).json({
                success: false,
                error: `Không thể xác nhận đơn ở trạng thái "${order.status}"`
            });
        }
        const requiredAmount = Number(order.amount) || 0;
        const currentPaid    = Number(order.paid_amount || 0);
        const finalPaidAmount = Math.max(currentPaid, requiredAmount);
        const now = new Date().toISOString();
        const auditNote = [
            order.note || '',
            `Admin ${req.admin.username} xác nhận thủ công lúc ${new Date(now).toLocaleString('vi-VN')}`,
            `(trạng thái trước: ${order.status}, đã nhận: ${currentPaid}đ / cần: ${requiredAmount}đ)`
        ].filter(Boolean).join(' | ');
        await client.query(
            `UPDATE orders SET
                status       = 'paid',
                paid_at      = $1,
                paid_amount  = $2,
                confirmed_by = $3,
                note         = $4
             WHERE order_code = $5`,
            [now, finalPaidAmount, req.admin.username, auditNote, orderCode]
        );

        if (order.customer_username) {
            await recordAffiliateCommission(client, {
                buyerUsername: order.customer_username,
                sourceOrderId: `optimizer:${order.order_code}`,
                category: 'optimizer',
                grossAmount: requiredAmount
            });
        }
        await recordAdminActivity(
            client,
            req.admin.username,
            getClientIp(req),
            'order_payment_confirmed',
            'order',
            orderCode,
            { amount: requiredAmount, paidAmount: finalPaidAmount, previousStatus: order.status }
        );

        await client.query('COMMIT');

        console.log(`✅ [ADMIN CONFIRM] ${req.admin.username} xác nhận đơn ${orderCode} (${currentPaid}đ → ${finalPaidAmount}đ)`);
        const isManualOrder = !!(order.remote_tool && order.remote_id);
        const wasUnderpaid  = order.status === 'underpaid';
        const wasAlreadyNotified = (order.note || '').includes('[TG_NOTIFIED]');
        let telegramWarning = null;

        if (isManualOrder && !wasAlreadyNotified && !wasUnderpaid) {
            try {
                const telegramSent = await notifyAdminNewPaidOrder({
                    orderCode:        order.order_code,
                    customerName:     order.customer_name,
                    customerUsername: order.customer_username,
                    customerPhone:    order.customer_phone,
                    amount:           finalPaidAmount,
                    plan:             order.plan,
                    planName:         order.plan_name,
                    remoteTool:       order.remote_tool,
                    remoteId:         order.remote_id,
                    remotePass:       order.remote_pass,
                    paidAt:           now
                });
                if (telegramSent) {
                    await pool.query(
                        `UPDATE orders SET note = note || ' | [TG_NOTIFIED]' WHERE order_code = $1`,
                        [orderCode]
                    );
                } else {
                    telegramWarning = 'Không gửi được thông báo Telegram; bạn có thể thử gửi lại từ bảng đơn hàng.';
                }
            } catch (tgErr) {
                console.error('[TG] Lỗi thông báo admin:', tgErr.message);
                telegramWarning = 'Đơn đã xác nhận nhưng không gửi được thông báo Telegram.';
            }
        }
        return res.json({
            success: true,
            message: `Đã xác nhận đơn ${orderCode}.`,
            telegramWarning,
            order: {
                orderCode:    order.order_code,
                status:       'paid',
                amount:       requiredAmount,
                paidAmount:   finalPaidAmount,
                customerName: order.customer_name,
                planName:     order.plan_name,
                confirmedBy:  req.admin.username,
                paidAt:       now,
                wasUnderpaid: wasUnderpaid,
                previousPaid: currentPaid
            }
        });

    } catch (err) {
        if (client) {
            try { await client.query('ROLLBACK'); } catch (_) {}
        }
        console.error('❌ [ADMIN CONFIRM] Error:', err);
        return res.status(500).json({ success: false, error: 'Lỗi server: ' + err.message });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/telegram/employee/lookup', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    try {
        const employee = await getTelegramEmployee(pool, req.body && req.body.telegramId);
        if (!employee) return res.status(403).json({ success: false, error: 'Telegram ID không thuộc thành viên group nhân viên.' });
        return res.json({ success: true, data: { employee: { username: employee.username } } });
    } catch (error) {
        console.error('Không thể xác minh nhân viên Telegram:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể xác minh quyền nhân viên.' });
    }
});

app.get('/api/admin/telegram/employees', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT employee.telegram_id, employee.username, employee.active,
                    employee.approved_by, employee.created_at, employee.updated_at
             FROM public.telegram_employees employee
             ORDER BY employee.created_at DESC`
        );
        return res.json({ success: true, data: { employees: rows.map(row => ({
            telegramId: String(row.telegram_id),
            username: row.username,
            active: Boolean(row.active),
            approvedBy: row.approved_by,
            createdAt: row.created_at,
            updatedAt: row.updated_at
        })) } });
    } catch (error) {
        console.error('Không thể tải nhân viên Telegram:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách nhân viên.' });
    }
});

app.post('/api/admin/telegram/employees', requireAdminToken, async (req, res) => {
    return res.status(409).json({
        success: false,
        error: 'Quyền nhân viên được tự động nhận diện theo thành viên group Telegram; hãy thêm người đó vào group, không cần cấp thủ công.'
    });
});

app.post('/api/admin/telegram/employees/:telegramId/deactivate', requireAdminToken, async (req, res) => {
    return res.status(409).json({
        success: false,
        error: 'Quyền nhân viên phụ thuộc vào group Telegram; hãy xóa người đó khỏi group để bot chặn quyền truy cập.'
    });
});

app.post('/api/admin/telegram/settings', requireAdminToken, async (req, res) => {
    const body = req.body || {};
    const settings = [];
    if (body.commissionRateBps != null) {
        const value = Number(body.commissionRateBps);
        if (!Number.isInteger(value) || value < 1 || value > 10000) {
            return res.status(400).json({ success: false, error: 'Tỷ lệ hoa hồng cần từ 0,01% đến 100%.' });
        }
        settings.push(['commission_rate_bps', value]);
    }
    if (body.withdrawalMinimum != null) {
        const value = Number(body.withdrawalMinimum);
        if (!Number.isSafeInteger(value) || value < 1) return res.status(400).json({ success: false, error: 'Mức rút tối thiểu không hợp lệ.' });
        settings.push(['withdrawal_minimum', value]);
    }
    if (body.withdrawalMaximum != null) {
        const value = Number(body.withdrawalMaximum);
        if (!Number.isSafeInteger(value) || value < 0) return res.status(400).json({ success: false, error: 'Mức rút tối đa không hợp lệ.' });
        settings.push(['withdrawal_maximum', value]);
    }
    if (body.withdrawalsEnabled != null) {
        if (typeof body.withdrawalsEnabled !== 'boolean') return res.status(400).json({ success: false, error: 'Cấu hình bật/tắt rút tiền không hợp lệ.' });
        settings.push(['withdrawals_enabled', body.withdrawalsEnabled]);
    }
    if (!settings.length) return res.status(400).json({ success: false, error: 'Không có cấu hình hợp lệ để cập nhật.' });
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        for (const [key, value] of settings) {
            await client.query(
                `INSERT INTO public.employee_system_settings (setting_key, setting_value, updated_by, updated_at)
                 VALUES ($1, $2::jsonb, $3, NOW())
                 ON CONFLICT (setting_key) DO UPDATE
                   SET setting_value = EXCLUDED.setting_value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
                [key, JSON.stringify(value), req.admin.username || 'admin']
            );
        }
        await recordAdminActivity(client, req.admin.username || 'admin', getClientIp(req),
            'employee_system_settings_updated', 'employee_system_settings', null,
            Object.fromEntries(settings));
        await client.query('COMMIT');
        return res.json({ success: true, data: Object.fromEntries(settings) });
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        console.error('Không thể cập nhật cài đặt nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật cài đặt.' });
    } finally {
        client.release();
    }
});

app.get('/api/admin/telegram/settings', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT setting_key, setting_value, updated_by, updated_at
             FROM public.employee_system_settings ORDER BY setting_key`
        );
        return res.json({ success: true, data: { settings: Object.fromEntries(rows.map(row => [row.setting_key, {
            value: row.setting_value,
            updatedBy: row.updated_by,
            updatedAt: row.updated_at
        }])) } });
    } catch (error) {
        console.error('Không thể tải cấu hình nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải cấu hình.' });
    }
});

app.post('/api/admin/telegram/employees/:username/adjust', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const username = String(req.params.username || '').trim();
    const telegramId = String(req.body && req.body.telegramId || '').trim();
    const reason = String(req.body && req.body.reason || '').trim();
    const amountText = String(req.body && req.body.amount != null ? req.body.amount : '').trim();
    const amount = /^[+-]?\d+$/.test(amountText) ? Number(amountText) : NaN;
    if (!TELEGRAM_ADMIN_IDS.has(telegramId) || !/^[a-zA-Z0-9_.-]{1,100}$/.test(username) ||
        !Number.isSafeInteger(amount) || amount === 0 || reason.length < 5 || reason.length > 1000) {
        return res.status(400).json({ success: false, error: 'Username, số điều chỉnh hoặc lý do không hợp lệ.' });
    }
    if (!verifyPin(String(req.body && req.body.pin || ''))) {
        return res.status(403).json({ success: false, error: 'Mã PIN không chính xác.' });
    }
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const { rows: employees } = await client.query(
            `SELECT username, telegram_id FROM public.telegram_employees
             WHERE LOWER(username) = LOWER($1) FOR UPDATE`,
            [username]
        );
        if (!employees.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy nhân viên.' });
        }
        const employee = employees[0];
        const wallet = await getEmployeeWalletSummary(client, employee.username);
        if (wallet.available + amount < 0) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Điều chỉnh này làm số dư khả dụng âm.' });
        }
        const adjustmentId = crypto.randomUUID();
        const recorded = await writeEmployeeWalletTransaction(client, {
            username: employee.username,
            type: 'adjustment',
            availableDelta: amount,
            referenceKey: `adjustment:${adjustmentId}`,
            description: reason,
            createdBy: `telegram:${telegramId}`
        });
        if (!recorded) throw new Error('Giao dịch điều chỉnh đã tồn tại.');
        const notice = `Admin đã điều chỉnh ví hoa hồng ${amount > 0 ? '+' : ''}${amount.toLocaleString('vi-VN')}đ. Lý do: ${reason}`;
        await insertUserNotification(client, {
            username: employee.username,
            title: 'Ví hoa hồng đã được điều chỉnh',
            contentHtml: `<p>${escapeHtml(notice)}</p>`,
            contentText: notice,
            type: 'account',
            targetUrl: '/user/home.html'
        });
        await recordAdminActivity(client, `telegram:${telegramId}`, null,
            'employee_wallet_adjusted', 'employee_wallet', employee.username,
            { amount, reason, adjustmentId });
        await client.query('COMMIT');
        try {
            await bot.telegram.sendMessage(employee.telegram_id,
                `💼 Admin đã điều chỉnh ví hoa hồng ${amount > 0 ? '+' : ''}<b>${fmtMoney(amount)}</b>.\nLý do: ${escapeTelegramHtml(reason)}`,
                { parse_mode: 'HTML' });
        } catch (notifyError) {
            console.warn('Không thể gửi Telegram thông báo điều chỉnh ví:', notifyError.message);
        }
        const updatedWallet = await getEmployeeWalletSummary(pool, employee.username);
        return res.json({ success: true, data: { username: employee.username, wallet: updatedWallet } });
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Điều chỉnh ví nhân viên thất bại:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể điều chỉnh ví nhân viên.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/admin/telegram/employee-report', requireAdminToken, async (req, res) => {
    const username = String(req.query.username || '').trim().slice(0, 100) || null;
    const fromText = String(req.query.from || '').trim();
    const toText = String(req.query.to || '').trim();
    if ((fromText && !/^\d{4}-\d{2}-\d{2}$/.test(fromText)) ||
        (toText && !/^\d{4}-\d{2}-\d{2}$/.test(toText))) {
        return res.status(400).json({ success: false, error: 'Ngày báo cáo cần theo định dạng YYYY-MM-DD.' });
    }
    const from = fromText ? new Date(`${fromText}T00:00:00.000Z`) : new Date('1970-01-01T00:00:00.000Z');
    const to = toText ? new Date(`${toText}T00:00:00.000Z`) : new Date(Date.now() + 86400000);
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime()) || to <= from) {
        return res.status(400).json({ success: false, error: 'Khoảng ngày báo cáo không hợp lệ.' });
    }
    try {
        const { rows } = await pool.query(
            `SELECT employee.username, employee.active,
                    commission.total AS commission_total, commission.count AS commission_count,
                    wallet.available, wallet.reserved, wallet.paid,
                    payout.pending_amount, payout.completed_amount, payout.rejected_amount
             FROM public.telegram_employees employee
             LEFT JOIN LATERAL (
                 SELECT COALESCE(SUM(amount), 0)::BIGINT AS total, COUNT(*)::INTEGER AS count
                 FROM public.employee_commissions
                 WHERE LOWER(employee_username) = LOWER(employee.username)
                   AND created_at >= $1 AND created_at < $2
             ) commission ON TRUE
             LEFT JOIN LATERAL (
                 SELECT COALESCE(SUM(available_delta), 0)::BIGINT AS available,
                        COALESCE(SUM(reserved_delta), 0)::BIGINT AS reserved,
                        COALESCE(SUM(paid_delta), 0)::BIGINT AS paid
                 FROM public.employee_wallet_transactions
                 WHERE LOWER(username) = LOWER(employee.username)
             ) wallet ON TRUE
             LEFT JOIN LATERAL (
                 SELECT COALESCE(SUM(amount) FILTER (WHERE status IN ('pending','processing')), 0)::BIGINT AS pending_amount,
                        COALESCE(SUM(amount) FILTER (WHERE status = 'completed'), 0)::BIGINT AS completed_amount,
                        COALESCE(SUM(amount) FILTER (WHERE status = 'rejected'), 0)::BIGINT AS rejected_amount
                 FROM public.employee_withdrawals
                 WHERE LOWER(username) = LOWER(employee.username)
                   AND created_at >= $1 AND created_at < $2
             ) payout ON TRUE
             WHERE $3::text IS NULL OR LOWER(employee.username) = LOWER($3)
             ORDER BY LOWER(employee.username)`,
            [from.toISOString(), to.toISOString(), username]
        );
        const employees = rows.map(row => ({
            username: row.username,
            active: row.active,
            commissionTotal: Number(row.commission_total) || 0,
            commissionCount: Number(row.commission_count) || 0,
            wallet: {
                available: Number(row.available) || 0,
                reserved: Number(row.reserved) || 0,
                paid: Number(row.paid) || 0
            },
            withdrawals: {
                pending: Number(row.pending_amount) || 0,
                completed: Number(row.completed_amount) || 0,
                rejected: Number(row.rejected_amount) || 0
            }
        }));
        return res.json({ success: true, data: {
            from: from.toISOString(),
            to: to.toISOString(),
            employees,
            totals: employees.reduce((total, employee) => ({
                commissionTotal: total.commissionTotal + employee.commissionTotal,
                available: total.available + employee.wallet.available,
                reserved: total.reserved + employee.wallet.reserved,
                paid: total.paid + employee.wallet.paid,
                withdrawalsPending: total.withdrawalsPending + employee.withdrawals.pending,
                withdrawalsCompleted: total.withdrawalsCompleted + employee.withdrawals.completed
            }), { commissionTotal: 0, available: 0, reserved: 0, paid: 0, withdrawalsPending: 0, withdrawalsCompleted: 0 })
        } });
    } catch (error) {
        console.error('Không thể tải báo cáo hoa hồng nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải báo cáo nhân viên.' });
    }
});

app.post('/api/telegram/order-offer', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const startKey = String(req.body && req.body.startKey || '').trim().toLowerCase();
    const telegramId = String(req.body && req.body.telegramId || '').trim();
    if (!/^[a-f0-9]{12}$/.test(startKey)) return res.status(400).json({ success: false, error: 'Liên kết nhận đơn không hợp lệ.' });
    try {
        const offer = await loadTelegramOrderOffer(startKey);
        if (!offer) return res.status(404).json({ success: false, error: 'Liên kết nhận đơn đã hết hạn hoặc không tồn tại.' });
        const admin = isAdmin(telegramId);
        const employee = admin ? null : await getTelegramEmployee(pool, telegramId);
        if (!admin && !employee) return res.status(403).json({ success: false, error: 'Telegram ID không phải thành viên group nhân viên.' });
        let privateChatId = employee && employee.private_chat_id != null ? String(employee.private_chat_id) : null;
        if (admin) {
            const { rows: adminChatRows } = await pool.query(
                `SELECT chat_id FROM public.telegram_admin_chats WHERE telegram_id = $1`, [telegramId]
            );
            privateChatId = adminChatRows[0] ? String(adminChatRows[0].chat_id) : null;
        }
        if (offer.orderType !== 'order' && !admin) {
            return res.status(403).json({ success: false, error: 'Loại đơn này chỉ Admin mới được xử lý.' });
        }

        let order = null;
        let canClaim = false;
        let alreadyAssigned = false;
        let displayOrderCode = offer.orderId;
        let currentStatus = 'pending';
        if (offer.orderType === 'order') {
            const { rows } = await pool.query(
                `SELECT order_code, status, amount, paid_amount, assigned_employee,
                        assigned_employee_telegram_id,
                        customer_name, customer_username, customer_phone
                 FROM public.orders WHERE order_code = $1`,
                [offer.orderId]
            );
            order = rows[0];
            if (!order || !['paid', 'processing'].includes(order.status)) {
                return res.status(409).json({ success: false, error: 'Đơn không còn khả dụng để tiếp nhận.' });
            }
            if (Number(order.paid_amount || 0) < Number(order.amount || 0)) {
                return res.status(409).json({ success: false, error: 'Đơn chưa thanh toán đủ.' });
            }
            displayOrderCode = order.order_code;
            currentStatus = order.status;
            if (employee) {
                if (order.status === 'processing' && String(order.assigned_employee_telegram_id || '') === telegramId) {
                    alreadyAssigned = true;
                } else if (order.status !== 'paid' || order.assigned_employee || order.assigned_employee_telegram_id != null) {
                    return res.status(409).json({ success: false, error: 'Đơn đã được tiếp nhận hoặc không còn khả dụng.' });
                } else {
                    const active = await pool.query(
                        `SELECT order_code FROM public.orders
                         WHERE assigned_employee_telegram_id = $1 AND status = 'processing'
                           AND order_code <> $2
                         ORDER BY employee_claimed_at LIMIT 1`,
                        [telegramId, order.order_code]
                    );
                    if (active.rows.length) {
                        return res.status(409).json({
                            success: false,
                            code: 'ACTIVE_EMPLOYEE_ORDER',
                            error: 'Bạn cần hoàn thành đơn đang xử lý trước khi nhận đơn mới.'
                        });
                    }
                    canClaim = true;
                }
            }
        } else if (offer.orderType === 'automxh') {
            const { rows } = await pool.query(
                `SELECT id, status FROM public.automxh_api_orders WHERE id = $1`, [offer.orderId]
            );
            if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy đơn AutoMXH.' });
            currentStatus = rows[0].status;
            displayOrderCode = `AX-${rows[0].id}`;
        } else if (offer.orderType === 'tiktok') {
            const { rows } = await pool.query(
                `SELECT id, order_code, status FROM public.tiktok_channel_orders WHERE id = $1`, [offer.orderId]
            );
            if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy đơn TikTok.' });
            currentStatus = rows[0].status;
            displayOrderCode = rows[0].order_code || String(rows[0].id);
        } else if (offer.orderType === 'press') {
            const { rows } = await pool.query(
                `SELECT id, order_code, status FROM public.press_orders WHERE id = $1`, [offer.orderId]
            );
            if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy đơn báo chí.' });
            currentStatus = rows[0].status;
            displayOrderCode = rows[0].order_code || String(rows[0].id);
        }

        if (!['paid', 'pending', 'processing', 'completed', 'published', 'rejected', 'cancelled', 'expired'].includes(currentStatus)) {
            return res.status(409).json({ success: false, error: 'Trạng thái đơn không cho phép mở thao tác.' });
        }

        const statusLabels = {
            pending: 'Chờ Admin tiếp nhận', paid: 'Đã thanh toán', processing: 'Đang xử lý',
            completed: 'Đã hoàn thành', published: 'Đã đăng bài', rejected: 'Đã từ chối',
            cancelled: 'Đã hủy', expired: 'Đã hết hạn'
        };
        const currentMessageText = offer.messageText.split('\n').map(line =>
            line.startsWith('📌 Trạng thái:')
                ? `📌 Trạng thái: ${statusLabels[currentStatus] || currentStatus}`
                : line
        ).join('\n');

        return res.json({ success: true, data: {
            startKey,
            orderType: offer.orderType,
            orderId: offer.orderId,
            orderCode: displayOrderCode,
            status: currentStatus,
            customerName: order ? order.customer_name || '' : '',
            customerUsername: order ? order.customer_username || '' : '',
            customerPhone: order ? order.customer_phone || '' : '',
            employeeUsername: employee ? employee.username : null,
            privateChatId,
            canClaim,
            alreadyAssigned,
            messageText: currentMessageText
        } });
    } catch (error) {
        console.error('Không thể tải đơn từ Telegram deep link:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể mở đơn hàng lúc này.' });
    }
});

app.post('/api/telegram/order-group-message', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const startKey = String(req.body && req.body.startKey || '').trim().toLowerCase();
    if (!/^[a-f0-9]{12}$/.test(startKey)) return res.status(400).json({ success: false, error: 'Mã tin nhắn đơn không hợp lệ.' });
    try {
        const offer = await loadTelegramOrderOffer(startKey);
        if (!offer || !offer.messageId) return res.status(404).json({ success: false, error: 'Không tìm thấy tin nhắn group cho đơn.' });
        return res.json({ success: true, data: {
            chatId: offer.chatId,
            messageId: offer.messageId,
            messageText: offer.messageText,
            orderType: offer.orderType,
            orderId: offer.orderId
        } });
    } catch (error) {
        console.error('Không thể tải tin nhắn group của đơn:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể đồng bộ tin nhắn đơn trong group.' });
    }
});

app.post('/api/telegram/employee/wallet', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    try {
        const employee = await getTelegramEmployee(pool, req.body && req.body.telegramId);
        if (!employee) return res.status(403).json({ success: false, error: 'Chỉ thành viên group nhân viên mới dùng được.' });
        const [wallet, minimum] = await Promise.all([
            getEmployeeWalletSummary(pool, employee.username),
            getEmployeeSetting(pool, 'withdrawal_minimum', 100000)
        ]);
        return res.json({ success: true, data: { wallet, withdrawalMinimum: Number(minimum) || 100000 } });
    } catch (error) {
        console.error('Không thể tải ví nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải ví nhân viên.' });
    }
});

app.post('/api/telegram/employee/wallet-history', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    try {
        const employee = await getTelegramEmployee(pool, req.body && req.body.telegramId);
        if (!employee) return res.status(403).json({ success: false, error: 'Chỉ thành viên group nhân viên mới dùng được.' });
        const { rows } = await pool.query(
            `SELECT transaction_type, available_delta, reserved_delta, paid_delta,
                    reference_key, description, created_at
             FROM public.employee_wallet_transactions
             WHERE LOWER(username) = LOWER($1)
             ORDER BY created_at DESC, id DESC LIMIT 100`,
            [employee.username]
        );
        return res.json({ success: true, data: { transactions: rows.map(row => ({
            transactionType: row.transaction_type,
            availableDelta: Number(row.available_delta) || 0,
            reservedDelta: Number(row.reserved_delta) || 0,
            paidDelta: Number(row.paid_delta) || 0,
            reference: row.reference_key,
            description: row.description,
            createdAt: row.created_at
        })) } });
    } catch (error) {
        console.error('Không thể tải lịch sử ví nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải lịch sử ví.' });
    }
});

app.post('/api/telegram/employee/orders', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    try {
        const telegramId = String(req.body && req.body.telegramId || '').trim();
        const employee = await getTelegramEmployee(pool, telegramId);
        if (!employee) return res.status(403).json({ success: false, error: 'Chỉ thành viên group nhân viên mới dùng được.' });
        const { rows } = await pool.query(
            `SELECT order_code, plan, plan_name, amount, paid_amount, status, created_at,
                    customer_name, customer_username, customer_phone
             FROM public.orders
             WHERE assigned_employee_telegram_id = $1
                OR (assigned_employee_telegram_id IS NULL AND LOWER(assigned_employee) = LOWER($2))
             ORDER BY employee_claimed_at DESC NULLS LAST, created_at DESC LIMIT 100`,
            [telegramId, employee.username]
        );
        return res.json({ success: true, data: { orders: rows.map(row => ({
            orderCode: row.order_code, plan: row.plan, planName: row.plan_name,
            amount: Number(row.amount) || 0, paidAmount: Number(row.paid_amount) || 0,
            status: row.status, createdAt: row.created_at,
            customerName: row.customer_name || '', customerUsername: row.customer_username || '',
            customerPhone: row.customer_phone || ''
        })) } });
    } catch (error) {
        console.error('Không thể tải đơn của nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách đơn.' });
    }
});

app.post('/api/telegram/employee/order-detail', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const orderCode = String(req.body && req.body.orderCode || '').trim();
    try {
        const telegramId = String(req.body && req.body.telegramId || '').trim();
        const employee = await getTelegramEmployee(pool, telegramId);
        if (!employee) return res.status(403).json({ success: false, error: 'Chỉ thành viên group nhân viên mới dùng được.' });
        const { rows } = await pool.query(
            `SELECT order_code, plan, plan_name, amount, paid_amount, status, created_at,
                    customer_name, customer_username, customer_phone, remote_tool, remote_id,
                    remote_pass, assigned_employee, employee_commission_rate_bps, employee_commission_amount
             FROM public.orders
             WHERE order_code = $1
               AND (assigned_employee_telegram_id = $2
                    OR (assigned_employee_telegram_id IS NULL AND LOWER(assigned_employee) = LOWER($3)))`,
            [orderCode, telegramId, employee.username]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Đơn không tồn tại hoặc chưa được giao cho bạn.' });
        const row = rows[0];
        return res.json({ success: true, data: { order: {
            orderCode: row.order_code, plan: row.plan, planName: row.plan_name,
            amount: Number(row.amount) || 0, paidAmount: Number(row.paid_amount) || 0,
            status: row.status, createdAt: row.created_at, customerName: row.customer_name || '',
            customerUsername: row.customer_username || '', customerPhone: row.customer_phone || '',
            remoteTool: row.remote_tool || '', remoteId: row.remote_id || '', remotePass: row.remote_pass || '',
            commissionRateBps: Number(row.employee_commission_rate_bps) || null,
            commissionAmount: Number(row.employee_commission_amount) || null
        } } });
    } catch (error) {
        console.error('Không thể tải chi tiết đơn cho nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải chi tiết đơn.' });
    }
});

function createTelegramClaimError(message, statusCode, apiCode) {
    const error = new Error(message);
    error.statusCode = statusCode;
    error.apiCode = apiCode;
    return error;
}

async function claimTelegramEmployeeOrder({ orderCode, telegramId, startKey = '' }) {
    const normalizedOrderCode = String(orderCode || '').trim();
    const normalizedTelegramId = String(telegramId || '').trim();
    const normalizedStartKey = String(startKey || '').trim().toLowerCase();
    let client;
    let transactionOpen = false;
    let claimStage = 'employee-membership-check';
    let telegramOffer = null;
    let commissionRateBps = 2000;

    try {
        const employee = await getTelegramEmployee(pool, normalizedTelegramId);
        if (!employee) {
            throw createTelegramClaimError(
                'Telegram ID không thuộc thành viên group nhân viên.', 403, 'EMPLOYEE_NOT_GROUP_MEMBER'
            );
        }

        if (normalizedStartKey) {
            claimStage = 'telegram-offer-validation';
            telegramOffer = await loadTelegramOrderOffer(normalizedStartKey);
            if (!telegramOffer || telegramOffer.orderType !== 'order' || telegramOffer.orderId !== normalizedOrderCode) {
                throw createTelegramClaimError(
                    'Liên kết nhận đơn không khớp với mã đơn.', 403, 'INVALID_ORDER_OFFER'
                );
            }
        }

        // Snapshot the configured commission rate when the order is claimed.
        try {
            const configuredRate = Number(await getEmployeeSetting(pool, 'commission_rate_bps', 2000));
            if (Number.isInteger(configuredRate) && configuredRate >= 1 && configuredRate <= 10000) {
                commissionRateBps = configuredRate;
            } else {
                console.warn(`[TG] Commission rate không hợp lệ; dùng 20% cho đơn ${normalizedOrderCode}.`);
            }
        } catch (settingsError) {
            console.warn(`[TG] Không đọc được commission rate; dùng 20% cho đơn ${normalizedOrderCode}:`, settingsError.message);
        }

        claimStage = 'database-connect';
        client = await pool.connect();
        claimStage = 'transaction-begin';
        await client.query('BEGIN');
        transactionOpen = true;

        claimStage = 'employee-lock';
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [normalizedTelegramId]);
        claimStage = 'order-lock';
        const { rows: orders } = await client.query(
            `SELECT order_code, plan, plan_name, amount, paid_amount, status,
                    customer_name, customer_username, customer_phone, remote_tool, remote_id, remote_pass,
                    assigned_employee, assigned_employee_telegram_id, employee_claimed_at,
                    employee_commission_rate_bps
             FROM public.orders WHERE order_code = $1 FOR UPDATE`,
            [normalizedOrderCode]
        );
        if (!orders.length) {
            throw createTelegramClaimError('Không tìm thấy đơn hàng.', 404, 'ORDER_NOT_FOUND');
        }

        const order = orders[0];
        claimStage = 'order-state-validation';
        if (order.status === 'processing' && String(order.assigned_employee_telegram_id || '') === normalizedTelegramId) {
            await client.query('COMMIT');
            transactionOpen = false;
            return {
                success: true,
                message: 'Đơn đã được giao cho bạn.',
                data: { order: {
                    orderCode: normalizedOrderCode,
                    plan: order.plan,
                    planName: order.plan_name,
                    amount: Number(order.amount),
                    paidAmount: Number(order.paid_amount),
                    status: order.status,
                    commissionRateBps: Number(order.employee_commission_rate_bps) || null,
                    customerName: order.customer_name,
                    customerUsername: order.customer_username,
                    customerPhone: order.customer_phone,
                    remoteTool: order.remote_tool,
                    remoteId: order.remote_id,
                    remotePass: order.remote_pass
                }, groupMessage: telegramOffer }
            };
        }
        if (order.status !== 'paid' || Number(order.paid_amount || 0) < Number(order.amount || 0)) {
            throw createTelegramClaimError(
                'Đơn chưa thanh toán đủ hoặc không còn khả dụng.', 409, 'ORDER_NOT_CLAIMABLE'
            );
        }
        if (order.assigned_employee || order.assigned_employee_telegram_id != null) {
            throw createTelegramClaimError(
                'Đơn này đã được một nhân viên khác tiếp nhận.', 409, 'ORDER_ALREADY_ASSIGNED'
            );
        }

        claimStage = 'active-employee-order-check';
        const { rows: activeOrders } = await client.query(
            `SELECT order_code FROM public.orders
             WHERE assigned_employee_telegram_id = $1 AND status = 'processing'
               AND order_code <> $2
             ORDER BY employee_claimed_at LIMIT 1`,
            [normalizedTelegramId, normalizedOrderCode]
        );
        if (activeOrders.length) {
            throw createTelegramClaimError(
                'Bạn cần hoàn thành đơn đang xử lý trước khi nhận đơn mới.',
                409,
                'ACTIVE_EMPLOYEE_ORDER'
            );
        }

        claimStage = 'order-assignment-update';
        const { rows: updated } = await client.query(
            `UPDATE public.orders SET status = 'processing',
                    assigned_employee_telegram_id = $1, employee_claimed_at = NOW(),
                    employee_commission_rate_bps = $2
             WHERE order_code = $3 AND status = 'paid'
               AND NULLIF(BTRIM(assigned_employee), '') IS NULL
               AND assigned_employee_telegram_id IS NULL
             RETURNING order_code, status, employee_claimed_at`,
            [normalizedTelegramId, commissionRateBps, normalizedOrderCode]
        );
        if (!updated.length) {
            throw createTelegramClaimError('Đơn vừa được nhân viên khác tiếp nhận.', 409, 'ORDER_ALREADY_ASSIGNED');
        }

        if (order.customer_username) {
            claimStage = 'buyer-notification';
            const notice = `Đơn ${normalizedOrderCode} đã được nhân viên ${employee.username} tiếp nhận và đang xử lý.`;
            await client.query('SAVEPOINT employee_claim_notification');
            try {
                await insertUserNotification(client, {
                    username: order.customer_username,
                    title: 'Đơn hàng đang được xử lý',
                    contentHtml: `<p>${escapeHtml(notice)}</p>`,
                    contentText: notice,
                    type: 'order',
                    targetUrl: '/user/orders.html'
                });
                await client.query('RELEASE SAVEPOINT employee_claim_notification');
            } catch (notificationError) {
                await client.query('ROLLBACK TO SAVEPOINT employee_claim_notification');
                await client.query('RELEASE SAVEPOINT employee_claim_notification');
                console.warn(`[TG] Bỏ qua thông báo khách cho đơn ${normalizedOrderCode}:`, notificationError.message);
            }
        }

        claimStage = 'claim-audit';
        await client.query('SAVEPOINT employee_claim_audit');
        try {
            await recordAdminActivity(client, `employee:${employee.username}`, null,
                'employee_order_claimed', 'order', normalizedOrderCode,
                { telegramId: normalizedTelegramId, amount: Number(order.amount) });
            await client.query('RELEASE SAVEPOINT employee_claim_audit');
        } catch (auditError) {
            await client.query('ROLLBACK TO SAVEPOINT employee_claim_audit');
            await client.query('RELEASE SAVEPOINT employee_claim_audit');
            console.warn(`[TG] Bỏ qua audit nhận đơn ${normalizedOrderCode}:`, auditError.message);
        }

        claimStage = 'transaction-commit';
        await client.query('COMMIT');
        transactionOpen = false;
        return {
            success: true,
            message: 'Đơn đã được tiếp nhận.',
            data: { order: {
                orderCode: normalizedOrderCode,
                plan: order.plan,
                planName: order.plan_name,
                amount: Number(order.amount),
                paidAmount: Number(order.paid_amount),
                status: 'processing',
                commissionRateBps,
                customerName: order.customer_name,
                customerUsername: order.customer_username,
                customerPhone: order.customer_phone,
                remoteTool: order.remote_tool,
                remoteId: order.remote_id,
                remotePass: order.remote_pass
            }, groupMessage: telegramOffer }
        };
    } catch (error) {
        if (client && transactionOpen) {
            await client.query('ROLLBACK').catch(() => {});
        }
        if (error && Number.isInteger(error.statusCode)) throw error;

        const errorReference = crypto.randomBytes(4).toString('hex').toUpperCase();
        console.error('[TG] Nhân viên tiếp nhận đơn thất bại:', {
            errorReference,
            claimStage,
            orderCode: normalizedOrderCode,
            telegramId: normalizedTelegramId,
            error: error && error.message,
            code: error && error.code,
            stack: error && error.stack
        });
        throw createTelegramClaimError(
            `Không thể tiếp nhận đơn ở bước ${claimStage}. Mã lỗi: ${errorReference}.`,
            500,
            'EMPLOYEE_CLAIM_FAILED'
        );
    } finally {
        if (client) client.release();
    }
}

app.post('/api/telegram/orders/:orderCode/claim', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    try {
        const result = await claimTelegramEmployeeOrder({
            orderCode: req.params.orderCode,
            telegramId: req.body && req.body.telegramId,
            startKey: req.body && req.body.startKey
        });
        return res.json(result);
    } catch (error) {
        return res.status(error.statusCode || 500).json({
            success: false,
            code: error.apiCode || 'EMPLOYEE_CLAIM_FAILED',
            error: error.message || 'Không thể tiếp nhận đơn lúc này.'
        });
    }
});

async function completeTelegramEmployeeOrder({ orderCode, telegramId }) {
    const normalizedOrderCode = String(orderCode || '').trim();
    const normalizedTelegramId = String(telegramId || '').trim();
    let client;
    let transactionOpen = false;
    let stage = 'employee-membership-check';
    let fallbackCommissionRateBps = 2000;
    try {
        const employee = await getTelegramEmployee(pool, normalizedTelegramId);
        if (!employee) {
            throw createTelegramClaimError('Chỉ thành viên group nhân viên mới dùng được.', 403, 'EMPLOYEE_NOT_GROUP_MEMBER');
        }

        try {
            const configuredRate = Number(await getEmployeeSetting(pool, 'commission_rate_bps', 2000));
            if (Number.isInteger(configuredRate) && configuredRate >= 1 && configuredRate <= 10000) {
                fallbackCommissionRateBps = configuredRate;
            }
        } catch (settingsError) {
            console.warn('[TG] Không đọc được commission rate cho đơn legacy; dùng fallback 20%:', settingsError.message);
        }

        stage = 'database-connect';
        client = await pool.connect();
        stage = 'transaction-begin';
        await client.query('BEGIN');
        transactionOpen = true;

        stage = 'order-lock';
        const { rows: orders } = await client.query(
            `SELECT order_code, plan, plan_name, amount, paid_amount, status,
                    assigned_employee, assigned_employee_telegram_id, customer_username,
                    employee_commission_rate_bps
             FROM public.orders WHERE order_code = $1 FOR UPDATE`,
            [normalizedOrderCode]
        );
        if (!orders.length) {
            throw createTelegramClaimError('Không tìm thấy đơn hàng.', 404, 'ORDER_NOT_FOUND');
        }
        const order = orders[0];
        const assignedTelegramId = String(order.assigned_employee_telegram_id || '');
        const legacyUsernameMatches = !assignedTelegramId &&
            String(order.assigned_employee || '').toLowerCase() === String(employee.username || '').toLowerCase();
        if (assignedTelegramId !== normalizedTelegramId && !legacyUsernameMatches) {
            throw createTelegramClaimError('Đơn này không được giao cho Telegram ID của bạn.', 403, 'ORDER_NOT_ASSIGNED_TO_EMPLOYEE');
        }
        if (legacyUsernameMatches) {
            stage = 'legacy-assignment-backfill';
            const { rows: backfilled } = await client.query(
                `UPDATE public.orders SET assigned_employee_telegram_id = $1
                 WHERE order_code = $2 AND assigned_employee_telegram_id IS NULL
                   AND LOWER(assigned_employee) = LOWER($3)
                 RETURNING assigned_employee_telegram_id`,
                [normalizedTelegramId, normalizedOrderCode, employee.username]
            );
            if (!backfilled.length) {
                throw createTelegramClaimError('Không thể xác minh quyền sở hữu đơn legacy.', 409, 'LEGACY_ASSIGNMENT_CONFLICT');
            }
            order.assigned_employee_telegram_id = normalizedTelegramId;
        }

        stage = 'commission-idempotency-check';
        const { rows: existingCommissions } = await client.query(
            `SELECT employee_telegram_id, employee_username, gross_amount, rate_bps, amount
             FROM public.employee_commissions WHERE order_code = $1 FOR UPDATE`,
            [normalizedOrderCode]
        );
        if (order.status === 'completed' && existingCommissions.length) {
            const existing = existingCommissions[0];
            const ownerId = String(existing.employee_telegram_id || '');
            const sameEmployee = ownerId
                ? ownerId === normalizedTelegramId
                : String(existing.employee_username || '').toLowerCase() === String(employee.username || '').toLowerCase();
            if (!sameEmployee) {
                throw createTelegramClaimError('Đơn đã hoàn tất bởi nhân viên khác.', 409, 'ORDER_ALREADY_COMPLETED');
            }
            await client.query('COMMIT');
            transactionOpen = false;
            return {
                success: true,
                message: `Đơn ${normalizedOrderCode} đã hoàn tất trước đó.`,
                data: { commission: {
                    amount: Number(existing.amount),
                    rateBps: Number(existing.rate_bps),
                    grossAmount: Number(existing.gross_amount)
                }, employee: employee.username, alreadyCompleted: true }
            };
        }
        if (order.status !== 'processing') {
            throw createTelegramClaimError('Đơn phải ở trạng thái đang xử lý mới hoàn tất được.', 409, 'ORDER_NOT_PROCESSING');
        }
        if (Number(order.paid_amount || 0) < Number(order.amount || 0)) {
            throw createTelegramClaimError('Đơn chưa được thanh toán đủ.', 409, 'ORDER_NOT_FULLY_PAID');
        }
        if (existingCommissions.length) {
            throw createTelegramClaimError('Đơn đã có hoa hồng nhưng trạng thái chưa đồng bộ; cần Admin kiểm tra.', 409, 'COMMISSION_ALREADY_EXISTS');
        }

        // New orders use the rate snapshot saved at claim time. Legacy in-process
        // orders without a snapshot fall back to the current setting once and save it.
        const storedRateBps = Number(order.employee_commission_rate_bps);
        const rateBps = Number.isInteger(storedRateBps) && storedRateBps >= 1 && storedRateBps <= 10000
            ? storedRateBps
            : fallbackCommissionRateBps;
        if (!Number.isInteger(storedRateBps) || storedRateBps < 1 || storedRateBps > 10000) {
            console.warn(`[TG] Đơn legacy ${normalizedOrderCode} không có commission snapshot; áp dụng ${rateBps} bps.`);
        }
        const grossAmount = Number(order.amount);
        const commissionAmount = Math.floor(grossAmount * rateBps / 10000);
        if (!Number.isSafeInteger(commissionAmount) || commissionAmount <= 0) {
            throw createTelegramClaimError('Tiền hoa hồng tính được không hợp lệ.', 409, 'INVALID_COMMISSION_AMOUNT');
        }

        stage = 'order-completion-update';
        await client.query(
            `UPDATE public.orders
             SET status = 'completed', employee_completed_at = NOW(),
                 employee_commission_rate_bps = $1, employee_commission_amount = $2
             WHERE order_code = $3 AND status = 'processing'
               AND assigned_employee_telegram_id = $4`,
            [rateBps, commissionAmount, normalizedOrderCode, normalizedTelegramId]
        );
        stage = 'commission-insert';
        await client.query(
            `INSERT INTO public.employee_commissions
                 (order_code, employee_username, employee_telegram_id, gross_amount, rate_bps, amount)
             VALUES ($1,$2,$3,$4,$5,$6)`,
            [normalizedOrderCode, employee.username, normalizedTelegramId, grossAmount, rateBps, commissionAmount]
        );
        stage = 'wallet-credit';
        const walletInserted = await writeEmployeeWalletTransaction(client, {
            username: employee.username,
            type: 'commission',
            availableDelta: commissionAmount,
            referenceKey: `commission:${normalizedOrderCode}`,
            description: `Hoa hồng đơn ${normalizedOrderCode}`,
            createdBy: `employee:${employee.username}`
        });
        if (!walletInserted) {
            throw createTelegramClaimError('Giao dịch hoa hồng đã tồn tại; cần Admin kiểm tra trạng thái đơn.', 409, 'COMMISSION_WALLET_ALREADY_EXISTS');
        }

        if (order.customer_username) {
            stage = 'completion-customer-notification';
            await client.query('SAVEPOINT employee_complete_notification');
            try {
                const notice = `Đơn ${normalizedOrderCode} đã hoàn thành.`;
                await insertUserNotification(client, {
                    username: order.customer_username,
                    title: 'Đơn hàng đã hoàn thành',
                    contentHtml: `<p>${escapeHtml(notice)}</p>`,
                    contentText: notice,
                    type: 'order',
                    targetUrl: '/user/orders.html'
                });
                await client.query('RELEASE SAVEPOINT employee_complete_notification');
            } catch (notificationError) {
                await client.query('ROLLBACK TO SAVEPOINT employee_complete_notification');
                await client.query('RELEASE SAVEPOINT employee_complete_notification');
                console.warn(`[TG] Bỏ qua thông báo hoàn tất cho khách của đơn ${normalizedOrderCode}:`, notificationError.message);
            }
        }

        stage = 'completion-audit';
        await client.query('SAVEPOINT employee_complete_audit');
        try {
            await recordAdminActivity(client, `employee:${employee.username}`, null,
                'employee_order_completed', 'order', normalizedOrderCode,
                { grossAmount, commissionRateBps: rateBps, commissionAmount, telegramId: normalizedTelegramId });
            await client.query('RELEASE SAVEPOINT employee_complete_audit');
        } catch (auditError) {
            await client.query('ROLLBACK TO SAVEPOINT employee_complete_audit');
            await client.query('RELEASE SAVEPOINT employee_complete_audit');
            console.warn(`[TG] Bỏ qua audit hoàn tất đơn ${normalizedOrderCode}:`, auditError.message);
        }

        stage = 'transaction-commit';
        await client.query('COMMIT');
        transactionOpen = false;
        return {
            success: true,
            message: `Đã hoàn tất đơn ${normalizedOrderCode}.`,
            data: { commission: { amount: commissionAmount, rateBps, grossAmount }, employee: employee.username }
        };
    } catch (error) {
        if (client && transactionOpen) await client.query('ROLLBACK').catch(() => {});
        if (error && Number.isInteger(error.statusCode)) throw error;
        const errorReference = crypto.randomBytes(4).toString('hex').toUpperCase();
        console.error('[TG] Nhân viên hoàn tất đơn thất bại:', {
            errorReference,
            stage,
            orderCode: normalizedOrderCode,
            telegramId: normalizedTelegramId,
            error: error && error.message,
            code: error && error.code,
            stack: error && error.stack
        });
        throw createTelegramClaimError(
            `Không thể hoàn tất đơn ở bước ${stage}. Mã lỗi: ${errorReference}.`, 500, 'EMPLOYEE_COMPLETE_FAILED'
        );
    } finally {
        if (client) client.release();
    }
}

app.post('/api/telegram/orders/:orderCode/complete', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    try {
        const result = await completeTelegramEmployeeOrder({
            orderCode: req.params.orderCode,
            telegramId: req.body && req.body.telegramId
        });
        return res.json(result);
    } catch (error) {
        return res.status(error.statusCode || 500).json({
            success: false,
            code: error.apiCode || 'EMPLOYEE_COMPLETE_FAILED',
            error: error.message || 'Không thể hoàn tất đơn lúc này.'
        });
    }
});

app.post('/api/telegram/employee/withdrawals', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const telegramId = String(req.body && req.body.telegramId || '').trim();
    const amount = Number(req.body && req.body.amount);
    const bank = getTelegramEmployeeBank(req.body && req.body.bankBin);
    const accountNumber = String(req.body && req.body.accountNumber || '').replace(/\s+/g, '');
    const accountHolder = normalizeBankAccountHolder(req.body && req.body.accountHolder);
    if (!Number.isSafeInteger(amount) || amount <= 0 || amount > 9999999999999 || !bank ||
        !/^[A-Za-z0-9]{6,19}$/.test(accountNumber) || !/^[A-Z0-9 ]{2,100}$/.test(accountHolder)) {
        return res.status(400).json({ success: false, error: 'Số tiền hoặc thông tin tài khoản nhận tiền không hợp lệ.' });
    }

    let client;
    let transactionOpen = false;
    let createdWithdrawal = null;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const employee = await getTelegramEmployee(client, telegramId);
        if (!employee) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(403).json({ success: false, error: 'Telegram ID không thuộc thành viên group nhân viên.' });
        }
        // Serialize balance check + reservation against every other wallet
        // writer using the employee row as the ledger account lock.
        const lockedEmployee = await lockEmployeeAccount(client, employee.username);
        if (!lockedEmployee) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(403).json({ success: false, error: 'Tài khoản nhân viên không còn hoạt động.' });
        }
        const withdrawalsEnabled = await getEmployeeSetting(client, 'withdrawals_enabled', true);
        if (withdrawalsEnabled !== true) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(403).json({ success: false, error: 'Hiện Admin đang tạm khóa chức năng rút tiền.' });
        }
        const minimum = Number(await getEmployeeSetting(client, 'withdrawal_minimum', 100000));
        const maximum = Number(await getEmployeeSetting(client, 'withdrawal_maximum', 0));
        if (amount < minimum || (maximum > 0 && amount > maximum)) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: maximum > 0
                ? `Số tiền rút phải từ ${minimum.toLocaleString('vi-VN')}đ đến ${maximum.toLocaleString('vi-VN')}đ.`
                : `Số tiền rút tối thiểu là ${minimum.toLocaleString('vi-VN')}đ.` });
        }
        const wallet = await getEmployeeWalletSummary(client, lockedEmployee.username);
        if (wallet.available < amount) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Số dư khả dụng không đủ để rút.' });
        }
        let encryptedBankDetails;
        try {
            encryptedBankDetails = encryptPartnerApiKey(JSON.stringify({
                bankBin: bank.bin,
                bankName: bank.name,
                accountNumber,
                accountHolder
            }));
        } catch (error) {
            console.error('Mã hóa thông tin ngân hàng nhân viên thất bại:', error.message);
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(503).json({ success: false, error: 'Máy chủ chưa cấu hình mã hóa an toàn thông tin ngân hàng.' });
        }
        const withdrawalCode = `WD${Date.now().toString(36).toUpperCase()}${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        const bankDetails = { bankBin: bank.bin, bankName: bank.name, accountNumber, accountHolder };
        const qrUrl = buildEmployeeWithdrawalQrUrl(bank, accountNumber, accountHolder, withdrawalCode, amount);
        const { rows } = await client.query(
            `INSERT INTO public.employee_withdrawals
                 (withdrawal_code, username, amount, bank_details_encrypted,
                  bank_details_iv, bank_details_tag, status, telegram_chat_id)
             VALUES ($1,$2,$3,$4,$5,$6,'pending',$7)
             RETURNING id, withdrawal_code, username, amount, status, created_at`,
            [withdrawalCode, employee.username, amount, encryptedBankDetails.encryptedKey,
                encryptedBankDetails.iv, encryptedBankDetails.tag, telegramId]
        );
        const withdrawal = rows[0];
        const inserted = await writeEmployeeWalletTransaction(client, {
            username: employee.username,
            type: 'withdrawal_reserved',
            availableDelta: -amount,
            reservedDelta: amount,
            referenceKey: `withdrawal:${withdrawalCode}:reserve`,
            description: `Giữ tiền cho yêu cầu rút ${withdrawalCode}`,
            createdBy: `employee:${employee.username}`
        });
        if (!inserted) throw new Error('Giao dịch giữ tiền đã tồn tại.');
        await recordAdminActivity(client, `employee:${employee.username}`, null,
            'employee_withdrawal_created', 'employee_withdrawal', withdrawalCode,
            { amount, bankBin: bank.bin });
        await client.query('COMMIT');
        transactionOpen = false;
        createdWithdrawal = {
            id: String(withdrawal.id),
            withdrawalCode: withdrawal.withdrawal_code,
            username: withdrawal.username,
            amount: Number(withdrawal.amount),
            status: withdrawal.status,
            qrUrl,
            createdAt: withdrawal.created_at,
            bankDetails
        };
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); } catch (rollbackError) {
                console.error('Rollback yêu cầu rút tiền nhân viên thất bại:', rollbackError.message);
            }
        }
        console.error('Tạo yêu cầu rút tiền nhân viên thất bại:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo yêu cầu rút tiền lúc này.' });
    } finally {
        if (client) client.release();
    }

    const notification = await notifyAdminNewEmployeeWithdrawal(createdWithdrawal);
    if (notification.sent && notification.messageId) {
        pool.query(
            `UPDATE public.employee_withdrawals
             SET telegram_message_id = $1, telegram_chat_id = $2, updated_at = NOW()
             WHERE withdrawal_code = $3`,
            [notification.messageId, TELEGRAM_GROUP_ID, createdWithdrawal.withdrawalCode]
        ).catch(error => console.error('Không thể lưu thông tin tin nhắn yêu cầu rút:', error.message));
    }
    const wallet = await getEmployeeWalletSummary(pool, createdWithdrawal.username).catch(() => ({ available: 0, reserved: createdWithdrawal.amount, paid: 0 }));
    return res.status(201).json({
        success: true,
        message: 'Đã tạo yêu cầu rút tiền và giữ số dư khả dụng.',
        warning: notification.sent ? null : 'Yêu cầu đã được lưu nhưng Telegram group chưa nhận được thông báo.',
        data: { withdrawal: { ...createdWithdrawal, wallet } }
    });
});

app.get('/api/admin/telegram/employee-withdrawals', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, withdrawal_code, username, amount, bank_details_encrypted,
                    bank_details_iv, bank_details_tag, qr_url, status, claimed_by_telegram_id,
                    claimed_at, proof_file_id, created_at, completed_at, rejected_at, rejection_reason,
                    telegram_chat_id, telegram_message_id
             FROM public.employee_withdrawals
             WHERE status IN ('pending', 'processing')
             ORDER BY created_at ASC LIMIT 100`
        );
        const withdrawals = rows.map(row => {
            const bankDetails = JSON.parse(decryptPartnerApiKey({
                encrypted_key: row.bank_details_encrypted,
                encryption_iv: row.bank_details_iv,
                encryption_tag: row.bank_details_tag
            }));
            const bank = getTelegramEmployeeBank(bankDetails.bankBin);
            return {
                id: String(row.id),
                withdrawalCode: row.withdrawal_code,
                username: row.username,
                amount: Number(row.amount),
                bankDetails,
                qrUrl: bank ? buildEmployeeWithdrawalQrUrl(bank, bankDetails.accountNumber,
                    bankDetails.accountHolder, row.withdrawal_code, Number(row.amount)) : '',
                status: row.status,
                claimedByTelegramId: row.claimed_by_telegram_id == null ? null : String(row.claimed_by_telegram_id),
                claimedAt: row.claimed_at,
                proofUploaded: Boolean(row.proof_file_id),
                createdAt: row.created_at,
                telegramChatId: row.telegram_chat_id == null ? null : String(row.telegram_chat_id),
                telegramMessageId: row.telegram_message_id == null ? null : String(row.telegram_message_id)
            };
        });
        return res.json({ success: true, data: { withdrawals } });
    } catch (error) {
        console.error('Không thể tải yêu cầu rút của nhân viên:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải yêu cầu rút tiền.' });
    }
});

async function getEmployeeWithdrawalWithLock(client, withdrawalId) {
    const { rows: unlocked } = await client.query(
        `SELECT username FROM public.employee_withdrawals WHERE id = $1`, [withdrawalId]
    );
    if (!unlocked.length) return null;
    const { rows: employeeLocks } = await client.query(
        `SELECT telegram_id, username FROM public.telegram_employees
         WHERE LOWER(username) = LOWER($1) FOR UPDATE`,
        [unlocked[0].username]
    );
    const { rows } = await client.query(
        `SELECT id, withdrawal_code, username, amount, bank_details_encrypted,
                bank_details_iv, bank_details_tag, qr_url, status, claimed_by_telegram_id,
                proof_file_id, telegram_chat_id, telegram_message_id
         FROM public.employee_withdrawals WHERE id = $1 FOR UPDATE`,
        [withdrawalId]
    );
    return rows[0] ? { ...rows[0], employeeTelegramId: employeeLocks[0] && employeeLocks[0].telegram_id } : null;
}

app.post('/api/admin/telegram/employee-withdrawals/:id/claim', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const withdrawalId = String(req.params.id || '').trim();
    const telegramId = String(req.body && req.body.telegramId || '').trim();
    if (!/^\d{1,18}$/.test(withdrawalId) || !TELEGRAM_ADMIN_IDS.has(telegramId)) {
        return res.status(403).json({ success: false, error: 'Chỉ Admin Telegram được tiếp nhận yêu cầu.' });
    }
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const withdrawal = await getEmployeeWithdrawalWithLock(client, withdrawalId);
        if (!withdrawal) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy yêu cầu rút tiền.' });
        }
        if (withdrawal.status === 'processing' && String(withdrawal.claimed_by_telegram_id) === telegramId) {
            await client.query('COMMIT');
            return res.json({ success: true, message: 'Yêu cầu đã được bạn tiếp nhận.' });
        }
        if (withdrawal.status !== 'pending') {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Yêu cầu này đã được Admin khác tiếp nhận hoặc đã kết thúc.' });
        }
        await client.query(
            `UPDATE public.employee_withdrawals
             SET status = 'processing', claimed_by_telegram_id = $1, claimed_at = NOW(), updated_at = NOW()
             WHERE id = $2`,
            [telegramId, withdrawalId]
        );
        await recordAdminActivity(client, `telegram:${telegramId}`, null,
            'employee_withdrawal_claimed', 'employee_withdrawal', withdrawal.withdrawal_code,
            { username: withdrawal.username, amount: Number(withdrawal.amount) });
        await client.query('COMMIT');
        return res.json({ success: true, data: { id: withdrawalId, status: 'processing' } });
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Admin tiếp nhận yêu cầu rút tiền thất bại:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tiếp nhận yêu cầu rút tiền.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/admin/telegram/employee-withdrawals/:id/proof', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const withdrawalId = String(req.params.id || '').trim();
    const telegramId = String(req.body && req.body.telegramId || '').trim();
    const fileId = typeof (req.body && req.body.fileId) === 'string' ? req.body.fileId.trim() : '';
    if (!/^\d{1,18}$/.test(withdrawalId) || !TELEGRAM_ADMIN_IDS.has(telegramId) || fileId.length < 10 || fileId.length > 2048) {
        return res.status(400).json({ success: false, error: 'Admin hoặc Telegram file_id của biên lai không hợp lệ.' });
    }
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const withdrawal = await getEmployeeWithdrawalWithLock(client, withdrawalId);
        if (!withdrawal) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy yêu cầu rút tiền.' });
        }
        if (withdrawal.status !== 'processing' || String(withdrawal.claimed_by_telegram_id) !== telegramId) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Chỉ Admin đã tiếp nhận mới được tải biên lai lên.' });
        }
        await client.query(
            `UPDATE public.employee_withdrawals
             SET proof_file_id = $1, proof_uploaded_at = NOW(), updated_at = NOW()
             WHERE id = $2`,
            [fileId, withdrawalId]
        );
        await recordAdminActivity(client, `telegram:${telegramId}`, null,
            'employee_withdrawal_proof_uploaded', 'employee_withdrawal', withdrawal.withdrawal_code,
            { username: withdrawal.username });
        await client.query('COMMIT');
        return res.json({ success: true, data: { withdrawalCode: withdrawal.withdrawal_code, proofUploaded: true } });
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Lưu biên lai rút tiền thất bại:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể lưu biên lai.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/admin/telegram/employee-withdrawals/:id/complete', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const withdrawalId = String(req.params.id || '').trim();
    const telegramId = String(req.body && req.body.telegramId || '').trim();
    if (!/^\d{1,18}$/.test(withdrawalId) || !TELEGRAM_ADMIN_IDS.has(telegramId)) {
        return res.status(403).json({ success: false, error: 'Chỉ Admin Telegram được hoàn tất thanh toán.' });
    }
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const withdrawal = await getEmployeeWithdrawalWithLock(client, withdrawalId);
        if (!withdrawal) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy yêu cầu rút tiền.' });
        }
        if (withdrawal.status !== 'processing' || String(withdrawal.claimed_by_telegram_id) !== telegramId) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Yêu cầu chưa được bạn tiếp nhận hoặc đã kết thúc.' });
        }
        const proofRequired = await getEmployeeSetting(client, 'withdrawal_proof_required', true);
        if (proofRequired === true && !withdrawal.proof_file_id) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Cần tải ảnh biên lai lên trước khi hoàn tất.' });
        }
        const { rows: employeeRows } = await client.query(
            `SELECT telegram_id FROM public.telegram_employees WHERE LOWER(username) = LOWER($1)`,
            [withdrawal.username]
        );
        const inserted = await writeEmployeeWalletTransaction(client, {
            username: withdrawal.username,
            type: 'withdrawal_paid',
            reservedDelta: -Number(withdrawal.amount),
            paidDelta: Number(withdrawal.amount),
            referenceKey: `withdrawal:${withdrawal.withdrawal_code}:paid`,
            description: `Đã thanh toán yêu cầu ${withdrawal.withdrawal_code}`,
            createdBy: `telegram:${telegramId}`
        });
        if (!inserted) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Yêu cầu này đã được ghi nhận thanh toán.' });
        }
        await client.query(
            `UPDATE public.employee_withdrawals
             SET status = 'completed', completed_at = NOW(), updated_at = NOW()
             WHERE id = $1`,
            [withdrawalId]
        );
        const notice = `Yêu cầu rút ${withdrawal.withdrawal_code} đã được thanh toán.`;
        await insertUserNotification(client, {
            username: withdrawal.username,
            title: 'Yêu cầu rút tiền đã được thanh toán',
            contentHtml: `<p>${escapeHtml(notice)}</p>`,
            contentText: notice,
            type: 'account',
            targetUrl: '/user/home.html'
        });
        await recordAdminActivity(client, `telegram:${telegramId}`, null,
            'employee_withdrawal_completed', 'employee_withdrawal', withdrawal.withdrawal_code,
            { username: withdrawal.username, amount: Number(withdrawal.amount) });
        await client.query('COMMIT');
        return res.json({ success: true, data: { withdrawal: {
            id: withdrawalId,
            withdrawalCode: withdrawal.withdrawal_code,
            username: withdrawal.username,
            amount: Number(withdrawal.amount),
            employeeTelegramId: employeeRows[0] ? String(employeeRows[0].telegram_id) : null,
            proofFileId: withdrawal.proof_file_id || null
        } } });
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Hoàn tất thanh toán rút tiền thất bại:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể ghi nhận thanh toán yêu cầu.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/admin/telegram/employee-withdrawals/:id/reject', requireAdminToken, requireTelegramInternalBot, async (req, res) => {
    const withdrawalId = String(req.params.id || '').trim();
    const telegramId = String(req.body && req.body.telegramId || '').trim();
    const reason = String(req.body && req.body.reason || '').trim();
    if (!/^\d{1,18}$/.test(withdrawalId) || !TELEGRAM_ADMIN_IDS.has(telegramId) || reason.length < 5 || reason.length > 1000) {
        return res.status(400).json({ success: false, error: 'Admin, mã yêu cầu hoặc lý do từ chối không hợp lệ.' });
    }
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const withdrawal = await getEmployeeWithdrawalWithLock(client, withdrawalId);
        if (!withdrawal) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy yêu cầu rút tiền.' });
        }
        if (!['pending', 'processing'].includes(withdrawal.status) ||
            (withdrawal.status === 'processing' && String(withdrawal.claimed_by_telegram_id) !== telegramId)) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Yêu cầu đã kết thúc hoặc do Admin khác tiếp nhận.' });
        }
        const inserted = await writeEmployeeWalletTransaction(client, {
            username: withdrawal.username,
            type: 'withdrawal_released',
            availableDelta: Number(withdrawal.amount),
            reservedDelta: -Number(withdrawal.amount),
            referenceKey: `withdrawal:${withdrawal.withdrawal_code}:rejected`,
            description: `Giải phóng tiền yêu cầu ${withdrawal.withdrawal_code}: ${reason}`,
            createdBy: `telegram:${telegramId}`
        });
        if (!inserted) throw new Error('Giao dịch giải phóng tiền đã tồn tại.');
        await client.query(
            `UPDATE public.employee_withdrawals
             SET status = 'rejected', rejected_at = NOW(), rejection_reason = $1, updated_at = NOW()
             WHERE id = $2`,
            [reason, withdrawalId]
        );
        const notice = `Yêu cầu rút ${withdrawal.withdrawal_code} bị từ chối. ${reason} Số tiền đã được trả về số dư khả dụng.`;
        await insertUserNotification(client, {
            username: withdrawal.username,
            title: 'Yêu cầu rút tiền bị từ chối',
            contentHtml: `<p>${escapeHtml(notice)}</p>`,
            contentText: notice,
            type: 'account',
            targetUrl: '/user/home.html'
        });
        await recordAdminActivity(client, `telegram:${telegramId}`, null,
            'employee_withdrawal_rejected', 'employee_withdrawal', withdrawal.withdrawal_code,
            { username: withdrawal.username, amount: Number(withdrawal.amount), reason });
        await client.query('COMMIT');
        try {
            if (withdrawal.employeeTelegramId) {
                await bot.telegram.sendMessage(
                    withdrawal.employeeTelegramId,
                    `❌ Yêu cầu rút <code>${escapeTelegramHtml(withdrawal.withdrawal_code)}</code> bị từ chối.\n` +
                    `Số tiền <b>${fmtMoney(withdrawal.amount)}</b> đã được trả về số dư khả dụng.\nLý do: ${escapeTelegramHtml(reason)}`,
                    { parse_mode: 'HTML' }
                );
            }
        } catch (notifyError) {
            console.warn('Không thể gửi Telegram báo từ chối yêu cầu rút:', notifyError.message);
        }
        return res.json({ success: true, data: { withdrawalCode: withdrawal.withdrawal_code, status: 'rejected' } });
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Từ chối yêu cầu rút tiền thất bại:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể từ chối yêu cầu rút tiền.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/admin/processing-order', requireAdminToken, async (req, res) => {
    let client;
    try {
        const { orderCode } = req.body || {};
        if (typeof orderCode !== 'string' || !orderCode.trim()) {
            return res.status(400).json({ success: false, error: 'Thiếu mã đơn hàng' });
        }

        client = await pool.connect();
        await client.query('BEGIN');
        const { rows } = await client.query(
            'SELECT * FROM orders WHERE order_code = $1 FOR UPDATE',
            [orderCode]
        );
        if (!rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng' });
        }

        const order = rows[0];
        if (order.status !== 'paid') {
            await client.query('ROLLBACK');
            return res.status(400).json({ success: false, error: 'Chỉ có thể tiếp nhận đơn đã thanh toán.' });
        }

        const now = new Date().toISOString();
        const note = [
            order.note || '',
            `Admin ${req.admin.username} đã nhận xử lý lúc ${new Date(now).toLocaleString('vi-VN')}`
        ].filter(Boolean).join(' | ');
        await client.query(
            `UPDATE orders SET status = 'processing', note = $1 WHERE order_code = $2`,
            [note, orderCode]
        );
        await client.query('COMMIT');

        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'order_processing',
            'order',
            orderCode,
            { previousStatus: order.status }
        );
        const orderUsername = order.customer_username || order.username;
        if (orderUsername) {
            const processingNotice = `Đơn ${orderCode} đang được admin xử lý.`;
            createUserNotification({
                username: orderUsername,
                title: 'Đơn hàng đang được xử lý',
                contentHtml: `<p>${escapeHtml(processingNotice)}</p>`,
                contentText: processingNotice,
                type: 'order',
                targetUrl: '/user/orders.html'
            }).catch(error => console.error('Không thể tạo thông báo đang xử lý đơn:', error.message));
        }

        return res.json({
            success: true,
            message: `Đã chuyển đơn ${orderCode} sang đang xử lý.`,
            auditWarning
        });
    } catch (error) {
        if (client) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Không thể rollback cập nhật trạng thái đơn:', rollbackError.message);
            }
        }
            console.error('Lỗi tiếp nhận đơn hàng:', error);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật trạng thái đơn hàng.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/admin/complete-order', requireAdminToken, async (req, res) => {
    let client;
    try {
        const { orderCode } = req.body || {};
        if (typeof orderCode !== 'string' || !orderCode.trim()) {
            return res.status(400).json({ success: false, error: 'Thiếu mã đơn hàng' });
        }

        client = await pool.connect();
        await client.query('BEGIN');
        const { rows } = await client.query('SELECT * FROM orders WHERE order_code = $1 FOR UPDATE', [orderCode]);
        if (rows.length === 0) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng' });
        }
        if (rows[0].status === 'processing' &&
            (rows[0].assigned_employee || rows[0].assigned_employee_telegram_id != null)) {
            await client.query('ROLLBACK');
            const assignedEmployee = rows[0].assigned_employee ||
                `Telegram ID ${rows[0].assigned_employee_telegram_id}`;
            return res.status(409).json({
                success: false,
                error: `Đơn đã giao cho nhân viên ${assignedEmployee}; chỉ nhân viên đó mới được hoàn tất.`
            });
        }
        const isOptimizerOrder = ['basic', 'advanced', 'pro'].includes(String(rows[0].plan || '').toLowerCase());
        const canComplete = rows[0].status === 'processing' ||
            (!isOptimizerOrder && rows[0].status === 'paid');
        if (!canComplete) {
            await client.query('ROLLBACK');
            return res.status(400).json({
                success: false,
                error: isOptimizerOrder
                    ? 'Hãy chuyển đơn tối ưu hóa sang đang xử lý trước khi hoàn tất.'
                    : 'Chỉ có thể hoàn tất đơn đã thanh toán hoặc đang xử lý.'
            });
        }

        const note = (rows[0].note || '') + ` | Admin ${req.admin.username} đã hoàn tất dịch vụ.`;
        await client.query(
            `UPDATE orders SET status='completed', note=$1 WHERE order_code=$2`,
            [note, orderCode]
        );
        await client.query('COMMIT');
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'order_completed',
            'order',
            orderCode,
            {}
        );

        const orderUsername = rows[0].customer_username || rows[0].username;
        if (orderUsername) {
            const completionNotice = `Đơn ${orderCode} đã được admin đánh dấu hoàn thành.`;
            createUserNotification({
                username: orderUsername,
                title: 'Đơn hàng đã hoàn thành',
                contentHtml: `<p>${escapeHtml(completionNotice)}</p>`,
                contentText: completionNotice,
                type: 'order',
                targetUrl: '/user/orders.html'
            }).catch(error => console.error('Không thể tạo thông báo hoàn thành đơn:', error.message));
        }

        console.log(`✅ [ADMIN] ${req.admin.username} hoàn tất đơn ${orderCode}`);
        return res.json({ success: true, message: `Đã đánh dấu hoàn tất đơn ${orderCode}.`, auditWarning });
    } catch (err) {
        if (client) {
            try { await client.query('ROLLBACK'); } catch (rollbackError) {
                console.error('Không thể rollback hoàn tất đơn admin:', rollbackError.message);
            }
        }
        console.error('Admin complete order error:', err);
        return res.status(500).json({ success: false, error: 'Lỗi server' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/admin/reject-order', requireAdminToken, async (req, res) => {
    try {
        const { pin, orderCode } = req.body;
        if (!verifyPin(pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });

        const client = await pool.connect();
        try {
            await client.query('BEGIN');

            const { rows: lockRows } = await client.query(
                'SELECT * FROM orders WHERE order_code = $1 FOR UPDATE',
                [orderCode]
            );
            if (lockRows.length === 0) {
                await client.query('ROLLBACK');
                return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng' });
            }

            const order = lockRows[0];
            if (!['pending', 'underpaid'].includes(order.status)) {
                await client.query('ROLLBACK');
                return res.status(400).json({ success: false, error: 'Chỉ có thể từ chối đơn đang chờ hoặc thiếu tiền' });
            }

            const note = (order.note || '') + ` | Admin ${req.admin.username} từ chối.`;
            const paidAmount = Number(order.paid_amount || 0);
            if (!Number.isSafeInteger(paidAmount) || paidAmount < 0) {
                await client.query('ROLLBACK');
                return res.status(409).json({ success: false, error: 'Số tiền đã nhận của đơn không hợp lệ; chưa thực hiện hoàn tiền.' });
            }
            let refundUser = null;
            if (paidAmount > 0) {
                const targetUsername = order.customer_username || order.username;
                if (!targetUsername) {
                    await client.query('ROLLBACK');
                    return res.status(409).json({ success: false, error: 'Đơn đã nhận tiền nhưng không có username để hoàn vào ví.' });
                }
                const { rows: userRows } = await client.query(
                    'SELECT username, balance, deposit_history FROM users WHERE LOWER(username) = LOWER($1) FOR UPDATE',
                    [targetUsername]
                );
                if (!userRows.length) {
                    await client.query('ROLLBACK');
                    return res.status(409).json({ success: false, error: 'Không tìm thấy ví thành viên để hoàn tiền; đơn chưa bị từ chối.' });
                }
                refundUser = userRows[0];
            }

            await client.query(
                `UPDATE orders SET status='cancelled', confirmed_by=$1, note=$2 WHERE order_code=$3`,
                [req.admin.username, note, orderCode]
            );
            if (refundUser) {
                const depositHistory = safeParseJSON(refundUser.deposit_history);
                depositHistory.push({
                    amount: paidAmount,
                    method: 'refund_rejected_order',
                    content: `Hoàn tiền đơn bị từ chối: ${orderCode}`,
                    transactionId: 'REFUND_' + Date.now(),
                    at: new Date().toISOString(),
                    addedBy: req.admin.username
                });
                await client.query(
                    'UPDATE users SET balance = balance + $1, deposit_history = $2 WHERE username = $3',
                    [paidAmount, JSON.stringify(depositHistory), refundUser.username]
                );
                console.log(`💰 [REFUND] Hoàn ${paidAmount}đ cho ${refundUser.username}`);
            }

            await recordAdminActivity(
                client,
                req.admin.username,
                getClientIp(req),
                'order_rejected',
                'order',
                orderCode,
                { refundedAmount: paidAmount }
            );
            const orderUsername = order.customer_username || order.username;
            if (orderUsername) {
                const rejectionNotice = `Đơn ${orderCode} đã bị từ chối.${paidAmount > 0 ? ' Tiền đã được hoàn vào ví.' : ''}`;
                await insertUserNotification(client, {
                    username: orderUsername,
                    title: 'Cập nhật trạng thái đơn hàng',
                    contentHtml: `<p>${escapeHtml(rejectionNotice)}</p>`,
                    contentText: rejectionNotice,
                    type: 'order',
                    targetUrl: '/user/orders.html'
                });
            }
            await client.query('COMMIT');
            return res.json({
                success: true,
                message: `Đã từ chối đơn ${orderCode}.${paidAmount > 0 ? ' Tiền đã hoàn vào ví khách.' : ''}`
            });
        } catch (txErr) {
            await client.query('ROLLBACK');
            throw txErr;
        } finally {
            client.release();
        }
    } catch (err) {
        console.error('Admin reject order error:', err);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra.' });
    }
});

app.post('/api/admin/refund-order', requireAdminToken, async (req, res) => {
    try {
        const { pin, orderCode } = req.body || {};
        const systemNote = String(req.body && (req.body.systemNote || req.body.note) || '').trim();
        if (typeof orderCode !== 'string' || !orderCode.trim() || systemNote.length < 5 || systemNote.length > 1000) {
            return res.status(400).json({ success: false, error: 'Cần mã đơn và ghi chú hoàn tiền từ 5 đến 1.000 ký tự.' });
        }
        if (!verifyPin(pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });

        const client = await pool.connect();
        try {
            await client.query('BEGIN');

            const { rows: lockRows } = await client.query(
                'SELECT * FROM orders WHERE order_code = $1 FOR UPDATE',
                [orderCode]
            );
            if (lockRows.length === 0) {
                await client.query('ROLLBACK');
                return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng' });
            }

            const order = lockRows[0];
            if (!['paid', 'processing', 'completed', 'underpaid'].includes(order.status)) {
                await client.query('ROLLBACK');
                return res.status(400).json({ success: false, error: 'Chỉ có thể hoàn đơn đã thanh toán hoặc đã nhận một phần tiền' });
            }

            const paidAmount = Number(order.status === 'underpaid'
                ? order.paid_amount ?? 0
                : order.paid_amount ?? order.amount ?? 0);
            if (!Number.isSafeInteger(paidAmount) || paidAmount <= 0) {
                await client.query('ROLLBACK');
                return res.status(400).json({ success: false, error: 'Đơn hàng này chưa thu tiền' });
            }

            const targetUsername = order.customer_username || order.username;
            if (!targetUsername) {
                await client.query('ROLLBACK');
                return res.status(400).json({ success: false, error: 'Không tìm thấy thông tin khách hàng' });
            }

            const { rows: userRows } = await client.query(
                'SELECT username, balance, deposit_history FROM users WHERE LOWER(username) = LOWER($1) FOR UPDATE',
                [targetUsername]
            );
            if (!userRows.length) {
                await client.query('ROLLBACK');
                return res.status(409).json({ success: false, error: 'Không tìm thấy ví thành viên để hoàn tiền; đơn chưa bị hủy.' });
            }
            const user = userRows[0];

            const employeeCommissionReversal = await reverseEmployeeCommissionForOrder(
                client,
                orderCode,
                req.admin.username || 'admin'
            );

            const note = (order.note || '') + ` | Admin ${req.admin.username} đã hoàn tiền.`;
            await client.query(
                `UPDATE orders
                 SET status = 'cancelled', confirmed_by = $1, note = $2, system_note = $3
                 WHERE order_code = $4`,
                [req.admin.username, note, systemNote, orderCode]
            );
            await client.query(
                `UPDATE public.affiliate_commissions
                 SET status = 'void'
                 WHERE source_order_id = $1 AND category = 'optimizer' AND status <> 'void'`,
                [`optimizer:${order.order_code}`]
            );

            const depositHistory = safeParseJSON(user.deposit_history);
            depositHistory.push({
                amount: paidAmount,
                method: 'admin_refund',
                content: `Hoàn tiền đơn hàng: ${orderCode}`,
                transactionId: 'REFUND_' + Date.now(),
                at: new Date().toISOString(),
                addedBy: req.admin.username
            });
            await client.query(
                'UPDATE users SET balance = balance + $1, deposit_history = $2 WHERE username = $3',
                [paidAmount, JSON.stringify(depositHistory), user.username]
            );
            console.log(`💰 [REFUND] Hoàn ${paidAmount}đ cho ${user.username}`);

            await recordAdminActivity(
                client,
                req.admin.username,
                getClientIp(req),
                'order_refunded',
                'order',
                orderCode,
                {
                    refundedAmount: paidAmount,
                    systemNote,
                    employeeCommissionReversed: employeeCommissionReversal ? employeeCommissionReversal.amount : 0,
                    employeeUsername: employeeCommissionReversal ? employeeCommissionReversal.employeeUsername : null
                }
            );
            const refundNotice = `Đơn ${orderCode} đã bị hủy và ${paidAmount.toLocaleString('vi-VN')}đ đã được hoàn vào ví. Ghi chú: ${systemNote}`;
            await insertUserNotification(client, {
                username: user.username,
                title: 'Đơn hàng đã hủy và hoàn tiền',
                contentHtml: `<p>${escapeHtml(refundNotice)}</p>`,
                contentText: refundNotice,
                type: 'order',
                targetUrl: '/user/orders.html'
            });
            await client.query('COMMIT');
            return res.json({
                success: true,
                message: `Đã hoàn tiền ${paidAmount.toLocaleString('vi-VN')}đ cho đơn ${orderCode}.${employeeCommissionReversal ? ' Hoa hồng nhân viên đã được thu hồi/đối soát.' : ''}`
            });

        } catch (txErr) {
            await client.query('ROLLBACK');
            throw txErr;
        } finally {
            client.release();
        }
    } catch (err) {
        console.error('Admin refund order error:', err);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra.' });
    }
});

app.post('/api/admin/toggle-user-status', requireAdminToken, async (req, res) => {
    try {
        const { username, status, pin } = req.body;
        if (!verifyPin(pin)) {
            return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
        }
        if (!username || typeof username !== 'string') {
            return res.status(400).json({ success: false, error: 'Thiếu username' });
        }
        if (!['active', 'banned'].includes(status)) {
            return res.status(400).json({ success: false, error: 'Status phải là "active" hoặc "banned"' });
        }
        const { rowCount } = await pool.query(
            'UPDATE users SET status = $1 WHERE LOWER(username) = LOWER($2)',
            [status, username]
        );

        if (rowCount === 0) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy user' });
        }
        if (status === 'banned') {
            const delResult = await pool.query(
                'DELETE FROM sessions WHERE LOWER(username) = LOWER($1)',
                [username]
            );
            console.log(`🔒 [ADMIN] ${req.admin.username} KHÓA tài khoản ${username} (xóa ${delResult.rowCount} session)`);
        } else {
            console.log(`🔓 [ADMIN] ${req.admin.username} MỞ KHÓA tài khoản ${username}`);
        }

        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            'user_status_changed',
            'user',
            username,
            { status }
        );
        res.json({
            success: true,
            message: `Đã ${status === 'banned' ? 'KHÓA' : 'MỞ KHÓA'} tài khoản ${username}`,
            auditWarning
        });
    } catch (err) {
        console.error('Toggle user status error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 25: SEPAY WEBHOOK
   ═══════════════════════════════════════════════════════════════════════════ */

async function applyWalletDeposit({ orderCode, transactionId, amount, payload }) {
    const client = await pool.connect();
    let tierCheck = null;
    try {
        await client.query('BEGIN');
        const { rows: inserted } = await client.query(
            `INSERT INTO payment_events (gateway, provider_transaction_id, order_code, amount, raw_payload, status)
             VALUES ('sepay', $1, $2, $3, $4::jsonb, 'received')
             ON CONFLICT (gateway, provider_transaction_id) DO NOTHING RETURNING id`,
            [transactionId, orderCode, amount, JSON.stringify(payload)]
        );
        if (!inserted.length) {
            await client.query('COMMIT');
            return { status: 'duplicate' };
        }
        const { rows: intents } = await client.query(
            "SELECT * FROM payment_intents WHERE gateway = 'sepay' AND order_code = $1 FOR UPDATE",
            [orderCode]
        );
        const intent = intents[0];
        if (!intent) {
            await client.query("UPDATE payment_events SET status = 'unmatched' WHERE gateway = 'sepay' AND provider_transaction_id = $1", [transactionId]);
            await client.query('COMMIT');
            return { status: 'unmatched' };
        }
        if (intent.status === 'paid') {
            await client.query(
                "UPDATE payment_events SET status = 'duplicate', username = $1 WHERE gateway = 'sepay' AND provider_transaction_id = $2",
                [intent.username, transactionId]
            );
            await client.query('COMMIT');
            return { status: 'duplicate' };
        }
        if (intent.status !== 'pending' && intent.status !== 'expired') {
            await client.query("UPDATE payment_events SET status = 'unmatched' WHERE gateway = 'sepay' AND provider_transaction_id = $1", [transactionId]);
            await client.query('COMMIT');
            return { status: 'unmatched' };
        }
        if (Number(intent.amount) !== amount) {
            await client.query("UPDATE payment_intents SET status = 'review' WHERE id = $1", [intent.id]);
            await client.query("UPDATE payment_events SET status = 'review' WHERE gateway = 'sepay' AND provider_transaction_id = $1", [transactionId]);
            await client.query('COMMIT');
            return { status: 'review' };
        }
        const { rows: users } = await client.query(
            'SELECT username, balance, deposit_history FROM users WHERE LOWER(username) = LOWER($1) FOR UPDATE',
            [intent.username]
        );
        const user = users[0];
        if (!user) {
            await client.query("UPDATE payment_intents SET status = 'review' WHERE id = $1", [intent.id]);
            await client.query("UPDATE payment_events SET status = 'unmatched' WHERE gateway = 'sepay' AND provider_transaction_id = $1", [transactionId]);
            await client.query('COMMIT');
            return { status: 'unmatched' };
        }
        const history = safeParseJSON(user.deposit_history);
        if (history.some(item => String(item.transactionId) === transactionId)) {
            await client.query("UPDATE payment_intents SET status = 'paid', provider_transaction_id = $1, paid_at = NOW() WHERE id = $2", [transactionId, intent.id]);
            await client.query("UPDATE payment_events SET status = 'duplicate', username = $1 WHERE gateway = 'sepay' AND provider_transaction_id = $2", [user.username, transactionId]);
            await client.query('COMMIT');
            return { status: 'duplicate' };
        }
        const paymentCode = String(
            intent.payment_code || payload && payload.order && payload.order.order_id || ''
        ).trim().toUpperCase();
        const depositReference = SEPAY_PAYMENT_CODE_PATTERN.test(paymentCode) ? paymentCode : orderCode;
        history.push({
            amount,
            method: 'sepay',
            content: depositReference,
            orderCode,
            transactionId,
            at: new Date().toISOString()
        });
        await client.query('UPDATE users SET balance = balance + $1, deposit_history = $2 WHERE username = $3', [amount, JSON.stringify(history), user.username]);
        await client.query("UPDATE payment_intents SET status = 'paid', provider_transaction_id = $1, paid_at = NOW(), raw_payload = $2::jsonb WHERE id = $3", [transactionId, JSON.stringify(payload), intent.id]);
        await client.query("UPDATE payment_events SET status = 'credited', username = $1 WHERE gateway = 'sepay' AND provider_transaction_id = $2", [user.username, transactionId]);
        const depositNotice = `Nạp thành công ${amount.toLocaleString('vi-VN')}đ vào ví của bạn.`;
        await insertUserNotification(client, {
            username: user.username,
            title: 'Nạp tiền thành công',
            contentHtml: `<p>${escapeHtml(depositNotice)}</p>`,
            contentText: depositNotice,
            type: 'account',
            targetUrl: '/user/deposit.html'
        });
        await client.query('COMMIT');
        tierCheck = { username: user.username, history: history.slice(0, -1) };
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) { console.error('Payment rollback failed:', rollbackError.message); }
        throw error;
    } finally {
        client.release();
    }
    if (tierCheck) {
        setImmediate(() => checkAndSendTierUpgrade(tierCheck.username, tierCheck.history)
            .catch(error => console.error('Tier check error:', error.message)));
        return { status: 'credited' };
    }
    return { status: 'unmatched' };
}

async function handleSePayWebhook(req, res) {
    try {
        const signature = String(req.headers['x-sepay-signature'] || '').replace(/^sha256=/i, '').toLowerCase();
        const timestamp = String(req.headers['x-sepay-timestamp'] || '');
        if (!SEPAY_WEBHOOK_SECRET || !signature || !/^\d{10,13}$/.test(timestamp) || !Buffer.isBuffer(req.body)) {
            return res.status(401).json({ success: false, error: 'Thiếu thông tin xác thực webhook.' });
        }
        const timestampMs = timestamp.length === 10 ? Number(timestamp) * 1000 : Number(timestamp);
        if (!Number.isFinite(timestampMs) || Math.abs(Date.now() - timestampMs) > 300000) {
            return res.status(401).json({ success: false, error: 'Webhook đã quá thời hạn xác thực.' });
        }
        const rawBody = req.body.toString('utf8');
        const expected = crypto.createHmac('sha256', SEPAY_WEBHOOK_SECRET).update(`${timestamp}.${rawBody}`).digest('hex');
        if (!safeCompareToken(signature, expected)) return res.status(401).json({ success: false, error: 'Chữ ký webhook không hợp lệ.' });

        const data = JSON.parse(rawBody);
        if (String(data.transferType || '').toLowerCase() !== 'in') return res.status(200).json({ success: true });
        const amount = Number(data.transferAmount);
        const transactionId = String(data.id || data.transactionId || data.referenceCode || '').trim();
        const content = `${data.code || ''} ${data.content || data.description || ''}`.toUpperCase().replace(/\s+/g, ' ').trim();
        if (!Number.isSafeInteger(amount) || amount <= 0 || !transactionId || transactionId.length > 200) {
            return res.status(400).json({ success: false, error: 'Dữ liệu giao dịch không hợp lệ.' });
        }

        const depositMatch = content.match(/\bNAP[A-Z0-9]{10,32}\b/);
        if (depositMatch) {
            const result = await applyWalletDeposit({ orderCode: depositMatch[0], transactionId, amount, payload: data });
            if (result.status !== 'credited' && result.status !== 'duplicate') {
                console.warn(`SePay bank webhook for ${depositMatch[0]} was not credited: ${result.status}`);
            }
            return res.status(200).json({ success: true });
        }
        const orderMatch = content.match(/\b(?:VC-[A-Z0-9]{8}-[A-Z0-9]{6}|TYON[A-Z0-9]{6,})\b/);
        if (!orderMatch) return res.status(200).json({ success: true });

        const client = await pool.connect();
        let notifyOrder = null;
        try {
            await client.query('BEGIN');
            const { rows: inserted } = await client.query(
                `INSERT INTO payment_events (gateway, provider_transaction_id, order_code, amount, raw_payload, status)
                 VALUES ('sepay', $1, $2, $3, $4::jsonb, 'received')
                 ON CONFLICT (gateway, provider_transaction_id) DO NOTHING RETURNING id`,
                [transactionId, orderMatch[0], amount, JSON.stringify(data)]
            );
            if (!inserted.length) {
                await client.query('COMMIT');
                return res.status(200).json({ success: true });
            }
            const { rows } = await client.query(
                "SELECT * FROM orders WHERE status IN ('pending', 'underpaid') AND UPPER(REPLACE(order_code, ' ', '')) = $1 FOR UPDATE",
                [orderMatch[0]]
            );
            const order = rows[0];
            if (!order) {
                await client.query("UPDATE payment_events SET status = 'unmatched' WHERE gateway = 'sepay' AND provider_transaction_id = $1", [transactionId]);
                await client.query('COMMIT');
                return res.status(200).json({ success: true });
            }
            const received = Number(order.paid_amount || 0) + amount;
            const status = received >= Number(order.amount) ? 'paid' : 'underpaid';
            const note = status === 'underpaid' ? `Thanh toán thiếu: cần ${Number(order.amount)}đ, đã nhận ${received}đ` : order.note || '';
            await client.query(
                "UPDATE orders SET status = $1, paid_at = CASE WHEN $1 = 'paid' THEN NOW() ELSE paid_at END, paid_amount = $2, transaction_id = $3, sepay_transaction_id = $3, note = $4 WHERE order_code = $5",
                [status, received, transactionId, note, order.order_code]
            );
            await client.query("UPDATE payment_events SET status = 'credited', username = $1 WHERE gateway = 'sepay' AND provider_transaction_id = $2", [order.customer_username || null, transactionId]);
            if (status === 'paid' && order.customer_username) {
                await recordAffiliateCommission(client, {
                    buyerUsername: order.customer_username,
                    sourceOrderId: `optimizer:${order.order_code}`,
                    category: 'optimizer',
                    grossAmount: Number(order.amount)
                });
            }
            await client.query('COMMIT');
            if (status === 'paid' && order.remote_tool && order.remote_id) {
                notifyOrder = { orderCode: order.order_code, customerName: order.customer_name, customerUsername: order.customer_username, customerPhone: order.customer_phone, amount: Number(order.amount), plan: order.plan, planName: order.plan_name, remoteTool: order.remote_tool, remoteId: order.remote_id, remotePass: order.remote_pass, paidAt: new Date().toISOString() };
            }
        } catch (error) {
            try { await client.query('ROLLBACK'); } catch (rollbackError) { console.error('SePay rollback failed:', rollbackError.message); }
            throw error;
        } finally {
            client.release();
        }
        if (notifyOrder) notifyAdminNewPaidOrder(notifyOrder).catch(error => console.error('notifyAdmin failed:', error.message));
        return res.status(200).json({ success: true });
    } catch (error) {
        console.error('SePay webhook error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể xử lý webhook.' });
    }
}

/* SECTION 26: KYC */
app.get('/api/admin/dashboard/activity-logs', requireAdminToken, async (req, res) => {
    try {
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const requestedOffset = Number.parseInt(req.query.offset, 10);
        const limit = Number.isFinite(requestedLimit)
            ? Math.min(Math.max(requestedLimit, 1), 100)
            : 50;
        const offset = Number.isFinite(requestedOffset) ? Math.max(requestedOffset, 0) : 0;
        const [logsResult, countResult] = await Promise.all([
            pool.query(
                `SELECT id, admin_username, ip_address, action, entity_type, entity_id, details, created_at
                 FROM public.admin_activity_logs
                 ORDER BY created_at DESC, id DESC
                 LIMIT $1 OFFSET $2`,
                [limit, offset]
            ),
            pool.query('SELECT COUNT(*) FROM public.admin_activity_logs')
        ]);
        return res.json({
            success: true,
            logs: logsResult.rows.map(row => ({
                id: row.id,
                adminUsername: row.admin_username,
                ipAddress: row.ip_address,
                action: row.action,
                entityType: row.entity_type,
                entityId: row.entity_id,
                details: row.details,
                createdAt: row.created_at
            })),
            total: Number(countResult.rows[0].count) || 0,
            limit,
            offset
        });
    } catch (error) {
        console.error('Lỗi tải nhật ký admin dashboard:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải nhật ký hoạt động.' });
    }
});

app.get('/api/admin/security/ips', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(`
            SELECT ip_address, reason, blocked_by, blocked_at
            FROM public.admin_ip_blocks
            WHERE active = TRUE
            ORDER BY blocked_at DESC, ip_address ASC
        `);
        return res.json({
            success: true,
            firewallActive: true,
            blockedCount: rows.length,
            blockedIps: rows.map(row => ({
                ipAddress: row.ip_address,
                reason: row.reason,
                blockedBy: row.blocked_by,
                blockedAt: row.blocked_at
            }))
        });
    } catch (error) {
        console.error('Lỗi tải danh sách IP chặn:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải trạng thái bảo mật IP.' });
    }
});

app.post('/api/admin/security/ips', requireAdminToken, async (req, res) => {
    const ipAddress = normalizeAdminIp(req.body.ipAddress);
    const reason = typeof req.body.reason === 'string' ? req.body.reason.trim().slice(0, 500) : '';
    const pin = req.body.pin;
    if (!verifyPin(pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
    if (!ipAddress) return res.status(400).json({ success: false, error: 'Địa chỉ IP không hợp lệ.' });
    if (ipAddress === getClientIp(req)) {
        return res.status(400).json({ success: false, error: 'Không thể chặn IP đang dùng cho phiên quản trị này.' });
    }

    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const { rows } = await client.query(
            `INSERT INTO public.admin_ip_blocks (ip_address, reason, blocked_by, active)
             VALUES ($1, $2, $3, TRUE)
             ON CONFLICT (ip_address) DO UPDATE
                SET reason = EXCLUDED.reason, blocked_by = EXCLUDED.blocked_by,
                    blocked_at = NOW(), active = TRUE
             RETURNING ip_address, reason, blocked_by, blocked_at`,
            [ipAddress, reason, req.admin.username]
        );
        await recordAdminActivity(
            client,
            req.admin.username,
            getClientIp(req),
            'ip_blocked',
            'ip',
            ipAddress,
            { reason }
        );
        await client.query('COMMIT');
        activeAdminIpBlocks.add(ipAddress);
        return res.status(201).json({
            success: true,
            message: `Đã chặn IP ${ipAddress}.`,
            blockedIp: {
                ipAddress: rows[0].ip_address,
                reason: rows[0].reason,
                blockedBy: rows[0].blocked_by,
                blockedAt: rows[0].blocked_at
            }
        });
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) {
            console.error('Không thể rollback thao tác chặn IP:', rollbackError.message);
        }
        console.error('Lỗi chặn IP quản trị:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể chặn IP.' });
    } finally {
        client.release();
    }
});

app.post('/api/admin/security/ips/unblock', requireAdminToken, async (req, res) => {
    const ipAddress = normalizeAdminIp(req.body.ipAddress);
    if (!verifyPin(req.body.pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
    if (!ipAddress) return res.status(400).json({ success: false, error: 'Địa chỉ IP không hợp lệ.' });

    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const { rows } = await client.query(
            `UPDATE public.admin_ip_blocks
             SET active = FALSE
             WHERE ip_address = $1 AND active = TRUE
             RETURNING ip_address`,
            [ipAddress]
        );
        if (rows.length === 0) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'IP này không có trong danh sách chặn.' });
        }
        await recordAdminActivity(
            client,
            req.admin.username,
            getClientIp(req),
            'ip_unblocked',
            'ip',
            ipAddress,
            {}
        );
        await client.query('COMMIT');
        activeAdminIpBlocks.delete(ipAddress);
        return res.json({ success: true, message: `Đã bỏ chặn IP ${ipAddress}.` });
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) {
            console.error('Không thể rollback thao tác bỏ chặn IP:', rollbackError.message);
        }
        console.error('Lỗi bỏ chặn IP quản trị:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể bỏ chặn IP.' });
    } finally {
        client.release();
    }
});

app.get('/api/admin/dashboard/kyc', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query(`
            SELECT username, full_name, kyc_status, kyc_submitted_at
            FROM users
            WHERE kyc_status IN ('pending', 'verified', 'rejected')
            ORDER BY kyc_submitted_at DESC NULLS LAST, username ASC
        `);
        return res.json({
            success: true,
            kycs: rows.map(row => ({
                username: row.username,
                fullName: row.full_name || '',
                status: row.kyc_status,
                submittedAt: row.kyc_submitted_at
            }))
        });
    } catch (err) {
        console.error('Lỗi lấy danh sách KYC cho admin dashboard:', err.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách xác minh.' });
    }
});

app.post('/api/admin/kyc-list', requireAdminToken, async (req, res) => {
    try {
        const username = String(req.body && req.body.username || '').trim();
        const filter = username ? ' AND LOWER(username) = LOWER($1)' : '';
        const values = username ? [username] : [];
        const { rows } = await pool.query(`
            SELECT username, full_name, kyc_status, kyc_full_name, kyc_id_number,
                   kyc_front_image, kyc_back_image, kyc_submitted_at
            FROM users WHERE kyc_status IN ('pending', 'verified', 'rejected')${filter}
            ORDER BY kyc_submitted_at DESC
        `, values);
        res.json({ success: true, kycs: rows });
    } catch (err) {
        console.error('Lỗi lấy KYC list:', err.message);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra.' });
    }
});

app.post('/api/admin/approve-kyc', requireAdminToken, async (req, res) => {
    try {
        const { pin, username, action } = req.body;
        if (!verifyPin(pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
        if (!username || typeof username !== 'string') {
            return res.status(400).json({ success: false, error: 'Thiếu username' });
        }
        if (action !== 'approve' && action !== 'reject') {
            return res.status(400).json({ success: false, error: 'Action phải là "approve" hoặc "reject"' });
        }

        if (action === 'approve') {
            const { rowCount } = await pool.query(
                `UPDATE users SET kyc_status = 'verified', kyc_reviewed_at = NOW() WHERE username = $1`,
                [username]
            );
            if (rowCount === 0) return res.status(404).json({ success: false, error: `Không tìm thấy user "${username}"` });

            const auditWarning = await recordAdminActivityAfterChange(
                req.admin.username,
                getClientIp(req),
                'kyc_approved',
                'user',
                username,
                {}
            );
            await createUserNotification({
                username,
                title: 'Xác thực danh tính thành công',
                contentHtml: '<p>Thông tin xác thực danh tính của bạn đã được duyệt.</p>',
                contentText: 'Thông tin xác thực danh tính của bạn đã được duyệt.',
                type: 'account',
                targetUrl: '/user/profile.html'
            }).catch(error => console.error('Không thể tạo thông báo duyệt KYC:', error.message));
            return res.json({ success: true, message: `Đã duyệt KYC cho ${username}`, auditWarning });
        } else {
            const { rowCount } = await pool.query(`
                UPDATE users
                SET kyc_status = 'unverified',
                    kyc_full_name = NULL, kyc_id_number = NULL,
                    kyc_front_image = NULL, kyc_back_image = NULL,
                    kyc_submitted_at = NULL, kyc_reviewed_at = NOW()
                WHERE username = $1
            `, [username]);
            if (rowCount === 0) return res.status(404).json({ success: false, error: `Không tìm thấy user "${username}"` });
            const auditWarning = await recordAdminActivityAfterChange(
                req.admin.username,
                getClientIp(req),
                'kyc_rejected',
                'user',
                username,
                {}
            );
            await createUserNotification({
                username,
                title: 'Hồ sơ xác thực danh tính cần cập nhật',
                contentHtml: '<p>Hồ sơ KYC của bạn chưa được duyệt. Vui lòng kiểm tra và gửi lại thông tin.</p>',
                contentText: 'Hồ sơ KYC của bạn chưa được duyệt. Vui lòng kiểm tra và gửi lại thông tin.',
                type: 'account',
                targetUrl: '/user/profile.html'
            }).catch(error => console.error('Không thể tạo thông báo từ chối KYC:', error.message));
            return res.json({ success: true, message: `Đã từ chối và xóa dữ liệu KYC của ${username}`, auditWarning });
        }
    } catch (err) {
        console.error('Approve KYC error:', err);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra.' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 27: ADMIN ADD BALANCE
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/admin/add-balance', requireAdminToken, async (req, res) => {
    try {
        const { pin, targetUsername, amount, note } = req.body;
        if (!verifyPin(pin)) return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });

        const addAmount = parseInt(amount);
        if (!targetUsername || !addAmount || addAmount <= 0) {
            return res.status(400).json({ success: false, error: 'Thiếu thông tin hoặc số tiền không hợp lệ' });
        }
        if (addAmount > 100000000) {
            return res.status(400).json({ success: false, error: 'Số tiền cộng tối đa 100.000.000đ' });
        }

        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            const { rows: userRows } = await client.query(
                'SELECT username, full_name, balance, deposit_history FROM users WHERE LOWER(username) = LOWER($1) FOR UPDATE',
                [targetUsername]
            );
            if (userRows.length === 0) {
                await client.query('ROLLBACK');
                return res.status(404).json({ success: false, error: 'Không tìm thấy user: ' + targetUsername });
            }

            const dbUser = userRows[0];
            const oldBalance = Number(dbUser.balance) || 0;
            const newBalance = oldBalance + addAmount;

            const depositHistory = safeParseJSON(dbUser.deposit_history);
            depositHistory.push({
                amount: addAmount,
                method: 'admin_manual',
                content: note || 'Admin cộng tiền thủ công',
                transactionId: 'ADMIN_' + Date.now(),
                at: new Date().toISOString(),
                addedBy: req.admin.username,
                ip: getClientIp(req)
            });

            await client.query(
                'UPDATE users SET balance = $1, deposit_history = $2 WHERE username = $3',
                [newBalance, JSON.stringify(depositHistory), dbUser.username]
            );

            await client.query('COMMIT');
            console.log(`💰 [AUDIT] ${req.admin.username} cộng ${addAmount}đ cho ${targetUsername}`);
            setImmediate(() => {
                checkAndSendTierUpgrade(targetUsername, depositHistory.slice(0, -1))
                    .catch(err => console.error('Tier check error:', err.message));
            });

            res.json({
                success: true,
                message: `Đã cộng ${addAmount.toLocaleString('vi-VN')}đ cho ${targetUsername}`,
                data: { username: dbUser.username, fullName: dbUser.full_name, oldBalance, newBalance, addedAmount: addAmount }
            });
        } catch (txErr) {
            await client.query('ROLLBACK');
            throw txErr;
        } finally {
            client.release();
        }
    } catch (err) {
        console.error('Admin add-balance error:', err);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra.' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 28: USER AUTH (Register / Login / Reset)
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/send-otp', checkRegistrationIpLock, registrationOtpLimiter, distributedRegistrationEmailLimiter, async (req, res) => {
    try {
        const { email } = req.body || {};
        if (!email || !isValidEmail(email)) {
            return res.status(400).json({ success: false, error: 'Email không hợp lệ' });
        }
        const emailKey = email.trim().toLowerCase();

        const { rows: dup } = await pool.query(
            'SELECT 1 FROM users WHERE LOWER(email) = LOWER($1)',
            [emailKey]
        );
        if (dup.length > 0) {
            return res.status(400).json({ success: false, error: 'Email đã được đăng ký' });
        }

        const existing = registerOtpStore.get(emailKey);
        if (existing && existing.lastSentAt && Date.now() - existing.lastSentAt < OTP_RESEND_COOLDOWN_MS) {
            const waitSec = Math.ceil((OTP_RESEND_COOLDOWN_MS - (Date.now() - existing.lastSentAt)) / 1000);
            return res.status(429).json({ success: false, error: `Vui lòng chờ ${waitSec}s để gửi lại OTP` });
        }

        const otp = generateOtp();
        const expiresAt = Date.now() + OTP_TTL_MS;
        let otpHash;
        try {
            otpHash = hashRegistrationOtp(emailKey, otp);
        } catch (error) {
            console.error('Registration OTP configuration error:', error.message);
            return res.status(503).json({ success: false, error: 'Dịch vụ xác thực đăng ký chưa được cấu hình an toàn.' });
        }
        registerOtpStore.set(emailKey, {
            otpHash, expiresAt, lastSentAt: Date.now(), attempts: 0
        });

        const mailSent = await sendEmailImmediate(
            emailKey,
            '[TYONCAOMMO.VN] Mã xác minh đăng ký tài khoản của bạn',
            `<div style="font-family:sans-serif;padding:40px 20px;background:#f6f8fa;">
                <div style="max-width:600px;margin:0 auto;background:#fff;padding:32px;border-radius:8px;">
                    <h2 style="color:#24292f;margin:0 0 16px;">[TYONCAOMMO.VN] Vui lòng xác minh đăng ký</h2>
                    <p style="color:#24292f;font-size:14px;">Mã xác minh của bạn:</p>
                    <div style="background:#f6f8fa;padding:24px;text-align:center;border-radius:6px;margin:24px 0;">
                        <div style="font-family:monospace;font-size:42px;font-weight:700;color:#0969da;letter-spacing:6px;">${otp}</div>
                    </div>
                    <p style="color:#57606a;font-size:14px;">Mã có hiệu lực trong <strong>5 phút</strong>.</p>
                </div>
            </div>`,
                    'otp'
        );

        if (!mailSent) {
            registerOtpStore.delete(emailKey);
            return res.status(503).json({
                success: false,
                error: 'Không gửi được email. Vui lòng thử lại hoặc nhận mã qua Telegram.',
                code: 'EMAIL_QUOTA_EXCEEDED',
                telegramAvailable: TELEGRAM_ENABLED,
                telegramDeepLink: TELEGRAM_ENABLED
                    ? `https://t.me/${TELEGRAM_BOT_USERNAME}?start=register`
                    : null
            });
        }
        return res.json({
            success: true,
            message: 'Đã gửi OTP tới email của bạn',
            telegramAvailable: TELEGRAM_ENABLED,
            telegramDeepLink: TELEGRAM_ENABLED
                ? `https://t.me/${TELEGRAM_BOT_USERNAME}?start=register`
                : null
        });
    } catch (err) {
        console.error('send-otp error:', err);
        return res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.post('/api/send-register-otp', (req, res, next) => {
    req.url = '/api/send-otp';
    app._router.handle(req, res, next);
});

app.post('/api/register', checkRegistrationIpLock, distributedRegistrationEmailLimiter, async (req, res) => {
    let client;
    let transactionOpen = false;
    try {
        const { username, password, fullName, email, otp } = req.body || {};
        const referralCode = String(req.body && req.body.referralCode || '').trim().toUpperCase();
        const referralToken = String(req.body && req.body.referralToken || '').trim().toLowerCase();

        if (typeof username !== 'string' || typeof password !== 'string' ||
            typeof fullName !== 'string' || typeof email !== 'string' ||
            typeof otp !== 'string' || !username.trim() || !password || !fullName.trim() ||
            !email.trim() || !otp.trim()) {
            return res.status(400).json({
                success: false,
                error: 'Thiếu thông tin (cần username, password, fullName, email, otp)'
            });
        }

        const usernameTrim = username.trim();
        const fullNameTrim = fullName.trim();
        const emailTrim = email.trim();
        const emailKey = emailTrim.toLowerCase();
        const otpTrim = String(otp).trim();

        if (!isValidEmail(emailTrim)) return res.status(400).json({ success: false, error: 'Email không hợp lệ' });
        if (!isValidUsername(usernameTrim)) return res.status(400).json({ success: false, error: 'Username không hợp lệ (≥4 ký tự, chỉ chữ/số/_)' });
        if (password.length < 8) {
            return res.status(400).json({ success: false, error: 'Mật khẩu phải ≥8 ký tự' });
        }
        if (fullNameTrim.length < 2) return res.status(400).json({ success: false, error: 'Họ tên quá ngắn' });
        if (!/^\d{6}$/.test(otpTrim)) return res.status(400).json({ success: false, error: 'Mã xác thực phải gồm 6 chữ số' });

        const storedOtp = registerOtpStore.get(emailKey);
        if (!storedOtp) {
            return res.status(400).json({
                success: false,
                error: 'Mã xác thực không tồn tại hoặc đã hết hạn. Vui lòng yêu cầu gửi mã mới.'
            });
        }
        if (Date.now() > storedOtp.expiresAt) {
            registerOtpStore.delete(emailKey);
            return res.status(400).json({ success: false, error: 'Mã xác thực đã hết hạn. Vui lòng gửi mã mới.' });
        }
        if (storedOtp.attempts >= OTP_MAX_ATTEMPTS) {
            registerOtpStore.delete(emailKey);
            return res.status(429).json({ success: false, error: 'Bạn đã nhập sai mã quá nhiều lần. Vui lòng gửi mã mới.' });
        }
        const submittedOtpHash = hashRegistrationOtp(emailKey, otpTrim);
        if (!safeCompareToken(storedOtp.otpHash, submittedOtpHash)) {
            storedOtp.attempts += 1;
            if (storedOtp.attempts >= OTP_MAX_ATTEMPTS) {
                registerOtpStore.delete(emailKey);
                return res.status(429).json({ success: false, error: 'Bạn đã nhập sai mã quá nhiều lần. Vui lòng gửi mã mới.' });
            }
            registerOtpStore.set(emailKey, storedOtp);
            return res.status(400).json({
                success: false,
                error: `Mã xác thực không chính xác. Bạn còn ${OTP_MAX_ATTEMPTS - storedOtp.attempts} lần thử.`
            });
        }

        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        const registrationIpHash = hashRegistrationIp(getClientIp(req));
        await client.query(
            `INSERT INTO registration_ip_limits
                 (ip_hash, registration_date, daily_registrations, successful_registrations, registration_window_started_at)
             VALUES ($1, CURRENT_DATE, 0, 0, NOW())
             ON CONFLICT (ip_hash) DO NOTHING`,
            [registrationIpHash]
        );
        await client.query(
            `UPDATE registration_ip_limits
             SET successful_registrations = 0,
                 registration_window_started_at = NOW(),
                 locked_at = NULL,
                 blocked_until = NULL
             WHERE ip_hash = $1 AND blocked_until IS NOT NULL AND blocked_until <= NOW()`,
            [registrationIpHash]
        );
        await client.query(
            `UPDATE registration_ip_limits
                 SET successful_registrations = 0,
                 registration_window_started_at = NOW()
             WHERE ip_hash = $1
               AND blocked_until IS NULL
               AND (registration_window_started_at IS NULL
                        OR registration_window_started_at <= NOW() - INTERVAL '1 hour')`,
            [registrationIpHash]
        );
        const { rows: ipLimitRows } = await client.query(
            `SELECT successful_registrations, blocked_until
             FROM registration_ip_limits
             WHERE ip_hash = $1
             FOR UPDATE`,
            [registrationIpHash]
        );
        const ipLimit = ipLimitRows[0];
        if (!ipLimit) throw new Error('Không thể khóa bản ghi giới hạn đăng ký theo IP.');
        if (ipLimit.blocked_until && new Date(ipLimit.blocked_until).getTime() > Date.now()) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(403).json({
                success: false,
                code: 'REGISTRATION_IP_LOCKED',
                error: REGISTRATION_IP_LOCK_MESSAGE
            });
        }

        const { rows: dup } = await client.query(
            'SELECT 1 FROM users WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($2)',
            [usernameTrim, emailTrim]
        );
        if (dup.length > 0) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Username hoặc Email đã tồn tại' });
        }

        if (ipLimit.successful_registrations >= REGISTRATION_ACCOUNT_LIMIT - 1) {
            await client.query(
                `UPDATE registration_ip_limits
                 SET locked_at = NOW(),
                     blocked_until = NOW() + INTERVAL '7 days',
                     successful_registrations = $2
                 WHERE ip_hash = $1`,
                [registrationIpHash, REGISTRATION_ACCOUNT_LIMIT]
            );
            await client.query('COMMIT');
            transactionOpen = false;
            return res.status(403).json({
                success: false,
                code: 'REGISTRATION_IP_LOCKED',
                error: REGISTRATION_IP_LOCK_MESSAGE
            });
        }

        const hashedPassword = await bcrypt.hash(password, BCRYPT_ROUNDS);

        await client.query(
            `INSERT INTO users
                (username, password, full_name, email, balance, purchase_history, deposit_history, created_at, last_login_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), NOW())`,
            [usernameTrim, hashedPassword, fullNameTrim, emailTrim, 0, JSON.stringify([]), JSON.stringify([])]
        );

        let referralAttributed = false;
        if (/^[A-Z0-9_-]{4,20}$/.test(referralCode) && /^[a-f0-9]{64}$/.test(referralToken)) {
            const tokenHash = hashShopGoogleValue(referralToken);
            const { rows: clickRows } = await client.query(
                `SELECT click.code, click.affiliate_username
                 FROM public.affiliate_clicks click
                 JOIN public.affiliate_codes active_code
                   ON active_code.code = click.code
                  AND active_code.is_current = TRUE
                  AND LOWER(active_code.username) = LOWER(click.affiliate_username)
                 WHERE click.code = $1
                   AND click.attribution_token_hash = $2
                   AND click.token_consumed_at IS NULL
                   AND click.clicked_at >= NOW() - INTERVAL '30 days'
                   AND click.clicked_at + INTERVAL '30 days' > NOW()
                 FOR UPDATE OF click`,
                [referralCode, tokenHash]
            );
            if (clickRows.length &&
                clickRows[0].affiliate_username.toLowerCase() !== usernameTrim.toLowerCase()) {
                const click = clickRows[0];
                const insertedReferral = await client.query(
                    `INSERT INTO public.affiliate_referrals
                         (affiliate_username, referred_username, code_used, attributed_at, eligible_until)
                     VALUES ($1, $2, $3, NOW(), NOW() + INTERVAL '30 days')
                     ON CONFLICT (referred_username) DO NOTHING
                     RETURNING id`,
                    [click.affiliate_username, usernameTrim, click.code]
                );
                if (insertedReferral.rowCount) {
                    await client.query(
                        `UPDATE public.affiliate_clicks
                         SET token_consumed_at = NOW(), referred_username = $1
                         WHERE attribution_token_hash = $2`,
                        [usernameTrim, tokenHash]
                    );
                    referralAttributed = true;
                }
            }
        }

        const sessionToken = crypto.randomBytes(32).toString('hex');
        const expiresAt = new Date(Date.now() + SESSION_ABSOLUTE_TIMEOUT_MS);
        await client.query(
            `INSERT INTO sessions (username, token, last_activity, created_at, expires_at)
             VALUES ($1, $2, NOW(), NOW(), $3)`,
            [usernameTrim, hashSessionToken(sessionToken), expiresAt]
        );
        const { rowCount: updatedIpLimitCount } = await client.query(
            `UPDATE registration_ip_limits
             SET successful_registrations = successful_registrations + 1,
                 registration_window_started_at = COALESCE(registration_window_started_at, NOW()),
                 daily_registrations = CASE
                     WHEN registration_date = CURRENT_DATE THEN daily_registrations + 1
                     ELSE 1
                 END,
                 registration_date = CURRENT_DATE
             WHERE ip_hash = $1 AND blocked_until IS NULL`,
            [registrationIpHash]
        );
        if (updatedIpLimitCount !== 1) {
            throw new Error('Không cập nhật được số lượt đăng ký theo IP.');
        }
        await client.query('COMMIT');
        transactionOpen = false;

        registerOtpStore.delete(emailKey);

        createUserNotification({
            username: usernameTrim,
            title: 'Chào mừng bạn đến với TYONCAOMMO.VN',
            contentHtml: `<p>Xin chào ${escapeHtml(fullNameTrim)}. Tài khoản của bạn đã được tạo thành công.</p>`,
            contentText: `Xin chào ${fullNameTrim}. Tài khoản của bạn đã được tạo thành công.`,
            type: 'system',
            targetUrl: '/user/home.html'
        }).catch(error => console.error('Không thể tạo thông báo chào mừng:', error.message));

        return res.json({
            success: true,
            message: 'Đăng ký thành công',
            user: { username: usernameTrim, fullName: fullNameTrim, email: emailTrim, balance: 0 },
            referralAttributed,
            sessionToken,
            expiresAt: expiresAt.toISOString()
        });
    } catch (err) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback registration failed:', rollbackError.message);
            }
        }
        if (isAffiliateSchemaError(err)) {
            return res.status(503).json({
                success: false,
                error: 'Hệ thống affiliate chưa được khởi tạo. Vui lòng liên hệ quản trị viên.'
            });
        }
        console.error('Register error:', err);
        if (err.code === '23505') return res.status(400).json({ success: false, error: 'Username hoặc Email đã tồn tại' });
        return res.status(500).json({ success: false, error: 'Lỗi server' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/forgot-password', passwordResetRequestLimiter, async (req, res) => {
    let tokenHash = null;
    try {
        const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
        if (!isValidEmail(email) || email.length > 254) {
            return res.status(400).json({ success: false, error: 'Vui lòng nhập địa chỉ email hợp lệ.' });
        }

        const { rows } = await pool.query(
            'SELECT username, full_name, email FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
            [email]
        );
        if (rows.length === 0) {
            return res.json({ success: true, message: 'Nếu email tồn tại, hướng dẫn đặt lại mật khẩu sẽ được gửi đến hộp thư.' });
        }

        const user = rows[0];
        const token = crypto.randomBytes(32).toString('hex');
        tokenHash = hashPasswordResetToken(token);
        const record = {
            username: user.username,
            email: String(user.email || email).trim().toLowerCase(),
            expiresAt: Date.now() + PASSWORD_RESET_TOKEN_TTL_MS,
            busy: false
        };
        passwordResetTokens.set(tokenHash, record);

        const requestOrigin = req.get('Origin');
        const frontendOrigin = CORS_ALLOWED_ORIGIN_SET.has(requestOrigin) ? requestOrigin : FRONTEND_URL;
        const resetUrl = new URL('/auth/reset-password', frontendOrigin);
        resetUrl.searchParams.set('email', record.email);
        resetUrl.searchParams.set('token', token);

        const emailSent = await sendEmailImmediate(
            record.email,
            'Hướng dẫn đặt lại mật khẩu - TYONCAOMMO.VN',
            emailTemplates.forgotPassword(user.full_name, resetUrl.href, token),
            'password-reset'
        );
        if (!emailSent) throw new Error('Password reset email was not accepted by the mail provider.');

        for (const [existingHash, existingRecord] of passwordResetTokens.entries()) {
            if (existingHash !== tokenHash && existingRecord.username === record.username) {
                passwordResetTokens.delete(existingHash);
            }
        }
        return res.json({
            success: true,
            message: 'Nếu email tồn tại, hướng dẫn đặt lại mật khẩu sẽ được gửi đến hộp thư.'
        });
    } catch (err) {
        if (tokenHash) passwordResetTokens.delete(tokenHash);
        console.error('Forgot password error:', err);
        return res.status(500).json({ success: false, error: 'Không thể gửi hướng dẫn đặt lại mật khẩu. Vui lòng thử lại.' });
    }
});

app.post('/api/reset-password', passwordResetApplyLimiter, async (req, res) => {
    const body = req.body || {};
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const token = typeof body.token === 'string' ? body.token : '';
    const newPassword = body.newPassword;
    if (!isValidEmail(email) || typeof newPassword !== 'string') {
        return res.status(400).json({ success: false, error: 'Liên kết đặt lại mật khẩu không hợp lệ hoặc đã hết hạn.' });
    }
    if (newPassword.length < 8) {
        return res.status(400).json({ success: false, error: 'Mật khẩu phải có ít nhất 8 ký tự.' });
    }
    if (!/^[a-f0-9]{64}$/.test(token)) {
        return res.status(400).json({ success: false, error: 'Liên kết đặt lại mật khẩu không hợp lệ hoặc đã hết hạn.' });
    }

    const tokenHash = hashPasswordResetToken(token);
    const record = passwordResetTokens.get(tokenHash);
    if (!record || record.busy || Date.now() >= record.expiresAt || record.email !== email) {
        return res.status(400).json({ success: false, error: 'Liên kết đặt lại mật khẩu không hợp lệ hoặc đã hết hạn.' });
    }

    record.busy = true;
    let client;
    let transactionOpen = false;
    try {
        const hashedPassword = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
        if (passwordResetTokens.get(tokenHash) !== record || Date.now() >= record.expiresAt) {
            passwordResetTokens.delete(tokenHash);
            return res.status(400).json({ success: false, error: 'Liên kết đặt lại mật khẩu không hợp lệ hoặc đã hết hạn.' });
        }
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rowCount } = await client.query(
            'UPDATE users SET password = $1 WHERE LOWER(username) = LOWER($2) AND LOWER(email) = LOWER($3)',
            [hashedPassword, record.username, record.email]
        );
        if (rowCount !== 1) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            passwordResetTokens.delete(tokenHash);
            return res.status(400).json({ success: false, error: 'Liên kết đặt lại mật khẩu không hợp lệ hoặc đã hết hạn.' });
        }
        await client.query('DELETE FROM sessions WHERE LOWER(username) = LOWER($1)', [record.username]);
        await client.query('COMMIT');
        transactionOpen = false;
        passwordResetTokens.delete(tokenHash);
        return res.json({ success: true, message: 'Đặt lại mật khẩu thành công! Vui lòng đăng nhập lại.' });
    } catch (err) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback password reset failed:', rollbackError.message);
            }
        }
        if (passwordResetTokens.get(tokenHash) === record) record.busy = false;
        console.error('Reset password error:', err);
        return res.status(500).json({ success: false, error: 'Không thể đặt lại mật khẩu. Vui lòng thử lại.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/login', distributedUserLoginIpLimiter, distributedUserLoginAccountLimiter, async (req, res) => {
    try {
        const { username, password, rememberMe } = req.body || {};
        if (typeof username !== 'string' || typeof password !== 'string' ||
            !username.trim() || !password || username.length > 254 || password.length > 1024) {
            return res.status(400).json({ success: false, error: 'Thông tin đăng nhập không hợp lệ.' });
        }

        const { rows: matchedUsers } = await pool.query(
            `SELECT * FROM users
             WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1)
             LIMIT 1`,
            [String(username).trim()]
        );
        const dbUser = matchedUsers[0] || null;
        if (!dbUser) return res.status(401).json({ success: false, error: 'Sai tài khoản hoặc mật khẩu' });

        let passwordMatch = false;
        if (dbUser.password && dbUser.password.startsWith('$2')) {
            passwordMatch = await bcrypt.compare(password, dbUser.password);
        } else {
            passwordMatch = password.trim() === (dbUser.password || '').trim();
            if (passwordMatch) {
                try {
                    const hashed = await bcrypt.hash(password, BCRYPT_ROUNDS);
                    const { rowCount } = await pool.query(
                        'UPDATE users SET password = $1 WHERE username = $2 AND password = $3',
                        [hashed, dbUser.username, dbUser.password]
                    );
                    if (rowCount !== 1) passwordMatch = false;
                } catch (_) {
                    passwordMatch = false;
                }
            }
        }
        if (!passwordMatch) return res.status(401).json({ success: false, error: 'Sai tài khoản hoặc mật khẩu' });

        await pool.query(
            `UPDATE users
             SET previous_login_at = last_login_at, last_login_at = NOW()
             WHERE username = $1`,
            [dbUser.username]
        );
        
        const sessionToken = crypto.randomBytes(32).toString('hex');
        const expiresAt = rememberMe 
            ? new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
            : new Date(Date.now() + SESSION_ABSOLUTE_TIMEOUT_MS);

        await pool.query('DELETE FROM sessions WHERE username = $1', [dbUser.username]);
        await pool.query(
            `INSERT INTO sessions (username, token, last_activity, created_at, expires_at)
             VALUES ($1, $2, NOW(), NOW(), $3)`,
            [dbUser.username, hashSessionToken(sessionToken), expiresAt]
        );

        const depositHistory = safeParseJSON(dbUser.deposit_history);
        const purchaseHistory = safeParseJSON(dbUser.purchase_history);

        const userData = {
            username: dbUser.username,
            fullName: dbUser.full_name,
            email: dbUser.email || '',
            balance: Number(dbUser.balance),
            status: dbUser.status || 'active',
            depositHistory, purchaseHistory
        };
        
        console.log(`✅ [Login] ${dbUser.username} - Remember: ${rememberMe ? 'YES' : 'NO'}`);
        res.json({ 
            success: true, 
            user: userData, 
            sessionToken, 
            isRemembered: !!rememberMe, 
            expiresAt: expiresAt.toISOString() 
        });
    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.post('/api/logout', async (req, res) => {
    try {
        const authHeader = req.headers['authorization'];
        if (authHeader && authHeader.startsWith('Bearer ')) {
            const token = authHeader.substring(7);
            await pool.query('DELETE FROM sessions WHERE token = $1 OR token = $2', [hashSessionToken(token), token]);
        }
        res.json({ success: true, message: 'Đã đăng xuất' });
    } catch (err) {
        console.error('Logout error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 29: USER PROFILE
   ═══════════════════════════════════════════════════════════════════════════ */

const TUVI_REALMS = [
    { id: 'pham-nhan', name: 'Phàm Nhân', threshold: 0, frames: [0, 16, 33, 50, 66, 83] },
    { id: 'luyen-khi', name: 'Luyện Khí', threshold: 76, frames: [100, 150, 200, 250, 300, 350] },
    { id: 'truc-co', name: 'Trúc Cơ', threshold: 376, frames: [400, 500, 600, 700, 800, 900] },
    { id: 'kim-dan', name: 'Kim Đan', threshold: 976, frames: [1000, 1166, 1333, 1500, 1666, 1833] },
    { id: 'nguyen-anh', name: 'Nguyên Anh', threshold: 1976, frames: [2000, 2250, 2500, 2750, 3000, 3250] },
    { id: 'hoa-than', name: 'Hóa Thần', threshold: 3476, frames: [3500, 3916, 4333, 4750, 5166, 5583] },
    { id: 'luyen-hu', name: 'Luyện Hư', threshold: 5976, frames: [6000, 6500, 7000, 7500, 8000, 8500] },
    { id: 'hop-the', name: 'Hợp Thể', threshold: 8976, frames: [9000, 9666, 10333, 11000, 11666, 12333] },
    { id: 'dai-thua', name: 'Đại Thừa', threshold: 12976, frames: [13000, 13833, 14666, 15500, 16333, 17166] },
    { id: 'do-kiep', name: 'Độ Kiếp', threshold: 17976, frames: [18000, 19000, 20000, 21000, 22000, 23000] }
];
const TUVI_DAILY_REWARD = 10;
const TUVI_STREAK_REWARD_STEP = 2;
const TUVI_STREAK_REWARD_CAP = 20;
const TUVI_WEEKLY_STREAK_REWARD = 30;

function getTuViCheckinReward(streakDay) {
    const day = Number.isFinite(Number(streakDay))
        ? Math.max(1, Math.floor(Number(streakDay)))
        : 1;
    const streakBonus = Math.min((day - 1) * TUVI_STREAK_REWARD_STEP, TUVI_STREAK_REWARD_CAP);
    const weeklyBonus = day % 7 === 0 ? TUVI_WEEKLY_STREAK_REWARD : 0;
    return TUVI_DAILY_REWARD + streakBonus + weeklyBonus;
}

function getTuViCheckinRewardSchedule(streakDays, checkedToday) {
    const displayedStreakDay = checkedToday
        ? Math.max(1, streakDays)
        : Math.max(1, streakDays + 1);
    const firstStreakDay = Math.floor((displayedStreakDay - 1) / 7) * 7 + 1;
    return Array.from({ length: 7 }, (_, index) =>
        getTuViCheckinReward(firstStreakDay + index)
    );
}

function getTuViRealm(points) {
    return TUVI_REALMS.reduce((realm, candidate) =>
        points >= candidate.threshold ? candidate : realm, TUVI_REALMS[0]).name;
}

function getTuViProgress(points) {
    let currentIndex = 0;
    for (let index = 1; index < TUVI_REALMS.length; index += 1) {
        if (points < TUVI_REALMS[index].threshold) break;
        currentIndex = index;
    }

    const currentRealm = TUVI_REALMS[currentIndex];
    const nextRealm = TUVI_REALMS[currentIndex + 1];
    if (!nextRealm) return 100;

    const progress = ((points - currentRealm.threshold) /
        (nextRealm.threshold - currentRealm.threshold)) * 100;
    return Math.min(100, Math.max(0, progress));
}

async function awardCultivationReward(client, { username, points, eventType, eventKey }) {
    if (!username || !Number.isFinite(Number(points)) || Number(points) <= 0) return 0;
    await client.query(
        'INSERT INTO public.user_cultivation (username) VALUES ($1) ON CONFLICT (username) DO NOTHING',
        [username]
    );
    const awarded = await client.query(
        `INSERT INTO public.user_cultivation_reward_events
             (username, event_type, event_key, points)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (event_key) DO NOTHING
         RETURNING id`,
        [username, eventType, eventKey, Number(points)]
    );
    if (!awarded.rowCount) return 0;
    await client.query(
        'UPDATE public.user_cultivation SET points = points + $1, updated_at = NOW() WHERE LOWER(username) = LOWER($2)',
        [Number(points), username]
    );
    return Number(points);
}

function getBestTuViFrame(points) {
    let bestFrame = null;
    TUVI_REALMS.forEach((realm, realmIndex) => {
        realm.frames.forEach((threshold, frameIndex) => {
            if (threshold <= points && (!bestFrame || threshold > bestFrame.threshold)) {
                bestFrame = { realmId: realm.id, frameIndex, threshold };
            }
        });
    });
    return bestFrame;
}

function getEquippedTuViFrame(points, mode, realmId, frameIndex) {
    if (mode === 'none') return null;
    if (mode === 'frame') {
        const realm = TUVI_REALMS.find(candidate => candidate.id === realmId);
        const index = frameIndex;
        if (!realm || !Number.isInteger(index) || index < 0 || index >= realm.frames.length ||
            realm.frames[index] > points) {
            return null;
        }
        return { realmId: realm.id, frameIndex: index };
    }
    return getBestTuViFrame(points);
}

function getSocialTuViFrame(user) {
    const points = Number(user.tu_vi_points);
    const mode = ['auto', 'none', 'frame'].includes(user.equipped_frame_mode)
        ? user.equipped_frame_mode
        : 'auto';
    const frameIndex = user.equipped_frame_index == null
        ? null
        : Number(user.equipped_frame_index);
    return getEquippedTuViFrame(
        Number.isFinite(points) && points >= 0 ? points : 0,
        mode,
        user.equipped_frame_realm,
        frameIndex
    );
}

app.get('/api/public/tu-tien/leaderboard', async (req, res) => {
    try {
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const limit = Number.isFinite(requestedLimit)
            ? Math.min(20, Math.max(1, requestedLimit))
            : 5;
        const { rows } = await pool.query(
            `SELECT c.username, c.points, c.equipped_frame_mode,
                    c.equipped_frame_realm, c.equipped_frame_index,
                    u.avatar_url
             FROM user_cultivation c
             LEFT JOIN users u ON LOWER(u.username) = LOWER(c.username)
             ORDER BY c.points DESC, c.created_at ASC, LOWER(c.username) ASC
             LIMIT $1`,
            [limit]
        );
        return res.json({
            success: true,
            data: rows.map(row => {
                const points = Number(row.points);
                const mode = ['auto', 'none', 'frame'].includes(row.equipped_frame_mode)
                    ? row.equipped_frame_mode
                    : 'auto';
                return {
                    username: row.username,
                    avatar: row.avatar_url || '',
                    points: String(row.points),
                    realmName: getTuViRealm(points),
                    frame: getEquippedTuViFrame(
                        points,
                        mode,
                        row.equipped_frame_realm,
                        row.equipped_frame_index
                    )
                };
            })
        });
    } catch (error) {
        console.error('Tu Vi leaderboard error:', error.message);
        return res.status(500).json({ success: false, error: 'Could not load Tu Vi leaderboard.' });
    }
});

app.get('/api/user/tu-tien', requireUserSession, async (req, res) => {
    try {
        await pool.query(
            'INSERT INTO user_cultivation (username) VALUES ($1) ON CONFLICT (username) DO NOTHING',
            [req.username]
        );
        const { rows } = await pool.query(
            `SELECT points, streak_days, equipped_frame_mode,
                    equipped_frame_realm, equipped_frame_index,
                    COALESCE(
                        last_checkin_date = (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date,
                        FALSE
                    ) AS checked_today,
                    COALESCE(
                        last_checkin_date = ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date - 1),
                        FALSE
                    ) AS checked_yesterday,
                    (SELECT COUNT(*)::int
                     FROM user_cultivation_checkins
                     WHERE username = $1) AS total_checkins
             FROM user_cultivation WHERE username = $1`,
            [req.username]
        );
        if (!rows.length) throw new Error('Tu Vi profile was not initialized.');
        const points = Number(rows[0].points);
        const checkedToday = rows[0].checked_today === true;
        const checkedYesterday = rows[0].checked_yesterday === true;
        const storedStreakDays = Number(rows[0].streak_days);
        const streakDays = checkedToday || checkedYesterday
            ? Math.max(0, Number.isFinite(storedStreakDays) ? storedStreakDays : 0)
            : 0;
        const totalCheckins = Number(rows[0].total_checkins);
        const equippedFrameMode = ['auto', 'none', 'frame'].includes(rows[0].equipped_frame_mode)
            ? rows[0].equipped_frame_mode
            : 'auto';
        const [replyRows, reactionRows] = await Promise.all([
            pool.query(
                `SELECT COUNT(DISTINCT thread_id)::int AS count
                 FROM public.forum_replies
                 WHERE LOWER(author_username) = LOWER($1)
                   AND deleted_at IS NULL
                   AND status = 'approved'
                   AND created_at >= ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date::timestamp AT TIME ZONE 'Asia/Ho_Chi_Minh')`,
                [req.username]
            ),
            pool.query(
                `SELECT COUNT(DISTINCT target_type || ':' || target_id)::int AS count
                 FROM public.forum_reactions
                 WHERE LOWER(username) = LOWER($1)
                   AND created_at >= ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date::timestamp AT TIME ZONE 'Asia/Ho_Chi_Minh')`,
                [req.username]
            )
        ]);
        const repliedToday = Number(replyRows.rows[0].count) >= 1;
        const reactionCount = Math.min(3, Number(reactionRows.rows[0].count) || 0);
        const completedMissions = (checkedToday ? 1 : 0) + (repliedToday ? 1 : 0) + (reactionCount >= 3 ? 1 : 0);

        let bonusAwarded = false;
        let newlyAwarded = false;
        const missionClient = await pool.connect();
        try {
            await missionClient.query('BEGIN');
            await missionClient.query(
                `INSERT INTO user_cultivation_daily_missions (username, mission_date)
                 VALUES ($1, (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date)
                 ON CONFLICT (username, mission_date) DO NOTHING`,
                [req.username]
            );
            const missionRows = await missionClient.query(
                `SELECT bonus_awarded FROM user_cultivation_daily_missions
                 WHERE LOWER(username) = LOWER($1)
                   AND mission_date = (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date
                 FOR UPDATE`,
                [req.username]
            );
            bonusAwarded = missionRows.rows[0]?.bonus_awarded === true;
            if (completedMissions === 3 && !bonusAwarded) {
                await awardCultivationReward(missionClient, {
                    username: req.username,
                    points: 20,
                    eventType: 'daily_mission',
                    eventKey: `daily-mission:${req.username}:${new Date().toISOString().slice(0, 10)}`
                });
                await missionClient.query(
                    `UPDATE user_cultivation_daily_missions
                     SET bonus_awarded = TRUE, updated_at = NOW()
                     WHERE LOWER(username) = LOWER($1)
                       AND mission_date = (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date`,
                    [req.username]
                );
                bonusAwarded = true;
                newlyAwarded = true;
            }
            await missionClient.query('COMMIT');
        } catch (missionError) {
            await missionClient.query('ROLLBACK').catch(() => {});
            throw missionError;
        } finally {
            missionClient.release();
        }
        const updatedPoints = points + (newlyAwarded ? 20 : 0);
        return res.json({
            success: true,
            data: {
                points: updatedPoints,
                streakDays,
                totalCheckins,
                checkedToday,
                checkedYesterday,
                progressPercent: getTuViProgress(updatedPoints),
                todayReward: getTuViCheckinReward(checkedToday ? streakDays : streakDays + 1),
                nextReward: getTuViCheckinReward(checkedToday ? streakDays + 1 : streakDays + 2),
                streakRewards: getTuViCheckinRewardSchedule(streakDays, checkedToday),
                realmName: getTuViRealm(updatedPoints),
                equippedFrame: {
                    mode: equippedFrameMode,
                    realmId: rows[0].equipped_frame_realm,
                    frameIndex: rows[0].equipped_frame_index
                },
                frame: getEquippedTuViFrame(
                    updatedPoints,
                    equippedFrameMode,
                    rows[0].equipped_frame_realm,
                    rows[0].equipped_frame_index
                ),
                dailyMission: {
                    checkedToday,
                    replyCount: repliedToday ? 1 : 0,
                    reactionCount,
                    completedCount: completedMissions,
                    complete: completedMissions === 3,
                    bonusAwarded
                }
            }
        });
    } catch (error) {
        console.error('Tu Vi profile error:', error.message);
        return res.status(500).json({ success: false, error: 'Could not load cultivation data.' });
    }
});

app.get('/api/user/tu-tien/history', requireUserSession, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const events = await pool.query(
            `SELECT event_type, points, created_at
             FROM public.user_cultivation_reward_events
             WHERE LOWER(username) = LOWER($1)
             ORDER BY created_at DESC
             LIMIT 100`,
            [req.username]
        );
        const checkins = await pool.query(
            `SELECT checkin_date AS created_at
             FROM public.user_cultivation_checkins
             WHERE LOWER(username) = LOWER($1)
             ORDER BY checkin_date DESC
             LIMIT 100`,
            [req.username]
        );
        const jobApplications = await pool.query(
            `SELECT id, reward_points_awarded, created_at
             FROM public.find_job_applications
             WHERE LOWER(applicant_username) = LOWER($1)
               AND reward_points_awarded > 0
             ORDER BY created_at DESC
             LIMIT 100`,
            [req.username]
        );
        const approvedJobs = await pool.query(
            `SELECT id, reward_points_awarded, reviewed_at AS created_at
             FROM public.find_jobs
             WHERE LOWER(author_username) = LOWER($1)
               AND reward_points_awarded > 0
               AND reviewed_at IS NOT NULL
             ORDER BY reviewed_at DESC
             LIMIT 100`,
            [req.username]
        );
        const labels = {
            checkin: 'Điểm danh',
            daily_mission: 'Hoàn thành nhiệm vụ ngày',
            forum_reply: 'Trả lời chủ đề',
            forum_reaction_given: 'Thả cảm xúc',
            forum_reaction_received: 'Được thả cảm xúc',
            forum_thread_approved: 'Chủ đề được duyệt',
            forum_thread_pinned: 'Chủ đề được ghim',
            job_application: 'Ứng tuyển việc làm',
            job_approved: 'Tin việc làm được duyệt',
            job_selected: 'Được tuyển qua Việc Làm'
        };
        const icons = {
            checkin: 'calendarCheck',
            daily_mission: 'gift',
            forum_reply: 'messageCircle',
            forum_reaction_given: 'heart',
            forum_reaction_received: 'heart',
            forum_thread_approved: 'circleCheck',
            forum_thread_pinned: 'pin',
            job_application: 'briefcase',
            job_approved: 'briefcase',
            job_selected: 'trophy'
        };
        const items = events.rows.map(row => ({
            title: labels[row.event_type] || row.event_type,
            points: Number(row.points) || 0,
            createdAt: new Date(row.created_at).getTime(),
            icon: icons[row.event_type] || 'sparkles'
        }));
        checkins.rows.forEach(row => {
            const dateValue = row.created_at instanceof Date
                ? row.created_at.toISOString().slice(0, 10)
                : String(row.created_at).slice(0, 10);
            if (!events.rows.some(event => event.event_type === 'checkin' &&
                new Date(event.created_at).toISOString().slice(0, 10) === dateValue)) {
                items.push({
                    title: 'Điểm danh',
                    points: 10,
                    createdAt: new Date(`${dateValue}T12:00:00+07:00`).getTime(),
                    icon: 'calendarCheck'
                });
            }
        });
        jobApplications.rows.forEach(row => items.push({
            title: 'Ứng tuyển việc làm',
            points: Number(row.reward_points_awarded) || 0,
            createdAt: new Date(row.created_at).getTime(),
            icon: 'briefcase'
        }));
        approvedJobs.rows.forEach(row => items.push({
            title: 'Tin việc làm được duyệt',
            points: Number(row.reward_points_awarded) || 0,
            createdAt: new Date(row.created_at).getTime(),
            icon: 'briefcase'
        }));
        items.sort((a, b) => b.createdAt - a.createdAt);
        return res.json({ success: true, data: items.slice(0, 100) });
    } catch (error) {
        console.error('Tu Vi history error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải nhật ký tu vi.' });
    }
});

app.get('/api/user/tu-tien/check-ins', requireUserSession, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const month = typeof req.query.month === 'string' ? req.query.month : '';
    const match = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(month);
    if (!match || Number(match[1]) < 2000 || Number(match[1]) > 2100) {
        return res.status(400).json({ success: false, error: 'Tháng điểm danh không hợp lệ.' });
    }

    try {
        const monthStart = `${month}-01`;
        const { rows } = await pool.query(
            `WITH checkin_dates AS (
                 SELECT checkin_date
                 FROM user_cultivation_checkins
                 WHERE username = $1
                   AND checkin_date >= $2::date
                   AND checkin_date < ($2::date + INTERVAL '1 month')::date
                 UNION
                 SELECT last_checkin_date AS checkin_date
                 FROM user_cultivation
                 WHERE username = $1
                   AND last_checkin_date >= $2::date
                   AND last_checkin_date < ($2::date + INTERVAL '1 month')::date
             )
             SELECT TO_CHAR(checkin_date, 'YYYY-MM-DD') AS date
             FROM checkin_dates
             ORDER BY checkin_date`,
            [req.username, monthStart]
        );
        return res.json({ success: true, month, dates: rows.map(row => row.date) });
    } catch (error) {
        console.error('Tu Vi check-in history error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải lịch sử điểm danh.' });
    }
});

app.post('/api/user/tu-tien/check-in', requireUserSession, requireActiveUser, async (req, res) => {
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        await client.query(
            'INSERT INTO user_cultivation (username) VALUES ($1) ON CONFLICT (username) DO NOTHING',
            [req.username]
        );
        const { rows } = await client.query(
            `SELECT points, streak_days, last_checkin_date,
                    equipped_frame_mode, equipped_frame_realm, equipped_frame_index,
                    last_checkin_date = (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date AS checked_today,
                    last_checkin_date = ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date - 1) AS checked_yesterday
             FROM user_cultivation WHERE username = $1 FOR UPDATE`,
            [req.username]
        );
        const profile = rows[0];
        if (profile.checked_today) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Bạn đã điểm danh hôm nay rồi.' });
        }
        const streakDays = profile.checked_yesterday
            ? Number(profile.streak_days) + 1
            : 1;
        const todayReward = getTuViCheckinReward(streakDays);
        const points = Number(profile.points) + todayReward;
        await client.query(
            `UPDATE user_cultivation
             SET points = $1, streak_days = $2,
                 last_checkin_date = (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date,
                 updated_at = NOW()
             WHERE username = $3`,
            [points, streakDays, req.username]
        );
        await client.query(
            `INSERT INTO user_cultivation_checkins (username, checkin_date)
             VALUES ($1, (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date)
             ON CONFLICT (username, checkin_date) DO NOTHING`,
            [req.username]
        );
        await client.query(
            `INSERT INTO public.user_cultivation_reward_events
                 (username, event_type, event_key, points)
             VALUES ($1, 'checkin', $2, $3)
             ON CONFLICT (event_key) DO NOTHING`,
            [req.username, `checkin:${req.username}:${new Date().toISOString().slice(0, 10)}`, todayReward]
        );
        const { rows: countRows } = await client.query(
            'SELECT COUNT(*)::int AS total_checkins FROM user_cultivation_checkins WHERE username = $1',
            [req.username]
        );
        const totalCheckins = Number(countRows[0].total_checkins);
        await client.query('COMMIT');
        return res.json({
            success: true,
            pointsEarned: todayReward,
            data: {
                points,
                streakDays,
                totalCheckins,
                checkedToday: true,
                todayReward,
                nextReward: getTuViCheckinReward(streakDays + 1),
                streakRewards: getTuViCheckinRewardSchedule(streakDays, true),
                realmName: getTuViRealm(points),
                frame: getEquippedTuViFrame(
                    points,
                    profile.equipped_frame_mode,
                    profile.equipped_frame_realm,
                    profile.equipped_frame_index
                )
            }
        });
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) {
            console.error('Tu Vi check-in rollback failed:', rollbackError.message);
        }
        console.error('Tu Vi check-in error:', error.message);
        return res.status(500).json({ success: false, error: 'Could not check in today.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/user/tu-tien/frame', requireUserSession, requireActiveUser, async (req, res) => {
    try {
        const body = req.body || {};
        const mode = body.mode;
        if (!['auto', 'none', 'frame'].includes(mode)) {
            return res.status(400).json({ success: false, error: 'Chế độ khung không hợp lệ.' });
        }

        await pool.query(
            'INSERT INTO user_cultivation (username) VALUES ($1) ON CONFLICT (username) DO NOTHING',
            [req.username]
        );
        const { rows } = await pool.query(
            'SELECT points FROM user_cultivation WHERE username = $1',
            [req.username]
        );
        if (!rows.length) throw new Error('Tu Vi profile was not initialized.');
        const points = Number(rows[0] && rows[0].points);
        if (!Number.isFinite(points) || points < 0) {
            throw new Error('Tu Vi points are invalid.');
        }
        let frame = null;
        if (mode === 'frame') {
            frame = getEquippedTuViFrame(points, mode, body.realmId, body.frameIndex);
            if (!frame) {
                return res.status(400).json({
                    success: false,
                    error: 'Khung không hợp lệ hoặc bạn chưa mở khóa khung này.'
                });
            }
        }

        await pool.query(
            `UPDATE user_cultivation
             SET equipped_frame_mode = $1, equipped_frame_realm = $2,
                 equipped_frame_index = $3, updated_at = NOW()
             WHERE username = $4`,
            [mode, frame ? frame.realmId : null, frame ? frame.frameIndex : null, req.username]
        );
        return res.json({
            success: true,
            data: {
                mode,
                realmId: frame ? frame.realmId : null,
                frameIndex: frame ? frame.frameIndex : null,
                points,
                frame: getEquippedTuViFrame(points, mode, frame && frame.realmId, frame && frame.frameIndex)
            }
        });
    } catch (error) {
        console.error('Tu Vi frame update error:', error.message);
        return res.status(500).json({ success: false, error: 'Could not update equipped frame.' });
    }
});

function buildUserStatistics(dbUser, sessionCreatedAt) {
    const parseHistory = value => {
        const parsed = safeParseJSON(value, []);
        return Array.isArray(parsed) ? parsed : [];
    };
    const depositHistory = parseHistory(dbUser.deposit_history);
    const purchaseHistory = parseHistory(dbUser.purchase_history);
    const deposits = depositHistory.filter(item => item && !/refund/i.test(String(item.method || '')));
    const refunds = depositHistory.filter(item => item && /refund/i.test(String(item.method || '')));
    const sum = (items, field) => items.reduce(
        (total, item) => total + (Number(item && item[field]) || 0),
        0
    );
    const totalDeposits = sum(deposits, 'amount');
    const vietnamMonthFormatter = new Intl.DateTimeFormat('en-CA', {
        timeZone: 'Asia/Ho_Chi_Minh',
        year: 'numeric',
        month: '2-digit'
    });
    const getVietnamMonthKey = date => {
        const parts = vietnamMonthFormatter.formatToParts(date);
        const year = parts.find(part => part.type === 'year')?.value;
        const month = parts.find(part => part.type === 'month')?.value;
        return year && month ? `${year}-${month}` : '';
    };
    const now = new Date();
    const currentVietnamMonth = getVietnamMonthKey(now);
    const monthlyDeposits = sum(
        deposits.filter(item => {
            const transactionDate = new Date(item.at || item.date || item.createdAt || item.created_at || '');
            if (Number.isNaN(transactionDate.getTime())) return false;
            return getVietnamMonthKey(transactionDate) === currentVietnamMonth;
        }),
        'amount'
    );
    const currentTier = totalDeposits >= 10000000
        ? 'Diamond'
        : totalDeposits >= 2000000
            ? 'Gold'
            : totalDeposits >= 500000
                ? 'Silver'
                : 'Member';

    return {
        balance: Number(dbUser.balance) || 0,
        totalDeposits,
        monthlyDeposits,
        totalSpent: sum(purchaseHistory, 'price'),
        totalRefunded: sum(refunds, 'amount'),
        depositCount: deposits.length,
        purchaseCount: purchaseHistory.length,
        totalOrders: purchaseHistory.length,
        rank: dbUser.rank || currentTier,
        lastLoginAt: dbUser.previous_login_at || sessionCreatedAt || null,
        currentLoginAt: dbUser.last_login_at || sessionCreatedAt || null,
        createdAt: dbUser.created_at || null
    };
}

app.get('/api/user/statistics', requireUserSession, async (req, res) => {
    try {
        const dbUser = await getUserByUsername(req.username);
        if (!dbUser) return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });
        return res.json({
            success: true,
            data: buildUserStatistics(dbUser, req.session.created_at)
        });
    } catch (err) {
        console.error('Lỗi lấy thống kê trang chủ:', err);
        return res.status(500).json({ success: false, error: 'Không thể tải thống kê người dùng.' });
    }
});

function getSocialUsername(value) {
    return String(value || '').trim().toLowerCase();
}

function getSocialRecordId(value) {
    const id = Number(value);
    return Number.isSafeInteger(id) && id > 0 ? id : null;
}

function parseSocialImageAttachment(attachment) {
    if (!attachment || typeof attachment !== 'object') return null;
    const dataUrl = typeof attachment.dataUrl === 'string' ? attachment.dataUrl : '';
    const match = dataUrl.match(/^data:(image\/(?:jpeg|png|webp|gif));base64,([A-Za-z0-9+/]+={0,2})$/i);
    if (!match || match[2].length > Math.ceil(5 * 1024 * 1024 / 3) * 4) {
        throw new Error('Ảnh phải là JPEG, PNG, WebP hoặc GIF và không vượt quá 5 MB.');
    }

    const mimeType = match[1].toLowerCase();
    const buffer = Buffer.from(match[2], 'base64');
    if (!buffer.length || buffer.length > 5 * 1024 * 1024) {
        throw new Error('Ảnh đính kèm không được vượt quá 5 MB.');
    }

    const signatureMatches = {
        'image/jpeg': buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff,
        'image/png': buffer.length >= 8 && buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
        'image/gif': buffer.length >= 6 && /^GIF8[79]a$/.test(buffer.subarray(0, 6).toString('ascii')),
        'image/webp': buffer.length >= 12 &&
            buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
            buffer.subarray(8, 12).toString('ascii') === 'WEBP'
    };
    if (!signatureMatches[mimeType]) {
        throw new Error('Nội dung ảnh không khớp với định dạng tệp.');
    }

    const extension = {
        'image/jpeg': 'jpg',
        'image/png': 'png',
        'image/webp': 'webp',
        'image/gif': 'gif'
    }[mimeType];
    const originalName = typeof attachment.name === 'string' ? attachment.name : '';
    const safeName = originalName
        .replace(/[\\/]/g, '_')
        .replace(/[^a-zA-Z0-9._-]/g, '_')
        .slice(-120) || `image.${extension}`;
    return { buffer, mimeType, name: safeName, extension };
}

function parsePressDocxAttachment(file) {
    if (!file || typeof file !== 'object') return null;

    const originalName = typeof file.name === 'string' ? file.name.trim() : '';
    const base64 = typeof file.base64 === 'string' ? file.base64 : '';
    const maxBytes = 10 * 1024 * 1024;
    const maxBase64Length = Math.ceil(maxBytes / 3) * 4 + 4;
    if (!/\.docx$/i.test(originalName) || !base64 || base64.length > maxBase64Length ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64)) {
        throw new Error('Chỉ nhận tệp DOCX hợp lệ, dung lượng tối đa 10 MB.');
    }

    const buffer = Buffer.from(base64, 'base64');
    if (buffer.length < 4 || buffer.length > maxBytes ||
        !buffer.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) {
        throw new Error('Nội dung tệp không phải DOCX hợp lệ hoặc vượt quá 10 MB.');
    }

    const safeName = originalName
        .replace(/[\\/]/g, '_')
        .replace(/[^a-zA-Z0-9._-]/g, '_')
        .slice(-180) || 'press-release.docx';

    return {
        buffer,
        name: safeName,
        mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    };
}

function handleSocialApiError(res, error, action) {
    if (error.code === '42P01' || error.code === '42703') {
        return res.status(503).json({
            success: false,
            error: 'Hộp thư chưa được cập nhật. Vui lòng chạy migration Supabase mới nhất.'
        });
    }
    console.error(`${action}:`, error);
    return res.status(500).json({ success: false, error: `Không thể ${action.toLowerCase()}.` });
}

app.get('/api/user/messages/users', requireUserSession, async (req, res) => {
    const query = String(req.query.q || '').trim().replace(/^@/, '');
    if (query.length < 2 || query.length > 60) {
        return res.status(400).json({ success: false, error: 'Từ khóa tìm kiếm phải dài từ 2 đến 60 ký tự.' });
    }

    try {
        const username = getSocialUsername(req.username);
        const search = `%${query}%`;
        const { rows } = await pool.query(
            `SELECT u.username, u.full_name, u.avatar_url, u.blue_tick_active,
                    u.blue_tick_expires_at, cultivation.points AS tu_vi_points,
                    cultivation.equipped_frame_mode, cultivation.equipped_frame_realm,
                    cultivation.equipped_frame_index
             FROM public.users u
             LEFT JOIN public.user_cultivation cultivation
               ON LOWER(cultivation.username) = LOWER(u.username)
             WHERE LOWER(u.username) <> $1
               AND COALESCE(LOWER(u.status), 'active') <> 'banned'
               AND (u.username ILIKE $2 OR COALESCE(u.full_name, '') ILIKE $2)
               AND NOT EXISTS (
                   SELECT 1 FROM public.user_blocks b
                   WHERE (b.blocker_username = $1 AND b.blocked_username = LOWER(u.username))
                      OR (b.blocker_username = LOWER(u.username) AND b.blocked_username = $1)
               )
             ORDER BY CASE WHEN LOWER(u.username) = LOWER($3) THEN 0 ELSE 1 END,
                      u.username
             LIMIT 15`,
            [username, search, query]
        );
        return res.json({
            success: true,
            data: rows.map(user => ({
                username: user.username,
                fullName: user.full_name || '',
                avatar: user.avatar_url || '',
                tuViFrame: getSocialTuViFrame(user),
                tuViRealm: getTuViRealm(Number(user.tu_vi_points) || 0),
                blueTickActive: Boolean(user.blue_tick_active) &&
                    user.blue_tick_expires_at &&
                    new Date(user.blue_tick_expires_at).getTime() > Date.now()
            }))
        });
    } catch (error) {
        return handleSocialApiError(res, error, 'Tìm người dùng để nhắn tin');
    }
});

app.get('/api/user/messages/conversations', requireUserSession, async (req, res) => {
    try {
        const username = getSocialUsername(req.username);
        const { rows } = await pool.query(
            `SELECT c.id, u.username, u.full_name, u.avatar_url, u.blue_tick_active,
                    u.blue_tick_expires_at, cultivation.points AS tu_vi_points,
                    cultivation.equipped_frame_mode, cultivation.equipped_frame_realm,
                    cultivation.equipped_frame_index, latest.body AS last_message,
                    latest.created_at AS last_message_at, latest.attachment_key,
                    activity.last_activity,
                    own_block.blocker_username IS NOT NULL AS blocked_by_me,
                    other_block.blocker_username IS NOT NULL AS blocked_by_them,
                    (SELECT COUNT(*)::INTEGER
                     FROM public.direct_messages unread
                     WHERE unread.conversation_id = c.id
                       AND LOWER(unread.sender_username) = LOWER(u.username)
                       AND unread.read_at IS NULL
                       AND (
                           CASE WHEN c.participant_one = $1 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at END IS NULL
                           OR unread.created_at > CASE
                               WHEN c.participant_one = $1 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at
                           END
                       )) AS unread_count
             FROM public.direct_conversations c
             JOIN public.users u
               ON LOWER(u.username) = CASE
                    WHEN c.participant_one = $1 THEN c.participant_two
                    ELSE c.participant_one
                  END
             LEFT JOIN public.user_cultivation cultivation
               ON LOWER(cultivation.username) = LOWER(u.username)
             LEFT JOIN public.user_blocks own_block
               ON own_block.blocker_username = $1
              AND own_block.blocked_username = LOWER(u.username)
             LEFT JOIN public.user_blocks other_block
               ON other_block.blocker_username = LOWER(u.username)
              AND other_block.blocked_username = $1
             LEFT JOIN LATERAL (
                 SELECT MAX(s.last_activity) AS last_activity
                 FROM sessions s
                 WHERE LOWER(s.username) = LOWER(u.username)
                   AND s.expires_at > NOW()
             ) activity ON TRUE
             LEFT JOIN LATERAL (
                 SELECT m.body, m.created_at, m.attachment_key
                 FROM public.direct_messages m
                 WHERE m.conversation_id = c.id
                   AND (
                       CASE WHEN c.participant_one = $1 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at END IS NULL
                       OR m.created_at > CASE
                           WHEN c.participant_one = $1 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at
                       END
                   )
                 ORDER BY m.id DESC
                 LIMIT 1
             ) latest ON TRUE
             WHERE (c.participant_one = $1 OR c.participant_two = $1)
               AND (
                   CASE WHEN c.participant_one = $1 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at END IS NULL
                   OR latest.created_at > CASE
                       WHEN c.participant_one = $1 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at END
               )
             ORDER BY COALESCE(latest.created_at, c.updated_at) DESC
             LIMIT 100`,
            [username]
        );
        return res.json({
            success: true,
            data: rows.map(conversation => ({
                id: String(conversation.id),
                username: conversation.username,
                fullName: conversation.full_name || '',
                avatar: conversation.avatar_url || '',
                tuViFrame: getSocialTuViFrame(conversation),
                tuViRealm: getTuViRealm(Number(conversation.tu_vi_points) || 0),
                lastActivityAt: conversation.last_activity || null,
                blockedByMe: Boolean(conversation.blocked_by_me),
                blockedByThem: Boolean(conversation.blocked_by_them),
                blueTickActive: Boolean(conversation.blue_tick_active) &&
                    conversation.blue_tick_expires_at &&
                    new Date(conversation.blue_tick_expires_at).getTime() > Date.now(),
                lastMessage: conversation.last_message || (conversation.attachment_key ? '📷 Hình ảnh' : ''),
                lastMessageAt: conversation.last_message_at || null,
                unreadCount: Number(conversation.unread_count) || 0
            }))
        });
    } catch (error) {
        return handleSocialApiError(res, error, 'Tải danh sách hội thoại');
    }
});

app.post('/api/user/messages/conversations', requireUserSession, requireActiveUser, async (req, res) => {
    const targetUsername = getSocialUsername(req.body && req.body.username);
    const ownUsername = getSocialUsername(req.username);
    if (!targetUsername || targetUsername.length > 100) {
        return res.status(400).json({ success: false, error: 'Tên người dùng không hợp lệ.' });
    }
    if (targetUsername === ownUsername) {
        return res.status(400).json({ success: false, error: 'Bạn không thể tự mở hội thoại với mình.' });
    }

    try {
        const { rows: users } = await pool.query(
            `SELECT u.username, u.full_name, u.avatar_url, u.blue_tick_active,
                    u.blue_tick_expires_at, cultivation.points AS tu_vi_points,
                    cultivation.equipped_frame_mode, cultivation.equipped_frame_realm,
                    cultivation.equipped_frame_index, activity.last_activity
             FROM public.users u
             LEFT JOIN public.user_cultivation cultivation
               ON LOWER(cultivation.username) = LOWER(u.username)
             LEFT JOIN LATERAL (
                 SELECT MAX(s.last_activity) AS last_activity
                 FROM sessions s
                 WHERE LOWER(s.username) = LOWER(u.username)
                   AND s.expires_at > NOW()
             ) activity ON TRUE
             WHERE LOWER(u.username) = $1
               AND COALESCE(LOWER(u.status), 'active') <> 'banned'
             LIMIT 1`,
            [targetUsername]
        );
        if (!users.length) return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng.' });

        const blocked = await pool.query(
            `SELECT 1 FROM public.user_blocks
             WHERE (blocker_username = $1 AND blocked_username = $2)
                OR (blocker_username = $2 AND blocked_username = $1)
             LIMIT 1`,
            [ownUsername, targetUsername]
        );
        if (blocked.rowCount) {
            return res.status(403).json({ success: false, error: 'Không thể nhắn tin với người dùng này.' });
        }

        const [participantOne, participantTwo] = [ownUsername, targetUsername].sort();
        let { rows } = await pool.query(
            `INSERT INTO public.direct_conversations (participant_one, participant_two)
             VALUES ($1, $2)
             ON CONFLICT (participant_one, participant_two) DO NOTHING
             RETURNING id`,
            [participantOne, participantTwo]
        );
        if (!rows.length) {
            ({ rows } = await pool.query(
                `SELECT id FROM public.direct_conversations
                 WHERE participant_one = $1 AND participant_two = $2`,
                [participantOne, participantTwo]
            ));
        }
        const target = users[0];
        return res.json({
            success: true,
            data: {
                id: String(rows[0].id),
                username: target.username,
                fullName: target.full_name || '',
                avatar: target.avatar_url || '',
                tuViFrame: getSocialTuViFrame(target),
                tuViRealm: getTuViRealm(Number(target.tu_vi_points) || 0),
                lastActivityAt: target.last_activity || null,
                blockedByMe: false,
                blockedByThem: false,
                blueTickActive: Boolean(target.blue_tick_active) &&
                    target.blue_tick_expires_at &&
                    new Date(target.blue_tick_expires_at).getTime() > Date.now()
            }
        });
    } catch (error) {
        return handleSocialApiError(res, error, 'Mở hội thoại');
    }
});

app.delete('/api/user/messages/conversations/:conversationId', requireUserSession, requireActiveUser, async (req, res) => {
    const conversationId = getSocialRecordId(req.params.conversationId);
    if (!conversationId) return res.status(400).json({ success: false, error: 'Hội thoại không hợp lệ.' });

    let client;
    let transactionOpen = false;
    try {
        const username = getSocialUsername(req.username);
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const access = await client.query(
            `SELECT id
             FROM public.direct_conversations
             WHERE id = $1 AND (participant_one = $2 OR participant_two = $2)
             FOR UPDATE`,
            [conversationId, username]
        );
        if (!access.rowCount) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Không tìm thấy hội thoại.' });
        }

        await client.query(
            `UPDATE public.direct_conversations
             SET deleted_by_one_at = CASE WHEN participant_one = $2 THEN clock_timestamp() ELSE deleted_by_one_at END,
                 deleted_by_two_at = CASE WHEN participant_two = $2 THEN clock_timestamp() ELSE deleted_by_two_at END
             WHERE id = $1 AND (participant_one = $2 OR participant_two = $2)`,
            [conversationId, username]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json({
            success: true,
            message: 'Đã xóa toàn bộ lịch sử chat khỏi tài khoản của bạn. Người kia vẫn giữ nguyên lịch sử trò chuyện.'
        });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback xóa đoạn chat thất bại:', rollbackError.message);
            }
        }
        return handleSocialApiError(res, error, 'Xóa đoạn chat khỏi hộp thư');
    } finally {
        if (client) client.release();
    }
});

app.get('/api/user/messages/conversations/:conversationId/messages', requireUserSession, async (req, res) => {
    const conversationId = getSocialRecordId(req.params.conversationId);
    const beforeId = req.query.before ? getSocialRecordId(req.query.before) : null;
    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const limit = Number.isInteger(requestedLimit) ? Math.min(Math.max(requestedLimit, 1), 100) : 50;
    if (!conversationId || (req.query.before && !beforeId)) {
        return res.status(400).json({ success: false, error: 'Hội thoại không hợp lệ.' });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        const username = getSocialUsername(req.username);
        await client.query('BEGIN');
        transactionOpen = true;
        const access = await client.query(
            `SELECT 1
             FROM public.direct_conversations c
             WHERE c.id = $1
               AND (c.participant_one = $2 OR c.participant_two = $2)
               AND NOT EXISTS (
                   SELECT 1 FROM public.user_blocks b
                   WHERE (b.blocker_username = $2 AND b.blocked_username = CASE
                            WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END)
                      OR (b.blocked_username = $2 AND b.blocker_username = CASE
                            WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END)
               )`,
            [conversationId, username]
        );
        if (!access.rowCount) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy hội thoại.' });
        }

        const { rows } = await client.query(
            `SELECT m.id, m.sender_username, m.body, m.created_at, m.read_at,
                    m.attachment_key, m.attachment_mime_type, m.attachment_name
             FROM public.direct_messages m
             JOIN public.direct_conversations c ON c.id = m.conversation_id
             WHERE m.conversation_id = $1
               AND ($2::BIGINT IS NULL OR m.id < $2)
               AND (
                   CASE WHEN c.participant_one = $4 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at END IS NULL
                   OR m.created_at > CASE
                       WHEN c.participant_one = $4 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at
                   END
               )
             ORDER BY m.id DESC
             LIMIT $3`,
            [conversationId, beforeId, limit, username]
        );
        const messageIds = rows
            .filter(message => getSocialUsername(message.sender_username) !== username && !message.read_at)
            .map(message => String(message.id));
        if (messageIds.length) {
            await client.query(
                `UPDATE public.direct_messages
                 SET read_at = NOW()
                 WHERE id = ANY($1::BIGINT[]) AND read_at IS NULL`,
                [messageIds]
            );
        }
        await client.query('COMMIT');
        transactionOpen = false;

        return res.json({
            success: true,
            data: rows.reverse().map(message => ({
                id: String(message.id),
                senderUsername: message.sender_username,
                body: message.body,
                createdAt: message.created_at,
                attachment: message.attachment_key ? {
                    mimeType: message.attachment_mime_type,
                    name: message.attachment_name
                } : null,
                readAt: message.read_at || (messageIds.includes(String(message.id)) ? new Date().toISOString() : null)
            }))
        });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback tải tin nhắn thất bại:', rollbackError.message);
            }
        }
        return handleSocialApiError(res, error, 'Tải tin nhắn');
    } finally {
        if (client) client.release();
    }
});

app.post('/api/user/messages/conversations/:conversationId/messages', requireUserSession, requireActiveUser, async (req, res) => {
    const conversationId = getSocialRecordId(req.params.conversationId);
    const body = req.body && typeof req.body.body === 'string' ? req.body.body.trim() : '';
    let attachment;
    try {
        attachment = parseSocialImageAttachment(req.body && req.body.attachment);
    } catch (error) {
        return res.status(400).json({ success: false, error: error.message });
    }
    if (!conversationId) return res.status(400).json({ success: false, error: 'Hội thoại không hợp lệ.' });
    if ((!body && !attachment) || body.length > 4000) {
        return res.status(400).json({ success: false, error: 'Tin nhắn cần có nội dung hoặc một ảnh đính kèm; nội dung tối đa 4.000 ký tự.' });
    }
    if (attachment && !process.env.R2_BUCKET_NAME) {
        return res.status(503).json({ success: false, error: 'Chức năng gửi ảnh chưa được cấu hình lưu trữ.' });
    }

    let client;
    let transactionOpen = false;
    let attachmentKey = null;
    let attachmentUploaded = false;
    try {
        client = await pool.connect();
        const username = getSocialUsername(req.username);
        await client.query('BEGIN');
        transactionOpen = true;
        const access = await client.query(
            `SELECT c.id,
                    CASE WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END AS recipient_username
             FROM public.direct_conversations c
             WHERE c.id = $1
               AND (c.participant_one = $2 OR c.participant_two = $2)
               AND NOT EXISTS (
                   SELECT 1 FROM public.user_blocks b
                   WHERE (b.blocker_username = $2 AND b.blocked_username = CASE
                            WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END)
                      OR (b.blocked_username = $2 AND b.blocker_username = CASE
                            WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END)
               )
             FOR UPDATE`,
            [conversationId, username]
        );
        if (!access.rowCount) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy hội thoại hoặc quyền nhắn tin đã bị thu hồi.' });
        }
        const recipientUsername = getSocialUsername(access.rows[0].recipient_username);
        if (attachment) {
            attachmentKey = `social-messages/${conversationId}/${crypto.randomBytes(16).toString('hex')}.${attachment.extension}`;
            await s3Client.send(new PutObjectCommand({
                Bucket: process.env.R2_BUCKET_NAME,
                Key: attachmentKey,
                Body: attachment.buffer,
                ContentType: attachment.mimeType
            }));
            attachmentUploaded = true;
        }
        const { rows } = await client.query(
            `INSERT INTO public.direct_messages (
                 conversation_id, sender_username, body, created_at,
                 attachment_key, attachment_mime_type, attachment_name
             )
             VALUES ($1, $2, $3, clock_timestamp(), $4, $5, $6)
             RETURNING id, sender_username, body, created_at, read_at,
                       attachment_key, attachment_mime_type, attachment_name`,
            [
                conversationId,
                username,
                body,
                attachmentKey,
                attachment ? attachment.mimeType : null,
                attachment ? attachment.name : null
            ]
        );
        await client.query(
            `UPDATE public.direct_conversations
             SET updated_at = clock_timestamp()
             WHERE id = $1`,
            [conversationId]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        attachmentUploaded = false;
        client.release();
        client = null;
        const message = rows[0];
        let notificationWarning = '';
        try {
            const preview = body ? body.slice(0, 200) : 'Đã gửi một ảnh';
            await createUserNotification({
                username: recipientUsername,
                title: 'Bạn có tin nhắn mới trong Social Messenger',
                contentHtml: `<p><strong>@${escapeHtml(username)}</strong>: ${escapeHtml(preview)}</p>`,
                contentText: `@${username}: ${preview}`,
                type: 'message',
                targetUrl: `/user/social/inbox.html?user=${encodeURIComponent(username)}`
            });
        } catch (notificationError) {
            console.error('Không thể tạo thông báo tin nhắn:', notificationError);
            notificationWarning = 'Tin nhắn đã gửi, nhưng chưa thể tạo thông báo cho người nhận.';
        }
        return res.status(201).json({
            success: true,
            ...(notificationWarning ? { notificationWarning } : {}),
            data: {
                id: String(message.id),
                senderUsername: message.sender_username,
                body: message.body,
                createdAt: message.created_at,
                attachment: message.attachment_key ? {
                    mimeType: message.attachment_mime_type,
                    name: message.attachment_name
                } : null,
                readAt: null
            }
        });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback gửi tin nhắn thất bại:', rollbackError.message);
            }
        }
        if (attachmentUploaded && attachmentKey) {
            try {
                await s3Client.send(new DeleteObjectCommand({
                    Bucket: process.env.R2_BUCKET_NAME,
                    Key: attachmentKey
                }));
            } catch (cleanupError) {
                console.error('Không thể dọn ảnh đính kèm chưa lưu:', cleanupError);
            }
        }
        return handleSocialApiError(res, error, 'Gửi tin nhắn');
    } finally {
        if (client) client.release();
    }
});

app.get('/api/user/messages/attachments/:messageId', requireUserSession, async (req, res) => {
    const messageId = getSocialRecordId(req.params.messageId);
    if (!messageId) return res.status(400).json({ success: false, error: 'Ảnh đính kèm không hợp lệ.' });
    if (!process.env.R2_BUCKET_NAME) {
        return res.status(503).json({ success: false, error: 'Chức năng tải ảnh chưa được cấu hình lưu trữ.' });
    }

    try {
        const username = getSocialUsername(req.username);
        const { rows } = await pool.query(
            `SELECT m.attachment_key, m.attachment_mime_type, m.attachment_name,
                    CASE WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END AS other_username
             FROM public.direct_messages m
             JOIN public.direct_conversations c ON c.id = m.conversation_id
             WHERE m.id = $1
               AND (c.participant_one = $2 OR c.participant_two = $2)
               AND m.attachment_key IS NOT NULL
               AND (
                   CASE WHEN c.participant_one = $2 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at END IS NULL
                   OR m.created_at > CASE
                       WHEN c.participant_one = $2 THEN c.deleted_by_one_at ELSE c.deleted_by_two_at
                   END
               )
               AND NOT EXISTS (
                   SELECT 1 FROM public.user_blocks b
                   WHERE (b.blocker_username = $2 AND b.blocked_username =
                          CASE WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END)
                      OR (b.blocker_username =
                          CASE WHEN c.participant_one = $2 THEN c.participant_two ELSE c.participant_one END
                          AND b.blocked_username = $2)
               )
             LIMIT 1`,
            [messageId, username]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy ảnh đính kèm.' });

        const attachment = rows[0];
        const object = await s3Client.send(new GetObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: attachment.attachment_key
        }));
        if (!object.Body) return res.status(404).json({ success: false, error: 'Không tìm thấy ảnh đính kèm.' });

        const buffer = await streamToBuffer(object.Body);
        const safeMimeType = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(attachment.attachment_mime_type)
            ? attachment.attachment_mime_type
            : 'application/octet-stream';
        const filename = String(attachment.attachment_name || 'image').replace(/[\r\n"]/g, '_');
        const encodedFilename = encodeURIComponent(filename).replace(/['()*]/g, character =>
            `%${character.charCodeAt(0).toString(16).toUpperCase()}`
        );
        res.set({
            'Content-Type': safeMimeType,
            'Content-Disposition': `inline; filename*=UTF-8''${encodedFilename}`,
            'Cache-Control': 'private, no-store',
            'X-Content-Type-Options': 'nosniff'
        });
        return res.send(buffer);
    } catch (error) {
        return handleSocialApiError(res, error, 'Tải ảnh đính kèm');
    }
});

app.get('/api/user/friends', requireUserSession, async (req, res) => {
    try {
        const username = getSocialUsername(req.username);
        const [friends, incoming, outgoing, blocked] = await Promise.all([
            pool.query(
                `SELECT r.id,
                        u.username, u.full_name, u.avatar_url, u.blue_tick_active,
                        u.blue_tick_expires_at, cultivation.points AS tu_vi_points,
                        cultivation.equipped_frame_mode, cultivation.equipped_frame_realm,
                        cultivation.equipped_frame_index
                 FROM public.user_friend_requests r
                 JOIN public.users u ON LOWER(u.username) = CASE
                    WHEN r.requester_username = $1 THEN r.recipient_username
                    ELSE r.requester_username END
                 LEFT JOIN public.user_cultivation cultivation
                   ON LOWER(cultivation.username) = LOWER(u.username)
                 WHERE r.status = 'accepted'
                   AND (r.requester_username = $1 OR r.recipient_username = $1)
                 ORDER BY LOWER(COALESCE(u.full_name, u.username)), u.username`,
                [username]
            ),
            pool.query(
                `SELECT r.id, u.username, u.full_name, u.avatar_url,
                        cultivation.points AS tu_vi_points, cultivation.equipped_frame_mode,
                        cultivation.equipped_frame_realm, cultivation.equipped_frame_index
                 FROM public.user_friend_requests r
                 JOIN public.users u ON LOWER(u.username) = r.requester_username
                 LEFT JOIN public.user_cultivation cultivation
                   ON LOWER(cultivation.username) = LOWER(u.username)
                 WHERE r.recipient_username = $1 AND r.status = 'pending'
                 ORDER BY r.created_at DESC`,
                [username]
            ),
            pool.query(
                `SELECT r.id, u.username, u.full_name, u.avatar_url,
                        cultivation.points AS tu_vi_points, cultivation.equipped_frame_mode,
                        cultivation.equipped_frame_realm, cultivation.equipped_frame_index
                 FROM public.user_friend_requests r
                 JOIN public.users u ON LOWER(u.username) = r.recipient_username
                 LEFT JOIN public.user_cultivation cultivation
                   ON LOWER(cultivation.username) = LOWER(u.username)
                 WHERE r.requester_username = $1 AND r.status = 'pending'
                 ORDER BY r.created_at DESC`,
                [username]
            ),
            pool.query(
                `SELECT u.username, u.full_name, u.avatar_url,
                        cultivation.points AS tu_vi_points, cultivation.equipped_frame_mode,
                        cultivation.equipped_frame_realm, cultivation.equipped_frame_index
                 FROM public.user_blocks b
                 JOIN public.users u ON LOWER(u.username) = b.blocked_username
                 LEFT JOIN public.user_cultivation cultivation
                   ON LOWER(cultivation.username) = LOWER(u.username)
                 WHERE b.blocker_username = $1
                 ORDER BY b.created_at DESC`,
                [username]
            )
        ]);
        const toUser = user => ({
            username: user.username,
            fullName: user.full_name || '',
            avatar: user.avatar_url || '',
            tuViFrame: getSocialTuViFrame(user),
            blueTickActive: Boolean(user.blue_tick_active) &&
                user.blue_tick_expires_at &&
                new Date(user.blue_tick_expires_at).getTime() > Date.now()
        });
        return res.json({
            success: true,
            data: {
                friends: friends.rows.map(user => ({ id: String(user.id), ...toUser(user) })),
                incomingRequests: incoming.rows.map(user => ({ id: String(user.id), ...toUser(user) })),
                outgoingRequests: outgoing.rows.map(user => ({ id: String(user.id), ...toUser(user) })),
                blockedUsers: blocked.rows.map(toUser)
            }
        });
    } catch (error) {
        return handleSocialApiError(res, error, 'Tải danh sách bạn bè');
    }
});

app.get('/api/user/friends/search', requireUserSession, async (req, res) => {
    const query = String(req.query.q || '').trim().replace(/^@/, '');
    if (query.length < 2 || query.length > 60) {
        return res.status(400).json({ success: false, error: 'Từ khóa tìm kiếm phải dài từ 2 đến 60 ký tự.' });
    }
    try {
        const username = getSocialUsername(req.username);
        const { rows } = await pool.query(
            `SELECT u.username, u.full_name, u.avatar_url,
                    cultivation.points AS tu_vi_points, cultivation.equipped_frame_mode,
                    cultivation.equipped_frame_realm, cultivation.equipped_frame_index,
                    CASE
                      WHEN blocked.blocker_username IS NOT NULL THEN 'blocked'
                      WHEN relation.status = 'accepted' THEN 'friends'
                      WHEN relation.requester_username = $1 THEN 'sent'
                      WHEN relation.recipient_username = $1 THEN 'received'
                      ELSE 'none'
                    END AS relationship,
                    (blocked.blocker_username = $1) AS blocked_by_me,
                    relation.id AS request_id
             FROM public.users u
             LEFT JOIN public.user_cultivation cultivation
               ON LOWER(cultivation.username) = LOWER(u.username)
             LEFT JOIN LATERAL (
                 SELECT r.id, r.status, r.requester_username, r.recipient_username
                 FROM public.user_friend_requests r
                 WHERE (r.requester_username = $1 AND r.recipient_username = LOWER(u.username))
                    OR (r.recipient_username = $1 AND r.requester_username = LOWER(u.username))
                 ORDER BY CASE WHEN r.status = 'accepted' THEN 0 ELSE 1 END, r.updated_at DESC
                 LIMIT 1
             ) relation ON TRUE
             LEFT JOIN LATERAL (
                 SELECT b.blocker_username
                 FROM public.user_blocks b
                 WHERE (b.blocker_username = $1 AND b.blocked_username = LOWER(u.username))
                    OR (b.blocked_username = $1 AND b.blocker_username = LOWER(u.username))
                 LIMIT 1
             ) blocked ON TRUE
             WHERE LOWER(u.username) <> $1
               AND COALESCE(LOWER(u.status), 'active') <> 'banned'
               AND (u.username ILIKE $2 OR COALESCE(u.full_name, '') ILIKE $2)
             ORDER BY LOWER(COALESCE(u.full_name, u.username)), u.username
             LIMIT 15`,
            [username, `%${query}%`]
        );
        return res.json({
            success: true,
            data: rows.map(user => ({
                username: user.username,
                fullName: user.full_name || '',
                avatar: user.avatar_url || '',
                tuViFrame: getSocialTuViFrame(user),
                relationship: user.relationship,
                blockedByMe: Boolean(user.blocked_by_me),
                requestId: user.request_id ? String(user.request_id) : null
            }))
        });
    } catch (error) {
        return handleSocialApiError(res, error, 'Tìm người dùng');
    }
});

app.post('/api/user/friends/requests', requireUserSession, requireActiveUser, async (req, res) => {
    const targetUsername = getSocialUsername(req.body && req.body.username);
    const ownUsername = getSocialUsername(req.username);
    if (!targetUsername || targetUsername.length > 100 || targetUsername === ownUsername) {
        return res.status(400).json({ success: false, error: 'Tên người dùng không hợp lệ.' });
    }
    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows: lockedUsers } = await client.query(
            `SELECT username FROM public.users
             WHERE LOWER(username) IN ($1, $2)
               AND COALESCE(LOWER(status), 'active') <> 'banned'
             ORDER BY LOWER(username)
             FOR UPDATE`,
            [ownUsername, targetUsername]
        );
        if (!lockedUsers.some(user => getSocialUsername(user.username) === targetUsername)) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng.' });
        }
        const blocked = await client.query(
            `SELECT 1 FROM public.user_blocks
             WHERE (blocker_username = $1 AND blocked_username = $2)
                OR (blocker_username = $2 AND blocked_username = $1)
             LIMIT 1`,
            [ownUsername, targetUsername]
        );
        if (blocked.rowCount) {
            await client.query('ROLLBACK');
            return res.status(403).json({ success: false, error: 'Không thể gửi lời mời tới người dùng này.' });
        }
        const accepted = await client.query(
            `SELECT 1 FROM public.user_friend_requests
             WHERE status = 'accepted'
               AND ((requester_username = $1 AND recipient_username = $2)
                 OR (requester_username = $2 AND recipient_username = $1))
             LIMIT 1`,
            [ownUsername, targetUsername]
        );
        if (accepted.rowCount) {
            await client.query('ROLLBACK');
            return res.status(409).json({ success: false, error: 'Hai tài khoản đã là bạn bè.' });
        }

        const { rows: reciprocal } = await client.query(
            `UPDATE public.user_friend_requests
             SET status = 'accepted', updated_at = NOW()
             WHERE requester_username = $1 AND recipient_username = $2 AND status = 'pending'
             RETURNING id, status`,
            [targetUsername, ownUsername]
        );
        if (reciprocal.length) {
            await client.query('COMMIT');
            transactionOpen = false;
            return res.json({
                success: true,
                data: { id: String(reciprocal[0].id), status: reciprocal[0].status },
                message: 'Đã chấp nhận lời mời kết bạn.'
            });
        }

        let { rows } = await client.query(
            `INSERT INTO public.user_friend_requests (requester_username, recipient_username)
             VALUES ($1, $2)
             ON CONFLICT (requester_username, recipient_username) DO UPDATE
                 SET status = 'pending', updated_at = NOW()
                 WHERE public.user_friend_requests.status = 'rejected'
             RETURNING id, status`,
            [ownUsername, targetUsername]
        );
        if (!rows.length) {
            ({ rows } = await client.query(
                `SELECT id, status FROM public.user_friend_requests
                 WHERE requester_username = $1 AND recipient_username = $2`,
                [ownUsername, targetUsername]
            ));
        }
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json({
            success: true,
            data: { id: String(rows[0].id), status: rows[0].status },
            message: rows[0].status === 'pending'
                ? 'Đã gửi lời mời kết bạn.'
                : 'Hai tài khoản đã là bạn bè.'
        });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback gửi lời mời thất bại:', rollbackError.message);
            }
        }
        return handleSocialApiError(res, error, 'Gửi lời mời kết bạn');
    } finally {
        if (client) client.release();
    }
});

app.post('/api/user/friends/requests/:requestId/accept', requireUserSession, requireActiveUser, async (req, res) => {
    const requestId = getSocialRecordId(req.params.requestId);
    if (!requestId) return res.status(400).json({ success: false, error: 'Lời mời không hợp lệ.' });
    try {
        const username = getSocialUsername(req.username);
        const { rows } = await pool.query(
            `UPDATE public.user_friend_requests r
             SET status = 'accepted', updated_at = NOW()
             WHERE r.id = $1 AND r.recipient_username = $2 AND r.status = 'pending'
               AND NOT EXISTS (
                   SELECT 1 FROM public.user_blocks b
                   WHERE (b.blocker_username = $2 AND b.blocked_username = r.requester_username)
                      OR (b.blocker_username = r.requester_username AND b.blocked_username = $2)
               )
             RETURNING id`,
            [requestId, username]
        );
        if (!rows.length) {
            return res.status(404).json({ success: false, error: 'Lời mời không còn hiệu lực hoặc đã bị chặn.' });
        }
        return res.json({ success: true, message: 'Đã chấp nhận lời mời kết bạn.' });
    } catch (error) {
        return handleSocialApiError(res, error, 'Chấp nhận lời mời kết bạn');
    }
});

app.post('/api/user/friends/requests/:requestId/reject', requireUserSession, requireActiveUser, async (req, res) => {
    const requestId = getSocialRecordId(req.params.requestId);
    if (!requestId) return res.status(400).json({ success: false, error: 'Lời mời không hợp lệ.' });
    try {
        const { rowCount } = await pool.query(
            `UPDATE public.user_friend_requests
             SET status = 'rejected', updated_at = NOW()
             WHERE id = $1 AND recipient_username = $2 AND status = 'pending'`,
            [requestId, getSocialUsername(req.username)]
        );
        if (!rowCount) return res.status(404).json({ success: false, error: 'Không tìm thấy lời mời.' });
        return res.json({ success: true, message: 'Đã từ chối lời mời kết bạn.' });
    } catch (error) {
        return handleSocialApiError(res, error, 'Từ chối lời mời kết bạn');
    }
});

app.delete('/api/user/friends/requests/:requestId', requireUserSession, requireActiveUser, async (req, res) => {
    const requestId = getSocialRecordId(req.params.requestId);
    if (!requestId) return res.status(400).json({ success: false, error: 'Lời mời không hợp lệ.' });
    try {
        const { rowCount } = await pool.query(
            `DELETE FROM public.user_friend_requests
             WHERE id = $1 AND requester_username = $2 AND status = 'pending'`,
            [requestId, getSocialUsername(req.username)]
        );
        if (!rowCount) return res.status(404).json({ success: false, error: 'Không tìm thấy lời mời đang chờ.' });
        return res.json({ success: true, message: 'Đã hủy lời mời kết bạn.' });
    } catch (error) {
        return handleSocialApiError(res, error, 'Hủy lời mời kết bạn');
    }
});

app.delete('/api/user/friends/:username', requireUserSession, requireActiveUser, async (req, res) => {
    const targetUsername = getSocialUsername(req.params.username);
    const ownUsername = getSocialUsername(req.username);
    if (!targetUsername || targetUsername === ownUsername) {
        return res.status(400).json({ success: false, error: 'Tên người dùng không hợp lệ.' });
    }
    try {
        const { rowCount } = await pool.query(
            `DELETE FROM public.user_friend_requests
             WHERE status = 'accepted'
               AND ((requester_username = $1 AND recipient_username = $2)
                 OR (requester_username = $2 AND recipient_username = $1))`,
            [ownUsername, targetUsername]
        );
        if (!rowCount) return res.status(404).json({ success: false, error: 'Hai tài khoản chưa là bạn bè.' });
        return res.json({ success: true, message: 'Đã xóa bạn bè.' });
    } catch (error) {
        return handleSocialApiError(res, error, 'Xóa bạn bè');
    }
});

app.post('/api/user/friends/blocks', requireUserSession, requireActiveUser, async (req, res) => {
    const targetUsername = getSocialUsername(req.body && req.body.username);
    const ownUsername = getSocialUsername(req.username);
    if (!targetUsername || targetUsername.length > 100 || targetUsername === ownUsername) {
        return res.status(400).json({ success: false, error: 'Tên người dùng không hợp lệ.' });
    }
    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const target = await client.query(
            'SELECT 1 FROM public.users WHERE LOWER(username) = $1',
            [targetUsername]
        );
        if (!target.rowCount) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng.' });
        }
        await client.query(
            `INSERT INTO public.user_blocks (blocker_username, blocked_username)
             VALUES ($1, $2) ON CONFLICT (blocker_username, blocked_username) DO NOTHING`,
            [ownUsername, targetUsername]
        );
        await client.query(
            `DELETE FROM public.user_friend_requests
             WHERE (requester_username = $1 AND recipient_username = $2)
                OR (requester_username = $2 AND recipient_username = $1)`,
            [ownUsername, targetUsername]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json({ success: true, message: 'Đã chặn người dùng.' });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback chặn người dùng thất bại:', rollbackError.message);
            }
        }
        return handleSocialApiError(res, error, 'Chặn người dùng');
    } finally {
        if (client) client.release();
    }
});

app.delete('/api/user/friends/blocks/:username', requireUserSession, requireActiveUser, async (req, res) => {
    const targetUsername = getSocialUsername(req.params.username);
    if (!targetUsername) return res.status(400).json({ success: false, error: 'Tên người dùng không hợp lệ.' });
    try {
        const { rowCount } = await pool.query(
            `DELETE FROM public.user_blocks
             WHERE blocker_username = $1 AND blocked_username = $2`,
            [getSocialUsername(req.username), targetUsername]
        );
        if (!rowCount) return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng trong danh sách chặn.' });
        return res.json({ success: true, message: 'Đã bỏ chặn người dùng.' });
    } catch (error) {
        return handleSocialApiError(res, error, 'Bỏ chặn người dùng');
    }
});

app.post('/api/user/public-api-key', requireUserSession, requireActiveUser, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const rotate = Boolean(req.body && req.body.rotate === true);
    try {
        const existing = await pool.query(
            `SELECT encrypted_key, encryption_iv, encryption_tag, created_at
             FROM public.user_api_keys WHERE username = $1`,
            [req.username]
        );
        if (existing.rows.length && !rotate) {
            return res.json({
                success: true,
                data: {
                    key: decryptPartnerApiKey(existing.rows[0]),
                    createdAt: existing.rows[0].created_at
                }
            });
        }

        const key = `tcmmo_apikey_${crypto.randomBytes(32).toString('hex')}`;
        const encrypted = encryptPartnerApiKey(key);
        const keyHash = crypto.createHash('sha256').update(key).digest('hex');
        const saved = await pool.query(
            `INSERT INTO public.user_api_keys
                 (username, key_hash, encrypted_key, encryption_iv, encryption_tag, created_at)
             VALUES ($1, $2, $3, $4, $5, NOW())
             ON CONFLICT (username) DO UPDATE
             SET key_hash = EXCLUDED.key_hash,
                 encrypted_key = EXCLUDED.encrypted_key,
                 encryption_iv = EXCLUDED.encryption_iv,
                 encryption_tag = EXCLUDED.encryption_tag,
                 created_at = NOW()
             RETURNING created_at`,
            [req.username, keyHash, encrypted.encryptedKey, encrypted.iv, encrypted.tag]
        );
        return res.json({
            success: true,
            data: { key, createdAt: saved.rows[0].created_at }
        });
    } catch (error) {
        if (error.code === '42P01') {
            return res.status(503).json({
                success: false,
                error: 'API key chưa được khởi tạo. Vui lòng chạy migration Supabase mới nhất.'
            });
        }
        console.error('Partner API key error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải hoặc tạo API key.' });
    }
});

async function requirePartnerApiKey(req, res, next) {
    res.set('Cache-Control', 'no-store');
    const key = String(req.get('X-API-Key') || '').trim();
    if (!key || key.length > 200) {
        return res.status(401).json({ success: false, error: 'Thiếu hoặc sai X-API-Key.' });
    }

    try {
        const keyHash = crypto.createHash('sha256').update(key).digest('hex');
        const { rows } = await pool.query(
            `SELECT api_key.username, account.status
             FROM public.user_api_keys AS api_key
             JOIN public.users AS account
               ON LOWER(account.username) = LOWER(api_key.username)
             WHERE api_key.key_hash = $1
             LIMIT 1`,
            [keyHash]
        );
        if (!rows.length) return res.status(401).json({ success: false, error: 'API key không hợp lệ.' });
        if (String(rows[0].status || 'active').toLowerCase() === 'banned') {
            return res.status(403).json({ success: false, error: 'Tài khoản đang bị khóa.' });
        }
        req.partnerUsername = rows[0].username;
        return next();
    } catch (error) {
        if (error.code === '42P01') {
            return res.status(503).json({ success: false, error: 'API key chưa được khởi tạo. Vui lòng chạy migration Supabase mới nhất.' });
        }
        console.error('Partner API authentication error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể xác thực API key.' });
    }
}

function parseAutoMxhId(value) {
    const id = Number(value);
    return Number.isSafeInteger(id) && id > 0 ? id : 0;
}

function serializeAutoMxhProducts(rows) {
    const products = new Map();
    rows.forEach(row => {
        const productId = Number(row.product_id);
        if (!products.has(productId)) {
            products.set(productId, {
                product_id: productId,
                slug: String(row.slug || ''),
                name: String(row.name || ''),
                category: {
                    slug: String(row.category_slug || ''),
                    name: String(row.category_name || '')
                },
                description: String(row.description || ''),
                is_active: row.is_active === true,
                sort_order: Number(row.sort_order) || 0,
                variants: []
            });
        }
        if (row.variant_id != null) {
            products.get(productId).variants.push({
                variant_id: Number(row.variant_id),
                name: String(row.variant_name || ''),
                price_vnd: Number(row.price_vnd) || 0,
                is_active: row.variant_is_active === true,
                sort_order: Number(row.variant_sort_order) || 0
            });
        }
    });
    return Array.from(products.values());
}

async function queryAutoMxhCatalog({ includeInactive = false, search = '', categorySlug = '' } = {}) {
    const filters = [];
    const values = [];
    if (!includeInactive) filters.push('product.is_active = TRUE AND variant.is_active = TRUE');
    if (search) {
        values.push(`%${search}%`);
        filters.push(`(product.name ILIKE $${values.length} OR product.description ILIKE $${values.length} OR variant.name ILIKE $${values.length} OR product.category_name ILIKE $${values.length})`);
    }
    if (categorySlug) {
        values.push(categorySlug);
        filters.push(`product.category_slug = $${values.length}`);
    }
    const where = filters.length ? `WHERE ${filters.join(' AND ')}` : '';
    const { rows } = await pool.query(
        `SELECT product.id AS product_id, product.slug, product.name,
                product.category_slug, product.category_name, product.description,
                product.is_active, product.sort_order,
                variant.id AS variant_id, variant.name AS variant_name,
                variant.price_vnd, variant.is_active AS variant_is_active,
                variant.sort_order AS variant_sort_order
         FROM public.automxh_api_products AS product
         LEFT JOIN public.automxh_api_variants AS variant
           ON variant.product_id = product.id
           ${includeInactive ? '' : 'AND variant.is_active = TRUE'}
         ${where}
         ${includeInactive ? '' : 'AND product.is_active = TRUE'}
         ORDER BY product.sort_order, product.id, variant.sort_order, variant.id`,
        values
    );
    return serializeAutoMxhProducts(rows);
}

function autoMxhError(res, error, defaultMessage) {
    if (error.statusCode) return res.status(error.statusCode).json({ success: false, error: error.message });
    if (error.code === '42P01') {
        return res.status(503).json({ success: false, error: 'API AutoMXH chưa được khởi tạo. Vui lòng chạy migration Supabase mới nhất.' });
    }
    console.error(defaultMessage, error.message);
    return res.status(500).json({ success: false, error: defaultMessage });
}

app.get('/api/external/automxh/services', requirePartnerApiKey, async (req, res) => {
    try {
        const products = await queryAutoMxhCatalog();
        const services = products.flatMap(product => product.variants.map(variant => ({
            service_id: variant.variant_id,
            product_id: product.product_id,
            variant_id: variant.variant_id,
            name: product.name,
            variant: variant.name,
            category: product.category.name,
            price_vnd: variant.price_vnd
        })));
        return res.json({ success: true, data: services });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải dịch vụ AutoMXH.');
    }
});

app.get('/api/external/automxh/catalog', requirePartnerApiKey, async (req, res) => {
    const search = String(req.query.search || '').trim().slice(0, 100);
    try {
        const products = await queryAutoMxhCatalog({ search });
        const categories = new Map();
        products.forEach(product => {
            const category = categories.get(product.category.slug) || {
                slug: product.category.slug,
                name: product.category.name,
                products: []
            };
            category.products.push(product);
            categories.set(product.category.slug, category);
        });
        return res.json({
            success: true,
            data: {
                categories: Array.from(categories.values()),
                products
            }
        });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải catalog AutoMXH.');
    }
});

app.get('/api/external/automxh/category/:slug', requirePartnerApiKey, async (req, res) => {
    const slug = String(req.params.slug || '').trim().toLowerCase();
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) {
        return res.status(400).json({ success: false, error: 'Mã danh mục không hợp lệ.' });
    }
    try {
        const products = await queryAutoMxhCatalog({ categorySlug: slug });
        return res.json({ success: true, data: products });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải danh mục AutoMXH.');
    }
});

app.post('/api/external/automxh/quote', requirePartnerApiKey, async (req, res) => {
    const productId = parseAutoMxhId(req.body && req.body.product_id);
    const variantId = parseAutoMxhId(req.body && req.body.variant_id);
    if (!productId || !variantId) {
        return res.status(400).json({ success: false, error: 'product_id và variant_id phải là số nguyên dương.' });
    }
    try {
        const { rows } = await pool.query(
            `SELECT product.id AS product_id, product.name AS product_name,
                    variant.id AS variant_id, variant.name AS variant_name,
                    variant.price_vnd, account.balance
             FROM public.automxh_api_products AS product
             JOIN public.automxh_api_variants AS variant ON variant.product_id = product.id
             JOIN public.users AS account ON LOWER(account.username) = LOWER($3)
             WHERE product.id = $1 AND variant.id = $2
               AND product.is_active = TRUE AND variant.is_active = TRUE`,
            [productId, variantId, req.partnerUsername]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy gói đang hoạt động.' });
        const row = rows[0];
        return res.json({
            success: true,
            data: {
                product_id: Number(row.product_id),
                product_name: row.product_name,
                variant_id: Number(row.variant_id),
                variant_name: row.variant_name,
                price_vnd: Number(row.price_vnd),
                balance_vnd: Number(row.balance)
            }
        });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tính giá AutoMXH.');
    }
});

app.post('/api/external/automxh/order', requirePartnerApiKey, async (req, res) => {
    const productId = parseAutoMxhId(req.body && req.body.product_id);
    const variantId = parseAutoMxhId(req.body && req.body.variant_id);
    const link = typeof (req.body && req.body.link) === 'string' ? req.body.link.trim() : '';
    const idempotencyKey = String(req.get('Idempotency-Key') || '').trim();
    if (!productId || !variantId || link.length < 1 || link.length > 2048) {
        return res.status(400).json({ success: false, error: 'product_id, variant_id và link hợp lệ là bắt buộc.' });
    }
    if (!/^[A-Za-z0-9._:-]{8,128}$/.test(idempotencyKey)) {
        return res.status(400).json({ success: false, error: 'Gửi Idempotency-Key dài 8–128 ký tự để chống tạo đơn trùng.' });
    }
    try {
        const parsedLink = new URL(link);
        if (!['http:', 'https:'].includes(parsedLink.protocol)) {
            return res.status(400).json({ success: false, error: 'Link phải bắt đầu bằng http:// hoặc https://.' });
        }
    } catch (error) {
        return res.status(400).json({ success: false, error: 'Link không hợp lệ.' });
    }

    const requestHash = crypto.createHash('sha256')
        .update(JSON.stringify({ productId, variantId, link }))
        .digest('hex');
    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows: users } = await client.query(
            `SELECT username, balance, purchase_history, status
             FROM public.users WHERE LOWER(username) = LOWER($1) FOR UPDATE`,
            [req.partnerUsername]
        );
        const user = users[0];
        if (!user) {
            const error = new Error('Không tìm thấy tài khoản.');
            error.statusCode = 404;
            throw error;
        }
        if (String(user.status || 'active').toLowerCase() === 'banned') {
            const error = new Error('Tài khoản đang bị khóa.');
            error.statusCode = 403;
            throw error;
        }

        const { rows: existingOrders } = await client.query(
            `SELECT id, product_id, variant_id, product_name, variant_name,
                    amount, status, created_at
             FROM public.automxh_api_orders
             WHERE LOWER(username) = LOWER($1) AND idempotency_key = $2
             FOR UPDATE`,
            [user.username, idempotencyKey]
        );
        if (existingOrders.length) {
            const { rows: hashes } = await client.query(
                `SELECT request_hash FROM public.automxh_api_orders WHERE id = $1`,
                [existingOrders[0].id]
            );
            if (hashes[0].request_hash !== requestHash) {
                const error = new Error('Idempotency-Key đã được dùng cho nội dung đơn khác.');
                error.statusCode = 409;
                throw error;
            }
            await client.query('COMMIT');
            transactionOpen = false;
            return res.json({
                success: true,
                idempotent: true,
                data: {
                    order_id: String(existingOrders[0].id),
                    product_id: Number(existingOrders[0].product_id),
                    variant_id: Number(existingOrders[0].variant_id),
                    product_name: existingOrders[0].product_name,
                    variant_name: existingOrders[0].variant_name,
                    charge_vnd: Number(existingOrders[0].amount),
                    status: existingOrders[0].status,
                    created_at: existingOrders[0].created_at,
                    balance_vnd: Number(user.balance)
                }
            });
        }

        const { rows: variants } = await client.query(
            `SELECT product.id AS product_id, product.name AS product_name,
                    variant.id AS variant_id, variant.name AS variant_name,
                    variant.price_vnd
             FROM public.automxh_api_products AS product
             JOIN public.automxh_api_variants AS variant ON variant.product_id = product.id
             WHERE product.id = $1 AND variant.id = $2
               AND product.is_active = TRUE AND variant.is_active = TRUE
             FOR SHARE OF product, variant`,
            [productId, variantId]
        );
        const variant = variants[0];
        if (!variant) {
            const error = new Error('Không tìm thấy gói đang hoạt động.');
            error.statusCode = 404;
            throw error;
        }
        const amount = Number(variant.price_vnd);
        if (!Number.isSafeInteger(amount) || amount <= 0) {
            const error = new Error('Giá gói chưa hợp lệ.');
            error.statusCode = 503;
            throw error;
        }
        const { rows: updatedUsers } = await client.query(
            `UPDATE public.users SET balance = balance - $1
             WHERE LOWER(username) = LOWER($2) AND balance >= $1
             RETURNING balance`,
            [amount, user.username]
        );
        if (!updatedUsers.length) {
            const error = new Error('Số dư ví không đủ.');
            error.statusCode = 400;
            throw error;
        }
        const { rows: inserted } = await client.query(
            `INSERT INTO public.automxh_api_orders
                (username, product_id, variant_id, product_name, variant_name,
                 link, amount, idempotency_key, request_hash, status)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending')
             RETURNING id, status, created_at`,
            [
                user.username, productId, variantId, variant.product_name,
                variant.variant_name, link, amount, idempotencyKey, requestHash
            ]
        );
        const purchaseHistory = user.purchase_history == null
            ? []
            : safeParseJSON(user.purchase_history, null);
        if (!Array.isArray(purchaseHistory)) throw new Error('Lịch sử mua hàng không hợp lệ.');
        purchaseHistory.push({
            purchaseId: crypto.randomBytes(16).toString('hex'),
            productId: `automxh-${productId}`,
            productName: `${variant.product_name} — ${variant.variant_name}`,
            price: amount,
            purchasedAt: inserted[0].created_at,
            orderId: String(inserted[0].id)
        });
        await client.query(
            'UPDATE public.users SET purchase_history = $1 WHERE LOWER(username) = LOWER($2)',
            [JSON.stringify(purchaseHistory), user.username]
        );
        await recordAffiliateCommission(client, {
            buyerUsername: user.username,
            sourceOrderId: `automxh-api:${inserted[0].id}`,
            category: 'automxh',
            grossAmount: amount
        });
        await client.query('COMMIT');
        transactionOpen = false;

        const orderNotice = `Đơn API AutoMXH AX-${inserted[0].id} đã được tạo và đang chờ admin xử lý.`;
        createUserNotification({
            username: user.username,
            title: 'Đã tạo đơn API — đang chờ xử lý',
            contentHtml: `<p>${escapeHtml(orderNotice)}</p>`,
            contentText: orderNotice,
            type: 'order',
            targetUrl: '/user/ai-lap-trinh/dau-api.html'
        }).catch(error => console.error('Không thể tạo thông báo đơn API AutoMXH:', error.message));

        notifyAdminNewAutoMxhOrder({
            orderId: inserted[0].id,
            username: user.username,
            productName: variant.product_name,
            variantName: variant.variant_name,
            link,
            amount,
            createdAt: inserted[0].created_at
        }).catch(error => console.error('[TG] AutoMXH order notification failed:', error.message));
        return res.status(201).json({
            success: true,
            data: {
                order_id: String(inserted[0].id),
                product_id: productId,
                variant_id: variantId,
                product_name: variant.product_name,
                variant_name: variant.variant_name,
                charge_vnd: amount,
                status: inserted[0].status,
                created_at: inserted[0].created_at,
                balance_vnd: Number(updatedUsers[0].balance)
            }
        });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); }
            catch (rollbackError) { console.error('Rollback AutoMXH API order failed:', rollbackError.message); }
        }
        if (error.code === '23505') {
            return res.status(409).json({ success: false, error: 'Đơn đã được tạo với Idempotency-Key này.' });
        }
        return autoMxhError(res, error, 'Không thể tạo đơn AutoMXH.');
    } finally {
        if (client) client.release();
    }
});

app.get('/api/external/automxh/status', requirePartnerApiKey, async (req, res) => {
    const orderId = String(req.query.order || '').trim();
    if (!/^\d{1,18}$/.test(orderId)) {
        return res.status(400).json({ success: false, error: 'order phải là mã đơn hợp lệ.' });
    }
    try {
        const { rows } = await pool.query(
            `SELECT id, product_id, variant_id, product_name, variant_name,
                    amount, status, admin_note, refunded_at, created_at, updated_at, completed_at
             FROM public.automxh_api_orders
             WHERE id = $1 AND LOWER(username) = LOWER($2)`,
            [orderId, req.partnerUsername]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng.' });
        const order = rows[0];
        return res.json({
            success: true,
            data: {
                order_id: String(order.id),
                product_id: Number(order.product_id),
                variant_id: Number(order.variant_id),
                product_name: order.product_name,
                variant_name: order.variant_name,
                charge_vnd: Number(order.amount),
                status: order.status,
                note: order.admin_note,
                refunded: Boolean(order.refunded_at),
                created_at: order.created_at,
                updated_at: order.updated_at,
                completed_at: order.completed_at
            }
        });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải trạng thái đơn AutoMXH.');
    }
});

app.get('/api/external/automxh/orders', requirePartnerApiKey, async (req, res) => {
    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const limit = Number.isFinite(requestedLimit) ? Math.min(Math.max(requestedLimit, 1), 100) : 20;
    const requestedOffset = Number.parseInt(req.query.offset, 10);
    const offset = Number.isFinite(requestedOffset) ? Math.max(requestedOffset, 0) : 0;
    try {
        const { rows } = await pool.query(
            `SELECT id, product_id, variant_id, product_name, variant_name,
                    amount, status, refunded_at, created_at, updated_at, completed_at
             FROM public.automxh_api_orders
             WHERE LOWER(username) = LOWER($1)
             ORDER BY created_at DESC
             LIMIT $2 OFFSET $3`,
            [req.partnerUsername, limit, offset]
        );
        return res.json({
            success: true,
            data: rows.map(order => ({
                order_id: String(order.id),
                product_id: Number(order.product_id),
                variant_id: Number(order.variant_id),
                product_name: order.product_name,
                variant_name: order.variant_name,
                charge_vnd: Number(order.amount),
                status: order.status,
                refunded: Boolean(order.refunded_at),
                created_at: order.created_at,
                updated_at: order.updated_at,
                completed_at: order.completed_at
            })),
            limit,
            offset
        });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải lịch sử đơn AutoMXH.');
    }
});

app.get('/api/external/automxh/balance', requirePartnerApiKey, async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT balance FROM public.users WHERE LOWER(username) = LOWER($1)',
            [req.partnerUsername]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy tài khoản.' });
        return res.json({ success: true, data: { balance_vnd: Number(rows[0].balance) } });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải số dư ví.');
    }
});

app.get('/api/admin/automxh/catalog', requireAdminToken, async (req, res) => {
    try {
        const products = await queryAutoMxhCatalog({ includeInactive: true });
        res.set('Cache-Control', 'no-store');
        return res.json({ success: true, data: products });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải catalog AutoMXH admin.');
    }
});

app.post('/api/admin/automxh/products', requireAdminToken, async (req, res) => {
    const body = req.body || {};
    if (!verifyPin(String(body.pin || ''))) {
        return res.status(403).json({ success: false, error: 'Mã PIN quản trị không chính xác.' });
    }
    const id = body.id == null || body.id === '' ? 0 : parseAutoMxhId(body.id);
    const slug = String(body.slug || '').trim().toLowerCase();
    const name = String(body.name || '').trim();
    const categorySlug = String(body.categorySlug || '').trim().toLowerCase();
    const categoryName = String(body.categoryName || '').trim();
    const description = String(body.description || '').trim();
    const sortOrder = Number(body.sortOrder);
    const isActive = body.isActive === true || body.isActive === 'true';
    if ((body.id != null && body.id !== '' && !id) ||
        !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug) || slug.length > 80 ||
        !name || name.length > 180 ||
        !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(categorySlug) || categorySlug.length > 80 ||
        !categoryName || categoryName.length > 120 || description.length > 4000 ||
        !Number.isSafeInteger(sortOrder) || sortOrder < 0) {
        return res.status(400).json({ success: false, error: 'Thông tin sản phẩm AutoMXH không hợp lệ.' });
    }
    try {
        const { rows: existing } = id
            ? await pool.query('SELECT id FROM public.automxh_api_products WHERE id = $1', [id])
            : { rows: [] };
        if (id && !existing.length) return res.status(404).json({ success: false, error: 'Không tìm thấy sản phẩm AutoMXH.' });
        const { rows } = id
            ? await pool.query(
                `UPDATE public.automxh_api_products
                 SET slug=$1, name=$2, category_slug=$3, category_name=$4,
                     description=$5, is_active=$6, sort_order=$7, updated_at=NOW()
                 WHERE id=$8
                 RETURNING id, slug, name, category_slug, category_name,
                           description, is_active, sort_order, updated_at`,
                [slug, name, categorySlug, categoryName, description, isActive, sortOrder, id]
            )
            : await pool.query(
                `INSERT INTO public.automxh_api_products
                    (slug, name, category_slug, category_name, description, is_active, sort_order)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)
                 RETURNING id, slug, name, category_slug, category_name,
                           description, is_active, sort_order, updated_at`,
                [slug, name, categorySlug, categoryName, description, isActive, sortOrder]
            );
        const product = rows[0];
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username, getClientIp(req), id ? 'resource_updated' : 'resource_created',
            'automxh_api_product', String(product.id),
            { slug: product.slug, name: product.name, isActive: product.is_active }
        );
        return res.json({
            success: true,
            message: id ? 'Đã cập nhật sản phẩm AutoMXH.' : 'Đã thêm sản phẩm AutoMXH.',
            data: product,
            auditWarning
        });
    } catch (error) {
        if (error.code === '23505') return res.status(409).json({ success: false, error: 'Mã sản phẩm AutoMXH đã tồn tại.' });
        return autoMxhError(res, error, 'Không thể lưu sản phẩm AutoMXH.');
    }
});

app.post('/api/admin/automxh/variants', requireAdminToken, async (req, res) => {
    const body = req.body || {};
    if (!verifyPin(String(body.pin || ''))) {
        return res.status(403).json({ success: false, error: 'Mã PIN quản trị không chính xác.' });
    }
    const id = body.id == null || body.id === '' ? 0 : parseAutoMxhId(body.id);
    const productId = parseAutoMxhId(body.productId);
    const name = String(body.name || '').trim();
    const priceVnd = Number(body.priceVnd);
    const sortOrder = Number(body.sortOrder);
    const isActive = body.isActive === true || body.isActive === 'true';
    if ((body.id != null && body.id !== '' && !id) || !productId ||
        !name || name.length > 160 || !Number.isSafeInteger(priceVnd) || priceVnd <= 0 ||
        !Number.isSafeInteger(sortOrder) || sortOrder < 0) {
        return res.status(400).json({ success: false, error: 'Thông tin biến thể AutoMXH không hợp lệ.' });
    }
    try {
        const { rows: productRows } = await pool.query(
            'SELECT id FROM public.automxh_api_products WHERE id = $1',
            [productId]
        );
        if (!productRows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy sản phẩm AutoMXH.' });
        let rows;
        if (id) {
            const { rows: existing } = await pool.query(
                'SELECT id FROM public.automxh_api_variants WHERE id = $1 AND product_id = $2',
                [id, productId]
            );
            if (!existing.length) return res.status(404).json({ success: false, error: 'Không tìm thấy biến thể của sản phẩm này.' });
            ({ rows } = await pool.query(
                `UPDATE public.automxh_api_variants
                 SET name=$1, price_vnd=$2, is_active=$3, sort_order=$4, updated_at=NOW()
                 WHERE id=$5 AND product_id=$6
                 RETURNING id, product_id, name, price_vnd, is_active, sort_order, updated_at`,
                [name, priceVnd, isActive, sortOrder, id, productId]
            ));
        } else {
            ({ rows } = await pool.query(
                `INSERT INTO public.automxh_api_variants
                    (product_id, name, price_vnd, is_active, sort_order)
                 VALUES ($1,$2,$3,$4,$5)
                 RETURNING id, product_id, name, price_vnd, is_active, sort_order, updated_at`,
                [productId, name, priceVnd, isActive, sortOrder]
            ));
        }
        const variant = rows[0];
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username, getClientIp(req), id ? 'resource_updated' : 'resource_created',
            'automxh_api_variant', String(variant.id),
            { productId, name: variant.name, priceVnd, isActive: variant.is_active }
        );
        return res.json({
            success: true,
            message: id ? 'Đã cập nhật biến thể AutoMXH.' : 'Đã thêm biến thể AutoMXH.',
            data: variant,
            auditWarning
        });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể lưu biến thể AutoMXH.');
    }
});

app.get('/api/admin/automxh/orders', requireAdminToken, async (req, res) => {
    const requestedStatus = String(req.query.status || 'pending');
    const statuses = ['pending', 'processing', 'completed', 'rejected'];
    const status = statuses.includes(requestedStatus) || requestedStatus === 'all' ? requestedStatus : 'pending';
    try {
        const values = status === 'all' ? [] : [status];
        const { rows } = await pool.query(
            `SELECT id, username, product_id, variant_id, product_name, variant_name,
                    link, amount, status, admin_note, refunded_at, reviewed_by,
                    created_at, updated_at, completed_at
             FROM public.automxh_api_orders
             ${status === 'all' ? '' : 'WHERE status = $1'}
             ORDER BY created_at ASC
             LIMIT 200`,
            values
        );
        return res.json({
            success: true,
            data: rows.map(order => ({
                id: String(order.id),
                username: order.username,
                productId: Number(order.product_id),
                variantId: Number(order.variant_id),
                productName: order.product_name,
                variantName: order.variant_name,
                link: order.link,
                amount: Number(order.amount),
                status: order.status,
                note: order.admin_note,
                refundedAt: order.refunded_at,
                reviewedBy: order.reviewed_by,
                createdAt: order.created_at,
                updatedAt: order.updated_at,
                completedAt: order.completed_at
            }))
        });
    } catch (error) {
        return autoMxhError(res, error, 'Không thể tải hàng đợi đơn AutoMXH.');
    }
});

app.patch('/api/admin/automxh/orders/:orderId', requireAdminToken, async (req, res) => {
    const orderId = String(req.params.orderId || '').trim();
    const nextStatus = String(req.body && req.body.status || '').trim();
    const note = typeof (req.body && req.body.note) === 'string' ? req.body.note.trim().slice(0, 2000) : '';
    if (!/^\d{1,18}$/.test(orderId) || !['processing', 'completed', 'rejected'].includes(nextStatus)) {
        return res.status(400).json({ success: false, error: 'Trạng thái đơn AutoMXH không hợp lệ.' });
    }
    if (!verifyPin(String(req.body && req.body.pin || ''))) {
        return res.status(403).json({ success: false, error: 'Mã PIN quản trị không chính xác.' });
    }
    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows } = await client.query(
            `SELECT id, username, amount, status, refunded_at
             FROM public.automxh_api_orders WHERE id = $1 FOR UPDATE`,
            [orderId]
        );
        const order = rows[0];
        if (!order) {
            const error = new Error('Không tìm thấy đơn AutoMXH.');
            error.statusCode = 404;
            throw error;
        }
        const currentStatus = order.status;
        if (!['pending', 'processing'].includes(currentStatus) ||
            (nextStatus === 'processing' && currentStatus !== 'pending')) {
            const error = new Error('Đơn đã kết thúc hoặc không thể chuyển sang trạng thái này.');
            error.statusCode = 409;
            throw error;
        }
        if (nextStatus === 'rejected') {
            if (order.refunded_at) {
                const error = new Error('Đơn này đã được hoàn tiền.');
                error.statusCode = 409;
                throw error;
            }
            const { rows: users } = await client.query(
                `SELECT username, balance, deposit_history
                 FROM public.users WHERE LOWER(username) = LOWER($1) FOR UPDATE`,
                [order.username]
            );
            const user = users[0];
            if (!user) {
                const error = new Error('Không tìm thấy tài khoản để hoàn tiền.');
                error.statusCode = 404;
                throw error;
            }
            const depositHistory = user.deposit_history == null
                ? []
                : safeParseJSON(user.deposit_history, null);
            if (!Array.isArray(depositHistory)) throw new Error('Lịch sử ví không hợp lệ.');
            depositHistory.push({
                amount: Number(order.amount),
                method: 'refund_automxh_api',
                content: `Hoàn đơn AutoMXH #${order.id}`,
                transactionId: `AUTOMXH_REFUND_${order.id}`,
                at: new Date().toISOString(),
                addedBy: req.admin.username
            });
            await client.query(
                `UPDATE public.users
                 SET balance = balance + $1, deposit_history = $2
                 WHERE LOWER(username) = LOWER($3)`,
                [Number(order.amount), JSON.stringify(depositHistory), user.username]
            );
            await client.query(
                `UPDATE public.affiliate_commissions SET status = 'void'
                 WHERE source_order_id = $1 AND category = 'automxh' AND status <> 'void'`,
                [`automxh-api:${order.id}`]
            );
        }
        const { rows: updated } = await client.query(
            `UPDATE public.automxh_api_orders
             SET status = $1, admin_note = $2, reviewed_by = $3,
                 refunded_at = CASE WHEN $1 = 'rejected' THEN NOW() ELSE refunded_at END,
                 completed_at = CASE WHEN $1 = 'completed' THEN NOW() ELSE completed_at END,
                 updated_at = NOW()
             WHERE id = $4
             RETURNING id, username, amount, status, admin_note, refunded_at,
                       reviewed_by, created_at, updated_at, completed_at`,
            [nextStatus, note, req.admin.username, orderId]
        );
        const statusMessage = nextStatus === 'processing'
            ? 'Đơn dịch vụ của bạn đang được admin xử lý.'
            : nextStatus === 'completed'
                ? 'Đơn dịch vụ của bạn đã được hoàn thành.'
                : 'Đơn dịch vụ bị từ chối và tiền đã được hoàn vào ví.';
        await insertUserNotification(client, {
            username: order.username,
            title: nextStatus === 'completed' ? 'Đơn hàng đã hoàn thành' : 'Cập nhật trạng thái đơn hàng',
            contentHtml: `<p>${escapeHtml(statusMessage)}</p>`,
            contentText: statusMessage,
            type: 'order',
            targetUrl: '/user/orders.html'
        });
        await client.query('COMMIT');
        transactionOpen = false;
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username, getClientIp(req), `automxh_order_${nextStatus}`,
            'automxh_api_order', orderId,
            { username: order.username, amount: Number(order.amount), refunded: nextStatus === 'rejected' }
        );
        return res.json({ success: true, data: updated[0], auditWarning });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); }
            catch (rollbackError) { console.error('Rollback AutoMXH admin review failed:', rollbackError.message); }
        }
        return autoMxhError(res, error, 'Không thể cập nhật đơn AutoMXH.');
    } finally {
        if (client) client.release();
    }
});

const AFFILIATE_COMMISSION_RATES_BPS = Object.freeze({
    blue_tick: 2000,
    automxh: 1000,
    ai_agent: 500,
    tyon_shop: 1000,
    optimizer: 1000
});

function isAffiliateSchemaError(error) {
    return error && (error.code === '42P01' || error.code === '42703');
}

function affiliateMigrationResponse(res) {
    return res.status(503).json({
        success: false,
        error: 'Affiliate chưa được khởi tạo. Vui lòng chạy migration Supabase mới nhất.'
    });
}

async function recordAffiliateCommission(client, { buyerUsername, sourceOrderId, category, grossAmount }) {
    const rateBps = AFFILIATE_COMMISSION_RATES_BPS[category];
    const gross = Number(grossAmount);
    if (!rateBps || !Number.isSafeInteger(gross) || gross <= 0 ||
        typeof sourceOrderId !== 'string' || !sourceOrderId || sourceOrderId.length > 160) {
        return;
    }

    const amount = Math.floor(gross * rateBps / 10000);
    if (!Number.isSafeInteger(amount) || amount <= 0) return;

    const { rows } = await client.query(
        `SELECT affiliate_username
         FROM public.affiliate_referrals
         WHERE LOWER(referred_username) = LOWER($1)
           AND eligible_until > NOW()
           AND LOWER(affiliate_username) <> LOWER($1)
         FOR UPDATE`,
        [buyerUsername]
    );
    if (!rows.length) return;

    await client.query(
        `INSERT INTO public.affiliate_commissions
             (affiliate_username, referred_username, category, source_order_id,
              gross_amount, rate_bps, amount, status, hold_until)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', NOW() + INTERVAL '3 days')
         ON CONFLICT (source_order_id) DO NOTHING`,
        [rows[0].affiliate_username, buyerUsername, category, sourceOrderId, gross, rateBps, amount]
    );
}

app.post('/api/public/affiliate/click', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const code = String(req.body && req.body.code || '').trim().toUpperCase();
    const visitorId = String(req.body && req.body.visitorId || '').trim();
    if (!/^[A-Z0-9_-]{4,20}$/.test(code) ||
        !/^[a-f0-9-]{32,64}$/i.test(visitorId)) {
        return res.status(400).json({ success: false, error: 'Link affiliate không hợp lệ.' });
    }

    const token = crypto.randomBytes(32).toString('hex');
    try {
        const { rows: owners } = await pool.query(
            `SELECT code, username
             FROM public.affiliate_codes
             WHERE code = $1 AND is_current = TRUE`,
            [code]
        );
        if (!owners.length) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy mã affiliate.' });
        }

        await pool.query(
            `INSERT INTO public.affiliate_clicks
                 (code, affiliate_username, visitor_hash, attribution_token_hash, clicked_at)
             VALUES ($1, $2, $3, $4, NOW())
             ON CONFLICT (code, visitor_hash, click_day)
             DO UPDATE SET affiliate_username = EXCLUDED.affiliate_username,
                           attribution_token_hash = EXCLUDED.attribution_token_hash,
                           clicked_at = NOW(),
                           token_consumed_at = NULL,
                           referred_username = NULL`,
            [code, owners[0].username, hashShopGoogleValue(visitorId), hashShopGoogleValue(token)]
        );
        return res.json({
            success: true,
            data: {
                code,
                token,
                expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString()
            }
        });
    } catch (error) {
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Track affiliate click error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể ghi nhận lượt truy cập affiliate.' });
    }
});

app.get('/api/user/affiliate/code', requireUserSession, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const { rows } = await pool.query(
            `SELECT code, created_at
             FROM public.affiliate_codes
             WHERE LOWER(username) = LOWER($1) AND is_current = TRUE
             LIMIT 1`,
            [req.username]
        );
        return res.json({
            success: true,
            data: rows.length
                ? { code: rows[0].code, createdAt: rows[0].created_at }
                : { code: null, createdAt: null }
        });
    } catch (error) {
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Load affiliate code error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải mã affiliate.' });
    }
});

app.post('/api/user/affiliate/code', requireUserSession, requireActiveUser, async (req, res) => {
    const requestedCode = String(req.body && req.body.code || '').trim().toUpperCase();
    if (requestedCode && !/^[A-Z0-9_-]{4,20}$/.test(requestedCode)) {
        return res.status(400).json({
            success: false,
            error: 'Mã affiliate phải có 4–20 ký tự gồm chữ, số, dấu gạch dưới hoặc gạch ngang.'
        });
    }

    try {
        const current = await pool.query(
            `SELECT code, created_at
             FROM public.affiliate_codes
             WHERE LOWER(username) = LOWER($1) AND is_current = TRUE
             LIMIT 1`,
            [req.username]
        );
        if (current.rows.length) {
            return res.json({
                success: true,
                data: { code: current.rows[0].code, createdAt: current.rows[0].created_at }
            });
        }

        for (let attempt = 0; attempt < 5; attempt += 1) {
            const code = requestedCode || crypto.randomBytes(6).toString('hex').toUpperCase();
            try {
                const inserted = await pool.query(
                    `INSERT INTO public.affiliate_codes (code, username, is_current)
                     VALUES ($1, $2, TRUE)
                     ON CONFLICT (code) DO NOTHING
                     RETURNING code, created_at`,
                    [code, req.username]
                );
                if (inserted.rows.length) {
                    return res.status(201).json({
                        success: true,
                        data: { code: inserted.rows[0].code, createdAt: inserted.rows[0].created_at }
                    });
                }

                const concurrent = await pool.query(
                    `SELECT code, created_at
                     FROM public.affiliate_codes
                     WHERE LOWER(username) = LOWER($1) AND is_current = TRUE
                     LIMIT 1`,
                    [req.username]
                );
                if (concurrent.rows.length) {
                    return res.json({
                        success: true,
                        data: { code: concurrent.rows[0].code, createdAt: concurrent.rows[0].created_at }
                    });
                }
                if (requestedCode) {
                    return res.status(409).json({ success: false, error: 'Mã affiliate này đã được sử dụng.' });
                }
            } catch (error) {
                if (error.code !== '23505') throw error;
                const concurrent = await pool.query(
                    `SELECT code, created_at
                     FROM public.affiliate_codes
                     WHERE LOWER(username) = LOWER($1) AND is_current = TRUE
                     LIMIT 1`,
                    [req.username]
                );
                if (concurrent.rows.length) {
                    return res.json({
                        success: true,
                        data: { code: concurrent.rows[0].code, createdAt: concurrent.rows[0].created_at }
                    });
                }
                if (requestedCode) {
                    return res.status(409).json({ success: false, error: 'Mã affiliate này đã được sử dụng.' });
                }
            }
        }

        return res.status(503).json({
            success: false,
            error: 'Chưa thể tạo mã affiliate ngẫu nhiên. Vui lòng thử lại.'
        });
    } catch (error) {
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Create affiliate code error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo mã affiliate.' });
    }
});

app.patch('/api/user/affiliate/code', requireUserSession, requireActiveUser, async (req, res) => {
    const code = String(req.body && req.body.code || '').trim().toUpperCase();
    if (!/^[A-Z0-9_-]{4,20}$/.test(code)) {
        return res.status(400).json({
            success: false,
            error: 'Mã affiliate phải có 4–20 ký tự gồm chữ, số, dấu gạch dưới hoặc gạch ngang.'
        });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        const { rows: currentRows } = await client.query(
            `SELECT code, created_at
             FROM public.affiliate_codes
             WHERE LOWER(username) = LOWER($1) AND is_current = TRUE
             FOR UPDATE`,
            [req.username]
        );
        if (!currentRows.length) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Chưa có mã affiliate để đổi.' });
        }

        const currentCode = currentRows[0].code;
        if (currentCode === code) {
            await client.query('COMMIT');
            transactionOpen = false;
            return res.json({ success: true, data: { code, createdAt: currentRows[0].created_at } });
        }

        const { rows: existingRows } = await client.query(
            `SELECT username, is_current, created_at
             FROM public.affiliate_codes
             WHERE code = $1
             FOR UPDATE`,
            [code]
        );
        if (existingRows.length && existingRows[0].username.toLowerCase() !== req.username.toLowerCase()) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(409).json({ success: false, error: 'Mã affiliate này đã được sử dụng.' });
        }

        await client.query(
            `UPDATE public.affiliate_codes
             SET is_current = FALSE
             WHERE LOWER(username) = LOWER($1) AND is_current = TRUE`,
            [req.username]
        );

        if (existingRows.length) {
            await client.query(
                `UPDATE public.affiliate_codes
                 SET is_current = TRUE
                 WHERE code = $1 AND LOWER(username) = LOWER($2)`,
                [code, req.username]
            );
        } else {
            await client.query(
                `INSERT INTO public.affiliate_codes (code, username, is_current)
                 VALUES ($1, $2, TRUE)`,
                [code, req.username]
            );
        }

        const { rows: updatedRows } = await client.query(
            `SELECT code, created_at
             FROM public.affiliate_codes
             WHERE LOWER(username) = LOWER($1) AND is_current = TRUE
             LIMIT 1`,
            [req.username]
        );
        await client.query(
            `UPDATE public.affiliate_clicks
             SET token_consumed_at = NOW()
             WHERE LOWER(affiliate_username) = LOWER($1)
               AND token_consumed_at IS NULL`,
            [req.username]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json({
            success: true,
            data: { code: updatedRows[0].code, createdAt: updatedRows[0].created_at }
        });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback affiliate code change failed:', rollbackError.message);
            }
        }
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        if (error.code === '23505') {
            return res.status(409).json({ success: false, error: 'Mã affiliate này đã được sử dụng.' });
        }
        console.error('Change affiliate code error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể đổi mã affiliate.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/user/affiliate/dashboard', requireUserSession, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        await pool.query(
            `UPDATE public.affiliate_commissions
             SET status = 'available'
             WHERE LOWER(affiliate_username) = LOWER($1)
               AND status = 'pending'
               AND hold_until <= NOW()`,
            [req.username]
        );

        const [codeResult, statsResult, referralsResult, commissionsResult, payoutsResult] = await Promise.all([
            pool.query(
                `SELECT code, created_at
                 FROM public.affiliate_codes
                 WHERE LOWER(username) = LOWER($1) AND is_current = TRUE
                 LIMIT 1`,
                [req.username]
            ),
            pool.query(
                `SELECT
                    COALESCE((
                        SELECT SUM(GREATEST(c.amount - COALESCE((
                            SELECT SUM(pi.amount)
                            FROM public.affiliate_payout_items pi
                            JOIN public.affiliate_payouts p ON p.id = pi.payout_id
                            WHERE pi.commission_id = c.id
                              AND p.status IN ('pending', 'completed')
                        ), 0), 0))
                        FROM public.affiliate_commissions c
                        WHERE LOWER(c.affiliate_username) = LOWER($1)
                          AND c.status = 'available'
                          AND c.hold_until <= NOW()
                    ), 0)::BIGINT AS available,
                    COALESCE((
                        SELECT SUM(c.amount)
                        FROM public.affiliate_commissions c
                        WHERE LOWER(c.affiliate_username) = LOWER($1)
                          AND c.status = 'pending'
                          AND c.hold_until > NOW()
                    ), 0)::BIGINT AS pending,
                    COALESCE((
                        SELECT SUM(c.amount)
                        FROM public.affiliate_commissions c
                        WHERE LOWER(c.affiliate_username) = LOWER($1)
                          AND c.status <> 'void'
                    ), 0)::BIGINT AS total_commission,
                    COALESCE((
                        SELECT SUM(c.gross_amount)
                        FROM public.affiliate_commissions c
                        WHERE LOWER(c.affiliate_username) = LOWER($1)
                          AND c.status <> 'void'
                    ), 0)::BIGINT AS revenue,
                    COALESCE((
                        SELECT COUNT(*)
                        FROM public.affiliate_commissions c
                        WHERE LOWER(c.affiliate_username) = LOWER($1)
                          AND c.status <> 'void'
                    ), 0)::INTEGER AS order_count,
                    COALESCE((
                        SELECT COUNT(*)
                        FROM public.affiliate_referrals r
                        WHERE LOWER(r.affiliate_username) = LOWER($1)
                    ), 0)::INTEGER AS referral_count,
                    COALESCE((
                        SELECT COUNT(*)
                        FROM public.affiliate_clicks cl
                        WHERE LOWER(cl.affiliate_username) = LOWER($1)
                          AND cl.clicked_at >= NOW() - INTERVAL '30 days'
                    ), 0)::INTEGER AS click_count,
                    COALESCE((
                        SELECT SUM(p.amount)
                        FROM public.affiliate_payouts p
                        WHERE LOWER(p.username) = LOWER($1)
                          AND p.status = 'completed'
                    ), 0)::BIGINT AS withdrawn`,
                [req.username]
            ),
            pool.query(
                `SELECT referred_username AS "referredUsername", created_at AS "createdAt"
                 FROM public.affiliate_referrals
                 WHERE LOWER(affiliate_username) = LOWER($1)
                 ORDER BY created_at DESC
                 LIMIT 100`,
                [req.username]
            ),
            pool.query(
                `SELECT id, referred_username AS "referredUsername", category,
                        gross_amount AS "grossAmount", amount, status,
                        hold_until AS "holdUntil", created_at AS "createdAt"
                 FROM public.affiliate_commissions
                 WHERE LOWER(affiliate_username) = LOWER($1)
                 ORDER BY created_at DESC
                 LIMIT 100`,
                [req.username]
            ),
            pool.query(
                `SELECT id, amount, method, status, created_at AS "createdAt",
                        reviewed_at AS "reviewedAt", review_note AS "reviewNote"
                 FROM public.affiliate_payouts
                 WHERE LOWER(username) = LOWER($1)
                 ORDER BY created_at DESC
                 LIMIT 100`,
                [req.username]
            )
        ]);
        const row = statsResult.rows[0] || {};
        return res.json({
            success: true,
            data: {
                code: codeResult.rows[0]
                    ? { value: codeResult.rows[0].code, createdAt: codeResult.rows[0].created_at }
                    : null,
                stats: {
                    available: Number(row.available) || 0,
                    pending: Number(row.pending) || 0,
                    totalCommission: Number(row.total_commission) || 0,
                    orderCount: Number(row.order_count) || 0,
                    clicks: Number(row.click_count) || 0,
                    referrals: Number(row.referral_count) || 0,
                    revenue: Number(row.revenue) || 0,
                    withdrawn: Number(row.withdrawn) || 0
                },
                referrals: referralsResult.rows,
                orders: commissionsResult.rows,
                withdrawals: payoutsResult.rows
            }
        });
    } catch (error) {
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Load affiliate dashboard error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải dữ liệu Affiliate.' });
    }
});

app.post('/api/user/affiliate/withdrawals', requireUserSession, requireActiveUser, async (req, res) => {
    const body = req.body || {};
    const method = body.method === 'wallet' || body.method === 'bank' ? body.method : '';
    const amountText = String(body.amount == null ? '' : body.amount).trim();
    const amount = /^\d+$/.test(amountText) ? Number(amountText) : NaN;
    if (!method || !Number.isSafeInteger(amount) || amount < 100000) {
        return res.status(400).json({
            success: false,
            error: 'Số tiền rút tối thiểu là 100.000đ.'
        });
    }

    let bankDetails = null;
    if (method === 'bank') {
        const bankName = typeof body.bankName === 'string' ? body.bankName.trim() : '';
        const accountNumber = typeof body.accountNumber === 'string'
            ? body.accountNumber.replace(/\s+/g, '')
            : '';
        const accountHolder = typeof body.accountHolder === 'string'
            ? body.accountHolder.trim().normalize('NFD')
                .replace(/[\u0300-\u036f]/g, '')
                .replace(/[đĐ]/g, 'D')
                .toUpperCase()
                .replace(/\s+/g, ' ')
            : '';
        if (bankName.length < 2 || bankName.length > 100 ||
            !/^\d{6,34}$/.test(accountNumber) ||
            !/^[A-Z0-9 ]{2,100}$/.test(accountHolder)) {
            return res.status(400).json({
                success: false,
                error: 'Vui lòng nhập đúng tên ngân hàng, số tài khoản và tên chủ tài khoản không dấu.'
            });
        }
        bankDetails = { bankName, accountNumber, accountHolder };
    }

    let encryptedBankDetails = null;
    if (bankDetails) {
        try {
            encryptedBankDetails = encryptPartnerApiKey(JSON.stringify(bankDetails));
        } catch (error) {
            console.error('Encrypt affiliate payout details error:', error.message);
            return res.status(503).json({
                success: false,
                error: 'Chưa cấu hình mã hóa thông tin ngân hàng trên máy chủ.'
            });
        }
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        await client.query(
            `UPDATE public.affiliate_commissions
             SET status = 'available'
             WHERE LOWER(affiliate_username) = LOWER($1)
               AND status = 'pending'
               AND hold_until <= NOW()`,
            [req.username]
        );

        const { rows: commissions } = await client.query(
            `SELECT id, amount
             FROM public.affiliate_commissions
             WHERE LOWER(affiliate_username) = LOWER($1)
               AND status = 'available'
               AND hold_until <= NOW()
             ORDER BY created_at, id
             FOR UPDATE`,
            [req.username]
        );
        const commissionIds = commissions.map(item => item.id);
        const allocations = commissionIds.length
            ? await client.query(
                `SELECT pi.commission_id, SUM(pi.amount)::BIGINT AS amount
                 FROM public.affiliate_payout_items pi
                 JOIN public.affiliate_payouts p ON p.id = pi.payout_id
                 WHERE pi.commission_id = ANY($1::BIGINT[])
                   AND p.status IN ('pending', 'completed')
                 GROUP BY pi.commission_id`,
                [commissionIds]
            )
            : { rows: [] };
        const allocatedByCommission = new Map(
            allocations.rows.map(item => [String(item.commission_id), Number(item.amount)])
        );
        const available = commissions.reduce((sum, item) => {
            return sum + Math.max(0, Number(item.amount) - (allocatedByCommission.get(String(item.id)) || 0));
        }, 0);
        if (amount > available) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Số dư hoa hồng khả dụng không đủ.' });
        }

        const status = method === 'wallet' ? 'completed' : 'pending';
        const { rows: payoutRows } = await client.query(
            `INSERT INTO public.affiliate_payouts
                 (username, amount, method, status, bank_details_encrypted,
                  bank_details_iv, bank_details_tag, reviewed_at, reviewed_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7,
                     CASE WHEN $4 = 'completed' THEN NOW() ELSE NULL END,
                     CASE WHEN $4 = 'completed' THEN 'system' ELSE NULL END)
             RETURNING id, amount, method, status, created_at`,
            [
                req.username,
                amount,
                method,
                status,
                encryptedBankDetails ? encryptedBankDetails.encryptedKey : null,
                encryptedBankDetails ? encryptedBankDetails.iv : null,
                encryptedBankDetails ? encryptedBankDetails.tag : null
            ]
        );
        const payout = payoutRows[0];
        let remaining = amount;
        for (const commission of commissions) {
            if (remaining <= 0) break;
            const commissionId = String(commission.id);
            const freeAmount = Math.max(
                0,
                Number(commission.amount) - (allocatedByCommission.get(commissionId) || 0)
            );
            const allocation = Math.min(remaining, freeAmount);
            if (allocation <= 0) continue;
            await client.query(
                `INSERT INTO public.affiliate_payout_items (payout_id, commission_id, amount)
                 VALUES ($1, $2, $3)`,
                [payout.id, commission.id, allocation]
            );
            remaining -= allocation;
        }
        if (remaining !== 0) throw new Error('Không thể phân bổ chính xác số dư hoa hồng.');

        if (method === 'wallet') {
            const { rows: users } = await client.query(
                `SELECT username, balance, deposit_history
                 FROM public.users
                 WHERE LOWER(username) = LOWER($1)
                 FOR UPDATE`,
                [req.username]
            );
            if (!users.length) {
                await client.query('ROLLBACK');
                transactionOpen = false;
                return res.status(404).json({ success: false, error: 'Không tìm thấy tài khoản.' });
            }
            const history = users[0].deposit_history == null
                ? []
                : safeParseJSON(users[0].deposit_history, null);
            if (!Array.isArray(history)) throw new Error('Lịch sử ví không hợp lệ.');
            history.push({
                amount,
                method: 'affiliate',
                content: `Rút hoa hồng Affiliate #${payout.id}`,
                transactionId: `AFFILIATE_WITHDRAW_${payout.id}`,
                at: new Date().toISOString()
            });
            await client.query(
                `UPDATE public.users
                 SET balance = balance + $1, deposit_history = $2
                 WHERE LOWER(username) = LOWER($3)`,
                [amount, JSON.stringify(history), req.username]
            );
        }

        await client.query('COMMIT');
        transactionOpen = false;
        return res.status(201).json({
            success: true,
            data: {
                id: Number(payout.id),
                amount: Number(payout.amount),
                method: payout.method,
                status: payout.status,
                createdAt: payout.created_at
            }
        });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback affiliate withdrawal failed:', rollbackError.message);
            }
        }
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Create affiliate withdrawal error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo yêu cầu rút hoa hồng.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/admin/affiliate/withdrawals', requireAdminToken, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const { rows } = await pool.query(
            `SELECT id, username, amount, method, status,
                    bank_details_encrypted, bank_details_iv, bank_details_tag,
                    created_at, reviewed_at
             FROM public.affiliate_payouts
             WHERE status = 'pending' AND method = 'bank'
             ORDER BY created_at
             LIMIT 100`
        );
        const data = rows.map(row => {
            const bankDetails = JSON.parse(decryptPartnerApiKey({
                encrypted_key: row.bank_details_encrypted,
                encryption_iv: row.bank_details_iv,
                encryption_tag: row.bank_details_tag
            }));
            return {
                id: Number(row.id),
                username: row.username,
                amount: Number(row.amount),
                method: row.method,
                status: row.status,
                bankDetails,
                createdAt: row.created_at
            };
        });
        return res.json({ success: true, data });
    } catch (error) {
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Load affiliate withdrawals for admin error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải yêu cầu rút hoa hồng.' });
    }
});

app.post('/api/admin/affiliate/withdrawals/:id/review', requireAdminToken, async (req, res) => {
    const payoutId = Number(req.params.id);
    const action = req.body && req.body.action;
    const note = typeof (req.body && req.body.note) === 'string' ? req.body.note.trim() : '';
    if (!Number.isSafeInteger(payoutId) || payoutId < 1 ||
        !['paid', 'rejected'].includes(action) || note.length > 1000) {
        return res.status(400).json({ success: false, error: 'Thông tin duyệt yêu cầu không hợp lệ.' });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows } = await client.query(
            `SELECT id, status, method
             FROM public.affiliate_payouts
             WHERE id = $1
             FOR UPDATE`,
            [payoutId]
        );
        if (!rows.length) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Không tìm thấy yêu cầu rút tiền.' });
        }
        if (rows[0].method !== 'bank' || rows[0].status !== 'pending') {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(409).json({ success: false, error: 'Yêu cầu này không còn chờ duyệt.' });
        }

        const status = action === 'paid' ? 'completed' : 'rejected';
        await client.query(
            `UPDATE public.affiliate_payouts
             SET status = $1, reviewed_at = NOW(), reviewed_by = $2, review_note = $3
             WHERE id = $4`,
            [status, req.admin.username || 'admin', note || null, payoutId]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json({ success: true, data: { id: payoutId, status } });
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Rollback affiliate withdrawal review failed:', rollbackError.message);
            }
        }
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Review affiliate withdrawal error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật yêu cầu rút tiền.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/user/:username', requireAuthOnly, async (req, res, next) => {
    try {
        const requestedUsername = req.params.username.trim();
        if (requestedUsername.toLowerCase() === 'deposit-intents') return next();
        res.set('Cache-Control', 'no-store');
        if (req.username.toLowerCase() !== requestedUsername.toLowerCase()) {
            return res.status(403).json({ success: false, error: 'Không có quyền truy cập' });
        }
        const dbUser = await getUserByUsername(requestedUsername);
        if (!dbUser) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });
        }
        const blueTickExpiresAt = dbUser.blue_tick_expires_at || null;
        const blueTickExpiryTime = blueTickExpiresAt ? new Date(blueTickExpiresAt).getTime() : null;
        res.json({
            success: true,
            user: {
                username: dbUser.username,
                id: dbUser.id,
                uid: dbUser.id,
                avatar: dbUser.avatar_url || '',
                balance: Number(dbUser.balance) || 0,
                fullName: dbUser.full_name || '',
                email: dbUser.email || '',
                phone: dbUser.phone || '', 
                telegram: dbUser.telegram || '',
                job: dbUser.job || '',  
                hometown: dbUser.hometown || '',  
                status: dbUser.status || 'active',
                kyc_status: dbUser.kyc_status || 'unverified',
                blueTickActive: Boolean(dbUser.blue_tick_active) &&
                    Number.isFinite(blueTickExpiryTime) && blueTickExpiryTime > Date.now(),
                blueTickExpiresAt,
                createdAt: dbUser.created_at,
                lastLoginAt: dbUser.previous_login_at || req.session.created_at || null,
                previousLoginAt: dbUser.previous_login_at || null,
                currentLoginAt: dbUser.last_login_at || req.session.created_at || null,
                depositHistory: safeParseJSON(dbUser.deposit_history),
                purchaseHistory: safeParseJSON(dbUser.purchase_history)
            }
        });
    } catch (err) {
        console.error('Lỗi API Get User:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.get('/api/user/:username/tier', requireUserSession, async (req, res) => {
    try {
        if (req.username.toLowerCase() !== req.params.username.trim().toLowerCase()) {
            return res.status(403).json({ success: false, error: 'Không có quyền' });
        }

        const dbUser = await getUserByUsername(req.params.username);
        if (!dbUser) return res.status(404).json({ success: false, error: 'User not found' });
        const depositHistory = safeParseJSON(dbUser.deposit_history);
        const totalDeposit = depositHistory.reduce((sum, item) => {
            if (item.method === 'refund_rejected_order' || item.method === 'admin_refund') return sum;
            return sum + (Number(item.amount) || 0);
        }, 0);
        let tier = 'Member';
        let nextTier = 'Silver';
        let amountToNext = 500000 - totalDeposit;

        if (totalDeposit >= 10000000) {
            tier = 'Diamond';
            nextTier = 'Max';
            amountToNext = 0;
        } else if (totalDeposit >= 2000000) {
            tier = 'Gold';
            nextTier = 'Diamond';
            amountToNext = 10000000 - totalDeposit;
        } else if (totalDeposit >= 500000) {
            tier = 'Silver';
            nextTier = 'Gold';
            amountToNext = 2000000 - totalDeposit;
        }

        res.json({
            success: true,
            totalDeposit,
            currentTier: tier,
            nextTier: nextTier,
            amountToNext: amountToNext > 0 ? amountToNext : 0
        });
    } catch (err) {
        console.error('Lỗi lấy cấp bậc:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.get('/api/user/:username/statistics', requireUserSession, async (req, res) => {
    try {
        const requestedUsername = req.params.username.trim();
        if (req.username.toLowerCase() !== requestedUsername.toLowerCase()) {
            return res.status(403).json({ success: false, error: 'Không có quyền' });
        }

        const dbUser = await getUserByUsername(requestedUsername);
        if (!dbUser) return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });

        return res.json({
            success: true,
            data: buildUserStatistics(dbUser, req.session.created_at)
        });
    } catch (err) {
        console.error('Lỗi lấy thống kê người dùng:', err);
        return res.status(500).json({ success: false, error: 'Không thể tải thống kê người dùng.' });
    }
});

const BLUE_TICK_INTRO_PRICE = 149000;
const BLUE_TICK_RENEWAL_PRICE = 399000;
const BLUE_TICK_TERM_DAYS = 30;

function hasPreviouslyPurchasedBlueTick(user, purchaseHistory) {
    return Boolean(user.blue_tick_active || user.blue_tick_activated_at) ||
        purchaseHistory.some(item =>
            item && (
                ['blue-tick', 'tick-xanh'].includes(String(item.productId || '').toLowerCase()) ||
                /tick\s*xanh|blue\s*tick/i.test(String(item.productName || ''))
            )
        );
}

app.get('/api/user/:username/tick-xanh', requireUserSession, async (req, res) => {
    try {
        const requestedUsername = req.params.username.trim();
        if (req.username.toLowerCase() !== requestedUsername.toLowerCase()) {
            return res.status(403).json({ success: false, error: 'Không có quyền' });
        }

        const dbUser = await getUserByUsername(requestedUsername);
        if (!dbUser) return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });
        const purchaseHistory = dbUser.purchase_history == null
            ? []
            : safeParseJSON(dbUser.purchase_history, null);
        if (!Array.isArray(purchaseHistory)) {
            throw new Error('Lịch sử mua Tick xanh không hợp lệ.');
        }
        const expiresAt = dbUser.blue_tick_expires_at || null;
        const expiryTime = expiresAt ? new Date(expiresAt).getTime() : null;
        const firstPurchase = !hasPreviouslyPurchasedBlueTick(dbUser, purchaseHistory);
        return res.json({
            success: true,
            data: {
                active: Boolean(dbUser.blue_tick_active) &&
                    Number.isFinite(expiryTime) && expiryTime > Date.now(),
                activatedAt: dbUser.blue_tick_activated_at || null,
                expiresAt,
                firstPurchase,
                price: firstPurchase ? BLUE_TICK_INTRO_PRICE : BLUE_TICK_RENEWAL_PRICE
            }
        });
    } catch (err) {
        console.error('Lỗi lấy trạng thái Tick Xanh:', err);
        return res.status(500).json({ success: false, error: 'Không thể tải trạng thái Tick Xanh.' });
    }
});

app.post('/api/user/blue-tick/purchase', requireUserSession, requireActiveUser, async (req, res) => {
    const termMs = BLUE_TICK_TERM_DAYS * 24 * 60 * 60 * 1000;
    let client;

    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const { rows } = await client.query(
            `SELECT username, balance, purchase_history, blue_tick_active,
                    blue_tick_activated_at, blue_tick_expires_at
             FROM users
             WHERE LOWER(username) = LOWER($1)
             FOR UPDATE`,
            [req.username]
        );
        if (!rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng.' });
        }

        const dbUser = rows[0];
        const purchaseHistory = dbUser.purchase_history == null
            ? []
            : safeParseJSON(dbUser.purchase_history, null);
        if (!Array.isArray(purchaseHistory)) {
            throw new Error('Lịch sử mua hàng không hợp lệ.');
        }
        const firstPurchase = !hasPreviouslyPurchasedBlueTick(dbUser, purchaseHistory);
        const price = firstPurchase ? BLUE_TICK_INTRO_PRICE : BLUE_TICK_RENEWAL_PRICE;
        const balance = Number(dbUser.balance);
        if (!Number.isFinite(balance) || balance < price) {
            await client.query('ROLLBACK');
            return res.status(400).json({
                success: false,
                error: `Số dư không đủ để mua Tick xanh. Cần ${price.toLocaleString('vi-VN')} đ.`,
                data: { balance: Number.isFinite(balance) ? balance : 0, price }
            });
        }

        const now = new Date();
        const currentExpiry = dbUser.blue_tick_expires_at
            ? new Date(dbUser.blue_tick_expires_at).getTime()
            : NaN;
        const hasCurrentTerm = Number.isFinite(currentExpiry) && currentExpiry > now.getTime();
        const startTime = hasCurrentTerm ? currentExpiry : now.getTime();
        const expiresAt = new Date(startTime + termMs);
        const activatedAt = hasCurrentTerm && dbUser.blue_tick_activated_at
            ? dbUser.blue_tick_activated_at
            : now;
        const purchasedAt = now.toISOString();
        const purchaseId = crypto.randomBytes(16).toString('hex');
        const newPurchase = {
            purchaseId,
            productId: 'blue-tick',
            productName: 'Tick xanh tài khoản (30 ngày)',
            price,
            purchasedAt,
            expiresAt: expiresAt.toISOString()
        };
        const updatedHistory = [...purchaseHistory, newPurchase];

        const updated = await client.query(
            `UPDATE users
             SET balance = balance - $1,
                 purchase_history = $2,
                 blue_tick_active = TRUE,
                 blue_tick_activated_at = $3,
                 blue_tick_expires_at = $4
             WHERE LOWER(username) = LOWER($5)
             RETURNING balance`,
            [price, JSON.stringify(updatedHistory), activatedAt, expiresAt, dbUser.username]
        );
        if (!updated.rows.length) {
            throw new Error('Không thể cập nhật giao dịch Tick xanh.');
        }

        await recordAffiliateCommission(client, {
            buyerUsername: dbUser.username,
            sourceOrderId: `blue-tick:${purchaseId}`,
            category: 'blue_tick',
            grossAmount: price
        });

        await client.query('COMMIT');
        return res.json({
            success: true,
            data: {
                balance: Number(updated.rows[0].balance),
                active: true,
                activatedAt,
                expiresAt: expiresAt.toISOString(),
                price,
                firstPurchase,
                nextPrice: BLUE_TICK_RENEWAL_PRICE
            }
        });
    } catch (error) {
        if (client) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Không thể hoàn tác giao dịch Tick xanh:', rollbackError);
            }
        }
        if (isAffiliateSchemaError(error)) return affiliateMigrationResponse(res);
        console.error('Không thể mua Tick xanh:', error);
        return res.status(500).json({ success: false, error: 'Không thể xử lý giao dịch Tick xanh.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/change-password', requireUserSession, distributedPasswordChangeLimiter, async (req, res) => {
    const body = req.body || {};
    const oldPassword = body.oldPassword;
    const newPassword = body.newPassword;
    if (typeof oldPassword !== 'string' || typeof newPassword !== 'string' ||
        !oldPassword || !newPassword || oldPassword.length > 1024 || newPassword.length > 1024) {
        return res.status(400).json({ success: false, error: 'Vui lòng nhập thông tin mật khẩu hợp lệ.' });
    }
    if (newPassword.length < 6) {
        return res.status(400).json({ success: false, error: 'Mật khẩu mới phải có ít nhất 6 ký tự' });
    }

    let client;
    let transactionOpen = false;
    try {
        const dbUser = await getUserByUsername(req.username);
        if (!dbUser) return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });

        let oldMatch = false;
        if (dbUser.password && dbUser.password.startsWith('$2')) {
            oldMatch = await bcrypt.compare(oldPassword, dbUser.password);
        } else {
            oldMatch = oldPassword.trim() === (dbUser.password || '').trim();
        }
        if (!oldMatch) return res.status(400).json({ success: false, error: 'Mật khẩu cũ không chính xác' });

        const newHashed = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rowCount } = await client.query(
            `UPDATE users SET password = $1
             WHERE LOWER(username) = LOWER($2) AND password = $3`,
            [newHashed, req.username, dbUser.password]
        );
        if (rowCount !== 1) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(409).json({ success: false, error: 'Thông tin tài khoản vừa thay đổi. Vui lòng đăng nhập lại.' });
        }
        await client.query('DELETE FROM sessions WHERE LOWER(username) = LOWER($1)', [req.username]);
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json({ success: true, message: 'Đổi mật khẩu thành công! Vui lòng đăng nhập lại.' });
    } catch (err) {
        if (client && transactionOpen) await client.query('ROLLBACK').catch(() => {});
        console.error('Change password error:', err.code || err.name || 'unknown');
        return res.status(500).json({ success: false, error: 'Không thể đổi mật khẩu lúc này.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/user/submit-kyc', requireUserSession, async (req, res) => {
    try {
        const { username, fullName, idNumber, frontImage, backImage } = req.body;

        if (req.username.toLowerCase() !== (username || '').toLowerCase()) {
            return res.status(403).json({ success: false, error: 'Không có quyền' });
        }
        if (!fullName || !idNumber || !frontImage || !backImage) {
            return res.status(400).json({ success: false, error: 'Vui lòng cung cấp đủ thông tin và ảnh' });
        }
        const isValidImageBase64 = (str) => {
            if (typeof str !== 'string') return false;
            if (!str.startsWith('data:image/')) return false;
            if (str.length > 5 * 1024 * 1024) return false; 
            return true;
        };

        if (!isValidImageBase64(frontImage)) {
            return res.status(400).json({ success: false, error: 'Ảnh mặt trước không hợp lệ' });
        }
        if (!isValidImageBase64(backImage)) {
            return res.status(400).json({ success: false, error: 'Ảnh mặt sau không hợp lệ' });
        }
        await pool.query(`
            UPDATE users
            SET kyc_status = 'pending',
                kyc_full_name = $1, kyc_id_number = $2,
                kyc_front_image = $3, kyc_back_image = $4,
                kyc_submitted_at = NOW()
            WHERE username = $5
        `, [fullName, idNumber, frontImage, backImage, username]);

        res.json({ success: true, message: 'Đã gửi yêu cầu KYC, vui lòng chờ duyệt.' });
    } catch (err) {
        console.error('Submit KYC error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.post('/api/user/update-avatar', requireUserSession, async (req, res) => {
    try {
        const { username, avatarBase64 } = req.body;
        
        if (req.username.toLowerCase() !== username.toLowerCase()) {
            return res.status(403).json({ success: false, error: 'Không có quyền' });
        }
        if (!avatarBase64 || !avatarBase64.startsWith('data:image/')) {
            return res.status(400).json({ success: false, error: 'Ảnh không hợp lệ' });
        }
        if (avatarBase64.length > 2.5 * 1024 * 1024) {
            return res.status(400).json({ success: false, error: 'Ảnh quá lớn (tối đa 2MB)' });
        }

        await pool.query('UPDATE users SET avatar_url = $1 WHERE LOWER(username) = LOWER($2)', [avatarBase64, username]);
        res.json({ success: true, message: 'Cập nhật ảnh đại diện thành công!' });
    } catch (err) {
        console.error('Update avatar error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.post('/api/heartbeat', requireUserSession, (req, res) => {
    res.json({ success: true, lastActivity: new Date().toISOString() });
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 30: GOOGLE OAUTH CALLBACK
   ═══════════════════════════════════════════════════════════════════════════ */

async function createGoogleUserSession(queryable, { email, fullName, picture, rememberMe = false }) {
    const normalizedEmail = email.trim().toLowerCase();
    const normalizedName = typeof fullName === 'string' && fullName.trim()
        ? fullName.trim()
        : normalizedEmail.split('@')[0];

    let { rows } = await queryable.query(
        'SELECT * FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1 FOR UPDATE',
        [normalizedEmail]
    );
    let dbUser = rows[0] || null;

    if (!dbUser) {
        const emailPrefix = normalizedEmail.split('@')[0]
            .replace(/[^a-zA-Z0-9_]/g, '')
            .slice(0, 20);
        const baseUsername = emailPrefix.length >= 4 ? emailPrefix : `google_${emailPrefix || 'user'}`;

        for (let attempt = 0; attempt < 8 && !dbUser; attempt++) {
            const username = attempt === 0
                ? baseUsername
                : `${baseUsername.slice(0, 20)}_${crypto.randomBytes(3).toString('hex')}`;
            const inserted = await queryable.query(
                `INSERT INTO users
                    (username, password, full_name, email, balance, purchase_history, deposit_history, avatar_url, created_at)
                 VALUES ($1, '', $2, $3, 0, $4, $4, $5, NOW())
                 ON CONFLICT DO NOTHING
                 RETURNING *`,
                [username, normalizedName, normalizedEmail, JSON.stringify([]), picture || null]
            );
            dbUser = inserted.rows[0] || null;

            if (!dbUser) {
                const existing = await queryable.query(
                    'SELECT * FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1 FOR UPDATE',
                    [normalizedEmail]
                );
                dbUser = existing.rows[0] || null;
            }
        }
    }

    if (dbUser && !dbUser.avatar_url && picture) {
        await queryable.query(
            'UPDATE users SET avatar_url = $1 WHERE username = $2',
            [picture, dbUser.username]
        );
        dbUser.avatar_url = picture;
    }

    if (!dbUser) throw new Error('Could not create or locate the Google user.');

    const loginTimestamps = await queryable.query(
        `UPDATE users
         SET previous_login_at = last_login_at, last_login_at = NOW()
         WHERE username = $1
         RETURNING previous_login_at, last_login_at`,
        [dbUser.username]
    );
    dbUser.previous_login_at = loginTimestamps.rows[0].previous_login_at;
    dbUser.last_login_at = loginTimestamps.rows[0].last_login_at;

    const sessionToken = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + (
        rememberMe ? 30 * 24 * 60 * 60 * 1000 : SESSION_ABSOLUTE_TIMEOUT_MS
    ));

    await queryable.query('DELETE FROM sessions WHERE username = $1', [dbUser.username]);
    await queryable.query(
        `INSERT INTO sessions (username, token, last_activity, created_at, expires_at)
         VALUES ($1, $2, NOW(), NOW(), $3)`,
            [dbUser.username, hashSessionToken(sessionToken), expiresAt]
    );

    return {
        success: true,
        user: {
            username: dbUser.username,
            fullName: dbUser.full_name,
            email: dbUser.email || normalizedEmail,
            balance: Number(dbUser.balance),
            status: dbUser.status || 'active',
            depositHistory: safeParseJSON(dbUser.deposit_history),
            purchaseHistory: safeParseJSON(dbUser.purchase_history),
            avatar: dbUser.avatar_url || null
        },
        sessionToken,
        expiresAt: expiresAt.toISOString()
    };
}

function shopGoogleOAuthRedirectUri() {
    const baseUrl = (process.env.BASE_URL || 'https://buyoptimizertyoncao.onrender.com').trim().replace(/\/+$/, '');
    return `${baseUrl}/api/auth/google/callback`;
}

function getShopGoogleStateCookie(req) {
    const cookieHeader = req.get('Cookie') || '';
    for (const cookie of cookieHeader.split(';')) {
        const separator = cookie.indexOf('=');
        if (separator > 0 && cookie.slice(0, separator).trim() === 'tyon_google_oauth_state') {
            return cookie.slice(separator + 1).trim();
        }
    }
    return null;
}

function getAllowedShopGoogleReturnOrigin(value) {
    if (typeof value !== 'string' || value.length > 255 || !CORS_ALLOWED_ORIGIN_SET.has(value)) return null;
    try {
        const parsed = new URL(value);
        return parsed.origin === value ? value : null;
    } catch {
        return null;
    }
}

function parseShopGoogleRedirectState(value) {
    if (typeof value !== 'string') return null;
    const match = /^([a-f0-9]{64})\.([01])\.([a-f0-9]{2,510})$/.exec(value);
    if (!match || match[3].length % 2 !== 0) return null;
    const returnOrigin = Buffer.from(match[3], 'hex').toString('utf8');
    if (Buffer.from(returnOrigin, 'utf8').toString('hex') !== match[3] ||
        !getAllowedShopGoogleReturnOrigin(returnOrigin)) return null;
    return { challengeId: match[1], rememberMe: match[2] === '1', returnOrigin };
}

function redirectShopGoogleAuthError(res, returnOrigin, errorCode) {
    const target = new URL('/auth.html', returnOrigin);
    target.hash = new URLSearchParams({ google_error: errorCode }).toString();
    return res.redirect(302, target.href);
}

app.get('/api/shop-auth/google/start', shopGoogleChallengeLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const returnOrigin = getAllowedShopGoogleReturnOrigin(req.query.return_origin);
    if (!returnOrigin) {
        return res.status(400).type('text').send('Địa chỉ quay lại đăng nhập không hợp lệ.');
    }
    if (!shopGoogleClient || !SHOP_GOOGLE_CLIENT_ID || !SHOP_GOOGLE_CLIENT_SECRET) {
        return redirectShopGoogleAuthError(res, returnOrigin, 'not_configured');
    }

    const challengeId = crypto.randomBytes(32).toString('hex');
    const nonce = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + SHOP_GOOGLE_CHALLENGE_TTL_MS);
    const rememberMe = req.query.remember_me === '1';

    try {
        await pool.query(
            `DELETE FROM public.google_login_challenges
             WHERE expires_at <= NOW()
                OR consumed_at <= NOW() - INTERVAL '1 day'`
        );
        await pool.query(
            `INSERT INTO public.google_login_challenges
                (challenge_id_hash, nonce_hash, expires_at)
             VALUES ($1, $2, $3)`,
            [hashShopGoogleValue(challengeId), hashShopGoogleValue(nonce), expiresAt]
        );

        res.cookie('tyon_google_oauth_state', challengeId, {
            httpOnly: true,
            secure: new URL(shopGoogleOAuthRedirectUri()).protocol === 'https:',
            sameSite: 'lax',
            maxAge: SHOP_GOOGLE_CHALLENGE_TTL_MS,
            path: '/api/auth/google/callback'
        });
        const state = `${challengeId}.${rememberMe ? '1' : '0'}.${Buffer.from(returnOrigin, 'utf8').toString('hex')}`;
        const authorizationUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
        authorizationUrl.search = new URLSearchParams({
            client_id: SHOP_GOOGLE_CLIENT_ID,
            redirect_uri: shopGoogleOAuthRedirectUri(),
            response_type: 'code',
            scope: 'openid email profile',
            state,
            nonce,
            prompt: 'select_account'
        }).toString();
        return res.redirect(302, authorizationUrl.href);
    } catch (error) {
        res.clearCookie('tyon_google_oauth_state', { path: '/api/auth/google/callback' });
        console.error('Shop Google OAuth start error:', error.message);
        return redirectShopGoogleAuthError(res, returnOrigin, 'GoogleAuthFailed');
    }
});

app.post('/api/shop-auth/google/challenge', shopGoogleChallengeLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!shopGoogleClient || !SHOP_GOOGLE_CLIENT_ID) {
        return res.status(503).json({ success: false, error: 'Đăng nhập Google chưa được cấu hình.' });
    }

    const challengeId = crypto.randomBytes(32).toString('hex');
    const nonce = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + SHOP_GOOGLE_CHALLENGE_TTL_MS);

    try {
        await pool.query(
            `DELETE FROM public.google_login_challenges
             WHERE expires_at <= NOW()
                OR consumed_at <= NOW() - INTERVAL '1 day'`
        );
        await pool.query(
            `INSERT INTO public.google_login_challenges
                (challenge_id_hash, nonce_hash, expires_at)
             VALUES ($1, $2, $3)`,
            [hashShopGoogleValue(challengeId), hashShopGoogleValue(nonce), expiresAt]
        );
        return res.json({
            success: true,
            challengeId,
            nonce,
            expiresAt: expiresAt.toISOString()
        });
    } catch (error) {
        console.error('Shop Google challenge error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể khởi tạo đăng nhập Google.' });
    }
});

app.post('/api/shop-auth/google/login', shopGoogleLoginLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!shopGoogleClient || !SHOP_GOOGLE_CLIENT_ID) {
        return res.status(503).json({ success: false, error: 'Đăng nhập Google chưa được cấu hình.' });
    }

    const { credential, challengeId, rememberMe } = req.body || {};
    if (typeof credential !== 'string' || credential.length > 10000 ||
        typeof challengeId !== 'string' || !/^[a-f0-9]{64}$/.test(challengeId)) {
        return res.status(400).json({ success: false, error: 'Yêu cầu đăng nhập Google không hợp lệ.' });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        const challengeHash = hashShopGoogleValue(challengeId);
        const { rows: challenges } = await client.query(
            `SELECT nonce_hash
             FROM public.google_login_challenges
             WHERE challenge_id_hash = $1
               AND consumed_at IS NULL
               AND expires_at > NOW()
             FOR UPDATE`,
            [challengeHash]
        );
        if (!challenges.length) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(401).json({
                success: false,
                error: 'Yêu cầu đăng nhập Google đã hết hạn. Vui lòng thử lại.'
            });
        }

        let payload;
        try {
            const ticket = await shopGoogleClient.verifyIdToken({
                idToken: credential,
                audience: SHOP_GOOGLE_CLIENT_ID
            });
            payload = ticket.getPayload();
        } catch {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(401).json({ success: false, error: 'Không xác thực được tài khoản Google.' });
        }

        const email = typeof payload?.email === 'string' ? payload.email.trim().toLowerCase() : '';
        if (typeof payload?.sub !== 'string' || payload.email_verified !== true || !isValidEmail(email) ||
            typeof payload.nonce !== 'string' ||
            !timingSafeHashEquals(challenges[0].nonce_hash, hashShopGoogleValue(payload.nonce))) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(401).json({
                success: false,
                error: 'Thông tin xác thực Google không hợp lệ hoặc đã hết hạn.'
            });
        }

        const { rowCount } = await client.query(
            `UPDATE public.google_login_challenges
             SET consumed_at = NOW()
             WHERE challenge_id_hash = $1
               AND consumed_at IS NULL
               AND expires_at > NOW()`,
            [challengeHash]
        );
        if (rowCount !== 1) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(401).json({
                success: false,
                error: 'Yêu cầu đăng nhập Google đã được sử dụng. Vui lòng thử lại.'
            });
        }

        const result = await createGoogleUserSession(client, {
            email,
            fullName: payload.name,
            picture: typeof payload.picture === 'string' ? payload.picture : null,
            rememberMe: rememberMe === true
        });
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json(result);
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Shop Google login rollback error:', rollbackError.message);
            }
        }
        console.error('Shop Google login error:', error.message);
        return res.status(500).json({ success: false, error: 'Đăng nhập Google thất bại. Vui lòng thử lại.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/shop-auth/google/code-login', shopGoogleLoginLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const origin = req.get('Origin');
    if (!origin || !CORS_ALLOWED_ORIGIN_SET.has(origin) ||
        req.get('X-Requested-With') !== 'XmlHttpRequest') {
        return res.status(403).json({ success: false, error: 'Yêu cầu đăng nhập Google không hợp lệ.' });
    }
    if (!shopGoogleClient || !SHOP_GOOGLE_CLIENT_ID || !SHOP_GOOGLE_CLIENT_SECRET) {
        return res.status(503).json({
            success: false,
            error: 'Đăng nhập Google chưa được cấu hình đầy đủ trên máy chủ.'
        });
    }

    const { code, challengeId, state, rememberMe } = req.body || {};
    if (typeof code !== 'string' || !code || code.length > 4096 ||
        typeof challengeId !== 'string' || !/^[a-f0-9]{64}$/.test(challengeId) ||
        state !== challengeId || typeof rememberMe !== 'boolean') {
        return res.status(400).json({ success: false, error: 'Yêu cầu đăng nhập Google không hợp lệ.' });
    }

    const challengeHash = hashShopGoogleValue(challengeId);
    let client;
    let transactionOpen = false;
    try {
        const { rows: pendingChallenges } = await pool.query(
            `SELECT challenge_id_hash
             FROM public.google_login_challenges
             WHERE challenge_id_hash = $1
               AND consumed_at IS NULL
               AND expires_at > NOW()`,
            [challengeHash]
        );
        if (!pendingChallenges.length) {
            return res.status(401).json({
                success: false,
                error: 'Yêu cầu đăng nhập Google đã hết hạn. Vui lòng thử lại.'
            });
        }

        const controller = new AbortController();
        const tokenTimeout = setTimeout(() => controller.abort(), 15000);
        let tokenResponse;
        let tokenData;
        try {
            tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: new URLSearchParams({
                    code,
                    client_id: SHOP_GOOGLE_CLIENT_ID,
                    client_secret: SHOP_GOOGLE_CLIENT_SECRET,
                    redirect_uri: origin,
                    grant_type: 'authorization_code'
                }),
                signal: controller.signal
            });
            tokenData = await tokenResponse.json();
        } finally {
            clearTimeout(tokenTimeout);
        }

        if (!tokenResponse.ok || typeof tokenData?.id_token !== 'string') {
            console.warn('Shop Google code exchange rejected:', tokenData?.error || tokenResponse.status);
            return res.status(401).json({
                success: false,
                error: 'Google không xác thực được tài khoản. Vui lòng thử lại.'
            });
        }

        let payload;
        try {
            const ticket = await shopGoogleClient.verifyIdToken({
                idToken: tokenData.id_token,
                audience: SHOP_GOOGLE_CLIENT_ID
            });
            payload = ticket.getPayload();
        } catch {
            return res.status(401).json({ success: false, error: 'Không xác thực được tài khoản Google.' });
        }

        const email = typeof payload?.email === 'string' ? payload.email.trim().toLowerCase() : '';
        if (typeof payload?.sub !== 'string' || payload.email_verified !== true || !isValidEmail(email)) {
            return res.status(401).json({
                success: false,
                error: 'Thông tin xác thực Google không hợp lệ.'
            });
        }

        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        const { rows: challenges } = await client.query(
            `SELECT challenge_id_hash
             FROM public.google_login_challenges
             WHERE challenge_id_hash = $1
               AND consumed_at IS NULL
               AND expires_at > NOW()
             FOR UPDATE`,
            [challengeHash]
        );
        if (!challenges.length) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(401).json({
                success: false,
                error: 'Yêu cầu đăng nhập Google đã hết hạn. Vui lòng thử lại.'
            });
        }

        const { rowCount } = await client.query(
            `UPDATE public.google_login_challenges
             SET consumed_at = NOW()
             WHERE challenge_id_hash = $1
               AND consumed_at IS NULL
               AND expires_at > NOW()`,
            [challengeHash]
        );
        if (rowCount !== 1) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(401).json({
                success: false,
                error: 'Yêu cầu đăng nhập Google đã được sử dụng. Vui lòng thử lại.'
            });
        }

        const result = await createGoogleUserSession(client, {
            email,
            fullName: payload.name,
            picture: typeof payload.picture === 'string' ? payload.picture : null,
            rememberMe
        });
        await client.query('COMMIT');
        transactionOpen = false;
        return res.json(result);
    } catch (error) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Shop Google code login rollback error:', rollbackError.message);
            }
        }
        console.error('Shop Google code login error:', error.message);
        return res.status(500).json({ success: false, error: 'Đăng nhập Google thất bại. Vui lòng thử lại.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/auth/google/callback', async (req, res) => {
    if (req.query.state !== undefined) {
        if (typeof req.query.state !== 'string') {
            return res.status(400).type('text').send('Yêu cầu đăng nhập Google không hợp lệ hoặc đã hết hạn.');
        }
        const state = parseShopGoogleRedirectState(req.query.state);
        if (!state) return res.status(400).type('text').send('Yêu cầu đăng nhập Google không hợp lệ hoặc đã hết hạn.');
        if (getShopGoogleStateCookie(req) !== state.challengeId) {
            return res.status(400).type('text').send('Yêu cầu đăng nhập Google không khớp với trình duyệt này.');
        }

        res.set('Cache-Control', 'no-store');
        res.set('Referrer-Policy', 'no-referrer');
        res.clearCookie('tyon_google_oauth_state', { path: '/api/auth/google/callback' });
        let client;
        let transactionOpen = false;
        try {
            client = await pool.connect();
            await client.query('BEGIN');
            transactionOpen = true;

            const { rows: challenges } = await client.query(
                `SELECT nonce_hash
                 FROM public.google_login_challenges
                 WHERE challenge_id_hash = $1
                   AND consumed_at IS NULL
                   AND expires_at > NOW()
                 FOR UPDATE`,
                [hashShopGoogleValue(state.challengeId)]
            );
            if (!challenges.length) {
                await client.query('ROLLBACK');
                transactionOpen = false;
                return redirectShopGoogleAuthError(res, state.returnOrigin, 'GoogleAuthFailed');
            }

            if (typeof req.query.error === 'string') {
                await client.query(
                    `UPDATE public.google_login_challenges
                     SET consumed_at = NOW()
                     WHERE challenge_id_hash = $1`,
                    [hashShopGoogleValue(state.challengeId)]
                );
                await client.query('COMMIT');
                transactionOpen = false;
                return redirectShopGoogleAuthError(
                    res,
                    state.returnOrigin,
                    req.query.error === 'access_denied' ? 'access_denied' : 'GoogleAuthFailed'
                );
            }

            const code = req.query.code;
            if (typeof code !== 'string' || !code || code.length > 4096 ||
                !SHOP_GOOGLE_CLIENT_ID || !SHOP_GOOGLE_CLIENT_SECRET) {
                await client.query('ROLLBACK');
                transactionOpen = false;
                return redirectShopGoogleAuthError(res, state.returnOrigin, 'GoogleAuthFailed');
            }

            const controller = new AbortController();
            const tokenTimeout = setTimeout(() => controller.abort(), 15000);
            let tokenResponse;
            let tokenData;
            try {
                tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: new URLSearchParams({
                        code,
                        client_id: SHOP_GOOGLE_CLIENT_ID,
                        client_secret: SHOP_GOOGLE_CLIENT_SECRET,
                        redirect_uri: shopGoogleOAuthRedirectUri(),
                        grant_type: 'authorization_code'
                    }),
                    signal: controller.signal
                });
                tokenData = await tokenResponse.json();
            } finally {
                clearTimeout(tokenTimeout);
            }

            if (!tokenResponse.ok || typeof tokenData?.id_token !== 'string') {
                throw new Error(`Google token exchange rejected: ${tokenData?.error || tokenResponse.status}`);
            }

            const ticket = await shopGoogleClient.verifyIdToken({
                idToken: tokenData.id_token,
                audience: SHOP_GOOGLE_CLIENT_ID
            });
            const payload = ticket.getPayload();
            const email = typeof payload?.email === 'string' ? payload.email.trim().toLowerCase() : '';
            if (typeof payload?.sub !== 'string' || payload.email_verified !== true || !isValidEmail(email) ||
                typeof payload.nonce !== 'string' ||
                !timingSafeHashEquals(challenges[0].nonce_hash, hashShopGoogleValue(payload.nonce))) {
                throw new Error('Google identity or nonce verification failed.');
            }

            const { rowCount } = await client.query(
                `UPDATE public.google_login_challenges
                 SET consumed_at = NOW()
                 WHERE challenge_id_hash = $1
                   AND consumed_at IS NULL
                   AND expires_at > NOW()`,
                [hashShopGoogleValue(state.challengeId)]
            );
            if (rowCount !== 1) throw new Error('Google OAuth challenge was already consumed.');

            const tempToken = crypto.randomBytes(32).toString('hex');
            await client.query(
                `INSERT INTO google_temp_tokens (token, email, full_name, expires_at)
                 VALUES ($1, $2, $3, $4)`,
                [
                    tempToken,
                    email,
                    typeof payload.name === 'string' ? payload.name : email.split('@')[0],
                    new Date(Date.now() + 5 * 60 * 1000)
                ]
            );
            await client.query('COMMIT');
            transactionOpen = false;

            const returnUrl = new URL('/auth.html', state.returnOrigin);
            returnUrl.hash = new URLSearchParams({
                google_ticket: tempToken,
                remember_me: state.rememberMe ? '1' : '0'
            }).toString();
            return res.redirect(302, returnUrl.href);
        } catch (error) {
            if (client && transactionOpen) {
                try {
                    await client.query('ROLLBACK');
                } catch (rollbackError) {
                    console.error('Shop Google OAuth rollback error:', rollbackError.message);
                }
            }
            console.error('Shop Google OAuth callback error:', error.message);
            return redirectShopGoogleAuthError(res, state.returnOrigin, 'GoogleAuthFailed');
        } finally {
            if (client) client.release();
        }
    }

    return res.status(400).type('text').send('Yêu cầu đăng nhập Google cần state hợp lệ và gắn với phiên trình duyệt.');
});

app.post('/api/user/google-me', async (req, res) => {
    try {
        const { token, rememberMe } = req.body || {};
        if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) {
            return res.status(400).json({ success: false, error: 'Token Google không hợp lệ.' });
        }
        
        const { rows: tempRows } = await pool.query(
            'SELECT * FROM google_temp_tokens WHERE token = $1 AND expires_at > NOW()',
            [token]
        );

        if (tempRows.length === 0) {
            return res.status(401).json({ success: false, error: 'Token Google không hợp lệ hoặc đã hết hạn' });
        }
        const { email, full_name: fullName, picture } = tempRows[0];
        const { rowCount } = await pool.query(
            'DELETE FROM google_temp_tokens WHERE token = $1 AND expires_at > NOW()',
            [token]
        );
        if (rowCount !== 1) {
            return res.status(401).json({ success: false, error: 'Token Google đã được sử dụng hoặc hết hạn' });
        }

        const result = await createGoogleUserSession(pool, {
            email,
            fullName,
            picture,
            rememberMe: rememberMe === true
        });
        return res.json(result);
    } catch (err) {
        console.error('Google login error:', err);
        return res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 31: PAYMENT GATEWAYS (SePay)
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/sepay-create-order', requireUserSession, requireActiveUser, async (req, res) => {
    try {
        const amount = Number(req.body && req.body.amount);
        if (!Number.isSafeInteger(amount) || amount < 10000 || amount > 50000000) {
            return res.status(400).json({ success: false, error: 'Số tiền phải từ 10.000đ đến 50.000.000đ.' });
        }
        if (!SEPAY_CHECKOUT_CONFIGURED) {
            return res.status(503).json({
                success: false,
                error: 'SePay Checkout chưa được cấu hình. Hãy kiểm tra SEPAY_MERCHANT_ID, SEPAY_MERCHANT_SECRET, SEPAY_PG_IPN_SECRET và SEPAY_CHECKOUT_ENV trên máy chủ.'
            });
        }
        if (SEPAY_CHECKOUT_ENV_SETTING &&
            SEPAY_SECRET_ENV &&
            SEPAY_CHECKOUT_ENV_SETTING !== SEPAY_SECRET_ENV) {
            return res.status(503).json({
                success: false,
                error: `Biến SEPAY_CHECKOUT_ENV=${SEPAY_CHECKOUT_ENV_SETTING} không khớp với Secret Key đang dùng (${SEPAY_SECRET_ENV}). Cập nhật đúng hai giá trị hoặc xoá SEPAY_CHECKOUT_ENV để tự nhận diện.`
            });
        }
        const { rows: users } = await pool.query(
            'SELECT id, username FROM users WHERE LOWER(username) = LOWER($1)',
            [req.username]
        );
        if (!users.length) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng.' });
        }
        const userId = String(users[0].id);
        if (!/^\d+$/.test(userId)) {
            throw new Error('Invalid numeric user ID for SePay order.');
        }
        let paymentCode;
        let orderCode;
        let expiresAt;
        for (let attempt = 0; attempt < 3; attempt += 1) {
            paymentCode = `PAY${crypto.randomBytes(9).toString('hex').toUpperCase().slice(0, 17)}`;
            orderCode = `SEP${userId}T${Date.now() + attempt}`;
            const { rows } = await pool.query(
                `INSERT INTO payment_intents (gateway, order_code, payment_code, username, amount, status, expires_at)
                 VALUES ('sepay', $1, $2, $3, $4, 'pending', NOW() + INTERVAL '30 minutes')
                 ON CONFLICT DO NOTHING
                 RETURNING expires_at`,
                [orderCode, paymentCode, req.username, amount]
            );
            if (rows.length) {
                expiresAt = rows[0].expires_at;
                break;
            }
        }
        if (!expiresAt) throw new Error('Unable to allocate a unique SePay order code.');
        const requestedCallbackOrigin = getAllowedShopGoogleReturnOrigin(req.get('Origin'));
        const requestedCallbackUrl = requestedCallbackOrigin
            ? new URL(requestedCallbackOrigin)
            : null;
        const frontendCallbackUrl = new URL(FRONTEND_URL);
        const isLocalHttpOrigin = url =>
            url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname);
        const callbackOrigin = requestedCallbackUrl &&
            (requestedCallbackUrl.protocol === 'https:' || isLocalHttpOrigin(requestedCallbackUrl))
            ? requestedCallbackUrl.origin
            : frontendCallbackUrl.origin;
        const selectedCallbackUrl = new URL(callbackOrigin);
        if (selectedCallbackUrl.protocol !== 'https:' && !isLocalHttpOrigin(selectedCallbackUrl)) {
            throw new Error('SePay checkout callbacks must use HTTPS or an allowlisted localhost origin.');
        }
        if (req.get('Origin') && callbackOrigin !== req.get('Origin')) {
            console.warn('SePay Checkout: using the configured HTTPS frontend callback because the request origin is not an allowed callback origin.');
        }
        const callbackUrl = paymentStatus => {
            const url = new URL('/user/deposit.html', callbackOrigin);
            url.searchParams.set('payment', paymentStatus);
            return url.toString();
        };
        console.info(`SePay checkout order created: ${orderCode}; callback origin: ${callbackOrigin}`);
        // SePay's SDK signs allowed fields in insertion order.
        const checkoutFields = {
            operation: 'PURCHASE',
            payment_method: 'BANK_TRANSFER',
            order_invoice_number: orderCode,
            order_amount: amount,
            currency: 'VND',
            order_description: `Nap tien vi ${users[0].username} (UID ${userId})`,
            customer_id: userId,
            success_url: callbackUrl('success'),
            error_url: callbackUrl('error'),
            cancel_url: callbackUrl('cancel'),
            merchant: SEPAY_MERCHANT_ID
        };
        const signedFieldAllowlist = new Set(SEPAY_CHECKOUT_SIGNATURE_FIELDS);
        const signedFields = Object.entries(checkoutFields)
            .filter(([field, value]) => signedFieldAllowlist.has(field) && value !== undefined)
            .map(([field, value]) => `${field}=${value}`);
        const signature = crypto.createHmac('sha256', SEPAY_MERCHANT_SECRET)
            .update(signedFields.join(','))
            .digest('base64');
        checkoutFields.signature = signature;
        const checkoutUrl = SEPAY_CHECKOUT_ENV === 'sandbox'
            ? 'https://pay-sandbox.sepay.vn/v1/checkout/init'
            : 'https://pay.sepay.vn/v1/checkout/init';
        return res.json({
            success: true,
            orderCode,
            paymentCode,
            amount,
            checkoutUrl,
            checkoutFields,
            expiresAt,
        });
    } catch (error) {
        console.error('SePay create order error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tạo lệnh nạp SePay.' });
    }
});

app.get('/api/sepay/checkout-status', requireUserSession, async (req, res) => {
    const secretPrefix = SEPAY_MERCHANT_SECRET
        ? SEPAY_MERCHANT_SECRET.startsWith('spsk_live_')
            ? 'spsk_live_*'
            : SEPAY_MERCHANT_SECRET.startsWith('spsk_test_')
                ? 'spsk_test_*'
                : 'unknown'
        : 'missing';
    return res.json({
        success: true,
        configured: SEPAY_CHECKOUT_CONFIGURED,
        environment: SEPAY_CHECKOUT_ENV,
        environmentSetting: SEPAY_CHECKOUT_ENV_SETTING || null,
        environmentFromSecret: SEPAY_SECRET_ENV || null,
        merchantIdConfigured: Boolean(SEPAY_MERCHANT_ID),
        merchantIdPrefix: SEPAY_MERCHANT_ID ? `${SEPAY_MERCHANT_ID.slice(0, 8)}*` : null,
        merchantSecretPrefix: secretPrefix,
        ipnSecretConfigured: Boolean(SEPAY_PG_IPN_SECRET),
        checkoutUrl: SEPAY_CHECKOUT_ENV === 'sandbox'
            ? 'https://pay-sandbox.sepay.vn/v1/checkout/init'
            : 'https://pay.sepay.vn/v1/checkout/init',
        frontendUrl: FRONTEND_URL
    });
});

app.post('/api/sepay-payment-ipn', async (req, res) => {
    if (!SEPAY_PG_IPN_SECRET) {
        console.error('SePay Checkout IPN rejected: SEPAY_PG_IPN_SECRET is not configured.');
        return res.status(503).json({ success: false, error: 'SePay Checkout IPN chưa được cấu hình.' });
    }
    if (!safeCompareToken(String(req.get('X-Secret-Key') || ''), SEPAY_PG_IPN_SECRET)) {
        console.warn('SePay Checkout IPN rejected: X-Secret-Key does not match the configured IPN secret.');
        return res.status(401).json({ success: false, error: 'Thông tin xác thực IPN không hợp lệ.' });
    }

    try {
        const payload = req.body;
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
            console.warn('SePay Checkout IPN rejected: request body is not a JSON object.');
            return res.status(400).json({ success: false, error: 'Dữ liệu IPN không hợp lệ.' });
        }
        const notificationType = String(payload.notification_type || '').trim().toUpperCase();
        if (notificationType !== 'ORDER_PAID') {
            console.info(`SePay Checkout IPN ignored: notification=${notificationType || 'missing'}`);
            return res.status(200).json({ success: true, message: 'Ignored notification' });
        }

        const order = payload.order;
        const transaction = payload.transaction;
        if (!order || typeof order !== 'object' || Array.isArray(order) ||
            !transaction || typeof transaction !== 'object' || Array.isArray(transaction)) {
            console.warn('SePay Checkout IPN rejected: missing order or transaction object.');
            return res.status(400).json({ success: false, error: 'Dữ liệu giao dịch IPN không đầy đủ.' });
        }
        const orderCode = String(order && order.order_invoice_number || '').trim().toUpperCase();
        const transactionId = String(transaction && (transaction.transaction_id || transaction.id) || '').trim();
        const orderAmount = Number(order && order.order_amount);
        const transactionAmount = Number(transaction && transaction.transaction_amount);
        const invalidFields = [];
        if (!SEPAY_ORDER_CODE_PATTERN.test(orderCode)) invalidFields.push('order_invoice_number');
        if (!transactionId || transactionId.length > 200) invalidFields.push('transaction_id');
        if (!Number.isSafeInteger(orderAmount) || orderAmount <= 0) invalidFields.push('order_amount');
        if (!Number.isSafeInteger(transactionAmount) || transactionAmount !== orderAmount) invalidFields.push('transaction_amount');
        const orderCurrency = String(order.order_currency || transaction.transaction_currency || '').trim().toUpperCase();
        if (orderCurrency !== 'VND') invalidFields.push('order_currency');
        const transactionCurrency = String(transaction.transaction_currency || orderCurrency || '').trim().toUpperCase();
        if (transactionCurrency !== 'VND') invalidFields.push('transaction_currency');
        if (String(order.order_status || '').trim().toUpperCase() !== 'CAPTURED') invalidFields.push('order_status');
        if (String(transaction.transaction_status || '').trim().toUpperCase() !== 'APPROVED') invalidFields.push('transaction_status');
        if (invalidFields.length) {
            const loggedOrderCode = SEPAY_ORDER_CODE_PATTERN.test(orderCode)
                ? orderCode
                : 'invalid';
            console.warn(`SePay Checkout IPN rejected: order=${loggedOrderCode} invalid=${invalidFields.join(',')}`);
            return res.status(400).json({ success: false, error: 'Thông tin giao dịch IPN không hợp lệ.' });
        }

        const result = await applyWalletDeposit({
            orderCode,
            transactionId,
            amount: transactionAmount,
            payload
        });
        if (result.status !== 'credited' && result.status !== 'duplicate') {
            console.warn(`SePay Checkout IPN for ${orderCode} was not credited: ${result.status}`);
        } else {
            console.info(`SePay Checkout IPN processed: order=${orderCode} status=${result.status}`);
        }
        return res.status(200).json({ success: true, status: result.status });
    } catch (error) {
        console.error('SePay Checkout IPN error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể xử lý thông báo thanh toán SePay.' });
    }
});

const SEPAY_ORDER_DETAIL_CACHE_MS = 10000;
const sepayOrderDetailCache = new Map();
const sepayOrderDetailRequests = new Map();

async function fetchSePayOrderDetail(orderCode) {
    const now = Date.now();
    for (const [cachedCode, cached] of sepayOrderDetailCache) {
        if (cached.expiresAt <= now) sepayOrderDetailCache.delete(cachedCode);
    }

    const cached = sepayOrderDetailCache.get(orderCode);
    if (cached && cached.expiresAt > now) return cached.data;
    const inFlight = sepayOrderDetailRequests.get(orderCode);
    if (inFlight) return inFlight;

    const apiOrigin = SEPAY_CHECKOUT_ENV === 'sandbox'
        ? 'https://pgapi-sandbox.sepay.vn'
        : 'https://pgapi.sepay.vn';
    const url = `${apiOrigin}/v1/order/detail/${encodeURIComponent(orderCode)}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 8000);
    const request = (async () => {
        try {
            const response = await fetch(url, {
                method: 'GET',
                headers: {
                    Authorization: `Basic ${Buffer.from(`${SEPAY_MERCHANT_ID}:${SEPAY_MERCHANT_SECRET}`).toString('base64')}`,
                    Accept: 'application/json'
                },
                cache: 'no-store',
                signal: controller.signal
            });
            if (!response.ok) {
                throw new Error(`SePay order detail API returned HTTP ${response.status}.`);
            }
            let body;
            try {
                body = await response.json();
            } catch {
                throw new Error('SePay order detail API returned invalid JSON.');
            }
            if (!body || !body.data || typeof body.data !== 'object' || Array.isArray(body.data)) {
                throw new Error('SePay order detail API returned an invalid order.');
            }
            return {
                id: body.data.id || null,
                order_id: body.data.order_id || null,
                order_invoice_number: body.data.order_invoice_number || null,
                order_status: body.data.order_status || null,
                order_amount: body.data.order_amount,
                order_currency: body.data.order_currency || null
            };
        } finally {
            clearTimeout(timeoutId);
        }
    })();
    sepayOrderDetailRequests.set(orderCode, request);
    try {
        const data = await request;
        sepayOrderDetailCache.set(orderCode, {
            data,
            expiresAt: Date.now() + SEPAY_ORDER_DETAIL_CACHE_MS
        });
        return data;
    } finally {
        if (sepayOrderDetailRequests.get(orderCode) === request) {
            sepayOrderDetailRequests.delete(orderCode);
        }
    }
}

async function reconcilePendingSepayIntent(intent) {
    const orderCode = String(intent.order_code || '').trim().toUpperCase();
    const providerOrder = await fetchSePayOrderDetail(orderCode);
    const providerInvoice = String(providerOrder.order_invoice_number || '').trim().toUpperCase();
    if (providerInvoice !== orderCode) {
        throw new Error('SePay order detail invoice does not match the pending intent.');
    }
    if (String(providerOrder.order_status || '').trim().toUpperCase() !== 'CAPTURED') return;

    const amount = Number(providerOrder.order_amount);
    const currency = String(providerOrder.order_currency || '').trim().toUpperCase();
    if (!Number.isSafeInteger(amount) || amount <= 0 ||
        amount !== Number(intent.amount) || currency !== 'VND') {
        await pool.query(
            "UPDATE payment_intents SET status = 'review' WHERE id = $1 AND status IN ('pending', 'expired')",
            [intent.id]
        );
        console.warn(`SePay order detail requires review: order=${orderCode} invalid amount or currency.`);
        return;
    }

    const providerOrderId = String(providerOrder.id || providerOrder.order_id || orderCode).trim();
    const result = await applyWalletDeposit({
        orderCode,
        transactionId: `sepay-order-detail:${providerOrderId}`,
        amount,
        payload: {
            source: 'sepay-order-detail',
            order: {
                id: providerOrder.id || null,
                order_id: providerOrder.order_id || null,
                order_invoice_number: providerInvoice,
                order_status: 'CAPTURED',
                order_amount: providerOrder.order_amount,
                order_currency: currency
            }
        }
    });
    console.info(`SePay order detail reconciliation: order=${orderCode} status=${result.status}`);
}

async function claimPendingSepayIntents(limit) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const { rows } = await client.query(
            `WITH candidates AS (
                SELECT id
                FROM public.payment_intents
                WHERE gateway = 'sepay'
                  AND status = 'pending'
                  AND expires_at > NOW() - INTERVAL '24 hours'
                  AND (reconciliation_checked_at IS NULL
                       OR reconciliation_checked_at <= NOW() - INTERVAL '1 minute')
                ORDER BY reconciliation_checked_at NULLS FIRST, created_at ASC, id ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE public.payment_intents AS intent
            SET reconciliation_checked_at = NOW()
            FROM candidates
            WHERE intent.id = candidates.id
            RETURNING intent.id, intent.order_code, intent.amount, intent.expires_at`,
            [limit]
        );
        await client.query('COMMIT');
        return rows;
    } catch (error) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) { console.error('SePay reconciliation claim rollback failed:', rollbackError.message); }
        throw error;
    } finally {
        client.release();
    }
}

let sepayReconciliationSweepRunning = false;
async function runSepayReconciliationSweep() {
    if (!SEPAY_CHECKOUT_CONFIGURED || sepayReconciliationSweepRunning) return;
    sepayReconciliationSweepRunning = true;
    try {
        const intents = await claimPendingSepayIntents(10);
        for (let index = 0; index < intents.length; index += 3) {
            await Promise.all(intents.slice(index, index + 3).map(async intent => {
                try {
                    await reconcilePendingSepayIntent(intent);
                } catch (error) {
                    console.error(`Scheduled SePay reconciliation failed for ${intent.order_code}:`, error.message);
                }
            }));
        }
    } catch (error) {
        console.error('SePay reconciliation sweep failed:', error.message);
    } finally {
        sepayReconciliationSweepRunning = false;
    }
}

app.get('/api/user/deposit-intents', requireUserSession, async (req, res) => {
    try {
        res.set('Cache-Control', 'no-store');
        const requestedLimit = Number(req.query.limit);
        const limit = Number.isSafeInteger(requestedLimit) && requestedLimit > 0
            ? Math.min(requestedLimit, 80)
            : 10;
        const { rows } = await pool.query(
            `SELECT order_code, payment_code, amount, created_at,
                    CASE WHEN status = 'pending' AND expires_at <= NOW() THEN 'expired' ELSE status END AS status,
                    expires_at, paid_at
             FROM payment_intents
             WHERE gateway = 'sepay' AND LOWER(username) = LOWER($1)
             ORDER BY id DESC
             LIMIT $2`,
            [req.username, limit]
        );
        return res.json({ success: true, deposits: rows });
    } catch (error) {
        console.error('Deposit intents error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách lệnh nạp.' });
    }
});

app.get('/api/user/deposit-intents/:orderCode', requireUserSession, async (req, res) => {
    try {
        const orderCode = String(req.params.orderCode || '').trim().toUpperCase();
        let { rows } = await pool.query(
            `SELECT id, order_code, payment_code, amount, status AS stored_status,
                    CASE WHEN status = 'pending' AND expires_at <= NOW() THEN 'expired' ELSE status END AS status,
                    expires_at, paid_at
             FROM payment_intents
             WHERE gateway = 'sepay' AND order_code = $1 AND LOWER(username) = LOWER($2)`,
            [orderCode, req.username]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy lệnh nạp.' });

        const intent = rows[0];
        let providerCheck = 'not-needed';
        if (['pending', 'expired'].includes(intent.stored_status) && SEPAY_CHECKOUT_CONFIGURED) {
            providerCheck = 'checked';
            try {
                await reconcilePendingSepayIntent(intent);
                ({ rows } = await pool.query(
                    `SELECT id, order_code, payment_code, amount, status AS stored_status,
                            CASE WHEN status = 'pending' AND expires_at <= NOW() THEN 'expired' ELSE status END AS status,
                            expires_at, paid_at
                     FROM payment_intents
                     WHERE gateway = 'sepay' AND order_code = $1 AND LOWER(username) = LOWER($2)`,
                    [orderCode, req.username]
                ));
            } catch (error) {
                providerCheck = 'unavailable';
                console.error(`SePay order detail reconciliation failed for ${orderCode}:`, error.message);
            }
        }
        delete rows[0].stored_status;
        return res.json({ success: true, deposit: rows[0], providerCheck });
    } catch (error) {
        console.error('Deposit status error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải trạng thái lệnh nạp.' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 32: BUY PRODUCT & DOWNLOAD
   ═══════════════════════════════════════════════════════════════════════════ */

const TYON_SHOP_PRODUCT_PRICES = Object.freeze({
    1: 0, 35: 550000, 34: 500000, 32: 450000, 14: 400000, 33: 350000,
    6: 300000, 5: 250000, 4: 200000, 3: 150000, 2: 100000, 15: 125000,
    16: 125000, 10: 50000, 20: 175000, 28: 70000, 31: 35000,
    17: 60000, 21: 25000, 18: 15000, 19: 75000, 12: 25000,
    13: 5000, 29: 40000, 30: 25000, 25: 75000, 26: 150000,
    27: 150000, 22: 250000, 23: 150000, 24: 350000
});

const TYON_SHOP_PUBLIC_PRODUCTS = Object.freeze([
    { id: 1, name: 'Hướng dẫn cài Regmouse PC', price: 0, type: 'pc', description: 'Hướng dẫn cài công thức PC cơ bản.' },
    { id: 35, name: 'Regmouse V9', price: 550000, type: 'pc', description: 'Nhẹ tâm, fix lố, fix rung, bám đầu, đầm tâm và giảm lag.' },
    { id: 34, name: 'Regmouse V8', price: 500000, type: 'pc', description: 'Nhẹ tâm, fix lố, fix rung, bám đầu, đầm tâm và giảm lag.' },
    { id: 32, name: 'Regmouse V7', price: 450000, type: 'pc', description: 'Nhẹ tâm, fix lố, fix rung, bám đầu và giảm lag.' },
    { id: 14, name: 'Regmouse V6', price: 400000, type: 'pc', description: 'Nhẹ tâm, fix rung, bám đầu và giảm lag.' },
    { id: 33, name: 'RegMouse V5.1', price: 350000, type: 'pc', description: 'Fix lố nhạy cao, bám đầu và giảm lag.' },
    { id: 6, name: 'RegMouse V5', price: 300000, type: 'pc', description: 'Nhẹ tâm, fix rung, bám đầu và giảm lag.' },
    { id: 5, name: 'Regmouse V4', price: 250000, type: 'pc', description: 'Nhẹ tâm, fix rung, bám đầu và giảm lag.' },
    { id: 4, name: 'Regmouse V3', price: 200000, type: 'pc', description: 'Nhẹ tâm, fix rung và bám đầu.' },
    { id: 3, name: 'Regmouse V2', price: 150000, type: 'pc', description: 'Công thức Regmouse cơ bản.' },
    { id: 2, name: 'Regmouse V1', price: 100000, type: 'pc', description: 'Công thức Regmouse cơ bản.' },
    { id: 15, name: 'Regmouse V1.1', price: 125000, type: 'pc', description: 'Nhẹ tâm và fix rung.' },
    { id: 16, name: 'Sensiviti BlueStack & Msi', price: 125000, type: 'pc', description: 'Tối ưu độ nhạy cho BlueStacks và MSI.' },
    { id: 10, name: 'File Tool UpWin 10&11', price: 50000, type: 'pc', description: 'Hỗ trợ lên hoặc xuống Windows 10 và Windows 11.' },
    { id: 20, name: 'Platinum+Optimizer V9.1, 2, 3 & platinum+ toolbox V1.1', price: 175000, type: 'pc', description: 'Tăng độ mượt, bung hiệu năng và hỗ trợ fix lag chuyên sâu.' },
    { id: 28, name: 'Platinum+Optimizer V9.4 & platinum+ toolbox V1.2', price: 70000, type: 'pc', description: 'Tăng hiệu năng, giảm lag và hỗ trợ GPU.' },
    { id: 31, name: 'Platinum+Optimizer V9.5', price: 35000, type: 'pc', description: 'Tăng hiệu năng, giảm lag và hỗ trợ GPU.' },
    { id: 17, name: 'Extreme Power Tweaks', price: 60000, type: 'pc', description: 'Tinh chỉnh Timer Resolution và chế độ tiết kiệm điện ổ cứng.' },
    { id: 21, name: 'Cmd Tweak Boost FPS+', price: 25000, type: 'pc', description: 'Mở khóa các tinh chỉnh kiểm soát hiệu suất và FPS.' },
    { id: 18, name: 'Reduce Ping', price: 15000, type: 'pc', description: 'Bộ tinh chỉnh hỗ trợ giảm ping.' },
    { id: 19, name: 'Cmd Optimize', price: 75000, type: 'pc', description: 'Các lệnh hỗ trợ tối ưu và tăng hiệu năng máy.' },
    { id: 13, name: 'Text lệnh help Windows', price: 5000, type: 'pc', description: 'Tập lệnh hỗ trợ sửa chữa và khôi phục cài đặt mạng Windows.' },
    { id: 29, name: 'Check PC', price: 40000, type: 'pc', description: 'Công cụ kiểm tra PC và tệp đã xóa.' },
    { id: 30, name: 'Anti cheat', price: 25000, type: 'pc', description: 'Công cụ kiểm tra và xử lý phần mềm có nguy cơ gây hại.' },
    { id: 26, name: 'DPI Super Android', price: 150000, type: 'android', description: 'Tối ưu DPI Android, hỗ trợ fix lố, fix rung và đầm tâm.' },
    { id: 27, name: 'DPI Super IOS', price: 150000, type: 'ios', description: 'Tối ưu DPI iOS, hỗ trợ fix lố, fix rung và đầm tâm.' }
]);

const TYON_SHOP_PUBLIC_PRODUCTS_BY_ID = new Map(
    TYON_SHOP_PUBLIC_PRODUCTS.map(product => [String(product.id), product])
);

app.get('/api/public/stats', async (req, res) => {
    try {
        const { rows } = await pool.query(`
            SELECT
                (SELECT COUNT(*) FROM public.users)::int AS members,
                (SELECT COUNT(*) FROM public.orders
                 WHERE status IN ('paid', 'processing', 'completed'))::int AS orders
        `);
        return res.json({ success: true, data: rows[0] || { members: 0, orders: 0 } });
    } catch (error) {
        console.error('Không thể tải thống kê công khai:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải thống kê công khai.' });
    }
});

app.get('/api/public/events', (req, res) => {
    const eventEnabled = String(process.env.VIDEO_EVENT_ENABLED || 'true').toLowerCase() !== 'false';
    const events = eventEnabled ? [{
        id: 'video-25k',
        title: 'Quay video về TYON CAO — nhận 25.000đ vào ví',
        description: 'Đăng video công khai giới thiệu hoặc trải nghiệm dịch vụ TYONCAO, gửi liên kết để admin duyệt và cộng thưởng vào ví.',
        reward: 25000,
        status: 'active',
        url: '/user/su-kien/quay-video-nhan-tien.html'
    }] : [];
    return res.json({ success: true, data: events });
});

app.get('/api/public/products', (req, res) => {
    const requestedLimit = Number.parseInt(String(req.query.limit || '50'), 10);
    const limit = Number.isFinite(requestedLimit) ? Math.max(1, Math.min(requestedLimit, 100)) : 50;
    const data = TYON_SHOP_PUBLIC_PRODUCTS.slice(0, limit).map(product => ({
        ...product,
        image: 'https://raw.githubusercontent.com/tyoncao1997/TyonCaoShop/main/TyonCaoShopV1.jpg'
    }));
    return res.json({ success: true, data });
});

app.post('/api/buy-product', requireUserSession, requireActiveUser, async (req, res) => {
    const productId = String(req.body && req.body.productId);
    const numericPrice = TYON_SHOP_PRODUCT_PRICES[productId];
    const product = TYON_SHOP_PUBLIC_PRODUCTS_BY_ID.get(productId);
    if (!Object.prototype.hasOwnProperty.call(TYON_SHOP_PRODUCT_PRICES, productId) || !product) {
        return res.status(400).json({ success: false, error: 'Sản phẩm không hợp lệ.' });
    }
    const productName = product.name;

    let client;
    let transactionOpen = false;
    try {
        const requestedUsername = String(req.body && req.body.username || '').trim();
        if (!requestedUsername ||
            req.username.toLowerCase() !== requestedUsername.toLowerCase()) {
            return res.status(403).json({ success: false, error: 'Không có quyền thực hiện giao dịch này' });
        }

        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        const { rows: users } = await client.query(
            `SELECT username, balance, purchase_history, email, full_name
             FROM users
             WHERE LOWER(username) = LOWER($1)
             FOR UPDATE`,
            [req.username]
        );
        const dbUser = users[0];
        if (!dbUser) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });
        }
        const purchaseHistory = safeParseJSON(dbUser.purchase_history);

        if (!Array.isArray(purchaseHistory)) {
            throw new Error('Lịch sử mua hàng không hợp lệ.');
        }
        if (purchaseHistory.some(p =>
            String(p.productId) === productId &&
            (p.source === 'tyon-shop' ||
                (!p.source && String(p.productName || '') === productName))
        )) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Bạn đã sở hữu sản phẩm này rồi!' });
        }

        const now = new Date().toISOString();
        const purchaseId = crypto.randomBytes(16).toString('hex');
        const newPurchase = {
            purchaseId,
            source: 'tyon-shop',
            productId,
            productName,
            price: numericPrice,
            purchasedAt: now
        };
        const updatedHistory = [...purchaseHistory, newPurchase];

        const { rows: updatedUsers } = await client.query(
            `UPDATE users
             SET balance = balance - $1, purchase_history = $2
             WHERE LOWER(username) = LOWER($3) AND balance >= $1
             RETURNING balance`,
            [numericPrice, JSON.stringify(updatedHistory), dbUser.username]
        );

        if (!updatedUsers.length) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Số dư không đủ để thanh toán' });
        }

        await recordAffiliateCommission(client, {
            buyerUsername: dbUser.username,
            sourceOrderId: `tyon-shop:${purchaseId}`,
            category: 'tyon_shop',
            grossAmount: numericPrice
        });
        await client.query('COMMIT');
        transactionOpen = false;
        const newBalance = Number(updatedUsers[0].balance);

        return res.json({
            success: true,
            message: 'Thanh toán thành công',
            newBalance,
            purchaseId,
            productId: Number(productId),
            purchasedAt: now
        });

    } catch (err) {
        if (client && transactionOpen) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                console.error('Buy product rollback error:', rollbackError.message);
            }
        }
        if (isAffiliateSchemaError(err)) return affiliateMigrationResponse(res);
        console.error('Buy product error:', err);
        if (err.code === '23514') {
            return res.status(400).json({ success: false, error: 'Số dư không đủ (ràng buộc dữ liệu)' });
        }
        return res.status(500).json({ success: false, error: 'Lỗi server, vui lòng thử lại sau' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/download/:productId', requireUserSession, requireActiveUser, async (req, res) => {
    const productId = String(req.params.productId || '').trim();
    const username = req.username;

    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(productId)) {
        return res.status(400).send('Mã sản phẩm không hợp lệ.');
    }

    try {
        const dbUser = await getUserByUsername(username);
        if (!dbUser) return res.status(404).send('Không tìm thấy user');

        const purchaseHistory = safeParseJSON(dbUser.purchase_history);
        const ownedIds = new Set(purchaseHistory.map(p => String(p.productId)));
        if (!ownedIds.has(productId)) {
            return res.status(403).send('Chưa mua sản phẩm.');
        }

        const listCommand = new ListObjectsV2Command({ Bucket: process.env.R2_BUCKET_NAME });
        const listResponse = await s3Client.send(listCommand);
        const allR2Files = (listResponse.Contents || []).map(item => item.Key);
        const foundFileName = allR2Files.find(f => f.startsWith(`${productId}.`));
        if (!foundFileName) return res.status(404).send('File không tồn tại trên hệ thống lưu trữ.');

        const command = new GetObjectCommand({ Bucket: process.env.R2_BUCKET_NAME, Key: foundFileName });
        const r2Response = await s3Client.send(command);
        if (!r2Response.Body) return res.status(500).send('File rỗng hoặc không đọc được.');
        const bodyBuffer = await streamToBuffer(r2Response.Body);

        const archive = archiver('zip', { zlib: { level: 9 } });
        res.attachment(`TYON_Product_${productId}.zip`);
        archive.pipe(res);
        archive.on('error', (err) => {
            console.error('Lỗi nén file:', err);
            if (!res.headersSent) res.status(500).send('Lỗi nén file');
        });
        archive.append(bodyBuffer, { name: `TYON_${foundFileName}` });
        await archive.finalize();
    } catch (err) {
        console.error('Lỗi tải file từ R2:', err);
        if (!res.headersSent) res.status(500).send('Lỗi kết nối server.');
    }
});

app.get('/api/download-all', requireUserSession, requireActiveUser, async (req, res) => {
    const { ids } = req.query;
    const username = req.username;

    try {
        const dbUser = await getUserByUsername(username);
        if (!dbUser) return res.status(404).send('Không tìm thấy user');

        const purchaseHistory = safeParseJSON(dbUser.purchase_history);
        let targetIds;
        if (ids) {
            const requestedIds = String(ids).split(',').map(s => s.trim()).filter(Boolean);
            const ownedIds = new Set(purchaseHistory.map(p => String(p.productId)));
            targetIds = requestedIds.filter(id => ownedIds.has(String(id)));    
        } else {
            targetIds = [...new Set(purchaseHistory.map(p => String(p.productId)))];
        }

        if (targetIds.length === 0) return res.status(403).send('Không có file nào để tải.');

        const listCommand = new ListObjectsV2Command({ Bucket: process.env.R2_BUCKET_NAME });
        const listResponse = await s3Client.send(listCommand);
        const allR2Files = (listResponse.Contents || []).map(item => item.Key);

        const filesData = [];
        for (const id of targetIds) {
            if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) continue;
            const foundFileName = allR2Files.find(f => f.startsWith(`${id}.`));
            if (!foundFileName) continue;
            try {
                const command = new GetObjectCommand({ Bucket: process.env.R2_BUCKET_NAME, Key: foundFileName });
                const r2Response = await s3Client.send(command);
                if (r2Response.Body) {
                    const buf = await streamToBuffer(r2Response.Body);
                    filesData.push({ fileName: foundFileName, buffer: buf });
                }
            } catch (err) {
                console.log(`Lỗi tải file ${foundFileName} từ R2:`, err.message);
            }
        }

        if (filesData.length === 0) return res.status(404).send('Không tìm thấy file nào trên hệ thống lưu trữ.');

        const archive = archiver('zip', { zlib: { level: 9 } });
        res.attachment(`TYON_Files_${username}_${Date.now()}.zip`);
        archive.pipe(res);
        archive.on('error', (err) => {
            console.error('Lỗi nén file:', err);
            if (!res.headersSent) res.status(500).send('Lỗi nén file');
        });
        for (const { fileName, buffer } of filesData) {
            archive.append(buffer, { name: `TYON_${fileName}` });
        }
        await archive.finalize();
    } catch (error) {
        console.error('Lỗi hệ thống khi tải file:', error);
        if (!res.headersSent) res.status(500).send('Lỗi kết nối server.');
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 33: ADMIN USERS
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/admin/users', requireAdminToken, async (req, res) => {
    try {
        const { rows } = await pool.query('SELECT * FROM users ORDER BY created_at DESC');
        const users = rows.map(u => ({
            username: u.username,
            fullName: u.full_name,
            email: u.email || '',
            balance: Number(u.balance),
            avatar: u.avatar_url || '',
            status: u.status || 'active',
            purchase_history: safeParseJSON(u.purchase_history),
            deposit_history: safeParseJSON(u.deposit_history),
            createdAt: u.created_at,
            updatedAt: u.updated_at
        }));
        res.json({ success: true, users });
    } catch (err) {
        console.error('❌ Lỗi admin users:', err.message);
        res.status(500).json({ success: false, error: 'Lỗi server: ' + err.message });
    }
});

app.get('/api/admin/dashboard/users', requireAdminToken, async (req, res) => {
    try {
        const search = String(req.query.search || '').trim().slice(0, 80);
        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const requestedOffset = Number.parseInt(req.query.offset, 10);
        const limit = Number.isFinite(requestedLimit)
            ? Math.min(Math.max(requestedLimit, 1), 100)
            : 50;
        const offset = Number.isFinite(requestedOffset) ? Math.max(requestedOffset, 0) : 0;
        const where = search
            ? `WHERE username ILIKE $1 OR COALESCE(full_name, '') ILIKE $1 OR COALESCE(email, '') ILIKE $1`
            : '';
        const values = search ? [`%${search}%`, limit, offset] : [limit, offset];
        const limitParameter = search ? '$2' : '$1';
        const offsetParameter = search ? '$3' : '$2';
        const countValues = search ? [`%${search}%`] : [];

        const [usersResult, countResult] = await Promise.all([
            pool.query(
                `SELECT username, full_name, email, phone, telegram, job, hometown, balance, status, created_at
                 FROM users ${where}
                 ORDER BY created_at DESC
                 LIMIT ${limitParameter} OFFSET ${offsetParameter}`,
                values
            ),
            pool.query(`SELECT COUNT(*) FROM users ${where}`, countValues)
        ]);
        return res.json({
            success: true,
            users: usersResult.rows.map(user => ({
                username: user.username,
                fullName: user.full_name || '',
                email: user.email || '',
                phone: user.phone || '',
                telegram: user.telegram || '',
                job: user.job || '',
                hometown: user.hometown || '',
                balance: Number(user.balance) || 0,
                status: user.status || 'active',
                createdAt: user.created_at
            })),
            total: Number(countResult.rows[0].count) || 0,
            limit,
            offset
        });
    } catch (err) {
        console.error('Lỗi lấy danh sách thành viên cho admin dashboard:', err.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách thành viên.' });
    }
});

app.post('/api/admin/update-user-info', requireAdminToken, async (req, res) => {
    try {
        const { username, fullName, phone, telegram, job, hometown } = req.body;
        
        if (!username) return res.status(400).json({ success: false, error: 'Thiếu username' });

        const { rowCount } = await pool.query(`
            UPDATE users 
            SET full_name = $1, phone = $2, telegram = $3, job = $4, hometown = $5
            WHERE LOWER(username) = LOWER($6)
        `, [fullName || '', phone || '', telegram || '', job || '', hometown || '', username]);

        if (rowCount === 0) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });
        }

        res.json({ success: true, message: 'Cập nhật thông tin thành công!' });
    } catch (err) {
        console.error('Update user info error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 34: EMAIL LOGS
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/admin/email-logs', requireAdminToken, async (req, res) => {
    try {
        const body = req.body || {};
        const page = body.page == null ? 1 : Number(body.page);
        const limit = body.limit == null ? 50 : Number(body.limit);
        const status = String(body.status || 'all').trim().toUpperCase();
        if (!Number.isSafeInteger(page) || page < 1) {
            return res.status(400).json({ success: false, error: 'Số trang không hợp lệ.' });
        }
        if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
            return res.status(400).json({ success: false, error: 'Số dòng mỗi trang phải từ 1 đến 100.' });
        }
        if (!['ALL', 'SUCCESS', 'FAILED'].includes(status)) {
            return res.status(400).json({ success: false, error: 'Trạng thái email không hợp lệ.' });
        }
        const offset = (page - 1) * limit;

        let query = 'SELECT * FROM email_logs';
        const params = [];
        let paramIndex = 1;

        if (status !== 'ALL') {
            query += ` WHERE status = $${paramIndex}`;
            params.push(status);
            paramIndex++;
        }

        query += ` ORDER BY created_at DESC LIMIT $${paramIndex} OFFSET $${paramIndex + 1}`;
        params.push(limit, offset);

        const { rows } = await emailLogPool.query(query, params);

        let countQuery = 'SELECT COUNT(*) FROM email_logs';
        const countParams = [];
        if (status !== 'ALL') {
            countQuery += ' WHERE status = $1';
            countParams.push(status);
        }
        const countResult = await emailLogPool.query(countQuery, countParams);
        const total = parseInt(countResult.rows[0].count);

        res.json({
            success: true,
            logs: rows,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.max(1, Math.ceil(total / limit))
            }
        });
    } catch (err) {
        console.error('❌ Lỗi lấy email logs:', err.message);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 35: KEYS MANAGEMENT
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/create-key', async (req, res) => {
    try {
        const { plan, customerName, transferContent, amount } = req.body;
        if (!plan || !customerName) return res.status(400).json({ error: 'Thiếu thông tin' });

        await cleanupExpiredKeys();

        const randomPart = generateSecureRandomToken(6, '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ');
        const timestamp = Date.now().toString(36).toUpperCase();
        const key = `TYON-${plan.toUpperCase()}-${randomPart}-${timestamp}`;
        const newKey = {
            key, plan, customerName,
            transferContent: transferContent || '',
            amount: amount || 0,
            status: 'pending',
            createdAt: new Date().toISOString(),
            expiresAt: new Date(Date.now() + KEY_EXPIRE_MS).toISOString()
        };

        await withGistLock(async () => {
            const db = USE_GIST ? (await loadFromGist()) || EMPTY_DB() : (loadLocal() || EMPTY_DB());
            db.keys.push(newKey);
            const ok = USE_GIST ? await saveToGist(db) : true;
            if (!ok) throw new Error('Không ghi được Gist');
            saveLocal(db);
        });

        res.json({
            success: true, key,
            expiresAt: newKey.expiresAt,
            message: `Key đã tạo. Xác nhận trong ${KEY_EXPIRE_HOURS}h.`
        });
    } catch (err) {
        console.error('❌ create-key error:', err);
        res.status(500).json({ error: 'Có lỗi xảy ra.' });
    }
});

app.post('/api/admin/keys', requireAdminToken, async (req, res) => {
    try {
        await cleanupExpiredKeys();
        const db = await readStorage();
        const keys = db.keys.map(k => {
            if (k.status === 'pending') {
                const rem = calcRemainingTime(k.createdAt, k.status);
                return { ...k, remainingHours: rem.hours, remainingMinutes: rem.minutes };
            }
            return k;
        });
        res.json({ keys });
    } catch (err) {
        console.error('❌ admin/keys error:', err);
        res.status(500).json({ error: 'Lỗi server' });
    }
});

app.post('/api/admin/confirm-key', requireAdminToken, async (req, res) => {
    try {
        const { pin, key } = req.body;
        if (!verifyPin(pin)) return res.status(403).json({ error: 'Mã PIN không chính xác' });

        await cleanupExpiredKeys();

        let keyData = null;
        await withGistLock(async () => {
            const db = USE_GIST ? (await loadFromGist()) || EMPTY_DB() : (loadLocal() || EMPTY_DB());
            const idx = db.keys.findIndex(k => k.key === key);
            if (idx === -1) throw Object.assign(new Error('Không tìm thấy key'), { status: 404 });
            if (db.keys[idx].status === 'confirmed') {
                throw Object.assign(new Error('Đã xác nhận'), { status: 400 });
            }
            db.keys[idx].status = 'confirmed';
            db.keys[idx].confirmedAt = new Date().toISOString();
            db.keys[idx].confirmedBy = req.admin.username;
            keyData = db.keys[idx];

            const ok = USE_GIST ? await saveToGist(db) : true;
            if (!ok) throw new Error('Không ghi được Gist');
            saveLocal(db);
        });

        res.json({ success: true, message: 'Đã xác nhận Key thành công!', keyData });
    } catch (err) {
        console.error('❌ confirm-key error:', err);
        res.status(err.status || 500).json({ error: 'Có lỗi xảy ra.' });
    }
});

app.post('/api/check-key', publicKeyLookupLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const key = typeof req.body?.key === 'string' ? req.body.key.trim() : '';
        if (!key || key.length > 256) return res.status(400).json({ error: 'Key không hợp lệ.' });

        await cleanupExpiredKeys();
        const db = await readStorage();
        const k = db.keys.find(x => typeof x.key === 'string' && x.key.toUpperCase() === key.toUpperCase());
        if (!k) return res.status(404).json({ error: 'Key không tồn tại' });

        const rem = calcRemainingTime(k.createdAt, k.status);
        res.json({
            success: true,
            keyData: {
                key: k.key,
                plan: k.plan,
                status: k.status,
                createdAt: k.createdAt,
                expiresAt: k.expiresAt,
                remainingTime: rem && !rem.isExpired ? { hours: rem.hours, minutes: rem.minutes } : null
            }
        });
    } catch (err) {
        console.error('Check key error:', err);
        res.status(500).json({ error: 'Lỗi server' });
    }
});

app.post('/api/search-keys', requireAdminToken, publicKeyLookupLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
        if (!query || query.length > 256) return res.status(400).json({ error: 'Từ khóa không hợp lệ.' });
        const term = query.trim().toUpperCase();

        await cleanupExpiredKeys();
        const db = await readStorage();

        const matches = db.keys.filter(k =>
            (k.key && k.key.toUpperCase().includes(term)) ||
            (k.transferContent && k.transferContent.toUpperCase().includes(term)) ||
            (k.customerName && k.customerName.toUpperCase().includes(term))
        );

        const results = matches.map(k => {
            const rem = calcRemainingTime(k.createdAt, k.status);
            return {
                ...k,
                remainingTime: rem && !rem.isExpired ? rem : null,
                isExpired: rem ? rem.isExpired : false
            };
        });
        res.json({ success: true, results, count: results.length, totalMatches: results.length });
    } catch {
        res.status(500).json({ error: 'Lỗi server' });
    }
});

app.get('/api/confirmed-keys', requireAdminToken, publicKeyLookupLimiter, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        await cleanupExpiredKeys();
        const db = await readStorage();
        res.json({ keys: db.keys.filter(k => k.status === 'confirmed') });
    } catch {
        res.status(500).json({ error: 'Lỗi server' });
    }
});

app.post('/api/admin/cleanup-now', requireAdminToken, async (req, res) => {
    try {
        const result = await cleanupExpiredKeys();
        res.json({
            success: true,
            message: `Đã dọn ${result.deletedCount} bản ghi quá thời hạn lưu trữ.`
        });
    } catch {
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 36: FEEDBACKS
   ═══════════════════════════════════════════════════════════════════════════ */

app.get('/api/feedbacks', async (req, res) => {
    try {
        const db = await readStorage();
        const feedbacks = [...(db.feedbacks || [])].sort(
            (a, b) => new Date(b.createdAt) - new Date(a.createdAt)
        );
        res.json({ feedbacks });
    } catch (err) {
        console.error('❌ Lỗi load feedbacks:', err);
        res.json({
            feedbacks: [], maintenance: true,
            error: 'Hệ thống đang bảo trì phần đánh giá. Vui lòng quay lại sau 1 tiếng!',
            retryAfter: 3600
        });
    }
});

app.post('/api/submit-feedback', requireUserSession, requireActiveUser, async (req, res) => {
    try {
        const { rating, content, images } = req.body || {};
        const username = req.username;

        if (!Number.isInteger(Number(rating)) || Number(rating) < 1 || Number(rating) > 5) {
            return res.status(400).json({ error: 'Đánh giá phải từ 1 đến 5 sao!' });
        }
        if (typeof content !== 'string' || !content.trim() || content.length > 5000) {
            return res.status(400).json({ error: 'Nội dung đánh giá không hợp lệ.' });
        }
        if (!pool) return res.status(500).json({ error: 'DB chưa sẵn sàng' });

        const user = await getUserByUsername(username);
        if (!user) return res.status(404).json({ error: 'Không tìm thấy người dùng!' });

        const purchaseHistory = safeParseJSON(user.purchase_history);
        const totalSpent = purchaseHistory.reduce((sum, item) => sum + (Number(item.price) || 0), 0);
        if (totalSpent < 500000) {
            return res.status(403).json({
                error: `Bạn cần mua hàng tối thiểu 500.000đ để đánh giá. Tổng chi tiêu hiện tại: ${new Intl.NumberFormat('vi-VN').format(totalSpent)}đ`
            });
        }

        let newFeedback = null;
        await withGistLock(async () => {
            const db = USE_GIST ? (await loadFromGist()) : (loadLocal() || EMPTY_DB());
            if (!db) throw Object.assign(new Error('Gist tạm thời không khả dụng'), { status: 503, maintenance: true });

            const existing = (db.feedbacks || []).find(
                fb => fb.username && fb.username.toLowerCase() === username.toLowerCase()
            );
            if (existing) throw Object.assign(new Error('Bạn đã gửi đánh giá rồi. Cảm ơn bạn!'), { status: 400 });

            newFeedback = {
                id: Date.now().toString(),
                username: user.username,
                customerName: user.full_name || user.username,
                rating: Number(rating),
                content: content.trim(),
                images: images || [],
                createdAt: new Date().toISOString()
            };
            db.feedbacks = [...(db.feedbacks || []), newFeedback];

            const ok = USE_GIST ? await saveToGist(db) : true;
            if (!ok) throw Object.assign(new Error('Không lưu được feedback'), { status: 503, maintenance: true });
            saveLocal(db);
        });

        res.json({ success: true, message: 'Cảm ơn bạn đã gửi đánh giá!', feedback: newFeedback });
    } catch (err) {
        console.error('❌ Lỗi submit-feedback:', err);
        const status = err.status || 503;
        res.status(status).json({
            success: false,
            maintenance: err.maintenance || false,
            error: err.message || 'Hệ thống đang bảo trì phần đánh giá.',
            retryAfter: err.maintenance ? 3600 : undefined
        });
    }
});

app.post('/api/admin/feedbacks', requireAdminToken, async (req, res) => {
    try {
        const db = await readStorage();
        const feedbacks = [...(db.feedbacks || [])].sort(
            (a, b) => new Date(b.createdAt) - new Date(a.createdAt)
        );
        res.json({ feedbacks });
    } catch (err) {
        console.error('❌ Lỗi load feedbacks admin:', err);
        res.json({
            feedbacks: [], maintenance: true,
            error: 'Hệ thống đang bảo trì phần đánh giá.'
        });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 37: HEALTH
   ═══════════════════════════════════════════════════════════════════════════ */

app.get('/health/live', (req, res) => {
    res.set('Cache-Control', 'no-store');
    return res.status(200).json({ status: 'live' });
});

app.get('/health/ready', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
        await pool.query({ text: 'SELECT 1', query_timeout: 2000 });
        return res.status(200).json({ status: 'ready' });
    } catch (_) {
        return res.status(503).json({ status: 'not_ready' });
    }
});

app.get('/metrics', (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (IS_PRODUCTION && !METRICS_BEARER_TOKEN) return res.sendStatus(404);
    if (METRICS_BEARER_TOKEN &&
        !safeCompareToken(String(req.get('Authorization') || ''), `Bearer ${METRICS_BEARER_TOKEN}`)) {
        return res.sendStatus(401);
    }
    const escapeLabel = value => String(value)
        .replace(/\\/g, '\\\\')
        .replace(/\n/g, '\\n')
        .replace(/"/g, '\\"');
    const lines = [
        '# HELP tyoncao_http_requests_total HTTP requests by method, route, and status.',
        '# TYPE tyoncao_http_requests_total counter',
        '# HELP tyoncao_http_errors_total HTTP 5xx responses by method, route, and status.',
        '# TYPE tyoncao_http_errors_total counter',
        '# HELP tyoncao_http_request_duration_seconds HTTP request duration histogram.',
        '# TYPE tyoncao_http_request_duration_seconds histogram'
    ];
    for (const metric of apiRequestMetrics.values()) {
        const labels = `method="${escapeLabel(metric.method)}",route="${escapeLabel(metric.routePath)}",status="${escapeLabel(metric.status)}"`;
        lines.push(`tyoncao_http_requests_total{${labels}} ${metric.count}`);
        lines.push(`tyoncao_http_errors_total{${labels}} ${metric.errors}`);
        API_METRIC_LATENCY_BUCKETS_SECONDS.forEach((bound, index) => {
            lines.push(`tyoncao_http_request_duration_seconds_bucket{${labels},le="${bound}"} ${metric.buckets[index]}`);
        });
        lines.push(`tyoncao_http_request_duration_seconds_bucket{${labels},le="+Inf"} ${metric.count}`);
        lines.push(`tyoncao_http_request_duration_seconds_sum{${labels}} ${metric.durationSum}`);
        lines.push(`tyoncao_http_request_duration_seconds_count{${labels}} ${metric.count}`);
    }
    res.type('text/plain; version=0.0.4; charset=utf-8').send(`${lines.join('\n')}\n`);
});

app.get('/api/health', async (req, res) => {
    let orderStats = { total: 0, pending: 0, paid: 0, underpaid: 0 };
    let totalUsers = 0;
    let databaseHealthy = true;
    let storageHealthy = true;

    try {
        const { rows } = await pool.query('SELECT status, COUNT(*) as count FROM orders GROUP BY status');
        rows.forEach(r => {
            orderStats.total += Number(r.count);
            orderStats[r.status] = Number(r.count);
        });
    } catch (err) {
        databaseHealthy = false;
        console.error('Lỗi health orders:', err.message);
    }

    try {
        const { rows } = await pool.query('SELECT COUNT(*) FROM users');
        totalUsers = Number(rows[0].count);
    } catch (err) {
        databaseHealthy = false;
        console.error('Lỗi health users:', err.message);
    }

    let totalKeys = 0, pendingKeys = 0, confirmedKeys = 0, totalFeedbacks = 0;
    try {
        const db = await readStorage();
        totalKeys = (db.keys || []).length;
        pendingKeys = (db.keys || []).filter(k => k.status === 'pending').length;
        confirmedKeys = (db.keys || []).filter(k => k.status === 'confirmed').length;
        totalFeedbacks = (db.feedbacks || []).length;
    } catch (err) {
        storageHealthy = false;
        console.error('Lỗi health storage:', err.message);
    }

    const healthy = databaseHealthy && storageHealthy;
    res.status(healthy ? 200 : 503).json({
        status: healthy ? 'ok' : 'degraded',
        checks: {
            database: databaseHealthy ? 'ok' : 'error',
            storage: storageHealthy ? 'ok' : 'error'
        },
        uptime: process.uptime(),
        storage: USE_GIST ? 'github-gist' : 'local-file',
        emailConfigured: !!(process.env.GMAIL_CLIENT_ID && process.env.GMAIL_CLIENT_SECRET && process.env.GMAIL_REFRESH_TOKEN),
        sepayConfigured: SEPAY_CHECKOUT_CONFIGURED,
        sepayBankWebhookConfigured: SEPAY_BANK_WEBHOOK_CONFIGURED,
        googleConfigured: !!GOOGLE_CLIENT_ID,
        totalUsers, totalKeys, pendingKeys, confirmedKeys, totalFeedbacks,
        totalOrders: orderStats.total,
        pendingOrders: orderStats.pending || 0,
        paidOrders: orderStats.paid || 0,
        underpaidOrders: orderStats.underpaid || 0
    });
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 38: VIDEO TASKS
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/video-tasks/submit', requireUserSession, requireActiveUser, async (req, res) => {
    if (String(process.env.VIDEO_EVENT_ENABLED || 'true').toLowerCase() === 'false') {
        return res.status(410).json({ success: false, error: 'Sự kiện video đã đóng.' });
    }
    let client;
    let transactionOpen = false;
    try {
        const videoUrlInput = String(req.body && req.body.videoUrl || '').trim();
        const note = String(req.body && req.body.note || '').trim();
        if (!videoUrlInput || videoUrlInput.length > 2048) {
            return res.status(400).json({ success: false, error: 'Nhập link video hợp lệ (tối đa 2.048 ký tự).' });
        }
        if (note.length > 300) {
            return res.status(400).json({ success: false, error: 'Ghi chú tối đa 300 ký tự.' });
        }

        let parsedUrl;
        try {
            parsedUrl = new URL(videoUrlInput);
        } catch {
            return res.status(400).json({ success: false, error: 'Link video không hợp lệ.' });
        }
        const hostname = parsedUrl.hostname.toLowerCase().replace(/\.$/, '');
        const platformDomains = [
            { platform: 'TikTok', domains: ['tiktok.com'] },
            { platform: 'YouTube', domains: ['youtube.com', 'youtu.be'] },
            { platform: 'Facebook', domains: ['facebook.com', 'fb.watch'] },
            { platform: 'Instagram', domains: ['instagram.com'] }
        ];
        const matchedPlatform = platformDomains.find(({ domains }) =>
            domains.some(domain => hostname === domain || hostname.endsWith(`.${domain}`))
        );
        if (parsedUrl.protocol !== 'https:' || parsedUrl.username || parsedUrl.password || !matchedPlatform) {
            return res.status(400).json({
                success: false,
                error: 'Chỉ nhận link HTTPS từ TikTok, YouTube, Facebook hoặc Instagram.'
            });
        }

        parsedUrl.hash = '';
        if (parsedUrl.pathname.length > 1) parsedUrl.pathname = parsedUrl.pathname.replace(/\/+$/, '');
        const videoUrl = parsedUrl.toString();

        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [videoUrl.toLowerCase()]);
        const { rows: existing } = await client.query(
            `SELECT id FROM public.video_tasks
             WHERE LOWER(BTRIM(video_url)) = LOWER($1)
             LIMIT 1`,
            [videoUrl]
        );
        if (existing.length) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(409).json({ success: false, error: 'Link video này đã được gửi trước đó.' });
        }

        const { rows } = await client.query(
            `INSERT INTO public.video_tasks (username, video_url, platform, note, status, amount)
             VALUES ($1, $2, $3, $4, 'pending', 25000)
             RETURNING id, video_url, platform, note, status, amount, created_at`,
            [req.username, videoUrl, matchedPlatform.platform, note]
        );
        await client.query('COMMIT');
        transactionOpen = false;
        return res.status(201).json({
            success: true,
            message: 'Gửi video thành công! Vui lòng chờ Admin duyệt.',
            data: rows[0]
        });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); } catch (rollbackError) {
                console.error('Rollback gửi video thất bại:', rollbackError.message);
            }
        }
        console.error('Submit video task error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể gửi video lúc này.' });
    } finally {
        if (client) client.release();
    }
});

app.get('/api/video-tasks/my-history', requireUserSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, video_url, platform, note, status, amount, created_at, reviewed_at
             FROM public.video_tasks WHERE LOWER(username) = LOWER($1)
             ORDER BY created_at DESC LIMIT 100`,
            [req.username]
        );
        return res.json({ success: true, tasks: rows });
    } catch (error) {
        console.error('Không thể tải lịch sử gửi video:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải lịch sử video.' });
    }
});

app.post('/api/admin/video-tasks/list', requireAdminToken, async (req, res) => {
    try {
        const status = String(req.body && req.body.status || 'all').trim().toLowerCase();
        if (!['all', 'pending', 'approved', 'rejected'].includes(status)) {
            return res.status(400).json({ success: false, error: 'Trạng thái video không hợp lệ.' });
        }
        const params = status === 'all' ? [] : [status];
        const where = status === 'all' ? '' : 'WHERE status = $1';
        const { rows } = await pool.query(
            `SELECT id, username, video_url, platform, note, status, amount, reviewed_at, reviewed_by, created_at
             FROM public.video_tasks ${where}
             ORDER BY created_at DESC LIMIT 500`,
            params
        );
        return res.json({ success: true, tasks: rows });
    } catch (error) {
        console.error('Không thể tải hàng chờ video:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách video.' });
    }
});

app.post('/api/admin/video-tasks/review', requireAdminToken, async (req, res) => {
    const taskId = Number(req.body && req.body.taskId);
    const action = String(req.body && req.body.action || '').trim().toLowerCase();
    const pin = req.body && req.body.pin;
    if (!Number.isSafeInteger(taskId) || taskId < 1 || !['approve', 'reject'].includes(action)) {
        return res.status(400).json({ success: false, error: 'Yêu cầu duyệt video không hợp lệ.' });
    }
    if (!verifyPin(pin)) {
        return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
    }

    let client;
    let transactionOpen = false;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;

        const { rows: taskRows } = await client.query(
            "SELECT * FROM public.video_tasks WHERE id = $1 FOR UPDATE",
            [taskId]
        );

        if (taskRows.length === 0) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Không tìm thấy nhiệm vụ' });
        }

        const task = taskRows[0];
        if (task.status !== 'pending') {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(409).json({ success: false, error: 'Nhiệm vụ này đã được xử lý rồi' });
        }

        let user = null;
        if (action === 'approve') {
            const amount = Number(task.amount);
            if (!Number.isSafeInteger(amount) || amount <= 0) {
                throw new Error('Số tiền thưởng của video không hợp lệ.');
            }
            const { rows: userRows } = await client.query(
                "SELECT username, balance, deposit_history FROM public.users WHERE LOWER(username) = LOWER($1) FOR UPDATE",
                [task.username]
            );
            if (!userRows.length) {
                await client.query('ROLLBACK');
                transactionOpen = false;
                return res.status(409).json({
                    success: false,
                    error: 'Không tìm thấy tài khoản thành viên; video chưa được duyệt và chưa cộng thưởng.'
                });
            }
            user = userRows[0];
            const depositHistory = safeParseJSON(user.deposit_history);
            if (!Array.isArray(depositHistory)) throw new Error('Lịch sử ví thành viên không hợp lệ.');
            depositHistory.push({
                amount,
                method: 'event_video',
                content: `Thưởng Video Event #${taskId}`,
                transactionId: `VIDEO_${taskId}`,
                at: new Date().toISOString(),
                addedBy: req.admin.username
            });
            await client.query(
                `UPDATE public.users SET balance = balance + $1, deposit_history = $2
                 WHERE LOWER(username) = LOWER($3)`,
                [amount, JSON.stringify(depositHistory), user.username]
            );
        }

        const nextStatus = action === 'approve' ? 'approved' : 'rejected';
        await client.query(
            `UPDATE public.video_tasks
             SET status = $1, reviewed_at = NOW(), reviewed_by = $2
             WHERE id = $3`,
            [nextStatus, req.admin.username, taskId]
        );

        const notice = action === 'approve'
            ? `Video sự kiện #${taskId} đã được duyệt; ${Number(task.amount).toLocaleString('vi-VN')}đ đã được cộng vào ví.`
            : `Video sự kiện #${taskId} chưa được duyệt.`;
        await insertUserNotification(client, {
            username: user ? user.username : task.username,
            title: action === 'approve' ? 'Video sự kiện đã được duyệt' : 'Cập nhật video sự kiện',
            contentHtml: `<p>${escapeHtml(notice)}</p>`,
            contentText: notice,
            type: 'account',
            targetUrl: '/user/su-kien/quay-video-nhan-tien.html'
        });

        await client.query('COMMIT');
        transactionOpen = false;
        const auditWarning = await recordAdminActivityAfterChange(
            req.admin.username,
            getClientIp(req),
            `video_task_${nextStatus}`,
            'video_task',
            taskId,
            { username: task.username, amount: action === 'approve' ? Number(task.amount) : 0 }
        );
        const message = action === 'approve'
            ? `Đã duyệt và cộng ${new Intl.NumberFormat('vi-VN').format(task.amount)}đ cho ${task.username}.`
            : 'Đã từ chối video này.';
        return res.json({ success: true, message, auditWarning });
    } catch (error) {
        if (client && transactionOpen) {
            try { await client.query('ROLLBACK'); } catch (rollbackError) {
                console.error('Rollback duyệt video thất bại:', rollbackError.message);
            }
        }
        console.error('Review video task error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể xử lý duyệt video.' });
    } finally {
        if (client) client.release();
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 39: ADMIN NOTIFICATIONS SEND/LIST/DETAIL
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/admin/notifications/send', requireAdminToken, async (req, res) => {
    const { pin, title, subject, content, targetType = 'all', usernames = [] } = req.body;

    if (!verifyPin(pin)) {
        return res.status(403).json({ success: false, error: 'Mã PIN không chính xác' });
    }
    if (!title || !title.trim()) {
        return res.status(400).json({ success: false, error: 'Thiếu tiêu đề' });
    }
    if (targetType === 'specific' && (!Array.isArray(usernames) || usernames.length === 0)) {
        return res.status(400).json({ success: false, error: 'Chưa chọn người nhận' });
    }

    const finalTitle = title.trim().normalize('NFC');
    const finalSubject = (subject && subject.trim()) ? subject.trim().normalize('NFC') : finalTitle;
    const finalContent = (content && content.trim()) ? content.trim() : `<p>${finalTitle}</p>`;
    const contentText = stripHtml(finalContent);
    const startTime = Date.now();

    const client = await pool.connect();
    try {
        await client.query('SET LOCAL statement_timeout = 30000');

        let recipients = [];
        if (targetType === 'specific') {
            const cleanUsernames = usernames.map(u => String(u).trim().toLowerCase()).filter(u => u.length > 0);
            if (cleanUsernames.length === 0) throw new Error('Danh sách username không hợp lệ');

            const { rows } = await client.query(
                `SELECT username, email FROM users 
                 WHERE LOWER(username) = ANY($1::text[])`,
                [cleanUsernames]
            );
            recipients = rows;
        } else {
            const { rows } = await client.query(
                `SELECT username, email FROM users`
            );
            recipients = rows;
        }

        const seenUsernames = new Set();
        const finalRecipients = recipients.filter(r => {
            if (!r.username) return false;
            const cleanUsername = String(r.username).trim().normalize('NFC');
            const normalizedUsername = cleanUsername.toLowerCase();
            if (!cleanUsername || seenUsernames.has(normalizedUsername)) return false;
            seenUsernames.add(normalizedUsername);
            r.username = cleanUsername;
            r.email = String(r.email || '').trim().toLowerCase().normalize('NFC');
            return true;
        });

        if (finalRecipients.length === 0) {
            throw new Error('Không có người nhận hợp lệ');
        }
        console.log(`✅ [Notification] Sau khi lọc: ${finalRecipients.length} người nhận`);

        await client.query('BEGIN');

        const { rows: notifInsert } = await client.query(
            `INSERT INTO notifications 
             (title, subject, content_html, content_text, target_type, target_usernames,
              sent_by, total_recipients, total_sent, status, type)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, 'completed', 'system') RETURNING id`,
            [
                finalTitle, finalSubject, finalContent, contentText, targetType,
                targetType === 'specific' ? usernames : null,
                req.admin.username, finalRecipients.length
            ]
        );
        const notifId = notifInsert[0].id;
        console.log(`✅ [Notification] Đã tạo ID #${notifId} | ${finalRecipients.length} người`);

        let insertedCount = 0;
        for (const r of finalRecipients) {
            await client.query(
                `INSERT INTO notification_recipients 
                 (notification_id, username, email, read_status, email_status) 
                 VALUES ($1::int, $2::text, $3::text, 'unread'::varchar, 'no_email'::varchar)`,
                [notifId, String(r.username).trim(), String(r.email).trim()]
            );
            insertedCount++;
        }
        console.log(`📝 [Notification] Đã insert ${insertedCount}/${finalRecipients.length} người nhận`);

        await client.query(
            `UPDATE notifications SET completed_at = NOW() WHERE id = $1`,
            [notifId]
        );
        await client.query('COMMIT');
        console.log(`💻 [Notification] Đã lưu thông báo hệ thống #${notifId}`);

        const elapsed = Date.now() - startTime;
        res.json({
            success: true,
            notificationId: notifId,
            totalRecipients: finalRecipients.length,
            elapsedMs: elapsed,
            message: `Đã lưu thông báo hệ thống cho ${finalRecipients.length} người dùng.`
        });

    } catch (err) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        console.error('❌ [Notification] Lỗi:', err.message);
        
        let userMessage = err.message;
        if (err.code === '42P18') userMessage = 'Lỗi cấu trúc bảng. Vui lòng liên hệ admin.';
        else if (err.code === '23505') userMessage = 'Lỗi trùng lặp dữ liệu. Vui lòng thử lại.';
        else if (err.message.includes('timeout')) userMessage = 'Quá thời gian xử lý (30s). Vui lòng giảm số lượng người nhận.';

        res.status(500).json({ 
            success: false, 
            error: userMessage,
            errorCode: err.code || 'UNKNOWN',
            timestamp: new Date().toISOString()
        });
    } finally {
        client.release();
    }
});

app.post('/api/admin/notifications/list', requireAdminToken, async (req, res) => {
    try {
        // ✅ FIX: Thêm type, band_id
        const { rows } = await pool.query(
            `SELECT id, title, subject, target_type, sent_by, total_recipients,
                    total_sent, total_failed, status, created_at, completed_at,
                    type, band_id
             FROM notifications ORDER BY created_at DESC LIMIT 100`
        );
        res.json({ success: true, notifications: rows });
    } catch (err) {
        console.error('Lỗi notification:', err.message);
        res.status(500).json({ success: false, error: 'Có lỗi xảy ra.' });
    }
});

app.post('/api/admin/notifications/detail', requireAdminToken, async (req, res) => {
    try {
        const { id } = req.body;
        const notifId = parseInt(id);
        if (!notifId || isNaN(notifId)) {
            return res.status(400).json({ success: false, error: 'ID thông báo không hợp lệ' });
        }
        const { rows: notifRows } = await pool.query(
            'SELECT * FROM notifications WHERE id = $1',
            [notifId]
        );
        if (notifRows.length === 0) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy thông báo' });
        }
        const notification = notifRows[0];
        // ✅ FIX: Thêm appeal_status, has_appealed
        const { rows: recipients } = await pool.query(
            `SELECT 
                username, email, read_status, email_status, error_message, sent_at,
                appeal_status, has_appealed
             FROM notification_recipients 
             WHERE notification_id = $1 
             ORDER BY id ASC`,
            [notifId]
        );
        res.json({
            success: true,
            notification,
            recipients
        });
    } catch (err) {
        console.error('❌ Lỗi lấy chi tiết thông báo:', err.message);
        res.status(500).json({ 
            success: false, 
            error: 'Có lỗi xảy ra khi lấy chi tiết thông báo: ' + err.message 
        });
    }
});

app.post('/api/admin/notifications/test', requireAdminToken, async (req, res) => {
    return res.status(410).json({
        success: false,
        error: 'Đã tắt email hệ thống. Email chỉ còn dùng cho OTP và khôi phục mật khẩu.'
    });
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 42: USER NOTIFICATIONS
   ═══════════════════════════════════════════════════════════════════════════ */

app.get('/api/user/notifications', requireAuthOnly, async (req, res) => { 
    try {
        const typeFilter = String(req.query.type || '').trim().toLowerCase();
        // ✅ FIX: Dùng LEFT JOIN với band_schedules thay vì N+1 query
        const { rows } = await pool.query(`
            SELECT 
                n.id, n.title, n.subject, n.content_html, n.content_text, n.created_at,
                n.type, n.band_id, n.target_url,
                r.read_status,
                r.email_status,
                r.appeal_status,
                r.has_appealed,
                bs.scheduled_at AS band_scheduled_at
            FROM notifications n
            JOIN notification_recipients r ON n.id = r.notification_id
            LEFT JOIN band_schedules bs ON n.band_id = bs.id
            WHERE LOWER(r.username) = LOWER($1)
              AND ($2 = '' OR LOWER(n.type) = $2)
            ORDER BY 
                CASE WHEN $2 = '' AND n.type = 'band_warning' THEN 0 ELSE 1 END,
                n.created_at DESC
            LIMIT 50
        `, [req.username, typeFilter]);

        const notifications = rows.map(n => ({
            ...n,
            band_scheduled_at: n.band_scheduled_at ? Number(n.band_scheduled_at) : null,
            content_html: n.content_html || n.content_text || '',
            content_text: n.content_text || ''
        }));
        
        const unreadCount = notifications.filter(n => n.read_status !== 'read').length;
        res.json({ success: true, notifications, unreadCount });
    } catch (err) {
        console.error('Lỗi lấy thông báo user:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.post('/api/user/notifications/read', requireAuthOnly, async (req, res) => {
    try {
        await pool.query(`
            UPDATE notification_recipients 
            SET read_status = 'read' 
            WHERE LOWER(username) = LOWER($1) AND read_status != 'read'
        `, [req.username]);
        
        res.json({ success: true, message: 'Đã đánh dấu tất cả là đã đọc' });
    } catch (err) {
        console.error('Lỗi đánh dấu đã đọc:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

// ✅ ROUTE MỚI: Toggle đọc 1 notification
app.post('/api/user/notifications/:id/read', requireAuthOnly, async (req, res) => {
    try {
        const notificationId = parseInt(req.params.id);
        const { read } = req.body;
        
        if (isNaN(notificationId)) {
            return res.status(400).json({ success: false, error: 'ID không hợp lệ' });
        }
        
        const newStatus = read ? 'read' : 'unread';
        
        const { rowCount } = await pool.query(`
            UPDATE notification_recipients 
            SET read_status = $1
            WHERE LOWER(username) = LOWER($2) AND notification_id = $3
        `, [newStatus, req.username, notificationId]);
        
        if (rowCount === 0) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy thông báo' });
        }
        
        res.json({ success: true, message: `Đã đánh dấu ${read ? 'đã đọc' : 'chưa đọc'}` });
    } catch (err) {
        console.error('Toggle read error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

app.delete('/api/user/notifications/:id', requireAuthOnly, async (req, res) => {
    try {
        const notificationId = parseInt(req.params.id);
        if (isNaN(notificationId)) {
            return res.status(400).json({ success: false, error: 'ID không hợp lệ' });
        }

        const { rowCount } = await pool.query(`
            DELETE FROM notification_recipients 
            WHERE LOWER(username) = LOWER($1) AND notification_id = $2
        `, [req.username, notificationId]);

        if (rowCount === 0) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy thông báo' });
        }

        res.json({ success: true, message: 'Đã xóa thông báo' });
    } catch (err) {
        console.error('Lỗi xóa thông báo:', err);
        res.status(500).json({ success: false, error: 'Lỗi server' });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 43: UNSUBSCRIBE
   ═══════════════════════════════════════════════════════════════════════════ */

app.get('/api/unsubscribe', async (req, res) => {
    try {
        const { token, email } = req.query;
        if (!token || !email) {
            return res.status(400).send('<h1>Link không hợp lệ</h1>');
        }
        const expectedToken = crypto
            .createHmac('sha256', JWT_SECRET)
            .update(String(email).toLowerCase())
            .digest('hex')
            .slice(0, 32);

        if (token !== expectedToken) {
            return res.status(400).send('<h1>Link không hợp lệ hoặc đã hết hạn</h1>');
        }

        await pool.query(
            `INSERT INTO email_unsubscribes (email) VALUES ($1)
             ON CONFLICT (email) DO NOTHING`,
            [String(email).toLowerCase()]
        );
        console.log(`🚫 Unsubscribe: ${email}`);

        res.send(`<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Đã hủy</title>
<style>body{font-family:sans-serif;background:#f4f6f8;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;}
.box{background:#fff;padding:40px;border-radius:14px;box-shadow:0 4px 24px rgba(0,0,0,0.08);text-align:center;max-width:440px;}
h1{color:#0f172a;font-size:22px;margin:0 0 12px;}p{color:#64748b;line-height:1.6;margin:0;}</style></head>
<body><div class="box"><h1>✅ Đã hủy nhận thông báo</h1>
<p>Email <strong>${escapeHtml(email)}</strong> sẽ không nhận thêm thông báo từ TYONCAOMMO.VN.</p></div></body></html>`);
    } catch (err) {
        console.error('Unsubscribe error:', err);
        res.status(500).send('<h1>Lỗi server</h1>');
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 44: CREATE USER NOTIFICATION (Helper)
   ═══════════════════════════════════════════════════════════════════════════ */

async function insertUserNotification(client, {
    username,
    title,
    contentHtml,
    contentText = null,
    type = 'general',
    bandId = null,
    targetUrl = null
}) {
    const notificationText = contentText == null ? stripHtml(contentHtml) : String(contentText);
    const { rows: notifRows } = await client.query(
        `INSERT INTO notifications 
         (title, subject, content_html, content_text, target_type, target_usernames, sent_by, total_recipients, status, type, band_id, target_url)
         VALUES ($1, $2, $3, $4, 'specific', $5, 'system', 1, 'completed', $6, $7, $8)
         RETURNING id`,
        [title, title, contentHtml, notificationText, [username], type, bandId, targetUrl]
    );
    const notifId = notifRows[0].id;

    const { rows: userRows } = await client.query(
        'SELECT email FROM users WHERE LOWER(username) = LOWER($1)',
        [username]
    );
    const userEmail = userRows[0]?.email || '';

    await client.query(
        `INSERT INTO notification_recipients 
         (notification_id, username, email, read_status, email_status, sent_at)
         VALUES ($1, $2, $3, 'unread', 'no_email', NULL)`,
        [notifId, username, userEmail]
    );

    return notifId;
}

async function createUserNotification(options) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const notifId = await insertUserNotification(client, options);
        await client.query('COMMIT');
        return notifId;
    } catch (err) {
        try { await client.query('ROLLBACK'); } catch (rollbackError) { console.error('Notification rollback failed:', rollbackError.message); }
        throw err;
    } finally {
        client.release();
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 45: BAND SYSTEM - ADMIN SEND WARNING
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/admin/band-user-warning', requireAdminToken, async (req, res) => {
    try {
        const { username, reason, pin } = req.body;

        if (!verifyPin(pin)) {
            return res.status(403).json({ success: false, error: 'Mã PIN Admin không đúng' });
        }

        if (!username || !reason || reason.trim().length < 20) {
            return res.status(400).json({ success: false, error: 'Thiếu username hoặc lý do quá ngắn (tối thiểu 20 ký tự)' });
        }

        const dbUser = await getUserByUsername(username);
        if (!dbUser) {
            return res.status(404).json({ success: false, error: 'Không tìm thấy người dùng' });
        }

        if (dbUser.status === 'banned') {
            return res.status(400).json({ success: false, error: 'Tài khoản đã bị khóa' });
        }

        const scheduledBandAt = Date.now() + BAND_DURATION_MS;
        const bandId = `band_${Date.now()}_${generateSecureRandomToken(6)}`;
        const now = Date.now();

        await pool.query(
            `UPDATE ${BAND_SCHEDULES_TABLE} SET status = 'cancelled', cancelled_reason = 'replaced'
             WHERE LOWER(username) = LOWER($1) AND status IN ('pending', 'appealing')`,
            [username]
        );

        await pool.query(
            `INSERT INTO ${BAND_SCHEDULES_TABLE}
             (id, username, reason, scheduled_at, created_at, status, created_by)
             VALUES ($1, $2, $3, $4, $5, 'pending', $6)`,
            [bandId, username, reason.trim(), scheduledBandAt, now, req.admin.username]
        );

        const notifContent = `
<div style="font-family: system-ui, -apple-system, sans-serif; line-height: 1.7;">
  <p style="font-size: 18px; color: #ef4444; font-weight: 700; margin: 0 0 16px;">⚠️ CẢNH BÁO VI PHẠM</p>
  <p>Xin chào <strong>${escapeHtml(username)}</strong>,</p>
  <p>Tài khoản của bạn <strong style="color: #ef4444;">sẽ bị BAND sau 7 ngày</strong> vì có hành vi vi phạm chính sách của chúng tôi.</p>
  <p style="margin-top: 16px;"><strong>Lý do cụ thể:</strong></p>
  <blockquote style="border-left: 3px solid #ef4444; padding: 10px 16px; background: rgba(239,68,68,0.1); border-radius: 6px; margin: 12px 0;">
    ${escapeHtml(reason.trim())}
  </blockquote>
  <p>Bạn có thể <strong>kháng cáo</strong> trong vòng 7 ngày. Nếu kháng cáo của bạn không được chấp thuận, tài khoản sẽ buộc bị khóa.</p>
  <p style="color: #64748b; font-size: 13px; margin-top: 20px;">
    ⏰ Hạn chót: <strong>${new Date(scheduledBandAt).toLocaleString('vi-VN')}</strong>
  </p>
  <p style="margin-top: 20px;">Xin cảm ơn!</p>
</div>`;

        await createUserNotification({
            username,
            title: 'Cảnh báo: Tài khoản sẽ bị khóa sau 7 ngày',
            contentHtml: notifContent,
            type: 'band_warning',
            bandId
        });

        console.log(`🚫 [BAND] Admin ${req.admin.username} đã cảnh báo band ${username}, sẽ khóa lúc ${new Date(scheduledBandAt).toLocaleString('vi-VN')}`);

        res.json({
            success: true,
            message: `Đã gửi cảnh báo band tới ${username}. Sẽ tự động khóa sau 7 ngày nếu không kháng cáo thành công.`,
            bandId,
            scheduledAt: scheduledBandAt
        });

    } catch (err) {
        console.error('band-user-warning error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server: ' + err.message });
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 46: BAND SYSTEM - USER APPEAL
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/user/appeal-band', requireAuthOnly, async (req, res) => {
    let client;
    let transactionOpen = false;
    let appealId = null;
    try {
        const { bandId: rawBandId, content, confirmed } = req.body || {};
        const bandId = String(rawBandId || '').trim();
        const username = req.username;

        if (!bandId || bandId.length > 64 || !confirmed) {
            return res.status(400).json({ success: false, error: 'Bạn phải xác nhận nội dung là sự thật' });
        }

        if (typeof content !== 'string' || content.trim().length < 20 || content.length > 4000) {
            return res.status(400).json({ success: false, error: 'Nội dung kháng cáo phải ít nhất 20 ký tự' });
        }

        client = await pool.connect();
        await client.query('BEGIN');
        transactionOpen = true;
        const { rows: bandRows } = await client.query(
            `SELECT * FROM ${BAND_SCHEDULES_TABLE}
             WHERE id = $1 AND LOWER(username) = LOWER($2)
             FOR UPDATE`,
            [bandId, username]
        );

        if (bandRows.length === 0) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(404).json({ success: false, error: 'Không tìm thấy cảnh báo band' });
        }

        const band = bandRows[0];
        if (band.status !== 'pending') {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Cảnh báo này đã được xử lý' });
        }

        const { rows: existingRows } = await client.query(
            `SELECT id FROM ${BAND_APPEALS_TABLE}
             WHERE band_id = $1 AND LOWER(username) = LOWER($2) AND status = 'pending'`,
            [bandId, username]
        );

        if (existingRows.length > 0) {
            await client.query('ROLLBACK');
            transactionOpen = false;
            return res.status(400).json({ success: false, error: 'Bạn đã gửi kháng cáo, vui lòng chờ xử lý' });
        }

        appealId = `appeal_${Date.now()}_${generateSecureRandomToken(6)}`;
        const now = Date.now();

        await client.query(
            `INSERT INTO ${BAND_APPEALS_TABLE}
             (id, band_id, username, content, confirmed, status, created_at)
             VALUES ($1, $2, $3, $4, TRUE, 'pending', $5)`,
            [appealId, bandId, username, content.trim(), now]
        );

        const { rowCount } = await client.query(
            `UPDATE ${BAND_SCHEDULES_TABLE}
             SET status = 'appealing', appeal_id = $1
             WHERE id = $2 AND status = 'pending'`,
            [appealId, bandId]
        );
        if (rowCount !== 1) throw new Error('Band schedule changed while filing appeal.');

        await client.query(
            `UPDATE notification_recipients
             SET appeal_status = 'pending', has_appealed = TRUE
             WHERE notification_id IN (
                SELECT id FROM notifications WHERE band_id = $1
             ) AND LOWER(username) = LOWER($2)`,
            [bandId, username]
        );

        await client.query('COMMIT');
        transactionOpen = false;

        createUserNotification({
            username,
            title: '📩 Đã nhận kháng cáo của bạn',
            contentHtml: `<p>Kháng cáo của bạn đã được ghi nhận. Chúng tôi sẽ xem xét trong thời gian sớm nhất.</p><p>Mã kháng cáo: <strong>${appealId}</strong></p>`,
            type: 'appeal_received'
        }).catch(error => console.error('Appeal notification failed:', error.message));

        console.log(`📩 [APPEAL] User ${username} đã kháng cáo band ${bandId}`);

        res.json({
            success: true,
            message: 'Đã gửi kháng cáo thành công! Vui lòng chờ xét duyệt.',
            appealId
        });

    } catch (err) {
        if (client && transactionOpen) await client.query('ROLLBACK').catch(() => {});
        console.error('appeal-band error:', err.code || err.name || 'unknown');
        res.status(500).json({ success: false, error: 'Không thể gửi kháng cáo lúc này.' });
    } finally {
        if (client) client.release();
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 47: BAND SYSTEM - ADMIN LIST & REVIEW APPEALS
   ═══════════════════════════════════════════════════════════════════════════ */

app.post('/api/admin/appeals/list', requireAdminToken, async (req, res) => {
    try {
        const { status = 'all' } = req.body;

        let query = `
            SELECT a.*, 
                   u.email AS user_email,
                   u.full_name AS user_fullname,
                   u.avatar_url AS user_avatar,
                   b.reason AS band_reason,
                   b.scheduled_at AS band_scheduled_at,
                   b.status AS band_status
            FROM ${BAND_APPEALS_TABLE} a
            LEFT JOIN users u ON LOWER(u.username) = LOWER(a.username)
            LEFT JOIN ${BAND_SCHEDULES_TABLE} b ON b.id = a.band_id
        `;
        const params = [];

        if (status !== 'all') {
            query += ' WHERE a.status = $1';
            params.push(status);
        }

        query += ' ORDER BY a.created_at DESC';

        const { rows } = await pool.query(query, params);

        const enriched = rows.map(a => ({
            id: a.id,
            bandId: a.band_id,
            username: a.username,
            content: a.content,
            status: a.status,
            createdAt: Number(a.created_at),
            reviewedAt: a.reviewed_at ? Number(a.reviewed_at) : null,
            reviewedBy: a.reviewed_by,
            adminNote: a.admin_note,
            user_email: a.user_email || '',
            user_fullname: a.user_fullname || '',
            user_avatar: a.user_avatar || '',
            band_reason: a.band_reason || '',
            band_scheduled_at: a.band_scheduled_at ? Number(a.band_scheduled_at) : null,
            band_status: a.band_status || 'unknown',
            days_left: a.band_scheduled_at
                ? Math.max(0, Math.ceil((Number(a.band_scheduled_at) - Date.now()) / (24 * 60 * 60 * 1000)))
                : 0
        }));

        res.json({ success: true, appeals: enriched });
    } catch (err) {
        console.error('appeals/list error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server: ' + err.message });
    }
});

app.post('/api/admin/appeals/review', requireAdminToken, async (req, res) => {
    const client = await pool.connect();
    try {
        const { appealId, action, adminNote, pin } = req.body;

        if (!verifyPin(pin)) {
            return res.status(403).json({ success: false, error: 'Mã PIN Admin không đúng' });
        }

        if (!['approve', 'reject'].includes(action)) {
            return res.status(400).json({ success: false, error: 'Action không hợp lệ' });
        }

        await client.query('BEGIN');

        const { rows: appealRows } = await client.query(
            `SELECT * FROM ${BAND_APPEALS_TABLE} WHERE id = $1 FOR UPDATE`,
            [appealId]
        );

        if (appealRows.length === 0) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy kháng cáo' });
        }

        const appeal = appealRows[0];
        if (appeal.status !== 'pending') {
            await client.query('ROLLBACK');
            return res.status(400).json({ success: false, error: 'Kháng cáo đã được xử lý' });
        }

        const { rows: bandRows } = await client.query(
            `SELECT * FROM ${BAND_SCHEDULES_TABLE} WHERE id = $1 FOR UPDATE`,
            [appeal.band_id]
        );
        const band = bandRows[0];

        const now = Date.now();
        const newAppealStatus = action === 'approve' ? 'approved' : 'rejected';

        await client.query(
            `UPDATE ${BAND_APPEALS_TABLE}
             SET status = $1, reviewed_at = $2, reviewed_by = $3, admin_note = $4
             WHERE id = $5`,
            [newAppealStatus, now, req.admin.username, adminNote || '', appealId]
        );

        if (action === 'approve') {
            if (band) {
                await client.query(
                    `UPDATE ${BAND_SCHEDULES_TABLE}
                     SET status = 'cancelled', cancelled_at = $1, cancelled_reason = 'appeal_approved'
                     WHERE id = $2`,
                    [now, band.id]
                );
            }

            await client.query(
                `UPDATE notification_recipients
                 SET appeal_status = 'approved'
                 WHERE notification_id IN (SELECT id FROM notifications WHERE band_id = $1)
                   AND LOWER(username) = LOWER($2)`,
                [appeal.band_id, appeal.username]
            );

            await client.query('COMMIT');

            await createUserNotification({
                username: appeal.username,
                title: '✅ Kháng cáo được chấp thuận',
                contentHtml: `<div style="line-height: 1.7;">
                    <p><strong style="color: #22c55e; font-size: 18px;">🎉 Tin vui!</strong></p>
                    <p>Kháng cáo của bạn đã được <strong style="color: #22c55e;">CHẤP THUẬN</strong>.</p>
                    <p>Tài khoản của bạn sẽ <strong>KHÔNG</strong> bị khóa. Cảnh báo band đã được hủy bỏ.</p>
                    ${adminNote ? `<p><strong>Ghi chú từ Admin:</strong> ${escapeHtml(adminNote)}</p>` : ''}
                    <p>Vui lòng tuân thủ đúng chính sách để tránh vi phạm trong tương lai.</p>
                    <p>Xin cảm ơn!</p>
                </div>`,
                type: 'appeal_approved'
            });

            console.log(`✅ [APPEAL] Admin ${req.admin.username} đã CHẤP THUẬN kháng cáo ${appealId} của ${appeal.username}`);

            return res.json({
                success: true,
                message: 'Đã chấp thuận kháng cáo. Band đã được hủy.',
                action
            });

        } else {
            if (band) {
                await client.query(
                    `UPDATE ${BAND_SCHEDULES_TABLE} SET status = 'rejected' WHERE id = $1`,
                    [band.id]
                );

                if (now >= Number(band.scheduled_at)) {
                    await client.query(
                        `UPDATE users SET status = 'banned' WHERE LOWER(username) = LOWER($1)`,
                        [appeal.username]
                    );
                    await client.query(
                        `UPDATE ${BAND_SCHEDULES_TABLE} SET status = 'executed' WHERE id = $1`,
                        [band.id]
                    );
                    await client.query(
                        `DELETE FROM sessions WHERE LOWER(username) = LOWER($1)`,
                        [appeal.username]
                    );
                    console.log(`🔒 [BAND] User ${appeal.username} bị KHÓA ngay`);
                }
            }

            await client.query(
                `UPDATE notification_recipients
                 SET appeal_status = 'rejected'
                 WHERE notification_id IN (SELECT id FROM notifications WHERE band_id = $1)
                   AND LOWER(username) = LOWER($2)`,
                [appeal.band_id, appeal.username]
            );

            await client.query('COMMIT');

            const shouldBandNow = band && now >= Number(band.scheduled_at);

            await createUserNotification({
                username: appeal.username,
                title: shouldBandNow ? '🚫 Tài khoản đã bị khóa' : '❌ Kháng cáo bị từ chối',
                contentHtml: `<div style="line-height: 1.7;">
                    <p><strong style="color: #ef4444;">Kháng cáo của bạn đã bị TỪ CHỐI</strong></p>
                    ${adminNote ? `<p><strong>Lý do:</strong> ${escapeHtml(adminNote)}</p>` : ''}
                    ${shouldBandNow
                        ? '<p>Tài khoản của bạn đã bị khóa do hết hạn kháng cáo.</p>'
                        : `<p>Tài khoản sẽ bị khóa vào <strong>${band ? new Date(Number(band.scheduled_at)).toLocaleString('vi-VN') : 'thời gian sắp tới'}</strong>.</p>`}
                    <p>Xin cảm ơn!</p>
                </div>`,
                type: 'appeal_rejected'
            });

            console.log(`❌ [APPEAL] Admin ${req.admin.username} đã TỪ CHỐI kháng cáo ${appealId} của ${appeal.username}`);

            return res.json({
                success: true,
                message: 'Đã từ chối kháng cáo.' + (shouldBandNow ? ' Tài khoản đã bị khóa.' : ''),
                action
            });
        }

    } catch (err) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        console.error('appeals/review error:', err);
        res.status(500).json({ success: false, error: 'Lỗi server: ' + err.message });
    } finally {
        client.release();
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 48: INIT NOTIFICATION & BAND TABLES
   ═══════════════════════════════════════════════════════════════════════════ */

async function initNotificationTables() {
    console.log('🔄 [Notification] Đang kiểm tra & khởi tạo bảng...');
    const client = await pool.connect();
    try {
        // ================== BƯỚC 1: BẢNG notifications ==================
        const { rows: notifTableCheck } = await client.query(`
            SELECT column_name, data_type 
            FROM information_schema.columns 
            WHERE table_name = 'notifications'
        `);

        if (notifTableCheck.length === 0) {
            console.log('📦 [Notification] Bảng notifications chưa tồn tại, đang tạo mới...');
            await client.query(`
                CREATE TABLE notifications (
                    id SERIAL PRIMARY KEY,
                    title TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    content_html TEXT,
                    content_text TEXT,
                    target_type VARCHAR(20) DEFAULT 'all',
                    target_usernames TEXT[],
                    sent_by TEXT NOT NULL,
                    total_recipients INTEGER DEFAULT 0,
                    total_sent INTEGER DEFAULT 0,
                    total_failed INTEGER DEFAULT 0,
                    status VARCHAR(20) DEFAULT 'pending',
                    created_at TIMESTAMP DEFAULT NOW(),
                    completed_at TIMESTAMP
                );
            `);
        } else {
            console.log('✅ [Notification] Bảng notifications đã tồn tại.');
        }

        await client.query('ALTER TABLE notifications ADD COLUMN IF NOT EXISTS target_url TEXT');

        // ================== BƯỚC 2: BẢNG notification_recipients ==================
        const { rows: recipTableCheck } = await client.query(`
            SELECT column_name, data_type 
            FROM information_schema.columns 
            WHERE table_name = 'notification_recipients'
        `);

        if (recipTableCheck.length === 0) {
            console.log('📦 [Notification] Bảng notification_recipients chưa tồn tại, đang tạo mới...');
            await client.query(`
                CREATE TABLE notification_recipients (
                    id SERIAL PRIMARY KEY,
                    notification_id INTEGER REFERENCES notifications(id) ON DELETE CASCADE,
                    username TEXT NOT NULL,
                    email TEXT NOT NULL,
                    read_status VARCHAR(20) DEFAULT 'unread',
                    email_status VARCHAR(20) DEFAULT 'pending',
                    error_message TEXT,
                    sent_at TIMESTAMP
                );
            `);
        } else {
            const existingCols = recipTableCheck.map(c => c.column_name);
            const requiredCols = ['id', 'notification_id', 'username', 'email', 'read_status', 'email_status', 'error_message', 'sent_at'];
            const missingCols = requiredCols.filter(c => !existingCols.includes(c));

            if (missingCols.length > 0) {
                console.warn(`⚠️ [Notification] Bảng notification_recipients thiếu cột: ${missingCols.join(', ')}`);
                console.warn('🔄 [Notification] Đang bổ sung cột thiếu mà không xóa dữ liệu notification_recipients...');
                await client.query(`
                    ALTER TABLE notification_recipients
                        ADD COLUMN IF NOT EXISTS id BIGSERIAL,
                        ADD COLUMN IF NOT EXISTS notification_id INTEGER,
                        ADD COLUMN IF NOT EXISTS username TEXT,
                        ADD COLUMN IF NOT EXISTS email TEXT,
                        ADD COLUMN IF NOT EXISTS read_status VARCHAR(20) DEFAULT 'unread',
                        ADD COLUMN IF NOT EXISTS email_status VARCHAR(20) DEFAULT 'pending',
                        ADD COLUMN IF NOT EXISTS error_message TEXT,
                        ADD COLUMN IF NOT EXISTS sent_at TIMESTAMP;
                `);
            } else {
                console.log('✅ [Notification] Bảng notification_recipients đã đúng cấu trúc.');
            }
        }

        const { rows: unsubTableCheck } = await client.query(`
            SELECT column_name, data_type 
            FROM information_schema.columns 
            WHERE table_name = 'email_unsubscribes'
        `);

        if (unsubTableCheck.length === 0) {
            console.log('📦 [Notification] Bảng email_unsubscribes chưa tồn tại, đang tạo mới...');
            await client.query(`
                CREATE TABLE email_unsubscribes (
                    id SERIAL PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    reason TEXT,
                    created_at TIMESTAMP DEFAULT NOW()
                );
            `);
        } else {
            console.log('✅ [Notification] Bảng email_unsubscribes đã tồn tại.');
        }

        console.log('🔧 [Notification] Đang tạo index...');
        await client.query(`
            CREATE INDEX IF NOT EXISTS idx_notif_recipients_notif ON notification_recipients(notification_id);
            CREATE INDEX IF NOT EXISTS idx_unsub_email ON email_unsubscribes(LOWER(email));
        `);

        console.log('🔧 [Notification] Đang thêm cột cho Band System...');

        await client.query(`
            ALTER TABLE notifications 
                ADD COLUMN IF NOT EXISTS type VARCHAR(50) DEFAULT 'general',
                ADD COLUMN IF NOT EXISTS band_id VARCHAR(64);
        `);

        await client.query(`
            ALTER TABLE notification_recipients
                ADD COLUMN IF NOT EXISTS appeal_status VARCHAR(20),
                ADD COLUMN IF NOT EXISTS has_appealed BOOLEAN DEFAULT FALSE;
        `);

        console.log('✅ [Notification] Đã thêm cột type/band_id/appeal_status/has_appealed.');

        // ================== BƯỚC 6: TẠO BẢNG BAND ==================
        console.log('🔧 [Notification] Đang tạo bảng band_schedules & band_appeals...');

        await client.query(`
            CREATE TABLE IF NOT EXISTS band_schedules (
                id VARCHAR(64) PRIMARY KEY,
                username VARCHAR(100) NOT NULL,
                reason TEXT NOT NULL,
                scheduled_at BIGINT NOT NULL,
                created_at BIGINT NOT NULL,
                status VARCHAR(20) DEFAULT 'pending',
                appeal_id VARCHAR(64),
                created_by VARCHAR(100),
                cancelled_at BIGINT,
                cancelled_reason VARCHAR(50)
            );
        `);

        await client.query(`
            CREATE TABLE IF NOT EXISTS band_appeals (
                id VARCHAR(64) PRIMARY KEY,
                band_id VARCHAR(64) NOT NULL,
                username VARCHAR(100) NOT NULL,
                content TEXT NOT NULL,
                confirmed BOOLEAN DEFAULT TRUE,
                status VARCHAR(20) DEFAULT 'pending',
                created_at BIGINT NOT NULL,
                reviewed_at BIGINT,
                reviewed_by VARCHAR(100),
                admin_note TEXT
            );
        `);

        // ================== BƯỚC 7: INDEX BAND ==================
        await client.query(`
            CREATE INDEX IF NOT EXISTS idx_band_username ON band_schedules(LOWER(username));
            CREATE INDEX IF NOT EXISTS idx_band_status ON band_schedules(status);
            CREATE INDEX IF NOT EXISTS idx_band_scheduled ON band_schedules(scheduled_at);
            CREATE INDEX IF NOT EXISTS idx_appeal_band ON band_appeals(band_id);
            CREATE INDEX IF NOT EXISTS idx_appeal_username ON band_appeals(LOWER(username));
            CREATE INDEX IF NOT EXISTS idx_appeal_status ON band_appeals(status);
        `);

        console.log('✅ [Notification] Band System migration hoàn tất!');
        console.log('🎉 [Notification] Đã khởi tạo & kiểm tra toàn bộ bảng thành công!');

    } catch (err) {
        console.error('❌ [Notification] Lỗi khởi tạo bảng:', err.message);
        console.error('❌ Chi tiết:', err.stack);
        throw err;
    } finally {
        client.release();
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 49: BAND CRON — TỰ ĐỘNG KHÓA USER QUÁ HẠN 7 NGÀY
   ═══════════════════════════════════════════════════════════════════════════ */

async function checkAndExecuteBands() {
    try {
        const now = Date.now();

        const { rows: dueBands } = await pool.query(
            `SELECT id FROM ${BAND_SCHEDULES_TABLE}
             WHERE status IN ('pending', 'appealing')
               AND scheduled_at <= $1
             ORDER BY scheduled_at, id`,
            [now]
        );

        if (dueBands.length === 0) return;

        console.log(`⏰ [BAND CRON] Có ${dueBands.length} band đến hạn xử lý`);

        for (const candidate of dueBands) {
            const client = await pool.connect();
            let transactionOpen = false;
            let executedBand = null;
            try {
                await client.query('BEGIN');
                transactionOpen = true;
                const { rows: bandRows } = await client.query(
                    `SELECT id, username, reason, status, scheduled_at
                     FROM ${BAND_SCHEDULES_TABLE}
                     WHERE id = $1 AND status IN ('pending', 'appealing')
                       AND scheduled_at <= $2
                     FOR UPDATE`,
                    [candidate.id, now]
                );
                const band = bandRows[0];
                if (!band) {
                    await client.query('ROLLBACK');
                    transactionOpen = false;
                    continue;
                }

                // Read the appeal after locking the schedule row. Appeal creation
                // takes the same row lock, preventing a late appeal from racing
                // with the ban transaction.
                const { rows: appealRows } = await client.query(
                    `SELECT id, status FROM ${BAND_APPEALS_TABLE}
                     WHERE band_id = $1 AND status IN ('pending', 'approved')
                     ORDER BY created_at DESC LIMIT 1`,
                    [band.id]
                );
                if (appealRows[0]?.status === 'pending') {
                    await client.query(
                        `UPDATE ${BAND_SCHEDULES_TABLE}
                         SET status = 'appealing', appeal_id = $1 WHERE id = $2`,
                        [appealRows[0].id, band.id]
                    );
                    await client.query('COMMIT');
                    transactionOpen = false;
                    continue;
                }
                if (appealRows[0]?.status === 'approved') {
                    await client.query(
                        `UPDATE ${BAND_SCHEDULES_TABLE}
                         SET status = 'cancelled', cancelled_at = $1,
                             cancelled_reason = 'appeal_approved'
                         WHERE id = $2`,
                        [now, band.id]
                    );
                    await client.query('COMMIT');
                    transactionOpen = false;
                    continue;
                }

                await client.query(
                    `UPDATE users SET status = 'banned' WHERE LOWER(username) = LOWER($1)`,
                    [band.username]
                );
                await client.query(
                    `DELETE FROM sessions WHERE LOWER(username) = LOWER($1)`,
                    [band.username]
                );
                await client.query(
                    `UPDATE ${BAND_SCHEDULES_TABLE} SET status = 'executed' WHERE id = $1`,
                    [band.id]
                );
                await client.query('COMMIT');
                transactionOpen = false;
                executedBand = band;
            } catch (err) {
                if (transactionOpen) await client.query('ROLLBACK').catch(() => {});
                console.error(`❌ [BAND] Lỗi xử lý band ${candidate.id}:`, err.message);
            } finally {
                client.release();
            }

            if (executedBand) {
                await createUserNotification({
                    username: executedBand.username,
                    title: '🚫 Tài khoản của bạn đã bị khóa',
                    contentHtml: `<p>Tài khoản của bạn đã bị khóa vì vi phạm chính sách.</p><p>Lý do: ${escapeHtml(executedBand.reason)}</p>`,
                    type: 'band_executed'
                }).catch(error => console.error('Band notification failed:', error.message));
                console.log(`🔒 [BAND] Đã tự động khóa tài khoản ${executedBand.username} (quá hạn 7 ngày)`);
            }
        }
    } catch (err) {
        console.error('checkAndExecuteBands error:', err.message);
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 50: GLOBAL CLEANUP CRONS
   ═══════════════════════════════════════════════════════════════════════════ */

let backgroundJobsStarted = false;
const backgroundJobIntervals = [];
const backgroundJobTimeouts = [];

async function runWithDistributedJobLock(jobName, callback) {
    const lockName = `tyoncaommo-job:${String(jobName)}`;
    const client = await pool.connect();
    let acquired = false;
    try {
        const { rows } = await client.query(
            'SELECT pg_try_advisory_lock(hashtext($1)) AS acquired',
            [lockName]
        );
        acquired = rows[0]?.acquired === true;
        if (!acquired) return false;
        return await callback();
    } finally {
        if (acquired) {
            await client.query('SELECT pg_advisory_unlock(hashtext($1))', [lockName])
                .catch(error => console.error(`[OPS] Could not release distributed job lock (${jobName}):`, error.code || error.name || 'unknown'));
        }
        client.release();
    }
}

function startBackgroundJobs() {
    if (backgroundJobsStarted) return;
    backgroundJobsStarted = true;

    backgroundJobIntervals.push(
        setInterval(() => {
            runWithDistributedJobLock('band-enforcement', checkAndExecuteBands)
                .catch(err => console.error('Band cron error:', err.message));
        }, 60 * 60 * 1000),
        setInterval(() => {
            runWithDistributedJobLock('legacy-key-cleanup', cleanupExpiredKeys)
                .catch(err => console.error('cleanupExpiredKeys error:', err.message));
        }, CLEANUP_INTERVAL_MS),
        setInterval(async () => {
            await runWithDistributedJobLock('session-cleanup', async () => {
                const { rowCount } = await pool.query(`
                    DELETE FROM sessions
                    WHERE expires_at < NOW()
                       OR (NOW() - last_activity) > INTERVAL '60 minutes'
                `);
                if (rowCount > 0) console.log(`🧹 Đã dọn ${rowCount} session hết hạn.`);
                await pool.query(`
                    DELETE FROM public.admin_sessions
                    WHERE expires_at < NOW() - INTERVAL '5 minutes'
                `);
            }).catch(err => console.error('Lỗi cleanup sessions:', err.message));
        }, 10 * 60 * 1000)
    );
    backgroundJobTimeouts.push(setTimeout(() => {
        runWithDistributedJobLock('band-enforcement', checkAndExecuteBands)
            .catch(err => console.error('Band init check error:', err.message));
    }, 30000));
    backgroundJobTimeouts.push(setTimeout(() => {
        runWithDistributedJobLock('legacy-password-migration', migratePlaintextPasswords)
            .catch(err => console.error('migratePassword error:', err.message));
    }, 5000));
    backgroundJobIntervals.concat(backgroundJobTimeouts).forEach(timer => timer.unref());
}

function stopBackgroundJobs() {
    backgroundJobIntervals.forEach(clearInterval);
    backgroundJobTimeouts.forEach(clearTimeout);
    backgroundJobIntervals.length = 0;
    backgroundJobTimeouts.length = 0;
    backgroundJobsStarted = false;
}

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 51: FORUM API
   ═══════════════════════════════════════════════════════════════════════════ */

const FORUM_CATEGORIES = [
    'Facebook MMO', 'TikTok MMO', 'Game Buy & Sell', 'Chat', 'Chợ trung gian',
    'AI Manager TUT TRICK', 'Buy, Sell, Trade or Rent', 'Software & Tools',
    'Questions & Answers', 'MMO News', 'Affiliate & Referral', 'Digital Marketing',
    'Google AdSense', 'Dropshipping', 'Crypto currency', 'Forex', 'Stock',
    'YouTube MMO', 'Instagram MMO', 'Pay Per Click Advertising (PTC)', 'Airdrop & Bounty',
    'Captcha', 'Offers', 'Social Media Platforms', 'Game Online Market', 'Offline',
    'Big Services', 'Money Exchange', 'MMO Trading Market', 'HYIP & Matrix',
    'Rules Forum MMO', 'Điều Khoản Và Chính Sách', 'Khác'
];
const FORUM_RULES = [
    { title: 'Không spam, không lừa đảo', description: 'Không spam, không kéo traffic bẩn, không đăng nội dung lừa đảo hoặc cố tình gây nhiễu cộng đồng.' },
    { title: 'Mua bán phải minh bạch', description: 'Nêu rõ điều kiện, giá, bảo hành, cách giao hàng và bằng chứng uy tín nếu có.' },
    { title: 'Giữ kín thông tin của người khác', description: 'Không công khai thông tin cá nhân, API key, token hoặc dữ liệu nhạy cảm của người khác.' },
    { title: 'Tôn trọng quy định và quyền xử lý', description: 'Quản trị viên có thể ẩn, khóa hoặc gỡ bài vi phạm theo log và report.' }
];
const FORUM_ALLOWED_TAGS = new Set(['b', 'strong', 'i', 'em', 'u', 's', 'p', 'div', 'br', 'ul', 'ol', 'li', 'blockquote', 'a', 'img', 'h2', 'h3', 'pre', 'code']);
const FORUM_VOID_TAGS = new Set(['br', 'img']);
const FORUM_THREAD_STATUSES = new Set(['pending', 'approved', 'rejected', 'hidden', 'deleted']);

function optionalForumSession(req, res, next) {
    const authorization = String(req.headers.authorization || '');
    if (!authorization.startsWith('Bearer ')) return next();
    return requireUserSession(req, res, next);
}

function forumRecordId(value) {
    const id = String(value == null ? '' : value).trim();
    return /^\d{1,18}$/.test(id) && BigInt(id) > 0n ? id : '';
}

function forumUsername(value) {
    const username = String(value || '').trim().normalize('NFC');
    return username.length >= 2 && username.length <= 100 ? username : '';
}

function sanitizeForumHtml(value) {
    const source = String(value == null ? '' : value).normalize('NFC').trim();
    if (source.length > 5 * 1024 * 1024) throw new Error('Nội dung bài viết vượt quá dung lượng cho phép.');
    const withoutActiveContent = source
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/<\s*(script|style|iframe|object|embed|svg|math|form|video|audio)\b[^>]*>[\s\S]*?<\/\s*\1\s*>/gi, '')
        .replace(/<\s*(script|style|iframe|object|embed|svg|math|form|video|audio)\b[^>]*\/?\s*>/gi, '');
    return withoutActiveContent.replace(/<\s*(\/?)\s*([a-z][a-z0-9]*)\b([^>]*)>/gi, (match, closing, rawTag, attrs) => {
        const tag = rawTag.toLowerCase();
        if (!FORUM_ALLOWED_TAGS.has(tag)) return '';
        if (closing) return FORUM_VOID_TAGS.has(tag) ? '' : `</${tag}>`;
        if (tag === 'img') {
            const srcMatch = String(attrs).match(/\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
            const altMatch = String(attrs).match(/\balt\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
            const src = String(srcMatch && (srcMatch[1] || srcMatch[2] || srcMatch[3]) || '').trim();
            const safeSrc = /^(https?:\/\/|\/)/i.test(src) || /^data:image\/(?:jpeg|png|webp|gif);base64,[a-z0-9+/=]+$/i.test(src);
            if (!safeSrc || src.length > 2600000) return '';
            const alt = String(altMatch && (altMatch[1] || altMatch[2] || altMatch[3]) || '').slice(0, 120);
            return `<img src="${escapeHtml(src)}" alt="${escapeHtml(alt)}">`;
        }
        if (tag === 'a') {
            const hrefMatch = String(attrs).match(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
            const href = String(hrefMatch && (hrefMatch[1] || hrefMatch[2] || hrefMatch[3]) || '').trim();
            if (/^(https?:\/\/|mailto:|#)/i.test(href)) return `<a href="${escapeHtml(href)}" rel="noopener noreferrer" target="_blank">`;
            return '<a>';
        }
        return `<${tag}>`;
    });
}

function forumApiError(res, error, action = 'thực hiện yêu cầu forum') {
    if (error && ['42P01', '42703', '42883'].includes(error.code)) {
        return res.status(503).json({
            success: false,
            error: 'Cơ sở dữ liệu forum chưa sẵn sàng. Khởi động lại API để chạy migration forum.'
        });
    }
    console.error(`Forum API (${action}):`, error);
    return res.status(500).json({ success: false, error: `Không thể ${action}.` });
}

function forumThreadSelectSql(viewerParam = '$1', preview = false) {
    const bodyField = preview
        ? `LEFT(REGEXP_REPLACE(t.body_html, '<img[^>]*>', '', 'gi'), 2400)`
        : 't.body_html';
    return `
        SELECT t.id, t.title, ${bodyField} AS body_html, t.category, t.author_username, t.status,
               t.moderation_note, t.is_pinned, t.is_locked, t.views_count,
               t.created_at, t.updated_at, t.last_activity_at,
               COALESCE(u.full_name, '') AS full_name,
               COALESCE(u.avatar_url, '') AS avatar_url,
               cultivation.points AS tu_vi_points,
               cultivation.equipped_frame_mode,
               cultivation.equipped_frame_realm,
               cultivation.equipped_frame_index,
               COALESCE((SELECT COUNT(*) FROM public.forum_replies r
                         WHERE r.thread_id = t.id AND r.deleted_at IS NULL
                           AND (r.status = 'approved' OR LOWER(r.author_username) = LOWER(${viewerParam}))), 0)::int AS reply_count,
               COALESCE((SELECT COUNT(*) FROM public.forum_reactions x
                         WHERE x.target_type = 'thread' AND x.target_id = t.id), 0)::int AS likes_count,
               EXISTS(SELECT 1 FROM public.forum_reactions mine
                      WHERE mine.target_type = 'thread' AND mine.target_id = t.id
                        AND LOWER(mine.username) = LOWER(${viewerParam})) AS liked_by_me
        FROM public.forum_threads t
        LEFT JOIN public.users u ON LOWER(u.username) = LOWER(t.author_username)
        LEFT JOIN public.user_cultivation cultivation ON LOWER(cultivation.username) = LOWER(t.author_username)
    `;
}

function forumThreadDto(row) {
    return {
        id: String(row.id),
        title: row.title,
        body: row.body_html,
        category: row.category,
        authorId: `user:${String(row.author_username || '').toLowerCase()}`,
        authorUsername: row.author_username,
        authorName: row.full_name || row.author_username,
        avatar: row.avatar_url || '',
        tuViFrame: getSocialTuViFrame(row),
        status: row.status,
        moderationNote: row.moderation_note || '',
        isPinned: Boolean(row.is_pinned),
        isLocked: Boolean(row.is_locked),
        viewsCount: Number(row.views_count) || 0,
        createdAt: new Date(row.created_at).getTime(),
        updatedAt: new Date(row.updated_at).getTime(),
        lastActivityAt: new Date(row.last_activity_at || row.updated_at || row.created_at).getTime(),
        likesCount: Number(row.likes_count) || 0,
        likedByMe: Boolean(row.liked_by_me),
        replyCount: Number(row.reply_count) || 0
    };
}

async function queryForumThreads(viewer, options = {}) {
    const username = String(viewer || '');
    const values = [username];
    const clauses = options.status === 'deleted' ? [`t.status = 'deleted'`] : ['t.deleted_at IS NULL'];
    if (options.ownerOnly) {
        clauses.push('LOWER(t.author_username) = LOWER($1)');
    } else if (options.status) {
        values.push(options.status);
        clauses.push(`t.status = $${values.length}`);
    } else {
        clauses.push(`(t.status = 'approved' OR ($1 <> '' AND LOWER(t.author_username) = LOWER($1)))`);
    }
    if (options.category) {
        values.push(options.category);
        clauses.push(`t.category = $${values.length}`);
    }
    if (options.search) {
        values.push(`%${options.search}%`);
        clauses.push(`(t.title ILIKE $${values.length} OR t.body_html ILIKE $${values.length})`);
    }
    if (options.unanswered) {
        clauses.push(`NOT EXISTS (SELECT 1 FROM public.forum_replies r WHERE r.thread_id = t.id AND r.deleted_at IS NULL AND r.status = 'approved')`);
    }
    if (options.lastDays) {
        values.push(options.lastDays);
        clauses.push(`t.created_at >= NOW() - ($${values.length}::int * INTERVAL '1 day')`);
    }
    const whereSql = clauses.join(' AND ');
    const countResult = await pool.query(
        `SELECT COUNT(*)::int AS total FROM public.forum_threads t WHERE ${whereSql}`,
        values
    );
    const total = Number(countResult.rows[0] && countResult.rows[0].total) || 0;
    const page = Math.max(1, Math.floor(Number(options.page) || 1));
    const limit = Math.max(1, Math.min(100, Math.floor(Number(options.limit) || 30)));
    const orderBy = options.sort === 'new'
        ? 't.is_pinned DESC, t.created_at DESC'
        : options.sort === 'unanswered'
            ? 'reply_count ASC, t.is_pinned DESC, t.last_activity_at DESC'
            : options.sort === 'week'
                ? '((likes_count * 2) + reply_count) DESC, t.is_pinned DESC, t.created_at DESC'
                : 't.is_pinned DESC, ((likes_count * 2) + reply_count) DESC, t.last_activity_at DESC';
    const queryValues = [...values, limit, (page - 1) * limit];
    const { rows } = await pool.query(
        `${forumThreadSelectSql('$1', true)} WHERE ${whereSql}
         ORDER BY ${orderBy} LIMIT $${queryValues.length - 1} OFFSET $${queryValues.length}`,
        queryValues
    );
    return { threads: rows.map(forumThreadDto), pagination: { page, limit, total, pages: Math.ceil(total / limit) } };
}

async function loadForumThread(threadId, viewer, client = pool) {
    const username = String(viewer || '');
    const { rows } = await client.query(
        `${forumThreadSelectSql('$1')} WHERE t.id = $2 AND t.deleted_at IS NULL
           AND (t.status = 'approved' OR ($1 <> '' AND LOWER(t.author_username) = LOWER($1)))`,
        [username, threadId]
    );
    if (!rows.length) return null;
    const thread = forumThreadDto(rows[0]);
    const replies = await client.query(
        `SELECT r.id, r.thread_id, r.body_html, r.author_username, r.status, r.moderation_note, r.created_at, r.updated_at,
                COALESCE(u.full_name, '') AS full_name, COALESCE(u.avatar_url, '') AS avatar_url,
                cultivation.points AS tu_vi_points,
                cultivation.equipped_frame_mode,
                cultivation.equipped_frame_realm,
                cultivation.equipped_frame_index,
                COALESCE((SELECT COUNT(*) FROM public.forum_reactions x
                          WHERE x.target_type = 'reply' AND x.target_id = r.id), 0)::int AS likes_count,
                EXISTS(SELECT 1 FROM public.forum_reactions mine
                       WHERE mine.target_type = 'reply' AND mine.target_id = r.id
                         AND LOWER(mine.username) = LOWER($2)) AS liked_by_me
         FROM public.forum_replies r
         LEFT JOIN public.users u ON LOWER(u.username) = LOWER(r.author_username)
         LEFT JOIN public.user_cultivation cultivation ON LOWER(cultivation.username) = LOWER(r.author_username)
         WHERE r.thread_id = $1 AND r.deleted_at IS NULL
           AND (r.status = 'approved' OR LOWER(r.author_username) = LOWER($2))
         ORDER BY r.created_at ASC`,
        [threadId, username]
    );
    thread.replies = replies.rows.map(row => ({
        id: String(row.id),
        threadId: String(row.thread_id),
        body: row.body_html,
        authorId: `user:${String(row.author_username || '').toLowerCase()}`,
        authorUsername: row.author_username,
        authorName: row.full_name || row.author_username,
        avatar: row.avatar_url || '',
        tuViFrame: getSocialTuViFrame(row),
        status: row.status,
        moderationNote: row.moderation_note || '',
        createdAt: new Date(row.created_at).getTime(),
        updatedAt: new Date(row.updated_at).getTime(),
        likesCount: Number(row.likes_count) || 0,
        likedByMe: Boolean(row.liked_by_me)
    }));
    thread.replyCount = thread.replies.length;
    return thread;
}

function validateForumIdParam(value, res) {
    const id = forumRecordId(value);
    if (!id) res.status(400).json({ success: false, error: 'Mã chủ đề không hợp lệ.' });
    return id;
}

function handleForumRouteError(res, error, action) {
    if (error instanceof TypeError && /URL/.test(error.message)) {
        return res.status(400).json({ success: false, error: 'Đường dẫn không hợp lệ.' });
    }
    return forumApiError(res, error, action);
}

async function createForumNotification(client, { recipient, actor, threadId, replyId = null, type, message }) {
    if (!recipient || !actor || String(recipient).toLowerCase() === String(actor).toLowerCase()) return;
    await client.query(
        `INSERT INTO public.forum_notifications
            (recipient_username, actor_username, thread_id, reply_id, notification_type, message)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [recipient, actor, threadId, replyId, type, message]
    );
}

const FIND_JOB_CATEGORIES = Object.freeze([
    'Chạy Ads', 'Content & Video', 'Seeding & Tương tác', 'Tool & Dev',
    'Thiết kế', 'Tài khoản & Data', 'CSKH & Trợ lý', 'Khác'
]);
const findJobWriteLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Bạn đã thao tác quá nhanh. Vui lòng thử lại sau.' }
});

async function initFindJobTables() {
    if (!pool) return;
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.find_jobs (
            id BIGSERIAL PRIMARY KEY,
            title VARCHAR(120) NOT NULL,
            category VARCHAR(60) NOT NULL,
            description TEXT NOT NULL,
            budget_type VARCHAR(16) NOT NULL DEFAULT 'range' CHECK (budget_type IN ('range', 'negotiable')),
            budget_min BIGINT CHECK (budget_min IS NULL OR budget_min >= 0),
            budget_max BIGINT CHECK (budget_max IS NULL OR budget_max >= 0),
            contact_zalo VARCHAR(160), contact_telegram VARCHAR(160), contact_email VARCHAR(254),
            author_username VARCHAR(100) NOT NULL,
            status VARCHAR(16) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'open', 'hired', 'rejected', 'closed')),
            moderation_note TEXT, reviewed_by VARCHAR(100), reviewed_at TIMESTAMPTZ,
            applied_count INTEGER NOT NULL DEFAULT 0 CHECK (applied_count >= 0),
            reward_points_awarded INTEGER NOT NULL DEFAULT 0 CHECK (reward_points_awarded >= 0),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            CHECK (budget_max IS NULL OR budget_min IS NULL OR budget_max >= budget_min)
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.find_job_applications (
            id BIGSERIAL PRIMARY KEY,
            job_id BIGINT NOT NULL REFERENCES public.find_jobs(id) ON DELETE CASCADE,
            applicant_username VARCHAR(100) NOT NULL,
            introduction VARCHAR(500) NOT NULL, contact VARCHAR(160) NOT NULL,
            status VARCHAR(16) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'selected', 'rejected')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), reviewed_at TIMESTAMPTZ
        )
    `);
    await pool.query(`ALTER TABLE public.find_job_applications
        ADD COLUMN IF NOT EXISTS reward_points_awarded INTEGER NOT NULL DEFAULT 0`);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.find_job_reports (
            id BIGSERIAL PRIMARY KEY,
            job_id BIGINT NOT NULL REFERENCES public.find_jobs(id) ON DELETE CASCADE,
            reporter_username VARCHAR(100) NOT NULL, reason VARCHAR(120) NOT NULL, details VARCHAR(1000),
            status VARCHAR(16) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'reviewed', 'dismissed')),
            admin_note TEXT, reviewed_by VARCHAR(100), reviewed_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS public.find_job_moderation_log (
            id BIGSERIAL PRIMARY KEY,
            job_id BIGINT NOT NULL REFERENCES public.find_jobs(id) ON DELETE CASCADE,
            action VARCHAR(20) NOT NULL, note TEXT, admin_username VARCHAR(100) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `);
    await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS find_job_applications_one_per_user_idx ON public.find_job_applications (job_id, LOWER(applicant_username))`);
    await pool.query(`CREATE INDEX IF NOT EXISTS find_jobs_public_feed_idx ON public.find_jobs (status, created_at DESC)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS find_jobs_owner_idx ON public.find_jobs (LOWER(author_username), created_at DESC)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS find_jobs_moderation_idx ON public.find_jobs (status, created_at ASC)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS find_job_applications_job_idx ON public.find_job_applications (job_id, created_at DESC)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS find_job_applications_user_idx ON public.find_job_applications (LOWER(applicant_username), created_at DESC)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS find_job_reports_queue_idx ON public.find_job_reports (status, created_at DESC)`);
}

function findJobRecordId(value) {
    const id = String(value || '').trim();
    return /^\d{1,18}$/.test(id) ? id : null;
}

function findJobRowToJson(row) {
    return {
        id: String(row.id), title: row.title, category: row.category, description: row.description,
        budgetType: row.budget_type,
        budgetMin: row.budget_min == null ? null : Number(row.budget_min),
        budgetMax: row.budget_max == null ? null : Number(row.budget_max),
        contact: { zalo: row.contact_zalo || '', telegram: row.contact_telegram || '', email: row.contact_email || '' },
        author: {
            username: row.author_username, name: row.author_name || row.author_username,
            avatar: row.author_avatar || '',
            memberSince: row.author_created_at ? new Date(row.author_created_at).getTime() : null,
            tuViPoints: Number(row.tu_vi_points) || 0
        },
        status: row.status, moderationNote: row.moderation_note || '',
        appliedCount: Number(row.applied_count) || 0,
        createdAt: new Date(row.created_at).getTime(),
        reviewedAt: row.reviewed_at ? new Date(row.reviewed_at).getTime() : null
    };
}

const FIND_JOB_SELECT = `
    SELECT j.*, COALESCE(u.full_name, '') AS author_name,
           COALESCE(u.avatar_url, '') AS author_avatar, u.created_at AS author_created_at,
           COALESCE(c.points, 0) AS tu_vi_points
    FROM public.find_jobs j
    LEFT JOIN public.users u ON LOWER(u.username) = LOWER(j.author_username)
    LEFT JOIN public.user_cultivation c ON LOWER(c.username) = LOWER(j.author_username)
`;

app.get('/api/find-jobs', optionalForumSession, async (req, res) => {
    const category = String(req.query.category || '').trim();
    const q = String(req.query.q || '').trim().slice(0, 100);
    const budget = String(req.query.budget || 'all');
    const sort = ['new', 'high', 'few'].includes(String(req.query.sort)) ? String(req.query.sort) : 'new';
    const page = Math.max(1, Math.min(10000, Number.parseInt(req.query.page, 10) || 1));
    const limit = Math.max(1, Math.min(20, Number.parseInt(req.query.limit, 10) || 20));
    if (category && !FIND_JOB_CATEGORIES.includes(category)) return res.status(400).json({ success: false, error: 'Danh mục việc làm không hợp lệ.' });
    const values = [];
    const filters = ["j.status IN ('open', 'hired')"];
    const bind = value => { values.push(value); return `$${values.length}`; };
    if (category) filters.push(`j.category = ${bind(category)}`);
    if (q) {
        const needle = bind(`%${q.replace(/[\\%_]/g, '\\$&')}%`);
        filters.push(`(j.title ILIKE ${needle} ESCAPE '\\' OR j.description ILIKE ${needle} ESCAPE '\\')`);
    }
    if (budget === 'under2') filters.push("j.budget_type = 'range' AND COALESCE(j.budget_min, 0) < 2000000");
    if (budget === '2to5') filters.push("j.budget_type = 'range' AND COALESCE(j.budget_max, j.budget_min, 0) >= 2000000 AND COALESCE(j.budget_min, 0) <= 5000000");
    if (budget === '5to10') filters.push("j.budget_type = 'range' AND COALESCE(j.budget_max, j.budget_min, 0) >= 5000000 AND COALESCE(j.budget_min, 0) <= 10000000");
    if (budget === 'over10') filters.push("j.budget_type = 'range' AND COALESCE(j.budget_max, j.budget_min, 0) > 10000000");
    if (budget === 'negotiable') filters.push("j.budget_type = 'negotiable'");
    const where = filters.join(' AND ');
    const orderBy = sort === 'high' ? 'COALESCE(j.budget_max, j.budget_min, 0) DESC, j.created_at DESC'
        : sort === 'few' ? 'j.applied_count ASC, j.created_at DESC' : 'j.created_at DESC';
    try {
        const pageValues = [...values, limit, (page - 1) * limit];
        const [countResult, listResult, statsResult, popularResult, categoryResult] = await Promise.all([
            pool.query(`SELECT COUNT(*)::int AS total FROM public.find_jobs j WHERE ${where}`, values),
            pool.query(`${FIND_JOB_SELECT} WHERE ${where} ORDER BY ${orderBy} LIMIT $${pageValues.length - 1} OFFSET $${pageValues.length}`, pageValues),
            pool.query(`SELECT COUNT(*) FILTER (WHERE status = 'open')::int AS open_jobs,
                               COUNT(*) FILTER (WHERE status IN ('open','hired') AND created_at >= NOW() - INTERVAL '24 hours')::int AS new_jobs,
                               COALESCE((SELECT SUM(applied_count) FROM public.find_jobs WHERE status IN ('open','hired')),0)::int AS applications,
                               COALESCE(MAX(CASE WHEN budget_type = 'range' THEN COALESCE(budget_max,budget_min) END),0)::bigint AS highest_budget
                        FROM public.find_jobs WHERE status IN ('open','hired')`),
            pool.query(`SELECT j.author_username, COALESCE(u.full_name,j.author_username) AS author_name,
                               COALESCE(u.avatar_url,'') AS author_avatar, u.created_at AS author_created_at,
                               COUNT(*)::int AS jobs_count
                        FROM public.find_jobs j LEFT JOIN public.users u ON LOWER(u.username)=LOWER(j.author_username)
                        WHERE j.status IN ('open','hired') GROUP BY j.author_username,u.full_name,u.avatar_url,u.created_at
                        ORDER BY COUNT(*) DESC, MAX(j.created_at) DESC LIMIT 5`),
            pool.query(`SELECT category, COUNT(*)::int AS total FROM public.find_jobs
                        WHERE status IN ('open','hired') GROUP BY category`)
        ]);
        const total = Number(countResult.rows[0].total) || 0;
        const stats = statsResult.rows[0];
        return res.json({ success: true, data: {
            jobs: listResult.rows.map(findJobRowToJson),
            pagination: { page, limit, total, pageCount: Math.max(1, Math.ceil(total / limit)) },
            stats: { openJobs: Number(stats.open_jobs) || 0, newJobs: Number(stats.new_jobs) || 0,
                applications: Number(stats.applications) || 0, highestBudget: Number(stats.highest_budget) || 0 },
            topRecruiters: popularResult.rows.map(row => ({ username: row.author_username, name: row.author_name,
                avatar: row.author_avatar || '', memberSince: row.author_created_at ? new Date(row.author_created_at).getTime() : null,
                jobsCount: Number(row.jobs_count) || 0 })),
            categoryCounts: Object.fromEntries(categoryResult.rows.map(row => [row.category, Number(row.total) || 0]))
        } });
    } catch (error) {
        console.error('Find jobs list error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải danh sách việc làm.' });
    }
});

app.get('/api/find-jobs/me/applications', requireUserSession, async (req, res) => {
    try {
        const { rows } = await pool.query(`SELECT a.id AS application_id,a.introduction,a.contact,a.status AS application_status,
                  a.created_at AS application_created_at,j.id AS job_id,j.title AS job_title,j.category,j.status AS job_status
            FROM public.find_job_applications a JOIN public.find_jobs j ON j.id=a.job_id
            WHERE LOWER(a.applicant_username)=LOWER($1) ORDER BY a.created_at DESC LIMIT 100`, [req.username]);
        return res.json({ success: true, data: rows.map(row => ({ id: String(row.application_id), jobId: String(row.job_id),
            title: row.job_title, category: row.category, status: row.application_status, jobStatus: row.job_status,
            introduction: row.introduction, contact: row.contact, createdAt: new Date(row.application_created_at).getTime() })) });
    } catch (error) {
        console.error('My find job applications error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải việc bạn đã ứng tuyển.' });
    }
});

app.get('/api/find-jobs/:jobId', optionalForumSession, async (req, res) => {
    const jobId = findJobRecordId(req.params.jobId);
    if (!jobId) return res.status(400).json({ success: false, error: 'Tin tuyển dụng không hợp lệ.' });
    try {
        const { rows } = await pool.query(`${FIND_JOB_SELECT} WHERE j.id=$1 AND (j.status IN ('open','hired') OR LOWER(j.author_username)=LOWER($2))`, [jobId, req.username || '']);
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy tin tuyển dụng.' });
        return res.json({ success: true, data: findJobRowToJson(rows[0]) });
    } catch (error) {
        console.error('Find job detail error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải chi tiết tin tuyển dụng.' });
    }
});

app.post('/api/find-jobs', requireUserSession, requireActiveUser, findJobWriteLimiter, async (req, res) => {
    const body = req.body || {};
    const title = String(body.title || '').trim().normalize('NFC');
    const category = String(body.category || '').trim();
    const description = String(body.description || '').trim().normalize('NFC');
    const budgetType = body.budgetType === 'negotiable' ? 'negotiable' : 'range';
    const budgetMin = body.budgetMin === '' || body.budgetMin == null ? null : Number(body.budgetMin);
    const budgetMax = body.budgetMax === '' || body.budgetMax == null ? null : Number(body.budgetMax);
    const contact = body.contact || {};
    const zalo = String(contact.zalo || '').trim().slice(0,160);
    const telegram = String(contact.telegram || '').trim().replace(/^@/,'').slice(0,160);
    const email = String(contact.email || '').trim().slice(0,254);
    if (title.length < 5 || title.length > 120) return res.status(400).json({ success:false,error:'Tiêu đề cần dài từ 5 đến 120 ký tự.' });
    if (!FIND_JOB_CATEGORIES.includes(category)) return res.status(400).json({ success:false,error:'Hãy chọn một danh mục việc làm.' });
    if (description.length < 10 || description.length > 12000) return res.status(400).json({ success:false,error:'Mô tả cần dài từ 10 đến 12.000 ký tự.' });
    if (budgetType === 'range' && ((budgetMin != null && (!Number.isSafeInteger(budgetMin) || budgetMin < 0)) || (budgetMax != null && (!Number.isSafeInteger(budgetMax) || budgetMax < 0)))) return res.status(400).json({ success:false,error:'Ngân sách cần là số nguyên VND hợp lệ.' });
    if (budgetType === 'range' && budgetMin != null && budgetMax != null && budgetMax < budgetMin) return res.status(400).json({ success:false,error:'Ngân sách tối đa phải lớn hơn hoặc bằng ngân sách tối thiểu.' });
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ success:false,error:'Email liên hệ chưa hợp lệ.' });
    try {
        const { rows } = await pool.query(`INSERT INTO public.find_jobs
            (title,category,description,budget_type,budget_min,budget_max,contact_zalo,contact_telegram,contact_email,author_username)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id,status,created_at`,
        [title,category,description,budgetType,budgetType === 'range' ? budgetMin : null,budgetType === 'range' ? budgetMax : null,zalo || null,telegram || null,email || null,req.username]);
        return res.status(201).json({ success:true,data:{id:String(rows[0].id),status:rows[0].status,createdAt:new Date(rows[0].created_at).getTime()},message:'Tin mới đang chờ admin duyệt. Tin sẽ hiển thị công khai sau khi được duyệt.' });
    } catch (error) {
        console.error('Create find job error:', error.message);
        return res.status(500).json({ success:false,error:'Không thể gửi tin tuyển dụng.' });
    }
});

app.get('/api/find-jobs/me/jobs', requireUserSession, async (req, res) => {
    const page = Math.max(1, Math.min(10000, Number.parseInt(req.query.page, 10) || 1));
    const limit = Math.max(1, Math.min(20, Number.parseInt(req.query.limit, 10) || 20));
    try {
        const [listResult, statsResult] = await Promise.all([
            pool.query(`${FIND_JOB_SELECT} WHERE LOWER(j.author_username)=LOWER($1) ORDER BY j.created_at DESC LIMIT $2 OFFSET $3`,
                [req.username, limit, (page - 1) * limit]),
            pool.query(`SELECT COUNT(*)::int AS total,
                    COUNT(*) FILTER (WHERE status IN ('open','hired','closed'))::int AS approved,
                    COUNT(*) FILTER (WHERE status='pending')::int AS pending,
                    COALESCE(SUM(applied_count),0)::int AS applications
                FROM public.find_jobs WHERE LOWER(author_username)=LOWER($1)`, [req.username])
        ]);
        const stats = statsResult.rows[0];
        const total = Number(stats.total) || 0;
        return res.json({ success:true,data:{jobs:listResult.rows.map(findJobRowToJson),
            pagination:{page,limit,total,pageCount:Math.max(1,Math.ceil(total/limit))},
            stats:{total,approved:Number(stats.approved)||0,pending:Number(stats.pending)||0,applications:Number(stats.applications)||0}} });
    } catch (error) {
        console.error('My find jobs error:', error.message);
        return res.status(500).json({ success:false,error:'Không thể tải tin tuyển dụng của bạn.' });
    }
});

app.post('/api/find-jobs/:jobId/applications', requireUserSession, requireActiveUser, findJobWriteLimiter, async (req, res) => {
    const jobId = findJobRecordId(req.params.jobId);
    if (!jobId) return res.status(400).json({ success:false,error:'Tin tuyển dụng không hợp lệ.' });
    const introduction = String(req.body && req.body.introduction || '').trim().normalize('NFC');
    const contact = String(req.body && req.body.contact || '').trim().slice(0,160);
    if (introduction.length < 3 || introduction.length > 500) return res.status(400).json({ success:false,error:'Giới thiệu cần dài từ 3 đến 500 ký tự.' });
    if (!contact) return res.status(400).json({ success:false,error:'Hãy nhập Zalo hoặc Telegram để chủ tin liên hệ.' });
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const { rows: jobs } = await client.query('SELECT id,author_username,status FROM public.find_jobs WHERE id=$1 FOR UPDATE',[jobId]);
        if (!jobs.length || jobs[0].status !== 'open') { await client.query('ROLLBACK'); return res.status(404).json({success:false,error:'Tin tuyển dụng đã đóng hoặc không còn nhận ứng viên.'}); }
        if (jobs[0].author_username.toLowerCase() === req.username.toLowerCase()) { await client.query('ROLLBACK'); return res.status(400).json({success:false,error:'Bạn không thể ứng tuyển vào tin của chính mình.'}); }
        await client.query('INSERT INTO public.user_cultivation (username) VALUES ($1) ON CONFLICT (username) DO NOTHING',[req.username]);
        await client.query('SELECT username FROM public.user_cultivation WHERE LOWER(username)=LOWER($1) FOR UPDATE',[req.username]);
        const { rows } = await client.query(`INSERT INTO public.find_job_applications (job_id,applicant_username,introduction,contact)
            VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING id,created_at`,[jobId,req.username,introduction,contact]);
        if (!rows.length) { await client.query('ROLLBACK'); return res.status(409).json({success:false,error:'Bạn đã ứng tuyển vào tin này rồi.'}); }
        const { rows: rewardRows } = await client.query(`SELECT COUNT(*)::int AS rewarded_today FROM public.find_job_applications
            WHERE LOWER(applicant_username)=LOWER($1) AND reward_points_awarded > 0
              AND (created_at AT TIME ZONE 'Asia/Ho_Chi_Minh')::date=(NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date`,[req.username]);
        let tuViAwarded = 0;
        if (Number(rewardRows[0].rewarded_today) < 3) {
            tuViAwarded = 2;
            await client.query('UPDATE public.user_cultivation SET points=points+$1,updated_at=NOW() WHERE LOWER(username)=LOWER($2)',[tuViAwarded,req.username]);
            await client.query('UPDATE public.find_job_applications SET reward_points_awarded=$1 WHERE id=$2',[tuViAwarded,rows[0].id]);
        }
        await client.query('UPDATE public.find_jobs SET applied_count=applied_count+1,updated_at=NOW() WHERE id=$1',[jobId]);
        await client.query('COMMIT');
        return res.status(201).json({success:true,data:{id:String(rows[0].id),createdAt:new Date(rows[0].created_at).getTime(),tuViAwarded}});
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Apply to find job error:',error.message);
        return res.status(500).json({success:false,error:'Không thể gửi ứng tuyển.'});
    } finally { if (client) client.release(); }
});

app.get('/api/find-jobs/:jobId/applications', requireUserSession, async (req, res) => {
    const jobId = findJobRecordId(req.params.jobId);
    if (!jobId) return res.status(400).json({success:false,error:'Tin tuyển dụng không hợp lệ.'});
    try {
        const {rows: jobRows} = await pool.query('SELECT author_username FROM public.find_jobs WHERE id=$1',[jobId]);
        if (!jobRows.length) return res.status(404).json({success:false,error:'Không tìm thấy tin tuyển dụng.'});
        if (jobRows[0].author_username.toLowerCase() !== req.username.toLowerCase()) return res.status(403).json({success:false,error:'Chỉ chủ tin mới xem được danh sách ứng tuyển.'});
        const {rows} = await pool.query(`SELECT a.id,a.applicant_username,a.introduction,a.contact,a.status,a.created_at,
            COALESCE(u.full_name,'') AS applicant_name,COALESCE(u.avatar_url,'') AS applicant_avatar
            FROM public.find_job_applications a LEFT JOIN public.users u ON LOWER(u.username)=LOWER(a.applicant_username)
            WHERE a.job_id=$1 ORDER BY a.created_at DESC`,[jobId]);
        return res.json({success:true,data:rows.map(row=>({id:String(row.id),username:row.applicant_username,
            name:row.applicant_name || row.applicant_username,avatar:row.applicant_avatar || '',introduction:row.introduction,
            contact:row.contact,status:row.status,createdAt:new Date(row.created_at).getTime()}))});
    } catch (error) {
        console.error('Find job applications list error:',error.message);
        return res.status(500).json({success:false,error:'Không thể tải danh sách ứng viên.'});
    }
});

app.patch('/api/find-jobs/:jobId/close', requireUserSession, requireActiveUser, async (req, res) => {
    const jobId = findJobRecordId(req.params.jobId);
    if (!jobId) return res.status(400).json({success:false,error:'Tin tuyển dụng không hợp lệ.'});
    try {
        const {rows} = await pool.query(`UPDATE public.find_jobs SET status='closed',updated_at=NOW()
            WHERE id=$1 AND LOWER(author_username)=LOWER($2) AND status IN ('open','hired') RETURNING id`,[jobId,req.username]);
        if (!rows.length) return res.status(404).json({success:false,error:'Tin không tồn tại hoặc đã đóng.'});
        return res.json({success:true,data:{id:String(jobId),status:'closed'}});
    } catch (error) {
        console.error('Close find job error:',error.message);
        return res.status(500).json({success:false,error:'Không thể đóng tin tuyển dụng.'});
    }
});

app.patch('/api/find-jobs/applications/:applicationId/select', requireUserSession, requireActiveUser, async (req, res) => {
    const applicationId = findJobRecordId(req.params.applicationId);
    if (!applicationId) return res.status(400).json({success:false,error:'Ứng viên không hợp lệ.'});
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const {rows} = await client.query(`SELECT a.id,a.job_id,a.applicant_username,a.status,j.author_username,j.status AS job_status
            FROM public.find_job_applications a JOIN public.find_jobs j ON j.id=a.job_id WHERE a.id=$1 FOR UPDATE OF a,j`,[applicationId]);
        if (!rows.length || rows[0].author_username.toLowerCase() !== req.username.toLowerCase()) { await client.query('ROLLBACK'); return res.status(404).json({success:false,error:'Không tìm thấy ứng viên của tin này.'}); }
        const application = rows[0];
        if (application.job_status !== 'open' || application.status !== 'pending') { await client.query('ROLLBACK'); return res.status(409).json({success:false,error:'Tin đã đóng hoặc ứng viên đã được xử lý.'}); }
        await client.query(`UPDATE public.find_job_applications SET status='selected',reviewed_at=NOW() WHERE id=$1`,[applicationId]);
        await client.query(`UPDATE public.find_job_applications SET status='rejected',reviewed_at=NOW() WHERE job_id=$1 AND id<>$2 AND status='pending'`,[application.job_id,applicationId]);
        await client.query(`UPDATE public.find_jobs SET status='hired',updated_at=NOW() WHERE id=$1`,[application.job_id]);
        await awardCultivationReward(client, {
            username: application.applicant_username,
            points: 20,
            eventType: 'job_selected',
            eventKey: `find-job-selected:${applicationId}`
        });
        await client.query('COMMIT');
        return res.json({success:true,data:{id:String(applicationId),jobId:String(application.job_id),status:'selected'}});
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Select find job applicant error:',error.message);
        return res.status(500).json({success:false,error:'Không thể chọn ứng viên.'});
    } finally { if (client) client.release(); }
});

app.post('/api/find-jobs/:jobId/reports', requireUserSession, requireActiveUser, findJobWriteLimiter, async (req, res) => {
    const jobId = findJobRecordId(req.params.jobId);
    const reason = String(req.body && req.body.reason || '').trim().slice(0,120);
    const details = String(req.body && req.body.details || '').trim().slice(0,1000);
    if (!jobId || !reason) return res.status(400).json({success:false,error:'Hãy chọn lý do báo cáo hợp lệ.'});
    try {
        const {rows: jobs} = await pool.query(`SELECT author_username FROM public.find_jobs WHERE id=$1 AND status IN ('open','hired')`,[jobId]);
        if (!jobs.length) return res.status(404).json({success:false,error:'Không tìm thấy tin cần báo cáo.'});
        if (jobs[0].author_username.toLowerCase() === req.username.toLowerCase()) return res.status(400).json({success:false,error:'Bạn không thể báo cáo tin của mình.'});
        await pool.query('INSERT INTO public.find_job_reports (job_id,reporter_username,reason,details) VALUES ($1,$2,$3,$4)',[jobId,req.username,reason,details || null]);
        return res.status(201).json({success:true,message:'Đã gửi báo cáo. Admin sẽ kiểm tra tin này.'});
    } catch (error) {
        console.error('Report find job error:',error.message);
        return res.status(500).json({success:false,error:'Không thể gửi báo cáo.'});
    }
});

app.get('/api/admin/find-jobs', requireAdminToken, async (req, res) => {
    const status = ['pending','open','hired','rejected','closed'].includes(String(req.query.status || 'pending')) ? String(req.query.status || 'pending') : 'pending';
    const page = Math.max(1, Math.min(10000, Number.parseInt(req.query.page, 10) || 1));
    const limit = Math.max(1, Math.min(20, Number.parseInt(req.query.limit, 10) || 20));
    try {
        const [listResult,countResult] = await Promise.all([
            pool.query(`${FIND_JOB_SELECT} WHERE j.status=$1 ORDER BY j.created_at ASC LIMIT $2 OFFSET $3`,[status,limit,(page-1)*limit]),
            pool.query('SELECT COUNT(*)::int AS total FROM public.find_jobs WHERE status=$1',[status])
        ]);
        const total=Number(countResult.rows[0].total)||0;
        return res.json({success:true,data:{jobs:listResult.rows.map(findJobRowToJson),pagination:{page,limit,total,pageCount:Math.max(1,Math.ceil(total/limit))}}});
    } catch (error) {
        console.error('Admin find jobs queue error:',error.message);
        return res.status(500).json({success:false,error:'Không thể tải hàng đợi duyệt việc làm.'});
    }
});

app.patch('/api/admin/find-jobs/:jobId/review', requireAdminToken, async (req, res) => {
    const jobId = findJobRecordId(req.params.jobId);
    const requestedStatus = String(req.body && req.body.status || '');
    const status = requestedStatus === 'approved' ? 'open' : requestedStatus;
    const note = String(req.body && req.body.note || '').trim().slice(0,1000);
    if (!jobId || !['open','rejected'].includes(status)) return res.status(400).json({success:false,error:'Trạng thái duyệt tin không hợp lệ.'});
    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const {rows} = await client.query('SELECT id,author_username,status FROM public.find_jobs WHERE id=$1 FOR UPDATE',[jobId]);
        if (!rows.length || rows[0].status !== 'pending') { await client.query('ROLLBACK'); return res.status(404).json({success:false,error:'Tin không còn trong hàng đợi duyệt.'}); }
        const job = rows[0];
        let tuViAwarded = 0;
        if (status === 'open') {
            await client.query('INSERT INTO public.user_cultivation (username) VALUES ($1) ON CONFLICT (username) DO NOTHING',[job.author_username]);
            await client.query('SELECT username FROM public.user_cultivation WHERE LOWER(username)=LOWER($1) FOR UPDATE',[job.author_username]);
            const {rows: rewardRows} = await client.query(`SELECT COUNT(*)::int AS approved_today FROM public.find_jobs
                WHERE LOWER(author_username)=LOWER($1) AND status IN ('open','hired','closed') AND id<>$2
                  AND reviewed_at IS NOT NULL
                  AND (reviewed_at AT TIME ZONE 'Asia/Ho_Chi_Minh')::date=(NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date`,[job.author_username,jobId]);
            if (Number(rewardRows[0].approved_today) < 1) {
                await client.query('UPDATE public.user_cultivation SET points=points+$1,updated_at=NOW() WHERE LOWER(username)=LOWER($2)',[TUVI_DAILY_REWARD,job.author_username]);
                tuViAwarded = TUVI_DAILY_REWARD;
                await client.query(
                    `INSERT INTO public.user_cultivation_reward_events
                         (username, event_type, event_key, points)
                     VALUES ($1, 'job_approved', $2, $3)
                     ON CONFLICT (event_key) DO NOTHING`,
                    [job.author_username, `find-job-approved:${jobId}`, TUVI_DAILY_REWARD]
                );
            }
        }
        await client.query(`UPDATE public.find_jobs SET status=$1,moderation_note=$2,reviewed_by=$3,reviewed_at=NOW(),
            reward_points_awarded=$4,updated_at=NOW() WHERE id=$5`,[status,note || null,req.admin.username,tuViAwarded,jobId]);
        await client.query('INSERT INTO public.find_job_moderation_log (job_id,action,note,admin_username) VALUES ($1,$2,$3,$4)',[jobId,status,note || null,req.admin.username]);
        await client.query('COMMIT');
        return res.json({success:true,data:{id:String(jobId),status,tuViAwarded,note}});
    } catch (error) {
        if (client) { try { await client.query('ROLLBACK'); } catch (_) {} }
        console.error('Review find job error:',error.message);
        return res.status(500).json({success:false,error:'Không thể duyệt tin tuyển dụng.'});
    } finally { if (client) client.release(); }
});

app.get('/api/admin/find-jobs/reports', requireAdminToken, async (req, res) => {
    const status = ['open','reviewed','dismissed'].includes(String(req.query.status || 'open')) ? String(req.query.status || 'open') : 'open';
    try {
        const { rows } = await pool.query(`SELECT r.id,r.job_id,r.reporter_username,r.reason,r.details,r.status,r.admin_note,r.created_at,
                j.title AS job_title,j.author_username
            FROM public.find_job_reports r JOIN public.find_jobs j ON j.id=r.job_id
            WHERE r.status=$1 ORDER BY r.created_at DESC LIMIT 100`, [status]);
        return res.json({ success:true,data:rows.map(row=>({id:String(row.id),jobId:String(row.job_id),title:row.job_title,
            authorUsername:row.author_username,reporterUsername:row.reporter_username,reason:row.reason,details:row.details || '',
            status:row.status,note:row.admin_note || '',createdAt:new Date(row.created_at).getTime()})) });
    } catch (error) {
        console.error('Admin find job reports error:',error.message);
        return res.status(500).json({success:false,error:'Không thể tải báo cáo tin tuyển dụng.'});
    }
});

app.patch('/api/admin/find-jobs/reports/:reportId/review', requireAdminToken, async (req, res) => {
    const reportId = findJobRecordId(req.params.reportId);
    const status = String(req.body && req.body.status || 'reviewed');
    const note = String(req.body && req.body.note || '').trim().slice(0,1000);
    if (!reportId || !['reviewed','dismissed'].includes(status)) return res.status(400).json({success:false,error:'Trạng thái báo cáo không hợp lệ.'});
    try {
        const {rows} = await pool.query(`UPDATE public.find_job_reports SET status=$1,admin_note=$2,reviewed_by=$3,reviewed_at=NOW()
            WHERE id=$4 RETURNING id,job_id,status`,[status,note || null,req.admin.username,reportId]);
        if (!rows.length) return res.status(404).json({success:false,error:'Không tìm thấy báo cáo.'});
        return res.json({success:true,data:{id:String(rows[0].id),jobId:String(rows[0].job_id),status,note}});
    } catch (error) {
        console.error('Review find job report error:',error.message);
        return res.status(500).json({success:false,error:'Không thể cập nhật báo cáo.'});
    }
});

app.get('/api/forum/categories', optionalForumSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT t.category, COUNT(*)::int AS thread_count,
                    COALESCE(SUM((SELECT COUNT(*) FROM public.forum_replies r
                                  WHERE r.thread_id = t.id AND r.deleted_at IS NULL AND r.status = 'approved')), 0)::int AS reply_count
             FROM public.forum_threads t
             WHERE t.status = 'approved' AND t.deleted_at IS NULL
             GROUP BY t.category`
        );
        const countByCategory = new Map(rows.map(row => [row.category, row]));
        return res.json({ success: true, data: FORUM_CATEGORIES.map(name => ({
            name,
            threadCount: Number(countByCategory.get(name)?.thread_count) || 0,
            replyCount: Number(countByCategory.get(name)?.reply_count) || 0
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải chuyên mục forum');
    }
});

app.get('/api/forum/rules', (req, res) => res.json({ success: true, data: FORUM_RULES }));

app.get('/api/forum/threads', optionalForumSession, async (req, res) => {
    const category = String(req.query.category || '').trim();
    const search = String(req.query.q || '').trim().slice(0, 100);
    if (category && !FORUM_CATEGORIES.includes(category)) {
        return res.status(400).json({ success: false, error: 'Chuyên mục không hợp lệ.' });
    }
    const sort = ['hot', 'new', 'week', 'unanswered'].includes(String(req.query.sort)) ? String(req.query.sort) : 'hot';
    try {
        const data = await queryForumThreads(req.username || '', {
            category,
            search,
            sort,
            unanswered: sort === 'unanswered',
            lastDays: sort === 'week' ? 7 : 0,
            page: req.query.page,
            limit: req.query.limit
        });
        return res.json({ success: true, data });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải chủ đề forum');
    }
});

app.get('/api/forum/threads/:threadId', optionalForumSession, async (req, res) => {
    const threadId = validateForumIdParam(req.params.threadId, res);
    if (!threadId) return;
    try {
        const thread = await loadForumThread(threadId, req.username || '');
        if (!thread) return res.status(404).json({ success: false, error: 'Không tìm thấy chủ đề.' });
        if (req.username && String(req.username).toLowerCase() !== String(thread.authorUsername).toLowerCase()) {
            await pool.query('UPDATE public.forum_threads SET views_count = views_count + 1 WHERE id = $1', [threadId]);
            thread.viewsCount += 1;
        }
        return res.json({ success: true, data: thread });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải bài viết forum');
    }
});

app.get('/api/forum/me/threads', requireUserSession, async (req, res) => {
    try {
        const data = await queryForumThreads(req.username, { ownerOnly: true, sort: 'new', page: req.query.page, limit: req.query.limit });
        return res.json({ success: true, data });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải chủ đề của bạn');
    }
});

app.get('/api/forum/me/posts', requireUserSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT r.id AS reply_id, LEFT(REGEXP_REPLACE(r.body_html, '<img[^>]*>', '', 'gi'), 2400) AS reply_body, r.created_at AS reply_created_at,
                    r.author_username AS reply_author_username,
                    t.id AS thread_id, t.title AS thread_title, t.category AS thread_category,
                    LEFT(REGEXP_REPLACE(t.body_html, '<img[^>]*>', '', 'gi'), 2400) AS thread_body, t.author_username AS thread_author_username,
                    t.status AS thread_status, t.created_at AS thread_created_at,
                    COALESCE(thread_author.full_name, '') AS thread_author_name,
                    COALESCE(thread_author.avatar_url, '') AS thread_author_avatar,
                    thread_cultivation.points AS thread_tu_vi_points,
                    thread_cultivation.equipped_frame_mode AS thread_equipped_frame_mode,
                    thread_cultivation.equipped_frame_realm AS thread_equipped_frame_realm,
                    thread_cultivation.equipped_frame_index AS thread_equipped_frame_index,
                    COALESCE(reply_author.full_name, '') AS reply_author_name,
                    COALESCE(reply_author.avatar_url, '') AS reply_author_avatar,
                    reply_cultivation.points AS reply_tu_vi_points,
                    reply_cultivation.equipped_frame_mode AS reply_equipped_frame_mode,
                    reply_cultivation.equipped_frame_realm AS reply_equipped_frame_realm,
                    reply_cultivation.equipped_frame_index AS reply_equipped_frame_index
             FROM public.forum_replies r
             JOIN public.forum_threads t ON t.id = r.thread_id
             LEFT JOIN public.users thread_author ON LOWER(thread_author.username) = LOWER(t.author_username)
             LEFT JOIN public.user_cultivation thread_cultivation ON LOWER(thread_cultivation.username) = LOWER(t.author_username)
             LEFT JOIN public.users reply_author ON LOWER(reply_author.username) = LOWER(r.author_username)
             LEFT JOIN public.user_cultivation reply_cultivation ON LOWER(reply_cultivation.username) = LOWER(r.author_username)
             WHERE LOWER(r.author_username) = LOWER($1) AND r.deleted_at IS NULL AND t.deleted_at IS NULL
               AND (r.status = 'approved' OR LOWER(r.author_username) = LOWER($1))
               AND (t.status = 'approved' OR LOWER(t.author_username) = LOWER($1))
             ORDER BY r.created_at DESC LIMIT $2`,
            [req.username, Math.max(1, Math.min(100, Number(req.query.limit) || 100))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: String(row.reply_id),
            body: row.reply_body,
            authorId: `user:${String(row.reply_author_username).toLowerCase()}`,
            authorUsername: row.reply_author_username,
            authorName: row.reply_author_name || row.reply_author_username,
            avatar: row.reply_author_avatar || '',
            tuViFrame: getSocialTuViFrame({
                tu_vi_points: row.reply_tu_vi_points,
                equipped_frame_mode: row.reply_equipped_frame_mode,
                equipped_frame_realm: row.reply_equipped_frame_realm,
                equipped_frame_index: row.reply_equipped_frame_index
            }),
            createdAt: new Date(row.reply_created_at).getTime(),
            thread: {
                id: String(row.thread_id), title: row.thread_title, category: row.thread_category,
                body: row.thread_body, authorId: `user:${String(row.thread_author_username).toLowerCase()}`,
                authorUsername: row.thread_author_username,
                authorName: row.thread_author_name || row.thread_author_username,
                avatar: row.thread_author_avatar || '',
                tuViFrame: getSocialTuViFrame({
                    tu_vi_points: row.thread_tu_vi_points,
                    equipped_frame_mode: row.thread_equipped_frame_mode,
                    equipped_frame_realm: row.thread_equipped_frame_realm,
                    equipped_frame_index: row.thread_equipped_frame_index
                }),
                status: row.thread_status,
                createdAt: new Date(row.thread_created_at).getTime()
            }
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải bài viết của bạn');
    }
});

app.get('/api/forum/members', optionalForumSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT u.username, COALESCE(u.full_name, '') AS full_name,
                    COALESCE(u.avatar_url, '') AS avatar_url,
                    cultivation.points AS tu_vi_points,
                    cultivation.equipped_frame_mode,
                    cultivation.equipped_frame_realm,
                    cultivation.equipped_frame_index,
                    (SELECT COUNT(*) FROM public.forum_threads t
                     WHERE LOWER(t.author_username) = LOWER(u.username) AND t.deleted_at IS NULL AND t.status = 'approved')::int AS thread_count,
                    (SELECT COUNT(*) FROM public.forum_replies r
                     JOIN public.forum_threads t ON t.id = r.thread_id
                     WHERE LOWER(r.author_username) = LOWER(u.username) AND r.deleted_at IS NULL AND r.status = 'approved'
                       AND t.deleted_at IS NULL AND t.status = 'approved')::int AS reply_count,
                    GREATEST(
                        (SELECT MAX(t.last_activity_at) FROM public.forum_threads t
                         WHERE LOWER(t.author_username) = LOWER(u.username) AND t.status = 'approved' AND t.deleted_at IS NULL),
                        (SELECT MAX(r.created_at) FROM public.forum_replies r
                         JOIN public.forum_threads t ON t.id = r.thread_id
                         WHERE LOWER(r.author_username) = LOWER(u.username) AND r.deleted_at IS NULL AND r.status = 'approved'
                           AND t.status = 'approved' AND t.deleted_at IS NULL)
                    ) AS last_activity
             FROM public.users u
             LEFT JOIN public.user_cultivation cultivation ON LOWER(cultivation.username) = LOWER(u.username)
             WHERE COALESCE(LOWER(u.status), 'active') <> 'banned'
               AND (EXISTS(SELECT 1 FROM public.forum_threads t WHERE LOWER(t.author_username) = LOWER(u.username) AND t.status = 'approved' AND t.deleted_at IS NULL)
                 OR EXISTS(SELECT 1 FROM public.forum_replies r JOIN public.forum_threads t ON t.id = r.thread_id
                           WHERE LOWER(r.author_username) = LOWER(u.username) AND r.deleted_at IS NULL AND r.status = 'approved' AND t.status = 'approved' AND t.deleted_at IS NULL))
             ORDER BY last_activity DESC NULLS LAST, LOWER(COALESCE(u.full_name, u.username))
             LIMIT $1`,
            [Math.max(1, Math.min(200, Number(req.query.limit) || 120))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: `user:${String(row.username).toLowerCase()}`,
            username: row.username,
            name: row.full_name || row.username,
            avatar: row.avatar_url || '',
            tuViFrame: getSocialTuViFrame(row),
            posts: Number(row.thread_count) + Number(row.reply_count),
            threads: Number(row.thread_count),
            replies: Number(row.reply_count),
            latest: row.last_activity ? new Date(row.last_activity).getTime() : 0
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải thành viên forum');
    }
});

app.get('/api/forum/members/:username', optionalForumSession, async (req, res) => {
    const username = String(req.params.username || '').trim();
    if (!username || username.length > 100) return res.status(400).json({ success:false,error:'Tên thành viên không hợp lệ.' });
    try {
        const { rows } = await pool.query(`SELECT u.username,COALESCE(u.full_name,'') AS full_name,
                COALESCE(u.avatar_url,'') AS avatar_url,u.created_at,
                COALESCE(member_settings.cover_image_url,'') AS cover_image_url,
                COALESCE(c.points,0) AS tu_vi_points,c.equipped_frame_mode,c.equipped_frame_realm,c.equipped_frame_index,
                (SELECT COUNT(*)::int FROM public.forum_threads t WHERE LOWER(t.author_username)=LOWER(u.username) AND t.status='approved' AND t.deleted_at IS NULL) AS thread_count,
                (SELECT COUNT(*)::int FROM public.forum_replies r JOIN public.forum_threads t ON t.id=r.thread_id
                 WHERE LOWER(r.author_username)=LOWER(u.username) AND r.status='approved' AND r.deleted_at IS NULL AND t.status='approved' AND t.deleted_at IS NULL) AS reply_count,
                GREATEST((SELECT MAX(t.last_activity_at) FROM public.forum_threads t WHERE LOWER(t.author_username)=LOWER(u.username) AND t.status='approved' AND t.deleted_at IS NULL),
                         (SELECT MAX(r.created_at) FROM public.forum_replies r JOIN public.forum_threads t ON t.id=r.thread_id
                          WHERE LOWER(r.author_username)=LOWER(u.username) AND r.status='approved' AND r.deleted_at IS NULL AND t.status='approved' AND t.deleted_at IS NULL)) AS last_activity
            FROM public.users u
            LEFT JOIN public.user_cultivation c ON LOWER(c.username)=LOWER(u.username)
            LEFT JOIN public.forum_member_settings member_settings ON LOWER(member_settings.username)=LOWER(u.username)
            WHERE LOWER(u.username)=LOWER($1) AND COALESCE(LOWER(u.status),'active') <> 'banned' LIMIT 1`,[username]);
        if (!rows.length) return res.status(404).json({success:false,error:'Không tìm thấy thành viên.'});
        const member=rows[0];
        const [threadResult,replyResult]=await Promise.all([
            pool.query(`SELECT id,title,category,created_at,views_count FROM public.forum_threads
                WHERE LOWER(author_username)=LOWER($1) AND status='approved' AND deleted_at IS NULL
                ORDER BY created_at DESC LIMIT 10`,[member.username]),
            pool.query(`SELECT r.id,t.id AS thread_id,t.title AS thread_title,
                    LEFT(REGEXP_REPLACE(r.body_html,'<[^>]*>','','g'),220) AS excerpt,r.created_at
                FROM public.forum_replies r JOIN public.forum_threads t ON t.id=r.thread_id
                WHERE LOWER(r.author_username)=LOWER($1) AND r.status='approved' AND r.deleted_at IS NULL
                  AND t.status='approved' AND t.deleted_at IS NULL
                ORDER BY r.created_at DESC LIMIT 10`,[member.username])
        ]);
        const posts=Number(member.thread_count)+Number(member.reply_count);
        return res.json({success:true,data:{
            username:member.username,name:member.full_name || member.username,avatar:member.avatar_url || '',
            coverImage:member.cover_image_url || '',
            createdAt:member.created_at ? new Date(member.created_at).getTime() : null,
            lastActivity:member.last_activity ? new Date(member.last_activity).getTime() : null,
            posts,threads:Number(member.thread_count)||0,replies:Number(member.reply_count)||0,
            tuViPoints:Number(member.tu_vi_points)||0,tuViRealm:getTuViRealm(Number(member.tu_vi_points)||0),
            tuViFrame:getSocialTuViFrame(member),
            topics:threadResult.rows.map(row=>({id:String(row.id),title:row.title,category:row.category,
                views:Number(row.views_count)||0,createdAt:new Date(row.created_at).getTime()})),
            recentReplies:replyResult.rows.map(row=>({id:String(row.id),threadId:String(row.thread_id),title:row.thread_title,
                excerpt:row.excerpt || '',createdAt:new Date(row.created_at).getTime()}))
        }});
    } catch (error) {
        return handleForumRouteError(res,error,'tải hồ sơ thành viên forum');
    }
});

app.get('/api/forum/activity', optionalForumSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT * FROM (
                SELECT 'thread'::text AS event_type, t.id::text AS event_id, t.id::text AS thread_id,
                       t.title AS thread_title, t.category AS thread_category, t.author_username AS actor_username,
                       t.created_at AS event_at,
                       COALESCE(u.full_name, '') AS actor_name, COALESCE(u.avatar_url, '') AS actor_avatar,
                       cultivation.points AS actor_tu_vi_points,
                       cultivation.equipped_frame_mode AS actor_equipped_frame_mode,
                       cultivation.equipped_frame_realm AS actor_equipped_frame_realm,
                       cultivation.equipped_frame_index AS actor_equipped_frame_index
                FROM public.forum_threads t
                LEFT JOIN public.users u ON LOWER(u.username) = LOWER(t.author_username)
                LEFT JOIN public.user_cultivation cultivation ON LOWER(cultivation.username) = LOWER(t.author_username)
                WHERE t.status = 'approved' AND t.deleted_at IS NULL
                UNION ALL
                SELECT 'reply'::text AS event_type, r.id::text AS event_id, t.id::text AS thread_id,
                       t.title AS thread_title, t.category AS thread_category, r.author_username AS actor_username,
                       r.created_at AS event_at,
                       COALESCE(u.full_name, '') AS actor_name, COALESCE(u.avatar_url, '') AS actor_avatar,
                       cultivation.points AS actor_tu_vi_points,
                       cultivation.equipped_frame_mode AS actor_equipped_frame_mode,
                       cultivation.equipped_frame_realm AS actor_equipped_frame_realm,
                       cultivation.equipped_frame_index AS actor_equipped_frame_index
                FROM public.forum_replies r
                JOIN public.forum_threads t ON t.id = r.thread_id
                LEFT JOIN public.users u ON LOWER(u.username) = LOWER(r.author_username)
                LEFT JOIN public.user_cultivation cultivation ON LOWER(cultivation.username) = LOWER(r.author_username)
                WHERE t.status = 'approved' AND t.deleted_at IS NULL AND r.deleted_at IS NULL
                  AND r.status = 'approved'
             ) activity ORDER BY event_at DESC LIMIT $1`,
            [Math.max(1, Math.min(100, Number(req.query.limit) || 50))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            type: row.event_type, id: String(row.event_id), threadId: String(row.thread_id),
            title: row.thread_title, category: row.thread_category, actorUsername: row.actor_username,
            name: row.actor_name || row.actor_username, avatar: row.actor_avatar || '',
            tuViFrame: getSocialTuViFrame({
                tu_vi_points: row.actor_tu_vi_points,
                equipped_frame_mode: row.actor_equipped_frame_mode,
                equipped_frame_realm: row.actor_equipped_frame_realm,
                equipped_frame_index: row.actor_equipped_frame_index
            }),
            time: new Date(row.event_at).getTime(), body: row.content_html
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải hoạt động forum');
    }
});

app.get('/api/forum/ads', requireUserSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, target_url, banner_url, days, status, admin_note, created_at
             FROM public.forum_ads WHERE LOWER(username) = LOWER($1) ORDER BY created_at DESC LIMIT 100`,
            [req.username]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: String(row.id), url: row.target_url, banner: row.banner_url || '', days: Number(row.days),
            status: row.status, note: row.admin_note || '', createdAt: new Date(row.created_at).getTime()
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải quảng cáo forum');
    }
});

app.get('/api/forum/ads/active', optionalForumSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, username, target_url, banner_url, days, reviewed_at,
                    reviewed_at + (days * INTERVAL '1 day') AS expires_at
             FROM public.forum_ads
             WHERE status = 'approved' AND reviewed_at IS NOT NULL
               AND reviewed_at + (days * INTERVAL '1 day') > NOW()
             ORDER BY reviewed_at DESC LIMIT $1`,
            [Math.max(1, Math.min(100, Math.floor(Number(req.query.limit) || 30)))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: String(row.id), username: row.username, url: row.target_url, banner: row.banner_url || '',
            days: Number(row.days), status: 'Đang hiển thị',
            startsAt: new Date(row.reviewed_at).getTime(), expiresAt: new Date(row.expires_at).getTime()
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải quảng cáo đang hiển thị');
    }
});

app.get('/api/forum/notifications', requireUserSession, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT n.id, n.actor_username, n.thread_id, n.reply_id, n.notification_type, n.message,
                    n.created_at, n.read_at, t.title AS thread_title,
                    COALESCE(u.full_name, '') AS actor_name, COALESCE(u.avatar_url, '') AS actor_avatar,
                    cultivation.points AS actor_tu_vi_points,
                    cultivation.equipped_frame_mode AS actor_equipped_frame_mode,
                    cultivation.equipped_frame_realm AS actor_equipped_frame_realm,
                    cultivation.equipped_frame_index AS actor_equipped_frame_index
             FROM public.forum_notifications n
             LEFT JOIN public.forum_threads t ON t.id = n.thread_id
             LEFT JOIN public.users u ON LOWER(u.username) = LOWER(n.actor_username)
             LEFT JOIN public.user_cultivation cultivation ON LOWER(cultivation.username) = LOWER(n.actor_username)
             WHERE LOWER(n.recipient_username) = LOWER($1)
             ORDER BY n.created_at DESC LIMIT $2`,
            [req.username, Math.max(1, Math.min(100, Number(req.query.limit) || 50))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: String(row.id), type: row.notification_type,
            title: row.notification_type === 'reply' ? 'Có câu trả lời mới' : row.notification_type === 'reaction' ? 'Có cảm xúc mới' : 'Cập nhật chủ đề',
            message: row.message, actorName: row.actor_name || row.actor_username || '',
            actorUsername: row.actor_username || '', avatar: row.actor_avatar || '',
            tuViFrame: getSocialTuViFrame({
                tu_vi_points: row.actor_tu_vi_points,
                equipped_frame_mode: row.actor_equipped_frame_mode,
                equipped_frame_realm: row.actor_equipped_frame_realm,
                equipped_frame_index: row.actor_equipped_frame_index
            }),
            threadId: row.thread_id == null ? '' : String(row.thread_id), replyId: row.reply_id == null ? '' : String(row.reply_id),
            threadTitle: row.thread_title || '', read: Boolean(row.read_at), createdAt: new Date(row.created_at).getTime()
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải thông báo forum');
    }
});

app.patch('/api/forum/notifications/read-all', requireUserSession, async (req, res) => {
    try {
        const result = await pool.query(
            `UPDATE public.forum_notifications SET read_at = NOW()
             WHERE LOWER(recipient_username) = LOWER($1) AND read_at IS NULL`,
            [req.username]
        );
        return res.json({ success: true, data: { updated: result.rowCount } });
    } catch (error) {
        return handleForumRouteError(res, error, 'đánh dấu thông báo đã đọc');
    }
});

app.patch('/api/forum/notifications/:notificationId/read', requireUserSession, async (req, res) => {
    const notificationId = forumRecordId(req.params.notificationId);
    if (!notificationId) return res.status(400).json({ success: false, error: 'Mã thông báo không hợp lệ.' });
    try {
        const result = await pool.query(
            `UPDATE public.forum_notifications SET read_at = NOW()
             WHERE id = $1 AND LOWER(recipient_username) = LOWER($2) RETURNING id`,
            [notificationId, req.username]
        );
        if (!result.rowCount) return res.status(404).json({ success: false, error: 'Không tìm thấy thông báo.' });
        return res.json({ success: true, data: { id: String(notificationId), read: true } });
    } catch (error) {
        return handleForumRouteError(res, error, 'đánh dấu thông báo đã đọc');
    }
});

const forumWriteLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 45,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Bạn đã thao tác quá nhanh. Vui lòng thử lại sau.' }
});

app.post('/api/forum/threads', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const title = String(req.body && req.body.title || '').trim().normalize('NFC');
    const category = String(req.body && req.body.category || '').trim();
    if (title.length < 5 || title.length > 160) return res.status(400).json({ success: false, error: 'Tiêu đề cần dài từ 5 đến 160 ký tự.' });
    if (!FORUM_CATEGORIES.includes(category)) return res.status(400).json({ success: false, error: 'Hãy chọn chuyên mục hợp lệ.' });
    let bodyHtml;
    try { bodyHtml = sanitizeForumHtml(req.body && (req.body.bodyHtml || req.body.body)); }
    catch (error) { return res.status(400).json({ success: false, error: error.message }); }
    if (stripHtml(bodyHtml).length < 3) return res.status(400).json({ success: false, error: 'Nội dung bài viết cần có ít nhất 3 ký tự.' });
    try {
        const { rows } = await pool.query(
            `INSERT INTO public.forum_threads (title, body_html, category, author_username, status)
             VALUES ($1, $2, $3, $4, 'pending') RETURNING id`,
            [title, bodyHtml, category, req.username]
        );
        const thread = await loadForumThread(String(rows[0].id), req.username);
        return res.status(201).json({ success: true, data: thread, message: 'Chủ đề đã được gửi và đang chờ duyệt.' });
    } catch (error) {
        return handleForumRouteError(res, error, 'tạo chủ đề forum');
    }
});

app.patch('/api/forum/threads/:threadId', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const threadId = validateForumIdParam(req.params.threadId, res);
    if (!threadId) return;
    const title = req.body && req.body.title != null ? String(req.body.title).trim().normalize('NFC') : null;
    const category = req.body && req.body.category != null ? String(req.body.category).trim() : null;
    if (title !== null && (title.length < 5 || title.length > 160)) return res.status(400).json({ success: false, error: 'Tiêu đề cần dài từ 5 đến 160 ký tự.' });
    if (category !== null && !FORUM_CATEGORIES.includes(category)) return res.status(400).json({ success: false, error: 'Chuyên mục không hợp lệ.' });
    let bodyHtml = null;
    if (req.body && (req.body.bodyHtml != null || req.body.body != null)) {
        try { bodyHtml = sanitizeForumHtml(req.body.bodyHtml || req.body.body); }
        catch (error) { return res.status(400).json({ success: false, error: error.message }); }
        if (stripHtml(bodyHtml).length < 3) return res.status(400).json({ success: false, error: 'Nội dung bài viết cần có ít nhất 3 ký tự.' });
    }
    try {
        const { rowCount } = await pool.query(
            `UPDATE public.forum_threads
             SET title = COALESCE($1, title), body_html = COALESCE($2, body_html),
                 category = COALESCE($3, category),
                 status = CASE WHEN status = 'approved' THEN 'pending' ELSE status END,
                 updated_at = NOW(), last_activity_at = NOW()
             WHERE id = $4 AND LOWER(author_username) = LOWER($5)
               AND deleted_at IS NULL AND status NOT IN ('rejected', 'deleted')`,
            [title, bodyHtml, category, threadId, req.username]
        );
        if (!rowCount) return res.status(404).json({ success: false, error: 'Không tìm thấy chủ đề hoặc bạn không có quyền sửa.' });
        const thread = await loadForumThread(threadId, req.username);
        return res.json({ success: true, data: thread, message: 'Đã cập nhật chủ đề. Bài sửa đang chờ duyệt lại.' });
    } catch (error) {
        return handleForumRouteError(res, error, 'cập nhật chủ đề forum');
    }
});

app.delete('/api/forum/threads/:threadId', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const threadId = validateForumIdParam(req.params.threadId, res);
    if (!threadId) return;
    try {
        const result = await pool.query(
            `UPDATE public.forum_threads SET status = 'deleted', deleted_at = NOW(), updated_at = NOW()
             WHERE id = $1 AND LOWER(author_username) = LOWER($2) AND deleted_at IS NULL RETURNING id`,
            [threadId, req.username]
        );
        if (!result.rowCount) return res.status(404).json({ success: false, error: 'Không tìm thấy chủ đề hoặc bạn không có quyền xóa.' });
        return res.json({ success: true, data: { id: String(threadId), deleted: true } });
    } catch (error) {
        return handleForumRouteError(res, error, 'xóa chủ đề forum');
    }
});

app.post('/api/forum/threads/:threadId/replies', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const threadId = validateForumIdParam(req.params.threadId, res);
    if (!threadId) return;
    let bodyHtml;
    try { bodyHtml = sanitizeForumHtml(req.body && (req.body.bodyHtml || req.body.body)); }
    catch (error) { return res.status(400).json({ success: false, error: error.message }); }
    if (stripHtml(bodyHtml).length < 30) return res.status(400).json({ success: false, error: 'Nội dung trả lời cần có ít nhất 30 ký tự.' });
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const { rows: threadRows } = await client.query(
            `SELECT id, author_username, status, is_locked FROM public.forum_threads
             WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`,
            [threadId]
        );
        if (!threadRows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy chủ đề.' });
        }
        const thread = threadRows[0];
        const isOwner = String(thread.author_username).toLowerCase() === String(req.username).toLowerCase();
        if (thread.status !== 'approved' && !isOwner) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy chủ đề.' });
        }
        if (thread.is_locked) {
            await client.query('ROLLBACK');
            return res.status(423).json({ success: false, error: 'Chủ đề này đã khóa trả lời.' });
        }
        const { rows } = await client.query(
            `INSERT INTO public.forum_replies (thread_id, body_html, author_username)
             VALUES ($1, $2, $3) RETURNING id, thread_id, body_html, author_username, created_at`,
            [threadId, bodyHtml, req.username]
        );
        const replyRewardCount = await client.query(
            `SELECT COUNT(*)::int AS count
             FROM public.user_cultivation_reward_events
             WHERE LOWER(username) = LOWER($1)
               AND event_type = 'forum_reply'
               AND created_at >= ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date::timestamp AT TIME ZONE 'Asia/Ho_Chi_Minh')`,
            [req.username]
        );
        let replyTuViAwarded = 0;
        if (Number(replyRewardCount.rows[0].count) < 10) {
            replyTuViAwarded = await awardCultivationReward(client, {
                username: req.username,
                points: 3,
                eventType: 'forum_reply',
                eventKey: `forum-reply:${rows[0].id}`
            });
        }
        await client.query('UPDATE public.forum_threads SET last_activity_at = NOW(), updated_at = NOW() WHERE id = $1', [threadId]);
        await createForumNotification(client, {
            recipient: thread.author_username, actor: req.username, threadId, replyId: rows[0].id,
            type: 'reply', message: `${req.username} đã trả lời chủ đề của bạn.`
        });
        await client.query('COMMIT');
        const reply = await pool.query(
            `SELECT r.id, r.thread_id, r.body_html, r.author_username, r.created_at,
                    COALESCE(u.full_name, '') AS full_name, COALESCE(u.avatar_url, '') AS avatar_url,
                    cultivation.points AS tu_vi_points,
                    cultivation.equipped_frame_mode,
                    cultivation.equipped_frame_realm,
                    cultivation.equipped_frame_index
             FROM public.forum_replies r LEFT JOIN public.users u ON LOWER(u.username) = LOWER(r.author_username)
             LEFT JOIN public.user_cultivation cultivation ON LOWER(cultivation.username) = LOWER(r.author_username)
             WHERE r.id = $1`,
            [rows[0].id]
        );
        const row = reply.rows[0];
        return res.status(201).json({ success: true, data: {
            id: String(row.id), threadId: String(row.thread_id), body: row.body_html,
            authorId: `user:${String(row.author_username).toLowerCase()}`, authorUsername: row.author_username,
            authorName: row.full_name || row.author_username, avatar: row.avatar_url || '',
            tuViFrame: getSocialTuViFrame(row), tuViAwarded: replyTuViAwarded,
            createdAt: new Date(row.created_at).getTime(), likesCount: 0, likedByMe: false
        } });
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        return handleForumRouteError(res, error, 'trả lời chủ đề forum');
    } finally {
        client.release();
    }
});

app.patch('/api/forum/replies/:replyId', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const replyId = forumRecordId(req.params.replyId);
    if (!replyId) return res.status(400).json({ success: false, error: 'Mã trả lời không hợp lệ.' });
    let bodyHtml;
    try { bodyHtml = sanitizeForumHtml(req.body && (req.body.bodyHtml || req.body.body)); }
    catch (error) { return res.status(400).json({ success: false, error: error.message }); }
    if (stripHtml(bodyHtml).length < 3) return res.status(400).json({ success: false, error: 'Nội dung trả lời cần có ít nhất 3 ký tự.' });
    try {
        const { rows } = await pool.query(
            `UPDATE public.forum_replies SET body_html = $1, updated_at = NOW()
             WHERE id = $2 AND LOWER(author_username) = LOWER($3) AND deleted_at IS NULL
             RETURNING id, thread_id, body_html, author_username, created_at, updated_at`,
            [bodyHtml, replyId, req.username]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy câu trả lời hoặc bạn không có quyền sửa.' });
        return res.json({ success: true, data: { ...rows[0], id: String(rows[0].id), threadId: String(rows[0].thread_id), body: rows[0].body_html } });
    } catch (error) {
        return handleForumRouteError(res, error, 'cập nhật trả lời forum');
    }
});

app.delete('/api/forum/replies/:replyId', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const replyId = forumRecordId(req.params.replyId);
    if (!replyId) return res.status(400).json({ success: false, error: 'Mã trả lời không hợp lệ.' });
    try {
        const { rows } = await pool.query(
            `UPDATE public.forum_replies SET deleted_at = NOW(), updated_at = NOW()
             WHERE id = $1 AND LOWER(author_username) = LOWER($2) AND deleted_at IS NULL
             RETURNING thread_id`,
            [replyId, req.username]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy câu trả lời hoặc bạn không có quyền xóa.' });
        await pool.query('UPDATE public.forum_threads SET last_activity_at = NOW() WHERE id = $1', [rows[0].thread_id]);
        return res.json({ success: true, data: { id: String(replyId), deleted: true } });
    } catch (error) {
        return handleForumRouteError(res, error, 'xóa trả lời forum');
    }
});

app.post('/api/forum/reactions', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const targetType = String(req.body && req.body.targetType || '');
    const targetId = forumRecordId(req.body && req.body.targetId);
    if (!['thread', 'reply'].includes(targetType) || !targetId) {
        return res.status(400).json({ success: false, error: 'Đối tượng cảm xúc không hợp lệ.' });
    }
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        let target;
        if (targetType === 'thread') {
            const result = await client.query(
                `SELECT id AS target_id, id AS thread_id, author_username, status
                 FROM public.forum_threads WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`, [targetId]
            );
            target = result.rows[0];
        } else {
            const result = await client.query(
                `SELECT r.id AS target_id, r.thread_id, t.author_username, t.status
                 FROM public.forum_replies r JOIN public.forum_threads t ON t.id = r.thread_id
                 WHERE r.id = $1 AND r.deleted_at IS NULL AND t.deleted_at IS NULL FOR UPDATE OF r`, [targetId]
            );
            target = result.rows[0];
        }
        if (!target || (target.status !== 'approved' && String(target.author_username).toLowerCase() !== String(req.username).toLowerCase())) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy nội dung cần thả cảm xúc.' });
        }
        const existing = await client.query(
            `DELETE FROM public.forum_reactions
             WHERE target_type = $1 AND target_id = $2 AND LOWER(username) = LOWER($3) RETURNING id`,
            [targetType, targetId, req.username]
        );
        const likedByMe = existing.rowCount === 0;
        let reactionTuViAwarded = 0;
        if (likedByMe) {
            await client.query(
                `INSERT INTO public.forum_reactions (target_type, target_id, username, emoji)
                 VALUES ($1, $2, $3, '👍') ON CONFLICT DO NOTHING`,
                [targetType, targetId, req.username]
            );
            let reactionAwardActor = 0;
            const [actorCount, targetCount] = await Promise.all([
                client.query(
                    `SELECT COUNT(*)::int AS count
                     FROM public.user_cultivation_reward_events
                     WHERE LOWER(username) = LOWER($1)
                       AND event_type = 'forum_reaction_given'
                       AND created_at >= ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date::timestamp AT TIME ZONE 'Asia/Ho_Chi_Minh')`,
                    [req.username]
                ),
                client.query(
                    `SELECT COUNT(*)::int AS count
                     FROM public.user_cultivation_reward_events
                     WHERE LOWER(username) = LOWER($1)
                       AND event_type = 'forum_reaction_received'
                       AND created_at >= ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date::timestamp AT TIME ZONE 'Asia/Ho_Chi_Minh')`,
                    [target.author_username]
                )
            ]);
            if (Number(actorCount.rows[0].count) < 5) {
                reactionAwardActor = await awardCultivationReward(client, {
                    username: req.username,
                    points: 1,
                    eventType: 'forum_reaction_given',
                    eventKey: `forum-reaction-given:${req.username}:${targetType}:${targetId}`
                });
                reactionTuViAwarded = reactionAwardActor;
            }
            if (Number(targetCount.rows[0].count) < 30) {
                reactionAwardTarget = await awardCultivationReward(client, {
                    username: target.author_username,
                    points: 1,
                    eventType: 'forum_reaction_received',
                    eventKey: `forum-reaction-received:${target.author_username}:${targetType}:${targetId}`
                });
            }
            await createForumNotification(client, {
                recipient: target.author_username, actor: req.username, threadId: target.thread_id,
                replyId: targetType === 'reply' ? targetId : null, type: 'reaction',
                message: `${req.username} đã thả cảm xúc cho bài viết của bạn.`
            });
        }
        const { rows: countRows } = await client.query(
            'SELECT COUNT(*)::int AS count FROM public.forum_reactions WHERE target_type = $1 AND target_id = $2',
            [targetType, targetId]
        );
        await client.query('COMMIT');
        return res.json({ success: true, data: { targetType, targetId: String(targetId), likedByMe, likesCount: Number(countRows[0].count) || 0, tuViAwarded: reactionTuViAwarded } });
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        return handleForumRouteError(res, error, 'thả cảm xúc forum');
    } finally {
        client.release();
    }
});

app.post('/api/forum/reports', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const targetType = String(req.body && req.body.targetType || '');
    const targetId = forumRecordId(req.body && req.body.targetId);
    const reason = String(req.body && req.body.reason || 'Nội dung cần được quản trị viên xem xét.').trim().slice(0, 1000);
    if (!['thread', 'reply'].includes(targetType) || !targetId) return res.status(400).json({ success: false, error: 'Đối tượng báo cáo không hợp lệ.' });
    try {
        const target = targetType === 'thread'
            ? await pool.query('SELECT id, author_username FROM public.forum_threads WHERE id = $1 AND deleted_at IS NULL', [targetId])
            : await pool.query('SELECT r.id, r.thread_id, r.author_username FROM public.forum_replies r WHERE r.id = $1 AND r.deleted_at IS NULL', [targetId]);
        if (!target.rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy nội dung cần báo cáo.' });
        if (String(target.rows[0].author_username).toLowerCase() === String(req.username).toLowerCase()) {
            return res.status(400).json({ success: false, error: 'Bạn không thể báo cáo nội dung của chính mình.' });
        }
        const threadId = targetType === 'thread' ? targetId : target.rows[0].thread_id;
        const { rows } = await pool.query(
            `INSERT INTO public.forum_reports (target_type, target_id, thread_id, reporter_username, reason)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING id, status, created_at`,
            [targetType, targetId, threadId, req.username, reason || 'Nội dung cần được quản trị viên xem xét.']
        );
        if (rows.length) return res.status(201).json({ success: true, data: { id: String(rows[0].id), status: rows[0].status, createdAt: new Date(rows[0].created_at).getTime() } });
        const existing = await pool.query(
            `SELECT id, status, created_at FROM public.forum_reports
             WHERE target_type = $1 AND target_id = $2 AND LOWER(reporter_username) = LOWER($3) AND status = 'open' LIMIT 1`,
            [targetType, targetId, req.username]
        );
        return res.json({ success: true, data: { id: String(existing.rows[0].id), status: existing.rows[0].status, alreadyReported: true } });
    } catch (error) {
        return handleForumRouteError(res, error, 'gửi báo cáo forum');
    }
});

app.post('/api/forum/ads', requireUserSession, requireActiveUser, forumWriteLimiter, async (req, res) => {
    const rawUrl = String(req.body && (req.body.url || req.body.targetUrl) || '').trim();
    let targetUrl;
    try {
        const parsed = new URL(rawUrl);
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('bad-url');
        targetUrl = parsed.href;
    } catch (_) {
        return res.status(400).json({ success: false, error: 'Đường dẫn đích cần bắt đầu bằng http:// hoặc https://.' });
    }
    const days = Number(req.body && req.body.days);
    if (!Number.isInteger(days) || days < 1 || days > 365) return res.status(400).json({ success: false, error: 'Thời lượng quảng cáo cần từ 1 đến 365 ngày.' });
    const banner = String(req.body && req.body.banner || '').trim();
    const safeBanner = /^(https?:\/\/|\/|data:image\/(?:jpeg|png|webp|gif);base64,)/i.test(banner) && banner.length <= 2600000 ? banner : '';
    if (banner && !safeBanner) return res.status(400).json({ success: false, error: 'Ảnh banner hoặc đường dẫn banner không hợp lệ.' });
    try {
        const { rows } = await pool.query(
            `INSERT INTO public.forum_ads (username, target_url, banner_url, days)
             VALUES ($1, $2, $3, $4) RETURNING id, target_url, banner_url, days, status, created_at`,
            [req.username, targetUrl, safeBanner || null, days]
        );
        const ad = rows[0];
        return res.status(201).json({ success: true, data: {
            id: String(ad.id), url: ad.target_url, banner: ad.banner_url || '', days: Number(ad.days),
            status: ad.status, createdAt: new Date(ad.created_at).getTime()
        }, message: 'Yêu cầu quảng cáo đang chờ duyệt.' });
    } catch (error) {
        return handleForumRouteError(res, error, 'gửi yêu cầu quảng cáo forum');
    }
});

app.get('/api/admin/forum/members/:username/cover', requireAdminToken, async (req, res) => {
    const username = String(req.params.username || '').trim();
    if (!username || username.length > 100) {
        return res.status(400).json({ success: false, error: 'Tên thành viên không hợp lệ.' });
    }
    try {
        const { rows } = await pool.query(
            `SELECT u.username, COALESCE(settings.cover_image_url, '') AS cover_image_url
             FROM public.users u
             LEFT JOIN public.forum_member_settings settings ON LOWER(settings.username) = LOWER(u.username)
             WHERE LOWER(u.username) = LOWER($1) LIMIT 1`,
            [username]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy thành viên.' });
        return res.json({ success: true, data: { username: rows[0].username, coverImage: rows[0].cover_image_url } });
    } catch (error) {
        console.error('Admin forum member cover read error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể tải ảnh bìa hồ sơ.' });
    }
});

app.put('/api/admin/forum/members/:username/cover', requireAdminToken, async (req, res) => {
    const username = String(req.params.username || '').trim();
    const coverImage = String(req.body && req.body.coverImage || '').trim();
    if (!username || username.length > 100) {
        return res.status(400).json({ success: false, error: 'Tên thành viên không hợp lệ.' });
    }
    if (/^data:/i.test(coverImage)) {
        try {
            parseSocialImageAttachment({ dataUrl: coverImage, name: 'cover-image' });
        } catch (error) {
            return res.status(400).json({ success: false, error: error.message });
        }
    } else if (coverImage.length > 2048 || (coverImage && !/^(https?:\/\/|\/(?!\/))/i.test(coverImage))) {
        return res.status(400).json({ success: false, error: 'Ảnh bìa cần là URL HTTP(S), đường dẫn nội bộ hoặc ảnh JPEG, PNG, WebP, GIF tối đa 5 MB.' });
    }
    if (/^https?:\/\//i.test(coverImage)) {
        try {
            const parsedCover = new URL(coverImage);
            if (!['http:', 'https:'].includes(parsedCover.protocol) || !parsedCover.hostname) {
                return res.status(400).json({ success: false, error: 'URL ảnh bìa không hợp lệ.' });
            }
        } catch (_) {
            return res.status(400).json({ success: false, error: 'URL ảnh bìa không hợp lệ.' });
        }
    }
    try {
        const { rows: users } = await pool.query(
            'SELECT username FROM public.users WHERE LOWER(username) = LOWER($1) LIMIT 1',
            [username]
        );
        if (!users.length) return res.status(404).json({ success: false, error: 'Không tìm thấy thành viên.' });
        const targetUsername = users[0].username;
        if (!coverImage) {
            await pool.query('DELETE FROM public.forum_member_settings WHERE LOWER(username) = LOWER($1)', [targetUsername]);
            return res.json({ success: true, data: { username: targetUsername, coverImage: '' } });
        }
        const { rows } = await pool.query(
            `INSERT INTO public.forum_member_settings (username, cover_image_url, updated_by)
             VALUES ($1, $2, $3)
             ON CONFLICT (username) DO UPDATE
             SET cover_image_url = EXCLUDED.cover_image_url, updated_by = EXCLUDED.updated_by, updated_at = NOW()
             RETURNING username, cover_image_url`,
            [targetUsername, coverImage, req.admin.username]
        );
        return res.json({ success: true, data: { username: rows[0].username, coverImage: rows[0].cover_image_url } });
    } catch (error) {
        console.error('Admin forum member cover update error:', error.message);
        return res.status(500).json({ success: false, error: 'Không thể cập nhật ảnh bìa hồ sơ.' });
    }
});

app.get('/api/admin/forum/threads', requireAdminToken, async (req, res) => {
    const status = FORUM_THREAD_STATUSES.has(String(req.query.status || 'pending')) ? String(req.query.status || 'pending') : 'pending';
    try {
        const data = await queryForumThreads('', { status, sort: 'new', page: req.query.page, limit: req.query.limit });
        return res.json({ success: true, data });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải hàng chờ kiểm duyệt forum');
    }
});

app.patch('/api/admin/forum/threads/:threadId/review', requireAdminToken, async (req, res) => {
    const threadId = forumRecordId(req.params.threadId);
    const status = String(req.body && req.body.status || '');
    if (!threadId || !['approved', 'rejected', 'hidden', 'deleted'].includes(status)) {
        return res.status(400).json({ success: false, error: 'Trạng thái kiểm duyệt không hợp lệ.' });
    }
    const note = String(req.body && req.body.note || '').trim().slice(0, 1000);
    const isPinned = req.body && typeof req.body.isPinned === 'boolean' ? req.body.isPinned : null;
    const isLocked = req.body && typeof req.body.isLocked === 'boolean' ? req.body.isLocked : null;
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const { rows } = await client.query(
            `UPDATE public.forum_threads
             SET status = $1, moderation_note = $2, reviewed_by = $3, reviewed_at = NOW(),
                 is_pinned = COALESCE($5, is_pinned), is_locked = COALESCE($6, is_locked),
                 deleted_at = CASE WHEN $1 = 'deleted' THEN NOW() ELSE NULL END,
                 updated_at = NOW(), last_activity_at = NOW()
             WHERE id = $4
             RETURNING id, author_username`,
            [status, note || null, req.admin.username, threadId, isPinned, isLocked]
        );
        if (!rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy chủ đề cần duyệt.' });
        }
        let threadTuViAwarded = 0;
        if (status === 'approved' && oldThread.rows[0].status !== 'approved') {
            const approvedCount = await client.query(
                `SELECT COUNT(*)::int AS count
                 FROM public.user_cultivation_reward_events
                 WHERE LOWER(username) = LOWER($1)
                   AND event_type = 'forum_thread_approved'
                   AND created_at >= ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date::timestamp AT TIME ZONE 'Asia/Ho_Chi_Minh')`,
                [rows[0].author_username]
            );
            if (Number(approvedCount.rows[0].count) < 2) {
                threadTuViAwarded += await awardCultivationReward(client, {
                    username: rows[0].author_username,
                    points: 15,
                    eventType: 'forum_thread_approved',
                    eventKey: `forum-thread-approved:${threadId}`
                });
            }
        }
        if (isPinned === true && oldThread.rows[0].is_pinned !== true) {
            threadTuViAwarded += await awardCultivationReward(client, {
                username: rows[0].author_username,
                points: 50,
                eventType: 'forum_thread_pinned',
                eventKey: `forum-thread-pinned:${threadId}`
            });
        }
        if (['approved', 'rejected', 'hidden'].includes(status)) {
            await createForumNotification(client, {
                recipient: rows[0].author_username, actor: req.admin.username, threadId,
                type: status, message: status === 'approved' ? 'Chủ đề của bạn đã được duyệt.' : `Trạng thái chủ đề đã cập nhật: ${status}.${note ? ` ${note}` : ''}`
            });
        }
        await client.query(
            `INSERT INTO public.forum_moderation_log (target_type, target_id, action, note, admin_username)
             VALUES ('thread', $1, $2, $3, $4)`,
            [threadId, status, note || null, req.admin.username]
        );
        await client.query('COMMIT');
        return res.json({ success: true, data: { id: String(threadId), status, note, isPinned, isLocked, tuViAwarded: threadTuViAwarded } });
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        return handleForumRouteError(res, error, 'duyệt chủ đề forum');
    } finally {
        client.release();
    }
});

app.get('/api/admin/forum/replies', requireAdminToken, async (req, res) => {
    const status = ['approved', 'hidden', 'deleted'].includes(String(req.query.status)) ? String(req.query.status) : 'hidden';
    try {
        const { rows } = await pool.query(
            `SELECT r.id, r.thread_id, LEFT(REGEXP_REPLACE(r.body_html, '<img[^>]*>', '', 'gi'), 2400) AS body_html,
                    r.author_username, r.status, r.moderation_note,
                    r.created_at, t.title AS thread_title, t.category,
                    COALESCE(u.full_name, '') AS full_name, COALESCE(u.avatar_url, '') AS avatar_url
             FROM public.forum_replies r
             JOIN public.forum_threads t ON t.id = r.thread_id
             LEFT JOIN public.users u ON LOWER(u.username) = LOWER(r.author_username)
             WHERE r.status = $1 ORDER BY r.created_at DESC LIMIT $2`,
            [status, Math.max(1, Math.min(200, Number(req.query.limit) || 100))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: String(row.id), threadId: String(row.thread_id), threadTitle: row.thread_title,
            category: row.category, body: sanitizeForumHtml(row.body_html),
            authorUsername: row.author_username, authorName: row.full_name || row.author_username,
            avatar: row.avatar_url || '', status: row.status, note: row.moderation_note || '',
            createdAt: new Date(row.created_at).getTime()
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải hàng chờ kiểm duyệt câu trả lời');
    }
});

app.patch('/api/admin/forum/replies/:replyId/review', requireAdminToken, async (req, res) => {
    const replyId = forumRecordId(req.params.replyId);
    const status = String(req.body && req.body.status || '');
    if (!replyId || !['approved', 'hidden', 'deleted'].includes(status)) {
        return res.status(400).json({ success: false, error: 'Trạng thái kiểm duyệt câu trả lời không hợp lệ.' });
    }
    const note = String(req.body && req.body.note || '').trim().slice(0, 1000);
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const { rows } = await client.query(
            `UPDATE public.forum_replies SET status = $1, moderation_note = $2,
                 reviewed_by = $3, reviewed_at = NOW(),
                 deleted_at = CASE WHEN $1 = 'deleted' THEN NOW() ELSE NULL END,
                 updated_at = NOW()
             WHERE id = $4 RETURNING id, thread_id, author_username`,
            [status, note || null, req.admin.username, replyId]
        );
        if (!rows.length) {
            await client.query('ROLLBACK');
            return res.status(404).json({ success: false, error: 'Không tìm thấy câu trả lời.' });
        }
        await client.query('UPDATE public.forum_threads SET last_activity_at = NOW(), updated_at = NOW() WHERE id = $1', [rows[0].thread_id]);
        if (status !== 'deleted') {
            await createForumNotification(client, {
                recipient: rows[0].author_username, actor: req.admin.username, threadId: rows[0].thread_id,
                replyId, type: status === 'approved' ? 'approved' : 'hidden',
                message: status === 'approved' ? 'Câu trả lời của bạn đã được duyệt.' : `Câu trả lời đã bị ẩn.${note ? ` ${note}` : ''}`
            });
        }
        await client.query(
            `INSERT INTO public.forum_moderation_log (target_type, target_id, action, note, admin_username)
             VALUES ('reply', $1, $2, $3, $4)`,
            [replyId, status, note || null, req.admin.username]
        );
        await client.query('COMMIT');
        return res.json({ success: true, data: { id: String(replyId), status, note } });
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        return handleForumRouteError(res, error, 'duyệt câu trả lời forum');
    } finally {
        client.release();
    }
});

app.get('/api/admin/forum/reports', requireAdminToken, async (req, res) => {
    const status = ['open', 'reviewed', 'dismissed'].includes(String(req.query.status)) ? String(req.query.status) : 'open';
    try {
        const { rows } = await pool.query(
            `SELECT report.id, report.target_type, report.target_id, report.thread_id,
                    report.reporter_username, report.reason, report.status, report.admin_note, report.created_at,
                    thread.title AS thread_title,
                    COALESCE(reporter.full_name, report.reporter_username) AS reporter_name
             FROM public.forum_reports report
             LEFT JOIN public.forum_threads thread ON thread.id = report.thread_id
             LEFT JOIN public.users reporter ON LOWER(reporter.username) = LOWER(report.reporter_username)
             WHERE report.status = $1 ORDER BY report.created_at ASC LIMIT $2`,
            [status, Math.max(1, Math.min(200, Number(req.query.limit) || 100))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: String(row.id), targetType: row.target_type, targetId: String(row.target_id),
            threadId: String(row.thread_id), threadTitle: row.thread_title || '',
            reporterUsername: row.reporter_username, reporterName: row.reporter_name,
            reason: row.reason, status: row.status, note: row.admin_note || '', createdAt: new Date(row.created_at).getTime()
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải báo cáo forum');
    }
});

app.patch('/api/admin/forum/reports/:reportId/review', requireAdminToken, async (req, res) => {
    const reportId = forumRecordId(req.params.reportId);
    const status = String(req.body && req.body.status || '');
    if (!reportId || !['reviewed', 'dismissed'].includes(status)) return res.status(400).json({ success: false, error: 'Trạng thái báo cáo không hợp lệ.' });
    const note = String(req.body && req.body.note || '').trim().slice(0, 1000);
    try {
        const { rows } = await pool.query(
            `UPDATE public.forum_reports SET status = $1, admin_note = $2, reviewed_by = $3, reviewed_at = NOW()
             WHERE id = $4 RETURNING id`,
            [status, note || null, req.admin.username, reportId]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy báo cáo.' });
        await pool.query(
            `INSERT INTO public.forum_moderation_log (target_type, target_id, action, note, admin_username)
             VALUES ('report', $1, $2, $3, $4)`,
            [reportId, status, note || null, req.admin.username]
        );
        return res.json({ success: true, data: { id: String(reportId), status, note } });
    } catch (error) {
        return handleForumRouteError(res, error, 'duyệt báo cáo forum');
    }
});

app.get('/api/admin/forum/ads', requireAdminToken, async (req, res) => {
    const status = ['pending', 'approved', 'rejected', 'expired'].includes(String(req.query.status)) ? String(req.query.status) : 'pending';
    try {
        const { rows } = await pool.query(
            `SELECT id, username, target_url, banner_url, days, status, admin_note, created_at
             FROM public.forum_ads WHERE status = $1 ORDER BY created_at ASC LIMIT $2`,
            [status, Math.max(1, Math.min(200, Number(req.query.limit) || 100))]
        );
        return res.json({ success: true, data: rows.map(row => ({
            id: String(row.id), username: row.username, url: row.target_url, banner: row.banner_url || '',
            days: Number(row.days), status: row.status, note: row.admin_note || '', createdAt: new Date(row.created_at).getTime()
        })) });
    } catch (error) {
        return handleForumRouteError(res, error, 'tải quảng cáo chờ duyệt');
    }
});

app.patch('/api/admin/forum/ads/:adId/review', requireAdminToken, async (req, res) => {
    const adId = forumRecordId(req.params.adId);
    const status = String(req.body && req.body.status || '');
    if (!adId || !['approved', 'rejected', 'expired'].includes(status)) return res.status(400).json({ success: false, error: 'Trạng thái quảng cáo không hợp lệ.' });
    const note = String(req.body && req.body.note || '').trim().slice(0, 1000);
    try {
        const { rows } = await pool.query(
            `UPDATE public.forum_ads SET status = $1, admin_note = $2, reviewed_by = $3, reviewed_at = NOW()
             WHERE id = $4 RETURNING id`,
            [status, note || null, req.admin.username, adId]
        );
        if (!rows.length) return res.status(404).json({ success: false, error: 'Không tìm thấy yêu cầu quảng cáo.' });
        await pool.query(
            `INSERT INTO public.forum_moderation_log (target_type, target_id, action, note, admin_username)
             VALUES ('ad', $1, $2, $3, $4)`,
            [adId, status, note || null, req.admin.username]
        );
        return res.json({ success: true, data: { id: String(adId), status, note } });
    } catch (error) {
        return handleForumRouteError(res, error, 'duyệt quảng cáo forum');
    }
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 52: 404 & GLOBAL ERROR HANDLERS
   ═══════════════════════════════════════════════════════════════════════════ */

app.use((req, res) => res.status(404).json({ error: 'API không tồn tại: ' + req.path }));

app.use((err, req, res, next) => {
    const errorName = String(err && err.name || 'Error');
    const errorCode = String(err && err.code || '');
    req.apiErrorName = /^[A-Za-z][A-Za-z0-9]{0,63}$/.test(errorName) ? errorName : 'Error';
    req.apiErrorCode = /^[A-Z0-9_-]{1,64}$/.test(errorCode) ? errorCode : undefined;
    return res.status(500).json({ error: 'Hệ thống đang gặp sự cố, vui lòng thử lại sau.' });
});

/* ═══════════════════════════════════════════════════════════════════════════
   SECTION 53: START SERVER
   ═══════════════════════════════════════════════════════════════════════════ */

async function startServer() {
    await initDB();
    await initApiRateLimitTables();
    await initSePayPaymentIndexes();
    await initAdminDashboardTables();
    await initEmployeeTelegramTables();
    await initRegistrationIpLimits();
    await initTuTienCheckinHistory();
    await initVideoTasksTable();
    await initPressTables();
    await initSmmTables();
    await initBlogTables();
    await initTikTokChannelTables();
    await initAdminResourceTables();
    await initForumTables();
    await initFindJobTables();
    await initNotificationTables();

    const adminIpBlockRefresh = setInterval(() => {
        refreshAdminIpBlockSet().catch(error => {
            console.error('Không thể đồng bộ danh sách chặn IP admin:', error.message);
        });
    }, 15000);
    adminIpBlockRefresh.unref();
    apiRateLimitCleanupInterval = setInterval(() => {
        pool.query('DELETE FROM public.api_rate_limit_buckets WHERE expires_at <= NOW()')
            .catch(error => console.error('[SECURITY] Rate-limit bucket cleanup failed:', error.code || error.name || 'unknown'));
    }, 15 * 60 * 1000);
    apiRateLimitCleanupInterval.unref();

    let sepayReconciliationInterval = null;
    const server = app.listen(PORT, async () => {
        startBackgroundJobs();
        if (SEPAY_CHECKOUT_CONFIGURED) {
            runSepayReconciliationSweep();
            sepayReconciliationInterval = setInterval(runSepayReconciliationSweep, 60000);
            sepayReconciliationInterval.unref();
        }
        console.log(`\n╔══════════════════════════════════════════════════════════════╗`);
        console.log(`║   🚀 TYON SERVER v3.0 — ULTIMATE PLATINUM EDITION              ║`);
        console.log(`╚══════════════════════════════════════════════════════════════╝`);
        console.log(`🌐 Server: http://localhost:${PORT}`);
        console.log(`🔐 JWT Security: BẬT`);
        console.log(`🛡️  Rate Limit: distributed API/IP/account limits enabled`);
        console.log(`📧 Email (Gmail API): ${process.env.GMAIL_CLIENT_ID ? '✅ Online' : '❌ Fail'}`);
        console.log(`📨 Telegram Bot: ${TELEGRAM_ENABLED ? '✅ Online' : '❌ Fail'}`);
        console.log(`☁️  Storage Keys/Feedbacks: ${USE_GIST ? 'GitHub Gist' : 'LOCAL FILE'}`);
        console.log(`🗄️  Storage Users/Orders/Sessions: Supabase`);
        console.log(`💳 SePay Checkout: ${SEPAY_CHECKOUT_CONFIGURED ? '✅ Online' : '❌ Fail'}`);
        console.log(`🔔 SePay Bank Webhook (legacy QR): ${SEPAY_BANK_WEBHOOK_CONFIGURED ? '✅ Online' : '❌ Fail'}`);
        console.log(`🔑 Google OAuth: ${GOOGLE_CLIENT_ID ? '✅ Online' : '❌ Fail'}`);
        console.log(`🚫 Band System: ✅ Online`);
        console.log(`🌐 Frontend URL: ${FRONTEND_URL}`);
        console.log(`🏦 Bank: ${SEPAY_BANK_CODE} - ${SEPAY_BANK_ACCOUNT}\n`);

        if (TELEGRAM_ENABLED) {
            const baseUrl = (process.env.BASE_URL || API_BASE).replace(/\/+$/, '');
            if (baseUrl.startsWith('https://')) {
                await registerTelegramWebhook(baseUrl);
            } else {
                console.warn('⚠️ BASE_URL không phải HTTPS — bỏ qua đăng ký Telegram webhook');
            }
        }
    });

    let shutting = false;
    async function shutdown(sig) {
        if (shutting) return;
        shutting = true;
        console.log(`\n👋 Nhận ${sig}, đang tắt server...`);
        stopBackgroundJobs();
        clearInterval(adminIpBlockRefresh);
        if (apiRateLimitCleanupInterval) clearInterval(apiRateLimitCleanupInterval);
        if (sepayReconciliationInterval) clearInterval(sepayReconciliationInterval);
        const forceExit = setTimeout(() => process.exit(1), 10000);
        forceExit.unref();
        server.close(async closeError => {
            try {
                if (closeError) throw closeError;
                await Promise.all([pool.end(), emailLogPool.end()]);
                clearTimeout(forceExit);
                process.exit(0);
            } catch (error) {
                console.error('❌ Lỗi khi đóng server hoặc database pools:', error.message);
                process.exit(1);
            }
        });
    }

    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('uncaughtException', (err) => {
        console.error('❌ Uncaught:', err);
        setTimeout(() => process.exit(1), 2000);
    });
    process.on('unhandledRejection', (err) => console.error('❌ Unhandled:', err));
}

startServer().catch(async error => {
    console.error('❌ Không thể khởi động TYON API:', error.message);
    const closeResults = await Promise.allSettled([pool.end(), emailLogPool.end()]);
    closeResults.forEach(result => {
        if (result.status === 'rejected') {
            console.error('Không thể đóng database pool sau lỗi khởi động:', result.reason.message);
        }
    });
    process.exitCode = 1;
});
