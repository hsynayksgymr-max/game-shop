
const WARYA_BASE = "https://api.waryashop.org/api/v1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders,
      ...extraHeaders,
    },
  });
}

function errorResponse(message, status = 400, extra = {}) {
  return jsonResponse({ success: false, message, ...extra }, status);
}

function cleanText(value, max = 200) {
  return String(value ?? "").trim().slice(0, max);
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  const normalized = String(value)
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);

  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function base64url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function getSigningKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createAdminToken(env) {
  const payload = {
    role: "admin",
    exp: Math.floor(Date.now() / 1000) + 8 * 60 * 60,
  };

  const encoded = base64url(
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const key = await getSigningKey(env.SESSION_SECRET);
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(encoded)
  );

  return encoded + "." + base64url(new Uint8Array(signature));
}

async function verifyAdmin(request, env) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";

  if (!token || !env.SESSION_SECRET) return false;

  try {
    const parts = token.split(".");
    if (parts.length !== 2) return false;

    const [encoded, signature] = parts;
    const key = await getSigningKey(env.SESSION_SECRET);

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      base64ToBytes(signature),
      new TextEncoder().encode(encoded)
    );

    if (!valid) return false;

    const payload = JSON.parse(
      new TextDecoder().decode(base64ToBytes(encoded))
    );

    return payload.role === "admin" &&
      Number(payload.exp) > Math.floor(Date.now() / 1000);
  } catch (_) {
    return false;
  }
}

function generateOrderCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  function part(length) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    return Array.from(bytes, b => alphabet[b % alphabet.length]).join("");
  }

  return `IZ-${part(4)}-${part(4)}`;
}

function parsePlayerData(value) {
  if (value == null) return null;

  if (typeof value === "string") {
    if (value.length > 10000) throw new Error("Player data is too large");
    try {
      return JSON.parse(value);
    } catch (_) {
      return { value: cleanText(value, 10000) };
    }
  }

  const encoded = JSON.stringify(value);
  if (encoded.length > 10000) throw new Error("Player data is too large");
  return value;
}

// Server-trusted price settings.
function readPriceSetting(env, name, fallback, allowZero = true) {
  const raw = env[name];
  const value = raw === undefined || raw === null || raw === "" ? fallback : Number(raw);

  if (!Number.isSafeInteger(value) || value < (allowZero ? 0 : 1) || value > 100000000000) {
    throw new Error(`Invalid Worker price setting: ${name}`);
  }

  return value;
}

function listFromWaryaPayload(payload, keys) {
  const roots = [
    payload,
    payload?.data,
    payload?.result,
    payload?.results,
    payload?.data?.data,
    payload?.response
  ];

  for (const root of roots) {
    if (Array.isArray(root)) return root;

    for (const key of keys) {
      if (Array.isArray(root?.[key])) return root[key];
    }
  }

  return [];
}

async function fetchTrustedCatalogueItem(gameCode, catalogueName, catalogueId, env) {
  if (!env.VARIA_API_KEY) {
    return { ok: false, status: 500, message: "Warya API secret is not configured" };
  }

  if (!/^[a-zA-Z0-9_-]{1,100}$/.test(gameCode)) {
    return { ok: false, status: 422, message: "Invalid game code" };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(
      `${WARYA_BASE}/games/${encodeURIComponent(gameCode)}/catalogue`,
      {
        method: "GET",
        headers: {
          "X-API-Key": env.VARIA_API_KEY,
          "Accept": "application/json"
        },
        signal: controller.signal,
      }
    );

    const raw = await response.text();
    let payload = {};

    try {
      payload = JSON.parse(raw);
    } catch (_) {}

    if (!response.ok) {
      return {
        ok: false,
        status: response.status === 429 || response.status >= 500 ? 503 : response.status,
        message: "قیمت محصول در وریا قابل دریافت نیست؛ کمی بعد دوباره تلاش کن.",
      };
    }

    const items = listFromWaryaPayload(payload, ["catalogue", "products", "items"]);
    const wanted = String(catalogueName || "").trim();
    const wantedId = String(catalogueId || "").trim();

    const itemById = wantedId
      ? items.find(entry =>
          [entry.catalogue_id, entry.id, entry.product_id, entry.uuid]
            .some(value => value !== undefined && value !== null && String(value).trim() === wantedId)
        )
      : null;

    const nameMatches = wanted
      ? items.filter(entry =>
          [entry.catalogue_name, entry.name]
            .some(value => value !== undefined && value !== null && String(value).trim() === wanted)
        )
      : [];

    const item = itemById || (nameMatches.length === 1 ? nameMatches[0] : null);

    if (!item && nameMatches.length > 1) {
      return {
        ok: false,
        status: 409,
        message: "نام این بسته در کاتالوگ تکراری است؛ سفارش متوقف شد تا بسته به‌اشتباه قیمت‌گذاری نشود."
      };
    }

    if (!item) {
      return {
        ok: false,
        status: 409,
        message: "این بسته دیگر در کاتالوگ وریا وجود ندارد؛ صفحه را تازه‌سازی و بسته را دوباره انتخاب کن."
      };
    }

    const availability = String(item.availability ?? "").toLowerCase();
    const stock = String(item.stock_status ?? "").toLowerCase();

    if (
      availability.includes("outofstock") ||
      stock === "out_of_stock" ||
      item.available === false
    ) {
      return {
        ok: false,
        status: 409,
        message: "این بسته در حال حاضر ناموجود است."
      };
    }

    const usd = Number(item.sale_price_usd ?? item.sale_price);

    if (!Number.isFinite(usd) || usd <= 0) {
      return {
        ok: false,
        status: 409,
        message: "قیمت معتبر این بسته از وریا دریافت نشد."
      };
    }

    return {
      ok: true,
      item,
      usd,
      catalogueName: String(
        item.catalogue_name ?? item.name ?? item.id ?? item.catalogue_id ?? wanted
      ),
    };
  } catch (error) {
    return {
      ok: false,
      status: error?.name === "AbortError" ? 503 : 502,
      message: "ارتباط با کاتالوگ وریا برقرار نشد؛ کمی بعد دوباره تلاش کن.",
    };
  } finally {
    clearTimeout(timeout);
  }
}

// Store controls are stored in D1 so they survive Worker deployments.
async function ensureStoreControlSchema(env) {
  if (!env.DB) throw new Error("Database is not configured");

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS store_controls (
      control_key TEXT PRIMARY KEY,
      control_value TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  await env.DB.prepare(`
    INSERT OR IGNORE INTO store_controls (control_key, control_value)
    VALUES ('maintenance_mode', '0')
  `).run();

  await env.DB.prepare(`
    INSERT OR IGNORE INTO store_controls (control_key, control_value)
    VALUES ('maintenance_message', 'فروشگاه موقتاً در حال به‌روزرسانی است. لطفاً کمی بعد دوباره مراجعه کنید.')
  `).run();
}

async function getStoreControls(env) {
  await ensureStoreControlSchema(env);
  const result = await env.DB.prepare(
    `SELECT control_key, control_value FROM store_controls WHERE control_key IN ('maintenance_mode', 'maintenance_message')`
  ).all();

  const values = Object.fromEntries((result.results || []).map(row => [row.control_key, row.control_value]));
  return {
    maintenance_mode: values.maintenance_mode === '1',
    maintenance_message: cleanText(values.maintenance_message || 'فروشگاه موقتاً در حال به‌روزرسانی است.', 500),
  };
}

async function updateStoreControls(request, env) {
  if (!(await verifyAdmin(request, env))) {
    return errorResponse("Unauthorized", 401);
  }

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("Invalid JSON body");
  }

  if (typeof body.maintenance_mode !== 'boolean') {
    return errorResponse("maintenance_mode باید true یا false باشد.", 422);
  }

  const message = cleanText(
    body.maintenance_message ?? 'فروشگاه موقتاً در حال به‌روزرسانی است.',
    500
  ) || 'فروشگاه موقتاً در حال به‌روزرسانی است.';

  await ensureStoreControlSchema(env);
  await env.DB.batch([
    env.DB.prepare(`UPDATE store_controls SET control_value = ?, updated_at = CURRENT_TIMESTAMP WHERE control_key = 'maintenance_mode'`)
      .bind(body.maintenance_mode ? '1' : '0'),
    env.DB.prepare(`UPDATE store_controls SET control_value = ?, updated_at = CURRENT_TIMESTAMP WHERE control_key = 'maintenance_message'`)
      .bind(message),
  ]);

  return jsonResponse({
    success: true,
    store: {
      maintenance_mode: body.maintenance_mode,
      maintenance_message: message,
    },
  });
}

async function publicStoreStatus(env) {
  const controls = await getStoreControls(env);
  return jsonResponse({ success: true, store: controls });
}

async function publicActiveDiscounts(env) {
  if (!env.DB) return errorResponse("Database is not configured", 500);
  await ensureDiscountSchema(env);
  const now = new Date().toISOString();
  const result = await env.DB.prepare(`
    SELECT code, label, type, value, max_discount_toman,
           min_order_toman, starts_at, expires_at
    FROM discount_codes
    WHERE active = 1
      AND (starts_at IS NULL OR starts_at = '' OR starts_at <= ?)
      AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?)
      AND (usage_limit IS NULL OR usage_count < usage_limit)
    ORDER BY created_at DESC
  `).bind(now, now).all();

  return jsonResponse({ success: true, discounts: result.results || [] }, 200, {
    'Cache-Control': 'public, max-age=30',
  });
}

// Discount database: no default codes are created.
async function ensureDiscountSchema(env) {
  if (!env.DB) throw new Error("Database is not configured");

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS discount_codes (
      code TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      type TEXT NOT NULL CHECK(type IN ('percent','fixed')),
      value INTEGER NOT NULL,
      max_discount_toman INTEGER,
      min_order_toman INTEGER NOT NULL DEFAULT 0,
      usage_limit INTEGER,
      usage_count INTEGER NOT NULL DEFAULT 0,
      starts_at TEXT,
      expires_at TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  // Run this cleanup only once.
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS itemzone_migrations (
      name TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  const migration = await env.DB.prepare(`
    INSERT OR IGNORE INTO itemzone_migrations (name)
    VALUES ('remove_default_discount_codes_v1')
  `).run();

  if (migration.meta?.changes) {
    await env.DB.prepare(`
      DELETE FROM discount_codes
      WHERE code IN ('WELCOME10', 'IZ5', 'GAMER20')
    `).run();
  }
}

function discountState(row, now = Date.now()) {
  if (!row || Number(row.active) !== 1) return "کد تخفیف فعال نیست.";
  if (row.starts_at && Date.parse(row.starts_at) > now) return "زمان استفاده از این کد هنوز شروع نشده است.";
  if (row.expires_at && Date.parse(row.expires_at) <= now) return "مهلت استفاده از این کد تمام شده است.";
  if (row.usage_limit != null && Number(row.usage_count) >= Number(row.usage_limit)) return "ظرفیت استفاده از این کد تمام شده است.";
  return "";
}

async function getDiscountRecord(env, code) {
  await ensureDiscountSchema(env);
  return await env.DB.prepare(
    `SELECT * FROM discount_codes WHERE code = ? LIMIT 1`
  ).bind(code).first();
}

async function calculateTrustedOrderPrice(usd, discountCode, env) {
  const usdRate = readPriceSetting(env, "ITEMZONE_USD_TO_TOMAN", 295000, false);
  const lowThreshold = readPriceSetting(env, "ITEMZONE_LOW_PRICE_THRESHOLD", 300000, true);
  const lowProfit = readPriceSetting(env, "ITEMZONE_LOW_PRICE_PROFIT", 58000, true);
  const standardProfit = readPriceSetting(env, "ITEMZONE_STANDARD_PROFIT", 125000, true);

  const base = Math.round(Number(usd) * usdRate);

  if (!Number.isSafeInteger(base) || base < 1) {
    throw new Error("Could not calculate product base price");
  }

  const profit = base < lowThreshold ? lowProfit : standardProfit;
  const subtotal = base + profit;
  const code = cleanText(discountCode, 32).toUpperCase();

  let discount = 0;
  let discountRecord = null;

  if (code) {
    discountRecord = await getDiscountRecord(env, code);
    const reason = discountState(discountRecord);

    if (reason) throw new Error(reason);

    if (subtotal < Number(discountRecord.min_order_toman || 0)) {
      throw new Error("مبلغ سفارش به حداقل لازم برای این کد تخفیف نمی‌رسد.");
    }

    const value = Number(discountRecord.value);

    discount = discountRecord.type === "percent"
      ? Math.round(subtotal * value / 100)
      : Math.min(value, subtotal);

    if (
      discountRecord.max_discount_toman != null &&
      Number(discountRecord.max_discount_toman) > 0
    ) {
      discount = Math.min(discount, Number(discountRecord.max_discount_toman));
    }

    discount = Math.min(Math.max(0, discount), subtotal);
  }

  return {
    usdRate,
    base,
    profit,
    subtotal,
    discount,
    total: Math.max(0, subtotal - discount),
    discountCode: code || null,
    discountLabel: discountRecord?.label || null,
    discountType: discountRecord?.type || null,
    discountValue: discountRecord ? Number(discountRecord.value) : null,
    discountMax: discountRecord?.max_discount_toman == null
      ? null
      : Number(discountRecord.max_discount_toman)
  };
}

async function publicValidateDiscount(request, env) {
  let body;

  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("درخواست نامعتبر است.");
  }

  const code = cleanText(body.code, 32).toUpperCase();
  const subtotal = Number(body.subtotal_toman);

  if (!/^[A-Z0-9_-]{3,30}$/.test(code) || !Number.isSafeInteger(subtotal) || subtotal < 1) {
    return errorResponse("کد تخفیف یا مبلغ سفارش معتبر نیست.", 422);
  }

  const row = await getDiscountRecord(env, code);
  const reason = discountState(row);

  if (reason) return errorResponse(reason, 422);

  if (subtotal < Number(row.min_order_toman || 0)) {
    return errorResponse("مبلغ سفارش به حداقل لازم برای این کد تخفیف نمی‌رسد.", 422);
  }

  let amount = row.type === "percent"
    ? Math.round(subtotal * Number(row.value) / 100)
    : Math.min(Number(row.value), subtotal);

  if (row.max_discount_toman != null && Number(row.max_discount_toman) > 0) {
    amount = Math.min(amount, Number(row.max_discount_toman));
  }

  amount = Math.min(Math.max(0, amount), subtotal);

  return jsonResponse({
    success: true,
    discount: {
      code: row.code,
      label: row.label,
      type: row.type,
      value: Number(row.value),
      max_discount_toman: row.max_discount_toman == null
        ? null
        : Number(row.max_discount_toman),
      min_order_toman: Number(row.min_order_toman || 0),
      discount_toman: amount,
      subtotal_toman: subtotal,
      total_toman: subtotal - amount
    }
  });
}

function normalizeDiscountBody(body, existing = {}) {
  const code = cleanText(body.code ?? existing.code, 32).toUpperCase();
  const label = cleanText(body.label ?? existing.label ?? code, 80);
  const type = cleanText(body.type ?? existing.type, 10);
  const value = Number(body.value ?? existing.value);

  const rawMaxDiscount = body.max_discount_toman !== undefined
    ? body.max_discount_toman
    : existing.max_discount_toman;

  const maxDiscount = rawMaxDiscount === null || rawMaxDiscount === undefined || rawMaxDiscount === ""
    ? null
    : Number(rawMaxDiscount);

  const minOrder = Number(body.min_order_toman ?? existing.min_order_toman ?? 0);

  const rawUsageLimit = body.usage_limit !== undefined
    ? body.usage_limit
    : existing.usage_limit;

  const usageLimit = rawUsageLimit === null || rawUsageLimit === undefined || rawUsageLimit === ""
    ? null
    : Number(rawUsageLimit);

  const startsAt = body.starts_at === undefined
    ? (existing.starts_at || null)
    : (body.starts_at || null);

  const expiresAt = body.expires_at === undefined
    ? (existing.expires_at || null)
    : (body.expires_at || null);

  const active = body.active === undefined
    ? Number(existing.active ?? 1)
    : (body.active ? 1 : 0);

  if (!/^[A-Z0-9_-]{3,30}$/.test(code)) {
    throw new Error("کد باید ۳ تا ۳۰ کاراکتر انگلیسی، عدد، خط تیره یا زیرخط باشد.");
  }

  if (!label || !["percent", "fixed"].includes(type)) {
    throw new Error("عنوان یا نوع تخفیف معتبر نیست.");
  }

  if (
    !Number.isSafeInteger(value) ||
    value < 1 ||
    (type === "percent" && value > 100) ||
    value > 100000000
  ) {
    throw new Error("مقدار تخفیف معتبر نیست.");
  }

  if (maxDiscount !== null && (!Number.isSafeInteger(maxDiscount) || maxDiscount < 1)) {
    throw new Error("سقف تخفیف معتبر نیست.");
  }

  if (!Number.isSafeInteger(minOrder) || minOrder < 0) {
    throw new Error("حداقل سفارش معتبر نیست.");
  }

  if (usageLimit !== null && (!Number.isSafeInteger(usageLimit) || usageLimit < 1)) {
    throw new Error("محدودیت استفاده معتبر نیست.");
  }

  if (startsAt && !Number.isFinite(Date.parse(startsAt))) {
    throw new Error("تاریخ شروع معتبر نیست.");
  }

  if (expiresAt && !Number.isFinite(Date.parse(expiresAt))) {
    throw new Error("تاریخ پایان معتبر نیست.");
  }

  if (startsAt && expiresAt && Date.parse(expiresAt) <= Date.parse(startsAt)) {
    throw new Error("تاریخ پایان باید بعد از تاریخ شروع باشد.");
  }

  return {
    code,
    label,
    type,
    value,
    maxDiscount,
    minOrder,
    usageLimit,
    startsAt,
    expiresAt,
    active
  };
}

async function adminDiscounts(request, env) {
  if (!(await verifyAdmin(request, env))) {
    return errorResponse("Unauthorized", 401);
  }

  await ensureDiscountSchema(env);

  if (request.method === "GET") {
    const result = await env.DB.prepare(
      `SELECT * FROM discount_codes ORDER BY created_at DESC`
    ).all();

    return jsonResponse({
      success: true,
      discounts: result.results || []
    });
  }

  let body;

  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("Invalid JSON body");
  }

  if (request.method === "POST") {
    try {
      const d = normalizeDiscountBody(body);

      await env.DB.prepare(`
        INSERT INTO discount_codes (
          code, label, type, value, max_discount_toman,
          min_order_toman, usage_limit, starts_at, expires_at, active
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        d.code,
        d.label,
        d.type,
        d.value,
        d.maxDiscount,
        d.minOrder,
        d.usageLimit,
        d.startsAt,
        d.expiresAt,
        d.active
      ).run();

      return jsonResponse({ success: true, code: d.code }, 201);
    } catch (error) {
      return errorResponse(error.message || "Could not create discount", 422);
    }
  }

  return errorResponse("Method not allowed", 405);
}

async function updateAdminDiscount(request, code, env) {
  if (!(await verifyAdmin(request, env))) {
    return errorResponse("Unauthorized", 401);
  }

  await ensureDiscountSchema(env);
  const normalized = cleanText(code, 32).toUpperCase();

  const existing = await env.DB.prepare(
    `SELECT * FROM discount_codes WHERE code = ?`
  ).bind(normalized).first();

  if (!existing) {
    return errorResponse("کد تخفیف پیدا نشد.", 404);
  }

  // DELETE permanently removes the discount from D1.
  if (request.method === "DELETE") {
    const result = await env.DB.prepare(
      `DELETE FROM discount_codes WHERE code = ?`
    ).bind(normalized).run();

    if (!result.meta?.changes) {
      return errorResponse("حذف کد تخفیف انجام نشد.", 500);
    }

    return jsonResponse({
      success: true,
      code: normalized,
      deleted: true,
    });
  }

  let body;

  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("Invalid JSON body");
  }

  try {
    const d = normalizeDiscountBody({ ...body, code: normalized }, existing);

    await env.DB.prepare(`
      UPDATE discount_codes
      SET label=?, type=?, value=?, max_discount_toman=?,
          min_order_toman=?, usage_limit=?, starts_at=?,
          expires_at=?, active=?, updated_at=CURRENT_TIMESTAMP
      WHERE code=?
    `).bind(
      d.label,
      d.type,
      d.value,
      d.maxDiscount,
      d.minOrder,
      d.usageLimit,
      d.startsAt,
      d.expiresAt,
      d.active,
      normalized
    ).run();

    return jsonResponse({
      success: true,
      code: normalized,
      active: !!d.active
    });
  } catch (error) {
    return errorResponse(error.message || "Could not update discount", 422);
  }
}

async function adminOverview(request, env) {
  if (!(await verifyAdmin(request, env))) {
    return errorResponse("Unauthorized", 401);
  }

  if (!env.DB) return errorResponse("Database is not configured", 500);

  const result = await env.DB.prepare(`
    SELECT
      status,
      COUNT(*) AS count,
      COALESCE(SUM(amount_toman), 0) AS total_toman
    FROM orders
    GROUP BY status
  `).all();

  const stats = {
    review: { count: 0, total_toman: 0 },
    approved: { count: 0, total_toman: 0 },
    rejected: { count: 0, total_toman: 0 },
  };

  for (const row of result.results || []) {
    if (stats[row.status]) {
      stats[row.status] = {
        count: Number(row.count || 0),
        total_toman: Number(row.total_toman || 0),
      };
    }
  }

  const recent = await env.DB.prepare(`
    SELECT order_code, customer_name, game_name, amount_toman,
           status, created_at
    FROM orders
    ORDER BY created_at DESC
    LIMIT 8
  `).all();

  return jsonResponse({
    success: true,
    stats,
    recent_orders: recent.results || []
  });
}

async function adminSettings(request, env) {
  if (!(await verifyAdmin(request, env))) {
    return errorResponse("Unauthorized", 401);
  }

  const storeControls = await getStoreControls(env);
  const settings = {
    maintenance_mode: storeControls.maintenance_mode,
    maintenance_message: storeControls.maintenance_message,
    usd_to_toman: readPriceSetting(env, "ITEMZONE_USD_TO_TOMAN", 295000, false),
    low_price_threshold: readPriceSetting(env, "ITEMZONE_LOW_PRICE_THRESHOLD", 300000, true),
    low_price_profit: readPriceSetting(env, "ITEMZONE_LOW_PRICE_PROFIT", 58000, true),
    standard_profit: readPriceSetting(env, "ITEMZONE_STANDARD_PROFIT", 125000, true),
    usdt_to_toman: readPriceSetting(env, "ITEMZONE_USDT_TO_TOMAN", 0, true),
    trx_to_toman: readPriceSetting(env, "ITEMZONE_TRX_TO_TOMAN", 0, true),
    warya_configured: !!env.VARIA_API_KEY,
    database_configured: !!env.DB,
  };

  return jsonResponse({ success: true, settings });
}

function extractPlayerIdFromOrderData(playerData) {
  const fields = Array.isArray(playerData?.fields) ? playerData.fields : [];

  const primary = fields.find(field =>
    /^(player_?id|playerid|userid|uid|account_?id|id)$/i.test(String(field?.key || ""))
  ) || fields.find(field =>
    field?.required && !/server|charname|nickname/i.test(String(field?.key || ""))
  ) || fields[0];

  return cleanText(primary?.value, 120);
}

function extractWaryaPlayerName(payload) {
  const roots = [
    payload?.player,
    payload?.data?.player,
    payload?.result?.player,
    payload?.data,
    payload?.result,
    payload
  ];

  for (const root of roots) {
    if (!root || typeof root !== "object") continue;

    for (const key of [
      "player_name", "playerName", "username", "nickname",
      "character_name", "charname", "ign", "name"
    ]) {
      const value = root[key];
      if (typeof value === "string" && value.trim()) {
        return cleanText(value, 120);
      }
    }
  }

  return "";
}

async function verifyOrderPlayerWithWarya(gameCode, playerData, env) {
  if (!env.VARIA_API_KEY) {
    return { ok: false, status: 500, message: "Warya API secret is not configured" };
  }

  const playerId = extractPlayerIdFromOrderData(playerData);

  if (!playerId) {
    return { ok: false, status: 422, message: "شناسه بازیکن در اطلاعات سفارش پیدا نشد." };
  }

  const region = playerData?.region && typeof playerData.region === "object"
    ? playerData.region
    : {};

  const declaredCode = cleanText(
    region.game_code || playerData?.player_validation?.game_code,
    100
  );

  if (declaredCode && declaredCode !== gameCode) {
    return {
      ok: false,
      status: 422,
      message: "کد بازی و نسخه انتخاب‌شده با هم مطابقت ندارند."
    };
  }

  const serverId = region.server_id ?? playerData?.player_validation?.server_id ?? null;
  const fields = Array.isArray(playerData?.fields) ? playerData.fields : [];
  const charField = fields.find(field =>
    /charname|character_?name|nickname/i.test(String(field?.key || ""))
  );

  const requestBody = {
    game: gameCode,
    player_id: playerId
  };

  if (serverId !== null && String(serverId).trim()) {
    requestBody.server_id = cleanText(serverId, 100);
  }

  if (charField?.value) {
    requestBody.charname = cleanText(charField.value, 120);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(`${WARYA_BASE}/player/validate`, {
      method: "POST",
      headers: {
        "X-API-Key": env.VARIA_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json"
      },
      body: JSON.stringify(requestBody),
      signal: controller.signal,
    });

    const raw = await response.text();
    let payload = {};

    try {
      payload = JSON.parse(raw);
    } catch (_) {}

    const success = payload.success === true || payload.data?.success === true;
    const valid = payload.valid === true ||
      payload.data?.valid === true ||
      (payload.valid === undefined && payload.data?.valid === undefined);

    if (!response.ok || !success || !valid) {
      const temporary = response.status === 429 || response.status >= 500;
      const status = temporary ? 503 : (response.status === 403 ? 403 : 422);

      return {
        ok: false,
        status,
        message: temporary
          ? "سرویس بررسی شناسه موقتاً در دسترس نیست؛ سفارش ثبت نشد. کمی بعد دوباره تلاش کن."
          : "شناسه بازیکن، بازی یا سرور توسط وریا تأیید نشد؛ سفارش ثبت نشد.",
      };
    }

    return {
      ok: true,
      playerValidation: {
        verified: true,
        player_id: playerId,
        player_name: extractWaryaPlayerName(payload) || null,
        checked_at: new Date().toISOString(),
        source: "Warya API (server verified)",
        game_code: gameCode,
        server_id: requestBody.server_id ?? null,
      },
      serverId: requestBody.server_id ?? null,
    };
  } catch (error) {
    return {
      ok: false,
      status: error?.name === "AbortError" ? 503 : 502,
      message: "اتصال مجدد به سرویس وریا برای تأیید سفارش برقرار نشد؛ سفارش ثبت نشد.",
    };
  } finally {
    clearTimeout(timeout);
  }
}

// Warya player validation proxy.
async function validateWaryaPlayer(request, env) {
  if (!env.VARIA_API_KEY) {
    return errorResponse("Warya API secret is not configured", 500);
  }

  let body;

  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("Invalid JSON body", 400);
  }

  const game = cleanText(body.game, 100);
  const playerId = cleanText(body.player_id, 120);

  if (!game || !playerId) {
    return errorResponse("Both game and player_id are required", 422);
  }

  const upstreamBody = {
    game,
    player_id: playerId
  };

  if (body.server_id !== undefined && body.server_id !== null && String(body.server_id).trim() !== "") {
    upstreamBody.server_id = cleanText(body.server_id, 100);
  }

  if (body.charname !== undefined && body.charname !== null && String(body.charname).trim() !== "") {
    upstreamBody.charname = cleanText(body.charname, 120);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const upstream = await fetch(`${WARYA_BASE}/player/validate`, {
      method: "POST",
      headers: {
        "X-API-Key": env.VARIA_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(upstreamBody),
      signal: controller.signal,
    });

    const responseBody = await upstream.text();

    const headers = {
      "Content-Type": upstream.headers.get("Content-Type") || "application/json; charset=utf-8",
      ...corsHeaders,
      "Cache-Control": "no-store",
    };

    for (const name of [
      "Retry-After",
      "X-Request-Id",
      "X-RateLimit-Limit",
      "X-RateLimit-Remaining",
      "X-RateLimit-Reset",
    ]) {
      const value = upstream.headers.get(name);
      if (value) headers[name] = value;
    }

    return new Response(responseBody, {
      status: upstream.status,
      headers,
    });
  } catch (error) {
    if (error && error.name === "AbortError") {
      return errorResponse("Warya player validation timed out; retry later", 503, {
        error_code: "SERVICE_TEMPORARILY_UNAVAILABLE",
      });
    }

    return errorResponse("Could not connect to Warya player validation", 502, {
      error_code: "UPSTREAM_CONNECTION_FAILED",
    });
  } finally {
    clearTimeout(timeout);
  }
}

function buildTrustedPayment(payment, amountToman, env) {
  if (!payment || typeof payment !== "object") {
    throw new Error("اطلاعات پرداخت معتبر نیست.");
  }

  const method = cleanText(payment.method, 40);

  if (!method) {
    throw new Error("روش پرداخت انتخاب نشده است.");
  }

  return {
    ...payment,
    amount_toman: amountToman
  };
}

async function createOrder(request, env) {
  if (!env.DB) return errorResponse("Database is not configured", 500);

  const storeControls = await getStoreControls(env);
  if (storeControls.maintenance_mode) {
    return errorResponse(storeControls.maintenance_message, 503, {
      error_code: "STORE_MAINTENANCE",
      maintenance_mode: true,
    });
  }

  let body;

  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("Invalid JSON body");
  }

  const customerName = cleanText(body.customer_name, 100);
  const phone = cleanText(body.phone, 40);
  const gameCode = cleanText(body.game_code, 100);
  const gameName = cleanText(body.game_name, 120);
  const productName = cleanText(body.product_name, 200);
  const catalogueName = cleanText(body.catalogue_name, 200);
  const catalogueId = cleanText(body.catalogue_id, 120);

  if (
    !customerName ||
    !phone ||
    !gameCode ||
    !gameName ||
    !productName ||
    (!catalogueName && !catalogueId)
  ) {
    return errorResponse("Please complete the required customer and product details");
  }

  if (!/^[0-9+\-\s()]{7,40}$/.test(phone)) {
    return errorResponse("Invalid phone number");
  }

  let playerData;

  try {
    playerData = parsePlayerData(body.player_data);
  } catch (error) {
    return errorResponse(error.message);
  }

  if (!playerData || typeof playerData !== "object" || Array.isArray(playerData)) {
    return errorResponse("اطلاعات بازیکن برای ثبت سفارش ناقص است.", 422);
  }

  const catalogue = await fetchTrustedCatalogueItem(
    gameCode,
    catalogueName,
    catalogueId,
    env
  );

  if (!catalogue.ok) {
    return errorResponse(
      catalogue.message,
      catalogue.status,
      { error_code: "TRUSTED_CATALOGUE_CHECK_FAILED" }
    );
  }

  let trustedPrice;

  try {
    trustedPrice = await calculateTrustedOrderPrice(
      catalogue.usd,
      body.discount_code,
      env
    );
  } catch (error) {
    return errorResponse(
      error.message,
      422,
      { error_code: "PRICE_CONFIGURATION_OR_DISCOUNT_ERROR" }
    );
  }

  const submittedAmount = Number(body.amount_toman);

  if (!Number.isSafeInteger(submittedAmount) || submittedAmount !== trustedPrice.total) {
    return errorResponse(
      "قیمت این بسته تغییر کرده یا مبلغ ارسالی معتبر نیست. صفحه را تازه‌سازی کن و سفارش را با قیمت جدید ثبت کن.",
      409,
      {
        error_code: "PRICE_CHANGED",
        expected_amount_toman: trustedPrice.total
      }
    );
  }

  const isVoucher = String(catalogue.item?.kind || "").toLowerCase() === "product_voucher";

  const validation = isVoucher
    ? {
        ok: true,
        playerValidation: {
          verified: false,
          not_required: true,
          source: "Warya product_voucher",
          game_code: gameCode,
          checked_at: new Date().toISOString(),
        },
        serverId: null,
      }
    : await verifyOrderPlayerWithWarya(gameCode, playerData, env);

  if (!validation.ok) {
    return errorResponse(
      validation.message,
      validation.status,
      { error_code: "SERVER_PLAYER_VALIDATION_FAILED" }
    );
  }

  let trustedPayment;

  try {
    trustedPayment = buildTrustedPayment(
      playerData.payment,
      trustedPrice.total,
      env
    );
  } catch (error) {
    return errorResponse(
      error.message,
      422,
      { error_code: "PAYMENT_VALIDATION_FAILED" }
    );
  }

  playerData.payment = trustedPayment;
  playerData.player_validation = validation.playerValidation;

  if (playerData.region && typeof playerData.region === "object") {
    playerData.region.game_code = gameCode;
    playerData.region.server_id = validation.serverId;
  }

  playerData.trusted_pricing = {
    usd: String(catalogue.usd),
    usd_to_toman: trustedPrice.usdRate,
    base_toman: trustedPrice.base,
    profit_toman: trustedPrice.profit,
    subtotal_toman: trustedPrice.subtotal,
    discount_code: trustedPrice.discountCode,
    discount_label: trustedPrice.discountLabel,
    discount_toman: trustedPrice.discount,
    final_toman: trustedPrice.total,
    checked_at: new Date().toISOString(),
    source: "Warya catalogue + Worker pricing",
  };

  const playerJson = JSON.stringify(playerData);
  const amountToman = trustedPrice.total;
  const amountUsd = String(catalogue.usd);

  for (let attempt = 0; attempt < 3; attempt++) {
    const orderCode = generateOrderCode();

    try {
      await env.DB.prepare(`
        INSERT INTO orders (
          order_code, customer_name, phone, game_code, game_name,
          product_name, catalogue_name, player_data, amount_toman,
          amount_usd, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'review')
      `).bind(
        orderCode,
        customerName,
        phone,
        gameCode,
        gameName,
        productName,
        catalogue.catalogueName || catalogueName,
        playerJson,
        amountToman,
        amountUsd
      ).run();

      if (trustedPrice.discountCode) {
        const usage = await env.DB.prepare(`
          UPDATE discount_codes
          SET usage_count = usage_count + 1,
              updated_at = CURRENT_TIMESTAMP
          WHERE code = ?
            AND active = 1
            AND (usage_limit IS NULL OR usage_count < usage_limit)
        `).bind(trustedPrice.discountCode).run();

        if (!usage.meta?.changes) {
          await env.DB.prepare(
            `DELETE FROM orders WHERE order_code = ?`
          ).bind(orderCode).run();

          return errorResponse(
            "ظرفیت استفاده از کد تخفیف همین حالا تکمیل شد؛ دوباره بدون کد یا با کد دیگری تلاش کن.",
            409
          );
        }
      }

      return jsonResponse({
        success: true,
        order: {
          order_code: orderCode,
          status: "review",
          amount_toman: amountToman
        },
      }, 201);
    } catch (error) {
      if (attempt === 2) {
        return errorResponse("Could not save the order", 500);
      }
    }
  }

  return errorResponse("Could not create order", 500);
}

async function trackOrder(url, env) {
  if (!env.DB) return errorResponse("Database is not configured", 500);

  const code = cleanText(url.searchParams.get("code"), 30).toUpperCase();

  if (!/^IZ-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code)) {
    return errorResponse("Invalid tracking code");
  }

  const result = await env.DB.prepare(`
    SELECT order_code, game_code, game_name, product_name,
           catalogue_name, player_data, amount_toman,
           amount_usd, status, created_at, updated_at
    FROM orders
    WHERE order_code = ?
    LIMIT 1
  `).bind(code).first();

  if (!result) return errorResponse("Order not found", 404);

  let playerData = null;

  try {
    playerData = result.player_data ? JSON.parse(result.player_data) : null;
  } catch (_) {}

  return jsonResponse({
    success: true,
    order: {
      ...result,
      player_data: playerData,
    },
  });
}

async function adminLogin(request, env) {
  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
    return errorResponse("Admin secrets are not configured", 500);
  }

  let body;

  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("Invalid JSON body");
  }

  const password = String(body.password ?? "");

  if (password.length > 500 || password !== env.ADMIN_PASSWORD) {
    return errorResponse("Incorrect password", 401);
  }

  const token = await createAdminToken(env);

  return jsonResponse({
    success: true,
    token,
    expires_in: 28800
  });
}

async function adminOrders(request, url, env) {
  if (!(await verifyAdmin(request, env))) {
    return errorResponse("Unauthorized", 401);
  }

  const status = cleanText(url.searchParams.get("status"), 20);
  const search = cleanText(url.searchParams.get("search"), 80);
  const requestedLimit = Number(url.searchParams.get("limit") || 200);
  const limit = Number.isSafeInteger(requestedLimit)
    ? Math.min(300, Math.max(1, requestedLimit))
    : 200;

  if (status && !["review", "approved", "rejected"].includes(status)) {
    return errorResponse("Invalid order status");
  }

  let query = `
    SELECT id, order_code, customer_name, phone, game_code,
           game_name, product_name, catalogue_name, player_data,
           amount_toman, amount_usd, status, warya_order_id,
           admin_note, created_at, updated_at
    FROM orders
    WHERE 1 = 1
  `;

  const params = [];

  if (status) {
    query += " AND status = ?";
    params.push(status);
  }

  if (search) {
    query += " AND (order_code LIKE ? OR customer_name LIKE ? OR phone LIKE ? OR game_name LIKE ? OR product_name LIKE ? OR catalogue_name LIKE ?)";
    const term = `%${search}%`;
    params.push(term, term, term, term, term, term);
  }

  query += " ORDER BY created_at DESC LIMIT " + limit;

  const result = await env.DB.prepare(query).bind(...params).all();

  const orders = (result.results || []).map(order => {
    try {
      order.player_data = order.player_data ? JSON.parse(order.player_data) : null;
    } catch (_) {
      order.player_data = null;
    }

    return order;
  });

  return jsonResponse({ success: true, orders });
}

async function updateAdminOrder(request, code, env) {
  if (!(await verifyAdmin(request, env))) {
    return errorResponse("Unauthorized", 401);
  }

  const orderCode = cleanText(code, 30).toUpperCase();

  if (!/^IZ-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(orderCode)) {
    return errorResponse("Invalid order code");
  }

  let body;

  try {
    body = await request.json();
  } catch (_) {
    return errorResponse("Invalid JSON body");
  }

  const status = cleanText(body.status, 20);
  const hasAdminNote = Object.prototype.hasOwnProperty.call(body, "admin_note");
  const adminNote = cleanText(body.admin_note, 1000);

  if (!["review", "approved", "rejected"].includes(status)) {
    return errorResponse("Invalid order status");
  }

  const result = hasAdminNote
    ? await env.DB.prepare(`
        UPDATE orders
        SET status = ?, admin_note = ?, updated_at = CURRENT_TIMESTAMP
        WHERE order_code = ?
      `).bind(status, adminNote || null, orderCode).run()
    : await env.DB.prepare(`
        UPDATE orders
        SET status = ?, updated_at = CURRENT_TIMESTAMP
        WHERE order_code = ?
      `).bind(status, orderCode).run();

  if (!result.meta?.changes) {
    return errorResponse("Order not found", 404);
  }

  return jsonResponse({
    success: true,
    order_code: orderCode,
    status,
  });
}

async function waryaProxy(url, env) {
  if (!env.VARIA_API_KEY) {
    return errorResponse("API secret is not configured", 500);
  }

  let apiPath = "";

  if (url.pathname === "/api/games") {
    apiPath = "/games";
  } else {
    const match = url.pathname.match(
      /^\/api\/games\/([a-zA-Z0-9_-]+)\/(catalogue|fields|servers)$/
    );

    if (!match) return errorResponse("Route not found", 404);

    const gameCode = encodeURIComponent(match[1]);
    const resource = match[2];

    apiPath = `/games/${gameCode}/${resource}`;
  }

  const upstreamUrl = new URL(WARYA_BASE + apiPath);

  url.searchParams.forEach((value, key) => {
    if ([
      "search", "category", "page", "per_page",
      "limit", "sort", "in_stock"
    ].includes(key)) {
      upstreamUrl.searchParams.set(key, value);
    }
  });

  try {
    const response = await fetch(upstreamUrl.toString(), {
      method: "GET",
      headers: {
        "X-API-Key": env.VARIA_API_KEY,
        "Accept": "application/json",
      },
    });

    const body = await response.text();

    return new Response(body, {
      status: response.status,
      headers: {
        "Content-Type": response.headers.get("Content-Type") || "application/json",
        ...corsHeaders,
        "Cache-Control": response.ok ? "public, max-age=30" : "no-store",
      },
    });
  } catch (_) {
    return errorResponse("Could not connect to Warya API", 502);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders,
      });
    }

    try {
      if (path === "/api/orders" && request.method === "POST") {
        return await createOrder(request, env);
      }

      if (path === "/api/orders/track" && request.method === "GET") {
        return await trackOrder(url, env);
      }

      if (path === "/api/admin/login" && request.method === "POST") {
        return await adminLogin(request, env);
      }

      if (path === "/api/admin/orders" && request.method === "GET") {
        return await adminOrders(request, url, env);
      }

      if (path === "/api/admin/overview" && request.method === "GET") {
        return await adminOverview(request, env);
      }

      if (path === "/api/admin/settings" && request.method === "GET") {
        return await adminSettings(request, env);
      }

      if (path === "/api/store/status" && request.method === "GET") {
        return await publicStoreStatus(env);
      }

      if (path === "/api/admin/store" && request.method === "PATCH") {
        return await updateStoreControls(request, env);
      }

      if (path === "/api/discounts/active" && request.method === "GET") {
        return await publicActiveDiscounts(env);
      }

      if (
        path === "/api/admin/discounts" &&
        (request.method === "GET" || request.method === "POST")
      ) {
        return await adminDiscounts(request, env);
      }

      const discountMatch = path.match(
        /^\/api\/admin\/discounts\/([A-Z0-9_-]+)$/i
      );

      if (
        discountMatch &&
        (request.method === "PATCH" || request.method === "DELETE")
      ) {
        return await updateAdminDiscount(request, discountMatch[1], env);
      }

      if (path === "/api/discounts/validate" && request.method === "POST") {
        return await publicValidateDiscount(request, env);
      }

      const updateMatch = path.match(
        /^\/api\/admin\/orders\/([A-Z0-9-]+)$/i
      );

      if (updateMatch && request.method === "PATCH") {
        return await updateAdminOrder(request, updateMatch[1], env);
      }

      if (path === "/api/player/validate" && request.method === "POST") {
        return await validateWaryaPlayer(request, env);
      }

      if (path.startsWith("/api/games") && request.method === "GET") {
        return await waryaProxy(url, env);
      }

      if (request.method !== "GET") {
        return errorResponse("Method not allowed", 405);
      }

      return errorResponse("Route not found", 404);
    } catch (_) {
      return errorResponse("Internal server error", 500);
    }
  },
};