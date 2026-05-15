const MAX_LIMIT_DEFAULT = 100;

export function ok(res, data = null, meta = {}, status = 200) {
  return res.status(status).json({
    success: true,
    data,
    error: null,
    meta: {
      timestamp: new Date().toISOString(),
      ...meta,
    },
  });
}

export function fail(res, status, message, details = null) {
  return res.status(status).json({
    success: false,
    data: null,
    error: {
      message,
      details,
    },
    meta: {
      timestamp: new Date().toISOString(),
    },
  });
}

export function getPagination(query, { defaultLimit = 50, maxLimit = MAX_LIMIT_DEFAULT } = {}) {
  const page = Math.max(1, Number.parseInt(query.page, 10) || 1);
  const requestedLimit = Number.parseInt(query.limit, 10) || defaultLimit;
  const limit = Math.max(1, Math.min(maxLimit, requestedLimit));
  const offset = (page - 1) * limit;
  return { page, limit, offset };
}

export function pickQuery(query, keys = []) {
  return keys.reduce((acc, key) => {
    const value = query[key];
    if (value !== undefined && value !== null && value !== '') {
      acc[key] = value;
    }
    return acc;
  }, {});
}
