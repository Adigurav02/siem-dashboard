/**
 * logSearch.js
 * Advanced log search engine for the SIEM Dashboard.
 *
 * Builds optimised Elasticsearch queries from structured search parameters.
 * Falls back to in-memory filtering of mock data when ES is offline.
 *
 * Search parameters accepted:
 *   q           string   Full-text query (supports ES query_string syntax)
 *   ip          string   Source IP (exact or wildcard, e.g. "203.0.*")
 *   event_type  string   Event type (exact match or comma-separated list)
 *   level       string   Log level (error|warning|info|debug)
 *   source      string   Service/host name (wildcard)
 *   status      string   Status (blocked|allowed|investigating|quarantined)
 *   date_from   string   ISO-8601 start of date range
 *   date_to     string   ISO-8601 end of date range
 *   page        number   Page number (1-based)
 *   limit       number   Results per page (max 500)
 *   sort_field  string   Field to sort by (default: timestamp)
 *   sort_dir    string   asc | desc (default: desc)
 */

import { esClient } from './elasticsearch.js';
import { generateLogs } from './mockData.js';

const LOGS_INDEX = process.env.LOGS_INDEX || 'logs-*';
const MAX_LIMIT  = 500;

// ─── Query builder ────────────────────────────────────────────────────────────

/**
 * Build an Elasticsearch bool query from search parameters.
 * Uses filter context (cached, no scoring) for structured fields,
 * and must context (scored) only for full-text queries.
 */
function buildEsQuery(params) {
  const must    = [];
  const filter  = [];
  const should  = [];

  // ── Full-text / ES query_string ──────────────────────────────────────────
  if (params.q?.trim()) {
    const q = params.q.trim();

    // Detect raw ES query_string syntax (contains field:value, AND, OR, NOT, *)
    const isEsSyntax = /[:()\[\]{}"~^*?]|AND|OR|NOT/.test(q);

    if (isEsSyntax) {
      must.push({
        query_string: {
          query:            q,
          default_operator: 'AND',
          fields:           ['message', 'source_ip', 'event_type', 'source', 'level', 'user'],
          allow_leading_wildcard: false,
          lenient:          true,   // ignore type mismatches
        },
      });
    } else {
      // Simple multi-field match
      must.push({
        multi_match: {
          query:    q,
          fields:   ['message^2', 'event_type^1.5', 'source', 'source_ip', 'user'],
          type:     'best_fields',
          operator: 'and',
          fuzziness: 'AUTO',
        },
      });
    }
  }

  // ── IP address ───────────────────────────────────────────────────────────
  if (params.ip?.trim()) {
    const ip = params.ip.trim();
    if (ip.includes('*') || ip.includes('?')) {
      filter.push({ wildcard: { source_ip: ip } });
    } else {
      filter.push({ term: { source_ip: ip } });
    }
  }

  // ── Event type ───────────────────────────────────────────────────────────
  if (params.event_type?.trim()) {
    const types = params.event_type.split(',').map((t) => t.trim()).filter(Boolean);
    if (types.length === 1) {
      filter.push({ term: { event_type: types[0] } });
    } else {
      filter.push({ terms: { event_type: types } });
    }
  }

  // ── Log level ────────────────────────────────────────────────────────────
  if (params.level && params.level !== 'all') {
    filter.push({ term: { level: params.level } });
  }

  // ── Source service ───────────────────────────────────────────────────────
  if (params.source?.trim() && params.source !== 'all') {
    const src = params.source.trim();
    if (src.includes('*')) {
      filter.push({ wildcard: { source: src } });
    } else {
      filter.push({ term: { source: src } });
    }
  }

  // ── Status ───────────────────────────────────────────────────────────────
  if (params.status?.trim() && params.status !== 'all') {
    filter.push({ term: { status: params.status } });
  }

  // ── Date range ───────────────────────────────────────────────────────────
  if (params.date_from || params.date_to) {
    const range = {};
    if (params.date_from) range.gte = params.date_from;
    if (params.date_to)   range.lte = params.date_to;
    filter.push({ range: { timestamp: range } });
  }

  // ── Assemble ─────────────────────────────────────────────────────────────
  const query = { bool: {} };
  if (must.length)   query.bool.must   = must;
  if (filter.length) query.bool.filter = filter;
  if (should.length) { query.bool.should = should; query.bool.minimum_should_match = 1; }

  // Match all if no conditions
  if (!must.length && !filter.length && !should.length) {
    return { match_all: {} };
  }

  return query;
}

// ─── Sort builder ─────────────────────────────────────────────────────────────

function buildSort(sortField, sortDir) {
  const dir   = sortDir === 'asc' ? 'asc' : 'desc';
  const field = sortField || 'timestamp';

  const FIELD_MAP = {
    timestamp:  '@timestamp',
    level:      'level',
    source:     'source',
    source_ip:  'source_ip',
    event_type: 'event_type',
    status:     'status',
  };

  return [{ [FIELD_MAP[field] ?? '@timestamp']: { order: dir } }];
}

// ─── Source fields ────────────────────────────────────────────────────────────

const SOURCE_FIELDS = [
  '@timestamp', 'timestamp',
  'source_ip', 'source.ip',
  'event_type', 'event.action',
  'level', 'log.level',
  'source', 'service.name',
  'message',
  'status', 'event.outcome',
  'severity', 'alert.severity',
  'user', 'user.name',
  'destination_ip', 'destination_port',
  'protocol', 'normalizer', 'tags',
];

// ─── Result transformer ───────────────────────────────────────────────────────

function transformHit(hit) {
  const s = hit._source;
  return {
    id:          hit._id,
    timestamp:   s.timestamp ?? s['@timestamp'],
    source_ip:   s.source_ip ?? s['source.ip'] ?? null,
    ip:          s.source_ip ?? s['source.ip'] ?? null,  // alias for UI
    event_type:  s.event_type ?? s['event.action'] ?? 'Unknown',
    eventType:   s.event_type ?? s['event.action'] ?? 'Unknown',  // alias
    level:       s.level ?? s['log.level'] ?? 'info',
    source:      s.source ?? s['service.name'] ?? 'Unknown',
    message:     s.message ?? '',
    status:      s.status ?? (s['event.outcome'] === 'success' ? 'allowed' : 'blocked'),
    severity:    s.severity ?? s['alert.severity'] ?? null,
    user:        s.user ?? s['user.name'] ?? null,
    normalizer:  s.normalizer ?? null,
    tags:        s.tags ?? [],
    _score:      hit._score,
  };
}

// ─── Aggregations for facets ──────────────────────────────────────────────────

const FACET_AGGS = {
  levels: {
    terms: { field: 'level', size: 10 },
  },
  event_types: {
    terms: { field: 'event_type', size: 20 },
  },
  sources: {
    terms: { field: 'source', size: 30 },
  },
  statuses: {
    terms: { field: 'status', size: 10 },
  },
  over_time: {
    date_histogram: {
      field:             '@timestamp',
      calendar_interval: '1h',
      min_doc_count:     0,
    },
  },
};

// ─── Public: search ───────────────────────────────────────────────────────────

/**
 * Execute an advanced log search against Elasticsearch.
 *
 * @param {object} params  Search parameters (see module header)
 * @returns {object}       { success, data, total, page, limit, totalPages, facets, took }
 */
export async function searchLogs(params = {}) {
  const page  = Math.max(1, parseInt(params.page)  || 1);
  const limit = Math.min(MAX_LIMIT, Math.max(1, parseInt(params.limit) || 50));
  const from  = (page - 1) * limit;

  try {
    const query = buildEsQuery(params);
    const sort  = buildSort(params.sort_field, params.sort_dir);

    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query,
        sort,
        from,
        size:         limit,
        _source:      SOURCE_FIELDS,
        aggs:         FACET_AGGS,
        track_total_hits: true,
        // Request highlighting for full-text queries
        ...(params.q ? {
          highlight: {
            fields: {
              message:    { number_of_fragments: 1, fragment_size: 150 },
              event_type: { number_of_fragments: 1 },
            },
            pre_tags:  ['<mark>'],
            post_tags: ['</mark>'],
          },
        } : {}),
      },
    });

    const total = response.hits.total.value;
    const data  = response.hits.hits.map((hit) => {
      const log = transformHit(hit);
      // Attach highlights if present
      if (hit.highlight) {
        log._highlight = hit.highlight;
      }
      return log;
    });

    // Transform facet aggregations
    const facets = {
      levels:      response.aggregations?.levels?.buckets      ?? [],
      event_types: response.aggregations?.event_types?.buckets ?? [],
      sources:     response.aggregations?.sources?.buckets     ?? [],
      statuses:    response.aggregations?.statuses?.buckets    ?? [],
      over_time:   response.aggregations?.over_time?.buckets   ?? [],
    };

    return {
      success:    true,
      data,
      total,
      page,
      limit,
      totalPages: Math.ceil(total / limit),
      facets,
      took:       response.took,
      timestamp:  new Date().toISOString(),
    };
  } catch (err) {
    console.error('Log search error:', err.message);
    return {
      success: false,
      error:   err.message,
      data:    [],
      total:   0,
      page,
      limit,
      totalPages: 0,
      facets:  {},
    };
  }
}

// ─── Mock search fallback ─────────────────────────────────────────────────────
// Used when Elasticsearch is offline.  Applies the same filters in-memory.

export function searchLogsMock(params = {}) {
  const page  = Math.max(1, parseInt(params.page)  || 1);
  const limit = Math.min(MAX_LIMIT, Math.max(1, parseInt(params.limit) || 50));

  // Generate a large-ish mock dataset
  let logs = generateLogs(200);

  // ── Apply filters ──────────────────────────────────────────────────────────
  if (params.q?.trim()) {
    const q = params.q.trim().toLowerCase();
    logs = logs.filter((l) =>
      l.message?.toLowerCase().includes(q) ||
      l.source?.toLowerCase().includes(q)  ||
      l.event_type?.toLowerCase().includes(q) ||
      l.source_ip?.includes(q)
    );
  }

  if (params.ip?.trim()) {
    const ip = params.ip.trim();
    const re = new RegExp('^' + ip.replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
    logs = logs.filter((l) => re.test(l.source_ip ?? l.ip ?? ''));
  }

  if (params.event_type?.trim()) {
    const types = params.event_type.split(',').map((t) => t.trim().toLowerCase());
    logs = logs.filter((l) => types.includes((l.event_type ?? '').toLowerCase()));
  }

  if (params.level && params.level !== 'all') {
    logs = logs.filter((l) => l.level === params.level);
  }

  if (params.source && params.source !== 'all') {
    logs = logs.filter((l) => l.source === params.source);
  }

  if (params.status && params.status !== 'all') {
    logs = logs.filter((l) => l.status === params.status);
  }

  if (params.date_from) {
    const from = new Date(params.date_from).getTime();
    logs = logs.filter((l) => new Date(l.timestamp).getTime() >= from);
  }

  if (params.date_to) {
    const to = new Date(params.date_to).getTime();
    logs = logs.filter((l) => new Date(l.timestamp).getTime() <= to);
  }

  // ── Sort ───────────────────────────────────────────────────────────────────
  const dir = params.sort_dir === 'asc' ? 1 : -1;
  logs.sort((a, b) => {
    const va = a[params.sort_field ?? 'timestamp'] ?? '';
    const vb = b[params.sort_field ?? 'timestamp'] ?? '';
    return dir * (va < vb ? -1 : va > vb ? 1 : 0);
  });

  // ── Facets ─────────────────────────────────────────────────────────────────
  const countBy = (field) => {
    const map = new Map();
    logs.forEach((l) => {
      const v = l[field] ?? 'unknown';
      map.set(v, (map.get(v) ?? 0) + 1);
    });
    return [...map.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([key, doc_count]) => ({ key, doc_count }));
  };

  const facets = {
    levels:      countBy('level'),
    event_types: countBy('event_type'),
    sources:     countBy('source'),
    statuses:    countBy('status'),
    over_time:   [],
  };

  // ── Paginate ───────────────────────────────────────────────────────────────
  const total = logs.length;
  const data  = logs.slice((page - 1) * limit, page * limit);

  return {
    success:    true,
    data,
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
    facets,
    took:       0,
    timestamp:  new Date().toISOString(),
    _mock:      true,
  };
}
