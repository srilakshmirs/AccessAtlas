const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';

export const DEFAULT_DATASET = 'baseline';
const DATASET_STORAGE_KEY = 'accessatlas-dataset';

function readStoredDataset() {
  try {
    return localStorage.getItem(DATASET_STORAGE_KEY) || DEFAULT_DATASET;
  } catch {
    return DEFAULT_DATASET;
  }
}

// The dataset every request below is scoped to. DatasetContext updates it (before React
// re-renders) so pages that refetch on a dataset change always read the new value.
let activeDataset = readStoredDataset();

export function getActiveDataset() {
  return activeDataset;
}

export function setActiveDataset(id) {
  activeDataset = id || DEFAULT_DATASET;
  try {
    localStorage.setItem(DATASET_STORAGE_KEY, activeDataset);
  } catch {
    // Ignore storage errors (private mode, blocked storage)
  }
}

/**
 * Helper to perform HTTP GET requests with unified error handling.
 * Adds ?dataset=<id> unless `scoped` is false (used by GET /datasets).
 */
async function apiGet(endpoint, params = {}, { scoped = true } = {}) {
  const url = new URL(`${API_BASE}${endpoint}`);
  const allParams = scoped ? { ...params, dataset: activeDataset } : params;
  Object.entries(allParams).forEach(([key, val]) => {
    if (val !== undefined && val !== null && val !== '') {
      url.searchParams.append(key, val);
    }
  });

  try {
    const res = await fetch(url.toString(), {
      headers: {
        'Accept': 'application/json',
      },
    });

    if (!res.ok) {
      let errMsg = `Request failed with status ${res.status}`;
      try {
        const errorData = await res.json();
        if (errorData.detail) {
          errMsg = typeof errorData.detail === 'string' ? errorData.detail : JSON.stringify(errorData.detail);
        }
      } catch {
        // Fallback to text or default message
      }
      throw new Error(errMsg);
    }

    return await res.json();
  } catch (err) {
    if (err.name === 'TypeError' && err.message.includes('fetch')) {
      throw new Error(`Unable to connect to AccessAtlas API at ${API_BASE}. Please ensure the backend server is running.`);
    }
    throw err;
  }
}

export async function fetchDatasets() {
  return apiGet('/datasets', {}, { scoped: false });
}

export async function fetchHealth() {
  return apiGet('/health');
}

export async function fetchIdentities({ page = 1, size = 50, kind, tier, max_tier } = {}) {
  return apiGet('/identities', { page, size, kind, tier, max_tier });
}

export async function fetchIdentity(id) {
  return apiGet(`/identities/${encodeURIComponent(id)}`);
}

export async function fetchFindings({ page = 1, size = 50, rule, platform, severity, identity_id } = {}) {
  return apiGet('/findings', { page, size, rule, platform, severity, identity_id });
}

export async function fetchFinding(id) {
  return apiGet(`/findings/${encodeURIComponent(id)}`);
}

/**
 * Discover the unique rule_id values present in the active dataset's findings.
 * Paginates through findings (in 500-item chunks) to collect distinct rule names.
 */
export async function fetchDatasetRules() {
  const first = await fetchFindings({ size: 500, page: 1 });
  const rules = new Set((first.items || []).map((f) => f.rule).filter(Boolean));
  if ((first.pages || 1) > 1) {
    const rest = [];
    for (let p = 2; p <= first.pages; p += 1) {
      rest.push(fetchFindings({ size: 500, page: p }));
    }
    const pages = await Promise.all(rest);
    pages.forEach((pageRes) => {
      (pageRes.items || []).forEach((f) => {
        if (f.rule) rules.add(f.rule);
      });
    });
  }
  return Array.from(rules).sort();
}

export async function fetchEvaluation(split = 'train') {
  return apiGet('/evaluation', { split });
}

async function apiPost(endpoint, body = {}) {
  const url = `${API_BASE}${endpoint}?dataset=${encodeURIComponent(activeDataset)}`;
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
      body: JSON.stringify(body),
    });

    if (!res.ok) {
      let errMsg = `Request failed with status ${res.status}`;
      try {
        const errorData = await res.json();
        if (errorData.detail) {
          errMsg = typeof errorData.detail === 'string' ? errorData.detail : JSON.stringify(errorData.detail);
        }
      } catch {
        // Fallback to default message
      }
      throw new Error(errMsg);
    }

    return await res.json();
  } catch (err) {
    if (err.name === 'TypeError' && err.message.includes('fetch')) {
      throw new Error(`Unable to connect to AccessAtlas API at ${API_BASE}. Please ensure the backend server is running.`);
    }
    throw err;
  }
}

export async function explainFinding(id) {
  return apiPost(`/findings/${encodeURIComponent(id)}/explain`);
}

