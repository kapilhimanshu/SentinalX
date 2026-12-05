const API_BASE = import.meta.env.VITE_API_BASE_URL || '';

let accessToken = sessionStorage.getItem('sx_access_token') || null;

export function setAccessToken(token) {
  accessToken = token;
  if (token) {
    sessionStorage.setItem('sx_access_token', token);
  } else {
    sessionStorage.removeItem('sx_access_token');
  }
}

export function getAccessToken() {
  return accessToken;
}

async function tryRefresh() {
  try {
    const resp = await fetch(`${API_BASE}/api/auth/refresh`, {
      method: 'POST',
      credentials: 'include',
    });
    if (!resp.ok) return false;
    const data = await resp.json();
    if (data.accessToken) {
      setAccessToken(data.accessToken);
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function apiFetch(path, options = {}, retry = true) {
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (resp.status === 401 && retry && !path.includes('/api/auth/login') && !path.includes('/api/auth/register')) {
    const refreshed = await tryRefresh();
    if (refreshed) {
      return apiFetch(path, options, false);
    }
  }

  const contentType = resp.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await resp.json() : await resp.text();

  if (!resp.ok) {
    const errMsg = typeof data === 'object' && data?.error ? data.error : `Request failed (${resp.status})`;
    throw new Error(errMsg);
  }
  return data;
}
