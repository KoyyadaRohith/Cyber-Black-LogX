import { useEffect, useState } from 'react';
import apiClient from '../services/api';

const CACHE_PREFIX = 'cbl_avatar_cache:';
const memoryCache = new Map();

function isDirectUrl(url) {
  return (
    url.startsWith('http://') ||
    url.startsWith('https://') ||
    url.startsWith('blob:') ||
    url.startsWith('data:')
  );
}

function getCachedAvatar(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return '';
  if (isDirectUrl(trimmed)) return trimmed;
  if (memoryCache.has(trimmed)) {
    return memoryCache.get(trimmed);
  }
  try {
    const stored = window.sessionStorage.getItem(`${CACHE_PREFIX}${trimmed}`);
    if (stored) {
      memoryCache.set(trimmed, stored);
      return stored;
    }
  } catch {
    // Ignore storage read errors
  }
  return '';
}

function setCachedAvatar(rawUrl, dataUrl) {
  memoryCache.set(rawUrl, dataUrl);
  try {
    // Remove older avatar cache entries for this session so storage stays lean
    for (let i = window.sessionStorage.length - 1; i >= 0; i -= 1) {
      const k = window.sessionStorage.key(i);
      if (k && k.startsWith(CACHE_PREFIX) && k !== `${CACHE_PREFIX}${rawUrl}`) {
        window.sessionStorage.removeItem(k);
      }
    }
    window.sessionStorage.setItem(`${CACHE_PREFIX}${rawUrl}`, dataUrl);
  } catch {
    // Ignore quota errors; memoryCache still serves the current session
  }
}

function blobToDataUrl(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(new Error('Failed to read image blob'));
    reader.readAsDataURL(blob);
  });
}

/**
 * Resolves a profile avatar URL for <img> rendering without a flash of missing image
 * on page open or refresh by caching authenticated avatar data URLs in memory + sessionStorage.
 */
export function useAuthenticatedAvatarUrl(rawUrl) {
  const [resolvedUrl, setResolvedUrl] = useState(() => getCachedAvatar(rawUrl));

  useEffect(() => {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) {
      setResolvedUrl('');
      return undefined;
    }

    const cached = getCachedAvatar(trimmed);
    if (cached) {
      setResolvedUrl(cached);
      return undefined;
    }

    let active = true;
    let fallbackObjectUrl = '';

    const loadAvatar = async () => {
      try {
        const apiPath = trimmed.startsWith('/api/')
          ? trimmed.slice(4)
          : trimmed;
        const response = await apiClient.get(apiPath, { responseType: 'blob' });
        if (!active) return;

        try {
          const dataUrl = await blobToDataUrl(response.data);
          if (!active) return;
          if (dataUrl) {
            setCachedAvatar(trimmed, dataUrl);
            setResolvedUrl(dataUrl);
            return;
          }
        } catch {
          // Fall back to object URL if FileReader fails
        }

        fallbackObjectUrl = window.URL.createObjectURL(response.data);
        setResolvedUrl(fallbackObjectUrl);
      } catch {
        if (active) {
          setResolvedUrl('');
        }
      }
    };

    loadAvatar();

    return () => {
      active = false;
      if (fallbackObjectUrl) {
        window.URL.revokeObjectURL(fallbackObjectUrl);
      }
    };
  }, [rawUrl]);

  return resolvedUrl;
}
