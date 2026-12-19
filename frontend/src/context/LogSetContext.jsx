import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import { fetchLogSetsApi } from '../services/api';

const STORAGE_KEY = 'cblx_active_log_set_id';

const LogSetContext = createContext({
  logSets: [],
  activeLogSetId: '',
  activeLogSet: null,
  loadingLogSets: false,
  setActiveLogSetId: () => {},
  refreshLogSets: async () => [],
});

export function LogSetProvider({ children }) {
  const { isAuthenticated } = useAuth();
  const [logSets, setLogSets] = useState([]);
  const [loadingLogSets, setLoadingLogSets] = useState(false);
  const [activeLogSetId, setActiveLogSetIdState] = useState(() => {
    try {
      return window.localStorage.getItem(STORAGE_KEY) || '';
    } catch {
      return '';
    }
  });

  const setActiveLogSetId = useCallback((nextId) => {
    const clean = nextId ? String(nextId) : '';
    setActiveLogSetIdState(clean);
    try {
      if (clean) {
        window.localStorage.setItem(STORAGE_KEY, clean);
      } else {
        window.localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // Ignore storage quota / privacy mode errors
    }
  }, []);

  const refreshLogSets = useCallback(async () => {
    if (!isAuthenticated) {
      setLogSets([]);
      return [];
    }
    setLoadingLogSets(true);
    try {
      const res = await fetchLogSetsApi({ limit: 50 });
      const items = Array.isArray(res?.log_sets) ? res.log_sets : [];
      setLogSets(items);
      if (activeLogSetId && !items.some((item) => item.id === activeLogSetId)) {
        setActiveLogSetId('');
      }
      return items;
    } catch {
      return [];
    } finally {
      setLoadingLogSets(false);
    }
  }, [isAuthenticated, activeLogSetId, setActiveLogSetId]);

  useEffect(() => {
    refreshLogSets();
  }, [refreshLogSets]);

  const activeLogSet = useMemo(
    () => logSets.find((item) => item.id === activeLogSetId) || null,
    [logSets, activeLogSetId]
  );

  const value = useMemo(
    () => ({
      logSets,
      activeLogSetId,
      activeLogSet,
      loadingLogSets,
      setActiveLogSetId,
      refreshLogSets,
    }),
    [logSets, activeLogSetId, activeLogSet, loadingLogSets, setActiveLogSetId, refreshLogSets]
  );

  return <LogSetContext.Provider value={value}>{children}</LogSetContext.Provider>;
}

export function useLogSet() {
  return useContext(LogSetContext);
}
