import { createContext, useCallback, useContext, useMemo, useState } from 'react';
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
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore storage errors
    }
    return '';
  });

  const setActiveLogSetId = useCallback((nextId) => {
    setActiveLogSetIdState(nextId ? String(nextId) : '');
  }, []);

  const refreshLogSets = useCallback(async () => {
    if (!isAuthenticated) {
      setLogSets([]);
      return [];
    }
    setLoadingLogSets(true);
    try {
      const res = await fetchLogSetsApi({ limit: 100 });
      const items = Array.isArray(res?.log_sets) ? res.log_sets : [];
      setLogSets(items);
      return items;
    } catch {
      return [];
    } finally {
      setLoadingLogSets(false);
    }
  }, [isAuthenticated]);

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
