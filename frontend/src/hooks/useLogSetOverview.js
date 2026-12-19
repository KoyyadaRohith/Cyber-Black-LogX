import { useCallback, useEffect, useState } from 'react';
import { fetchLogSetsOverviewApi } from '../services/api';
import { useDebouncedValue } from './useDebouncedValue';

export function useLogSetOverview({ pageSize = 25, activeLogSetId = '' } = {}) {
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const debouncedSearch = useDebouncedValue(search, 250);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sortOrder, setSortOrder] = useState('newest');
  const [page, setPage] = useState(0);

  const load = useCallback(
    async (signal) => {
      setLoading(true);
      setError('');
      try {
        const res = await fetchLogSetsOverviewApi(
          {
            search: debouncedSearch,
            status: statusFilter,
            sort: sortOrder,
            limit: pageSize,
            offset: page * pageSize,
          },
          { signal }
        );
        let items = Array.isArray(res?.log_sets) ? res.log_sets : [];
        let totalCount = Number(res?.total || 0);
        if (activeLogSetId) {
          items = items.filter((item) => item.id === activeLogSetId);
          totalCount = items.length;
        }
        setRows(items);
        setTotal(totalCount);
      } catch (err) {
        if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
        setError(
          err?.response?.data?.detail ||
            err?.response?.data?.message ||
            err?.message ||
            'Unable to load log sets.'
        );
      } finally {
        setLoading(false);
      }
    },
    [debouncedSearch, statusFilter, sortOrder, page, pageSize, activeLogSetId]
  );

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [load]);

  return {
    rows,
    total,
    loading,
    error,
    search,
    setSearch: (v) => {
      setSearch(v);
      setPage(0);
    },
    statusFilter,
    setStatusFilter: (v) => {
      setStatusFilter(v);
      setPage(0);
    },
    sortOrder,
    setSortOrder: (v) => {
      setSortOrder(v);
      setPage(0);
    },
    page,
    setPage,
    refresh: () => load(),
  };
}
