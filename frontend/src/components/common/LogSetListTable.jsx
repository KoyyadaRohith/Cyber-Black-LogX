import { RefreshCw, Search } from 'lucide-react';

function LogSetListTable({
  title = 'Log Sets',
  columns = [],
  rows = [],
  total = 0,
  loading = false,
  error = '',
  search = '',
  searchPlaceholder = 'Search log set name...',
  onSearchChange,
  statusFilter = 'ALL',
  statusOptions = [{ value: 'ALL', label: 'All Statuses' }],
  onStatusChange,
  sortOrder = 'newest',
  onSortChange,
  onRefresh,
  page = 0,
  pageSize = 25,
  onPageChange,
  onViewDetails,
  actionLabel = 'View Details',
  emptyTitle = 'No log sets found.',
  emptySubtitle = 'Upload security logs in Log Analysis to create a Log Set.',
}) {
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="cbl-dash-card">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
        <h2 className="cbl-dash-card-title">{title}</h2>

        <div className="d-flex flex-wrap align-items-center gap-2">
          <div className="cbl-log-filter-search">
            <Search size={14} className="cbl-log-filter-icon" />
            <input
              type="search"
              className="form-control form-control-sm ps-4"
              placeholder={searchPlaceholder}
              value={search}
              onChange={(e) => onSearchChange?.(e.target.value)}
              aria-label={searchPlaceholder}
            />
          </div>

          {statusOptions && statusOptions.length > 1 ? (
            <select
              className="form-select form-select-sm"
              style={{ width: 'auto' }}
              value={statusFilter}
              onChange={(e) => onStatusChange?.(e.target.value)}
              aria-label="Filter log sets"
            >
              {statusOptions.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          ) : null}

          <select
            className="form-select form-select-sm"
            style={{ width: 'auto' }}
            value={sortOrder}
            onChange={(e) => onSortChange?.(e.target.value)}
            aria-label="Sort log sets"
          >
            <option value="newest">Newest First</option>
            <option value="oldest">Oldest First</option>
          </select>

          <button
            type="button"
            className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
            onClick={() => onRefresh?.()}
            disabled={loading}
          >
            <RefreshCw size={14} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error ? (
        <div className="alert alert-danger d-flex align-items-center justify-content-between rounded-3 mb-0">
          <span>{error}</span>
          <button
            type="button"
            className="btn btn-sm btn-outline-danger"
            onClick={() => onRefresh?.()}
          >
            Retry
          </button>
        </div>
      ) : loading ? (
        <div className="cbl-dash-skeleton" style={{ height: '190px' }} />
      ) : rows.length === 0 ? (
        <div className="text-center py-4 text-secondary">
          <p className="mb-1 fw-medium">{emptyTitle}</p>
          <p className="small mb-0">{emptySubtitle}</p>
        </div>
      ) : (
        <>
          <div className="table-responsive">
            <table className="cbl-dash-table">
              <thead>
                <tr>
                  {columns.map((col) => (
                    <th key={col.key}>{col.label}</th>
                  ))}
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr
                    key={row.id}
                    style={{ cursor: 'pointer' }}
                    onClick={() => onViewDetails?.(row)}
                  >
                    {columns.map((col) => (
                      <td key={col.key} className={col.className || ''}>
                        {col.render ? col.render(row) : row[col.key] ?? '—'}
                      </td>
                    ))}
                    <td>
                      <button
                        type="button"
                        className="btn btn-link btn-sm p-0 text-primary fw-semibold text-decoration-none"
                        onClick={(e) => {
                          e.stopPropagation();
                          onViewDetails?.(row);
                        }}
                      >
                        {actionLabel}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mt-3 pt-2 border-top small text-secondary">
            <span>
              Showing {rows.length} of {total} log set(s)
            </span>
            <div className="d-flex align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={page === 0}
                onClick={() => onPageChange?.(Math.max(0, page - 1))}
              >
                Previous
              </button>
              <span className="fw-medium text-dark">
                Page {page + 1} of {totalPages}
              </span>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={page + 1 >= totalPages}
                onClick={() => onPageChange?.(page + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export default LogSetListTable;
