import axios from 'axios';
import { supabase } from './supabase';

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || '/api';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

/**
 * Attach the current Supabase session access token to every outgoing request.
 */
apiClient.interceptors.request.use(
  async (config) => {
    if (supabase) {
      const {
        data: { session },
      } = await supabase.auth.getSession();
      if (session?.access_token) {
        config.headers = config.headers || {};
        config.headers.Authorization = `Bearer ${session.access_token}`;
      }
    }
    return config;
  },
  (error) => Promise.reject(error)
);

let refreshPromise = null;

/**
 * Extract a user-facing error message from an Axios/API error across
 * `{ detail, message, error }` payload shapes.
 */
export function extractApiErrorMessage(err, fallback = 'An unexpected error occurred.') {
  const data = err?.response?.data;
  if (typeof data?.detail === 'string' && data.detail.trim()) return data.detail;
  if (typeof data?.message === 'string' && data.message.trim()) return data.message;
  if (typeof data?.error === 'string' && data.error.trim()) return data.error;
  if (typeof err?.message === 'string' && err.message.trim()) return err.message;
  return fallback;
}

/**
 * Deduplicate concurrent Supabase session refreshes into a single in-flight request.
 * Signs out only when the refresh fails due to an invalid/expired refresh token.
 */
export async function refreshSessionSingleFlight() {
  if (!supabase) return null;
  if (refreshPromise) return refreshPromise;

  refreshPromise = (async () => {
    try {
      const {
        data: { session },
        error: refreshError,
      } = await supabase.auth.refreshSession();
      if (!refreshError && session?.access_token) {
        setAuthToken(session.access_token);
        return session.access_token;
      }
      const msg = String(refreshError?.message || '').toLowerCase();
      if (
        refreshError &&
        (refreshError.status === 400 ||
          refreshError.status === 401 ||
          msg.includes('invalid refresh token') ||
          msg.includes('refresh token') ||
          msg.includes('expired') ||
          msg.includes('not found'))
      ) {
        setAuthToken(null);
        await supabase.auth.signOut().catch(() => {});
      }
      return null;
    } catch {
      return null;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

/**
 * Refresh expired Supabase sessions once on 401 (single-flight) and surface clear
 * backend connectivity/error messages.
 */
apiClient.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error?.config;

    if (
      error?.response?.status === 401 &&
      originalRequest &&
      !originalRequest._retry &&
      supabase
    ) {
      originalRequest._retry = true;
      const freshToken = await refreshSessionSingleFlight();
      if (freshToken) {
        originalRequest.headers = originalRequest.headers || {};
        originalRequest.headers.Authorization = `Bearer ${freshToken}`;
        return apiClient(originalRequest);
      }
    }

    const data = error?.response?.data;
    const extracted =
      (typeof data?.detail === 'string' && data.detail.trim() && data.detail) ||
      (typeof data?.message === 'string' && data.message.trim() && data.message) ||
      (typeof data?.error === 'string' && data.error.trim() && data.error);

    if (extracted) {
      error.message = extracted;
    } else if (!error?.response && (error?.code === 'ERR_NETWORK' || error?.message === 'Network Error')) {
      error.message = `Unable to reach the backend API (${API_BASE_URL}). Verify the Flask server is running and retry.`;
    }

    return Promise.reject(error);
  }
);

/**
 * Manually set or clear the default Authorization header when needed.
 */
export const setAuthToken = (token) => {
  if (token) {
    apiClient.defaults.headers.common.Authorization = `Bearer ${token}`;
  } else {
    delete apiClient.defaults.headers.common.Authorization;
  }
};

export const fetchHealth = async () => {
  const response = await apiClient.get('/health');
  return response.data;
};

export const fetchDatabaseHealth = async () => {
  const response = await apiClient.get('/health/db');
  return response.data;
};

export const fetchProjectInfo = async () => {
  const response = await apiClient.get('/info');
  return response.data;
};

export const loginWithIdentifierApi = async (identifier, password) => {
  const response = await apiClient.post('/v1/auth/login', {
    identifier,
    password,
  });
  return response.data;
};

export const registerAccountApi = async (payload) => {
  const response = await apiClient.post('/v1/auth/register', payload);
  return response.data;
};

export const fetchAuthMe = async () => {
  const response = await apiClient.get('/v1/auth/me');
  return response.data;
};

export const fetchProfile = async () => {
  const response = await apiClient.get('/v1/profile');
  return response.data;
};

export const updateProfileApi = async (payload) => {
  const response = await apiClient.put('/v1/profile', payload);
  return response.data;
};

export const fetchDashboardSummary = async (logSetId = null) => {
  const response = await apiClient.get('/v1/dashboard/summary', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchDashboardTimeline = async (range = '24h', logSetId = null) => {
  const response = await apiClient.get('/v1/dashboard/activity-timeline', {
    params: logSetId ? { range, log_set_id: logSetId } : { range },
  });
  return response.data;
};

export const fetchDashboardRiskDistribution = async (logSetId = null) => {
  const response = await apiClient.get('/v1/dashboard/risk-distribution', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchDashboardRecentAlerts = async (limit = 10, logSetId = null) => {
  const response = await apiClient.get('/v1/dashboard/recent-alerts', {
    params: logSetId ? { limit, log_set_id: logSetId } : { limit },
  });
  return response.data;
};

export const fetchDashboardRecentIncidents = async (limit = 10, logSetId = null) => {
  const response = await apiClient.get('/v1/dashboard/recent-incidents', {
    params: logSetId ? { limit, log_set_id: logSetId } : { limit },
  });
  return response.data;
};

export const fetchLogSetsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/log-sets', { params, signal: options.signal });
  return response.data;
};

export const fetchLogSetsOverviewApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/log-sets/overview', { params, signal: options.signal });
  return response.data;
};

export const createLogSetApi = async (payload) => {
  const response = await apiClient.post('/v1/log-sets', payload);
  return response.data;
};

export const fetchLogSetDetailsApi = async (logSetId) => {
  const response = await apiClient.get(`/v1/log-sets/${logSetId}`);
  return response.data;
};

export const updateLogSetApi = async (logSetId, payload) => {
  const response = await apiClient.patch(`/v1/log-sets/${logSetId}`, payload);
  return response.data;
};

export const deleteLogSetApi = async (logSetId) => {
  const response = await apiClient.delete(`/v1/log-sets/${logSetId}`);
  return response.data;
};

export const finalizeLogSetApi = async (logSetId) => {
  const response = await apiClient.post(`/v1/log-sets/${logSetId}/finalize`, {});
  return response.data;
};

export const uploadLogFileApi = async (file, onUploadProgress, options = {}) => {
  const { logSetId = null, logSetName = null } = options || {};
  // Check whether backend is configured for direct Supabase Storage signed upload
  // (required in serverless environments to bypass the 4.5 MB function payload cap).
  try {
    const initRes = await apiClient.post('/v1/logs/upload/init', {
      filename: file.name,
      file_size_bytes: file.size,
      mime_type: file.type || 'text/plain',
    });
    const initData = initRes?.data;
    if (initData?.upload_mode === 'supabase_signed_url' && initData?.signed_url) {
      await axios.put(initData.signed_url, file, {
        headers: { 'Content-Type': file.type || 'text/plain' },
        timeout: 120000,
        onUploadProgress,
      });
      const procRes = await apiClient.post(
        '/v1/logs/upload',
        {
          storage_path: initData.object_path,
          filename: file.name,
          mime_type: file.type || 'text/plain',
          ...(logSetId ? { log_set_id: logSetId } : {}),
          ...(logSetName ? { log_set_name: logSetName } : {}),
        },
        { timeout: 120000 }
      );
      return procRes.data;
    }
  } catch (initErr) {
    // Propagate validation errors (400/413) directly; only fall back if init endpoint unavailable.
    if (initErr?.response?.status >= 400 && initErr?.response?.status < 500) {
      throw initErr;
    }
  }

  const formData = new FormData();
  formData.append('file', file);
  if (logSetId) formData.append('log_set_id', logSetId);
  if (logSetName) formData.append('log_set_name', logSetName);
  const response = await apiClient.post('/v1/logs/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 60000,
    onUploadProgress,
  });
  return response.data;
};

export const fetchSampleLogsApi = async () => {
  const response = await apiClient.get('/v1/logs/sample');
  return response.data;
};

export const fetchLogJobsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/logs/jobs', { params, signal: options.signal });
  return response.data;
};

export const fetchLogJobDetailsApi = async (jobId, params = {}, options = {}) => {
  const response = await apiClient.get(`/v1/logs/jobs/${jobId}`, { params, signal: options.signal });
  return response.data;
};

export const downloadLogJobFileApi = async (jobId) => {
  const response = await apiClient.get(`/v1/logs/jobs/${jobId}/download`, {
    responseType: 'blob',
  });
  return response.data;
};

export const deleteLogJobApi = async (jobId) => {
  const response = await apiClient.delete(`/v1/logs/jobs/${jobId}`);
  return response.data;
};

export const fetchThreatDetectionSummaryApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/threat-detection/summary', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchThreatDetectionResultsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/threat-detection/results', { params, signal: options.signal });
  return response.data;
};

export const fetchThreatDetectionResultDetailsApi = async (detectionId) => {
  const response = await apiClient.get(`/v1/threat-detection/results/${detectionId}`);
  return response.data;
};

export const runThreatDetectionApi = async (payload = {}) => {
  const response = await apiClient.post('/v1/threat-detection/run', payload || {}, {
    timeout: 60000,
  });
  return response.data;
};

export const fetchThreatDetectionMlAnalysisApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/threat-detection/analysis', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchRiskAssessmentSummaryApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/risk-assessment/summary', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchRiskAssessmentDistributionApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/risk-assessment/distribution', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchRiskAssessmentResultsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/risk-assessment/results', { params, signal: options.signal });
  return response.data;
};

export const fetchRiskAssessmentDetailsApi = async (assessmentId) => {
  const response = await apiClient.get(`/v1/risk-assessment/results/${assessmentId}`);
  return response.data;
};

export const fetchRecommendationsSummaryApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/recommendations/summary', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchRecommendationsDistributionApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/recommendations/distribution', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchRecommendationsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/recommendations', { params, signal: options.signal });
  return response.data;
};

export const fetchRecommendationDetailsApi = async (recommendationId) => {
  const response = await apiClient.get(`/v1/recommendations/${recommendationId}`);
  return response.data;
};

export const generateRecommendationsApi = async (alertId = null) => {
  const response = await apiClient.post(
    '/v1/recommendations/generate',
    alertId ? { alert_id: alertId } : {},
    { timeout: 60000 }
  );
  return response.data;
};

export const updateRecommendationStatusApi = async (
  recommendationId,
  status,
  analystNotes = undefined
) => {
  const payload = { status };
  if (analystNotes !== undefined) {
    payload.analyst_notes = analystNotes;
  }
  const response = await apiClient.patch(
    `/v1/recommendations/${recommendationId}/status`,
    payload
  );
  return response.data;
};

export const fetchIncidentsSummaryApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/incidents/summary', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchIncidentsDistributionApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/incidents/distribution', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchIncidentsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/incidents', { params, signal: options.signal });
  return response.data;
};

export const fetchIncidentDetailsApi = async (incidentId) => {
  const response = await apiClient.get(`/v1/incidents/${incidentId}`);
  return response.data;
};

export const createIncidentApi = async (payload) => {
  const response = await apiClient.post('/v1/incidents', payload);
  return response.data;
};

export const updateIncidentStatusApi = async (
  incidentId,
  status,
  resolutionSummary = undefined
) => {
  const payload = { status };
  if (resolutionSummary !== undefined) {
    payload.resolution_summary = resolutionSummary;
  }
  const response = await apiClient.patch(`/v1/incidents/${incidentId}/status`, payload);
  return response.data;
};

export const addIncidentNoteApi = async (incidentId, noteContent) => {
  const response = await apiClient.post(`/v1/incidents/${incidentId}/notes`, {
    note_content: noteContent,
  });
  return response.data;
};

export const assignIncidentApi = async (incidentId, assignedTo) => {
  const response = await apiClient.patch(`/v1/incidents/${incidentId}/assignment`, {
    assigned_to: assignedTo,
  });
  return response.data;
};

export const fetchReportsSummaryApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/reports/summary', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchReportsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/reports', { params, signal: options.signal });
  return response.data;
};

export const generateReportApi = async (payload) => {
  const response = await apiClient.post('/v1/reports/generate', payload, {
    timeout: 60000,
  });
  return response.data;
};

export const fetchReportPreviewApi = async (reportId) => {
  const response = await apiClient.get(`/v1/reports/${reportId}/preview`);
  return response.data;
};

export const downloadReportPdfApi = async (reportId) => {
  const response = await apiClient.get(`/v1/reports/${reportId}/export/pdf`, {
    responseType: 'blob',
    timeout: 60000,
  });
  return response.data;
};

export const downloadReportCsvApi = async (reportId) => {
  const response = await apiClient.get(`/v1/reports/${reportId}/export/csv`, {
    responseType: 'blob',
    timeout: 60000,
  });
  return response.data;
};

export const deleteReportApi = async (reportId) => {
  const response = await apiClient.delete(`/v1/reports/${reportId}`);
  return response.data;
};

export const fetchProfileAccountApi = async () => {
  const response = await apiClient.get('/v1/profile/account');
  return response.data;
};

export const deleteAccountApi = async (confirmation = 'DELETE') => {
  const response = await apiClient.delete('/v1/profile/account', {
    data: { confirmation },
  });
  return response.data;
};

export const fetchProfilePreferencesApi = async () => {
  const response = await apiClient.get('/v1/profile/preferences');
  return response.data;
};

export const updateProfilePreferencesApi = async (payload) => {
  const response = await apiClient.patch('/v1/profile/preferences', payload);
  return response.data;
};

export const uploadProfileAvatarApi = async (file, onUploadProgress) => {
  const formData = new FormData();
  formData.append('file', file);
  const response = await apiClient.post('/v1/profile/avatar', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    onUploadProgress,
  });
  return response.data;
};

export const removeProfileAvatarApi = async () => {
  const response = await apiClient.delete('/v1/profile/avatar');
  return response.data;
};

export const fetchProfileActivityApi = async (limit = 20) => {
  const response = await apiClient.get('/v1/profile/activity', { params: { limit } });
  return response.data;
};

export const fetchSettingsApi = async () => {
  const response = await apiClient.get('/v1/settings');
  return response.data;
};

export const updateGeneralSettingsApi = async (payload) => {
  const response = await apiClient.patch('/v1/settings/general', payload);
  return response.data;
};

export const updateAppearanceSettingsApi = async (payload) => {
  const response = await apiClient.patch('/v1/settings/appearance', payload);
  return response.data;
};

export const updateNotificationSettingsApi = async (payload) => {
  const response = await apiClient.patch('/v1/settings/notifications', payload);
  return response.data;
};

export const updateApplicationSettingsApi = async (payload) => {
  const response = await apiClient.patch('/v1/settings/application', payload);
  return response.data;
};

export const resetSettingsApi = async (section = null) => {
  const response = await apiClient.post('/v1/settings/reset', section ? { section } : {});
  return response.data;
};

export const fetchThreatIntelSummaryApi = async (logSetId = null) => {
  const response = await apiClient.get('/v1/threat-intelligence/summary', {
    params: logSetId ? { log_set_id: logSetId } : {},
  });
  return response.data;
};

export const fetchThreatIntelHistoryApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/threat-intelligence/history', { params, signal: options.signal });
  return response.data;
};

export const fetchThreatIntelDetailsApi = async (lookupId) => {
  const response = await apiClient.get(`/v1/threat-intelligence/${lookupId}`);
  return response.data;
};

export const fetchThreatIntelLogSetsApi = async (params = {}, options = {}) => {
  const response = await apiClient.get('/v1/threat-intelligence/log-sets', {
    params,
    signal: options.signal,
  });
  return response.data;
};

export const fetchLogSetThreatIndicatorsApi = async (logSetId) => {
  const response = await apiClient.get(`/v1/threat-intelligence/log-sets/${logSetId}/indicators`);
  return response.data;
};

export const fetchLogSetThreatLogsApi = async (logSetId) => {
  const response = await apiClient.get(`/v1/threat-intelligence/log-sets/${logSetId}/logs`);
  return response.data;
};

export const lookupThreatIntelIpApi = async (
  indicator,
  investigationType = 'manual',
  logSetId = null,
  indicatorType = null
) => {
  const response = await apiClient.post('/v1/threat-intelligence/lookup', {
    indicator,
    ip_address: indicator,
    ...(indicatorType ? { indicator_type: indicatorType } : {}),
    investigation_type: investigationType,
    ...(logSetId ? { log_set_id: logSetId } : {}),
  });
  return response.data;
};

export const downloadThreatIntelPdfApi = async (lookupId) => {
  const response = await apiClient.get(`/v1/threat-intelligence/${lookupId}/export/pdf`, {
    responseType: 'blob',
    timeout: 60000,
  });
  return {
    blob: response.data,
    filename:
      parseDownloadFilename(response.headers?.['content-disposition']) ||
      `threat_intelligence_${lookupId}.pdf`,
  };
};

export const bulkLookupThreatIntelApi = async (ipAddresses) => {
  const response = await apiClient.post('/v1/threat-intelligence/bulk-lookup', {
    ip_addresses: ipAddresses,
  });
  return response.data;
};

export const refreshThreatIntelLookupApi = async (lookupId) => {
  const response = await apiClient.post(`/v1/threat-intelligence/${lookupId}/refresh`);
  return response.data;
};

export const bulkAlertActionApi = async (payload) => {
  const response = await apiClient.post('/v1/alerts/bulk-action', payload);
  return response.data;
};

export const bulkRecommendationActionApi = async (payload) => {
  const response = await apiClient.post('/v1/recommendations/bulk-action', payload);
  return response.data;
};

export const fetchGroupedRecommendationsApi = async (logSetId, params = {}, config = {}) => {
  const response = await apiClient.get(`/v1/recommendations/log-sets/${logSetId}/grouped`, {
    params,
    ...config,
  });
  return response.data;
};

export const updateGroupedRecommendationStatusApi = async (logSetId, payload) => {
  const response = await apiClient.patch(
    `/v1/recommendations/log-sets/${logSetId}/group-status`,
    payload
  );
  return response.data;
};

export const updateLogSetInvestigationApi = async (logSetId, payload) => {
  const response = await apiClient.patch(`/v1/log-sets/${logSetId}/investigation`, payload);
  return response.data;
};

export const fetchLogSetActivityApi = async (logSetId) => {
  const response = await apiClient.get(`/v1/log-sets/${logSetId}/activity`);
  return response.data;
};

export default apiClient;
