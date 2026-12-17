import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import {
  fetchSettingsApi,
  resetSettingsApi,
  updateAppearanceSettingsApi,
  updateApplicationSettingsApi,
  updateGeneralSettingsApi,
  updateNotificationSettingsApi,
} from '../services/api';

export const DEFAULT_SETTINGS = {
  general: {
    language: 'en',
    timezone: 'UTC',
    date_format: 'YYYY-MM-DD',
    time_format: '24h',
    default_landing_page: '/dashboard',
  },
  appearance: {
    theme: 'light',
    density: 'comfortable',
    reduced_motion: false,
    sidebar_collapsed: false,
  },
  notifications: {
    in_app_enabled: true,
    security_alerts: true,
    critical_severity: true,
    high_severity: true,
    incident_updates: true,
    recommendation_updates: true,
    report_notifications: true,
  },
  application: {
    table_page_size: 25,
    default_sort_order: 'desc',
    default_report_format: 'PDF',
    default_report_range: '7d',
  },
};

const SettingsContext = createContext(null);

function resolveSystemTheme() {
  if (typeof window !== 'undefined' && window.matchMedia) {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

export function SettingsProvider({ children }) {
  const { user } = useAuth();
  const [settings, setSettings] = useState(DEFAULT_SETTINGS);
  const [loading, setLoading] = useState(false);
  const [systemTheme, setSystemTheme] = useState(resolveSystemTheme);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (e) => setSystemTheme(e.matches ? 'dark' : 'light');
    if (media.addEventListener) {
      media.addEventListener('change', onChange);
      return () => media.removeEventListener('change', onChange);
    }
    media.addListener(onChange);
    return () => media.removeListener(onChange);
  }, []);

  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const refreshInFlightRef = useRef(null);

  const refreshSettings = useCallback(async () => {
    if (!user) {
      setSettings(DEFAULT_SETTINGS);
      return DEFAULT_SETTINGS;
    }
    if (refreshInFlightRef.current) {
      return refreshInFlightRef.current;
    }
    setLoading(true);
    const promise = (async () => {
      try {
        const data = await fetchSettingsApi();
        const next = data?.settings || DEFAULT_SETTINGS;
        setSettings(next);
        return next;
      } catch {
        return settingsRef.current;
      } finally {
        setLoading(false);
        refreshInFlightRef.current = null;
      }
    })();
    refreshInFlightRef.current = promise;
    return promise;
  }, [user]);

  useEffect(() => {
    if (user) {
      refreshSettings();
    } else {
      setSettings(DEFAULT_SETTINGS);
    }
  }, [user, refreshSettings]);

  const updateSection = useCallback(async (section, payload) => {
    const updaters = {
      general: updateGeneralSettingsApi,
      appearance: updateAppearanceSettingsApi,
      notifications: updateNotificationSettingsApi,
      application: updateApplicationSettingsApi,
    };
    const fn = updaters[section];
    if (!fn) {
      throw new Error(`Unsupported settings section: ${section}`);
    }
    const data = await fn(payload);
    if (data?.settings) {
      setSettings(data.settings);
    }
    return data?.settings;
  }, []);

  const resetSettings = useCallback(async (section = null) => {
    const data = await resetSettingsApi(section);
    if (data?.settings) {
      setSettings(data.settings);
    }
    return data?.settings;
  }, []);

  const effectiveTheme = 'light';

  const formatDateTime = useCallback(
    (isoString) => {
      if (!isoString) return '—';
      try {
        const d = new Date(isoString);
        if (Number.isNaN(d.getTime())) return String(isoString);
        const tz = settings?.general?.timezone || 'UTC';
        const hour12 = settings?.general?.time_format === '12h';
        const dateFormat = settings?.general?.date_format || 'YYYY-MM-DD';
        const parts = new Intl.DateTimeFormat('en-US', {
          timeZone: tz,
          year: 'numeric',
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          hour12,
        }).formatToParts(d);
        const map = Object.fromEntries(parts.map((p) => [p.type, p.value]));
        const datePart =
          dateFormat === 'DD/MM/YYYY'
            ? `${map.day}/${map.month}/${map.year}`
            : dateFormat === 'MM/DD/YYYY'
              ? `${map.month}/${map.day}/${map.year}`
              : `${map.year}-${map.month}-${map.day}`;
        const periodPart = hour12 && map.dayPeriod ? ` ${map.dayPeriod}` : '';
        return `${datePart} ${map.hour}:${map.minute}${periodPart}`;
      } catch {
        return String(isoString);
      }
    },
    [settings?.general?.timezone, settings?.general?.time_format, settings?.general?.date_format]
  );

  const value = useMemo(
    () => ({
      settings,
      loading,
      effectiveTheme,
      refreshSettings,
      updateSection,
      resetSettings,
      formatDateTime,
    }),
    [settings, loading, effectiveTheme, refreshSettings, updateSection, resetSettings, formatDateTime]
  );

  return <SettingsContext.Provider value={value}>{children}</SettingsContext.Provider>;
}

export function useSettings() {
  const ctx = useContext(SettingsContext);
  if (!ctx) {
    return {
      settings: DEFAULT_SETTINGS,
      loading: false,
      effectiveTheme: 'light',
      refreshSettings: async () => DEFAULT_SETTINGS,
      updateSection: async () => DEFAULT_SETTINGS,
      resetSettings: async () => DEFAULT_SETTINGS,
      formatDateTime: (v) => v || '—',
    };
  }
  return ctx;
}
