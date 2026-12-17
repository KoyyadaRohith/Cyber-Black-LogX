import { lazy, Suspense } from 'react';
import { Route, Routes } from 'react-router-dom';
import ProtectedRoute from '../components/common/ProtectedRoute';
import DashboardLayout from '../components/layout/DashboardLayout';
import MainLayout from '../components/layout/MainLayout';
import LandingPage from '../pages/LandingPage';

const AuthCallbackPage = lazy(() => import('../pages/AuthCallbackPage'));
const DashboardPage = lazy(() => import('../pages/DashboardPage'));
const ForgotPassword = lazy(() => import('../pages/ForgotPassword'));
const IncidentManagementPage = lazy(() => import('../pages/IncidentManagementPage'));
const LogAnalysisPage = lazy(() => import('../pages/LogAnalysisPage'));
const Login = lazy(() => import('../pages/Login'));
const ProfilePage = lazy(() => import('../pages/ProfilePage'));
const RecommendationsPage = lazy(() => import('../pages/RecommendationsPage'));
const Register = lazy(() => import('../pages/Register'));
const ReportsPage = lazy(() => import('../pages/ReportsPage'));
const ResetPassword = lazy(() => import('../pages/ResetPassword'));
const RiskAssessmentPage = lazy(() => import('../pages/RiskAssessmentPage'));
const SettingsPage = lazy(() => import('../pages/SettingsPage'));
const ThreatDetectionPage = lazy(() => import('../pages/ThreatDetectionPage'));
const ThreatIntelligencePage = lazy(() => import('../pages/ThreatIntelligencePage'));

function RouteLoadingFallback() {
  return (
    <div className="d-flex justify-content-center align-items-center py-5">
      <div className="spinner-border text-primary" role="status">
        <span className="visually-hidden">Loading view...</span>
      </div>
    </div>
  );
}

function AppRoutes() {
  return (
    <MainLayout>
      <Suspense fallback={<RouteLoadingFallback />}>
        <Routes>
        <Route path="/" element={<LandingPage initialSection="home" />} />
        <Route path="/about" element={<LandingPage initialSection="about" />} />
        <Route path="/features" element={<LandingPage initialSection="features" />} />
        <Route
          path="/how-it-works"
          element={<LandingPage initialSection="how-it-works" />}
        />
        <Route path="/support" element={<LandingPage initialSection="support" />} />
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route path="/auth/callback" element={<AuthCallbackPage />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />
        <Route path="/reset-password" element={<ResetPassword />} />
        <Route
          path="/dashboard"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <DashboardPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/log-analysis"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <LogAnalysisPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/threat-detection"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <ThreatDetectionPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/threat-intelligence"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <ThreatIntelligencePage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/risk-assessment"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <RiskAssessmentPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/recommendations"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <RecommendationsPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/incidents"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <IncidentManagementPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/reports"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <ReportsPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/profile"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <ProfilePage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/settings"
          element={
            <ProtectedRoute>
              <DashboardLayout>
                <SettingsPage />
              </DashboardLayout>
            </ProtectedRoute>
          }
        />
        <Route path="*" element={<LandingPage initialSection="home" />} />
        </Routes>
      </Suspense>
    </MainLayout>
  );
}

export default AppRoutes;
