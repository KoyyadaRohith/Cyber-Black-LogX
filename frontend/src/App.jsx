import { BrowserRouter } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { LogSetProvider } from './context/LogSetContext';
import { SettingsProvider } from './context/SettingsContext';
import AppRoutes from './routes/AppRoutes';

function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <LogSetProvider>
          <SettingsProvider>
            <AppRoutes />
          </SettingsProvider>
        </LogSetProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
