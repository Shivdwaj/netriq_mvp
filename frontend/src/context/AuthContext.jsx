import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { authService } from '../services/auth';
import { setAccessToken, setUnauthenticatedHandler } from '../services/api';

const AuthContext = createContext(null);

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem('netriq_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [role, setRole] = useState(() => {
    try {
      const saved = localStorage.getItem('netriq_user');
      return saved ? (JSON.parse(saved).role || 'viewer').toLowerCase() : null;
    } catch {
      return null;
    }
  });
  const [capabilities, setCapabilities] = useState(() => {
    try {
      const saved = localStorage.getItem('netriq_user');
      return saved ? (JSON.parse(saved).capabilities || []) : [];
    } catch {
      return [];
    }
  });
  const [accessToken, setAccessTokenState] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  const clearSession = useCallback(() => {
    setUser(null);
    setRole(null);
    setCapabilities([]);
    setAccessTokenState(null);
    setAccessToken(null);
    localStorage.removeItem('netriq_user');
    localStorage.removeItem('netriq_access_token');
    localStorage.removeItem('netriq_refresh_token');
  }, []);

  const logout = useCallback(async () => {
    try {
      await authService.logout();
    } finally {
      clearSession();
    }
  }, [clearSession]);

  useEffect(() => {
    setUnauthenticatedHandler(() => {
      clearSession();
    });
  }, [clearSession]);

  // Session Restore on Mount via HttpOnly Cookie
  useEffect(() => {
    let isCancelled = false;

    const initAuth = async () => {
      try {
        // Validate HttpOnly cookie session (api 401 interceptor transparently refreshes if needed)
        const userData = await authService.getCurrentUser();
        if (!isCancelled) {
          setUser(userData);
          setRole(userData.role?.toLowerCase() || 'viewer');
          setCapabilities(userData.capabilities || []);
          localStorage.setItem('netriq_user', JSON.stringify(userData));
        }
      } catch (err) {
        if (!isCancelled) clearSession();
      } finally {
        if (!isCancelled) {
          setIsLoading(false);
        }
      }
    };

    initAuth();
    return () => {
      isCancelled = true;
    };
  }, [clearSession]);

  const refreshProfile = useCallback(async () => {
    const userData = await authService.getCurrentUser();
    setUser(userData);
    setRole((userData.role || 'viewer').toLowerCase());
    setCapabilities(userData.capabilities || []);
    localStorage.setItem('netriq_user', JSON.stringify(userData));
    return userData;
  }, []);

  const login = async (username, password, mfaCode = undefined) => {
    const { access_token } = await authService.login(username, password, mfaCode);
    setAccessToken(access_token);
    setAccessTokenState(access_token);

    // Fetch authenticated profile from GET /auth/me
    return await refreshProfile();
  };

  const hasCapability = useCallback(
    (requiredCapability) => {
      if (!requiredCapability) return true;
      if (role === 'admin') return true; // Admin has superuser access
      return capabilities.includes(requiredCapability);
    },
    [role, capabilities]
  );

  const value = {
    user,
    role,
    capabilities,
    accessToken,
    isAuthenticated: !!user,
    isLoading,
    login,
    logout,
    refreshProfile,
    hasCapability,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
