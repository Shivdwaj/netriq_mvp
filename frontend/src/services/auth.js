import api, { setAccessToken } from './api';

export const authService = {
  async login(username, password, mfaCode = undefined) {
    const payload = { username, email: username, password };
    if (mfaCode) {
      payload.mfa_code = mfaCode.trim();
    }
    const response = await api.post('/auth/login', payload);
    const { access_token, role, tenant_id, mfa_enabled } = response.data;

    // Access token stays strictly in JS memory; HttpOnly cookies manage session persistence.
    setAccessToken(access_token);
    return { access_token, role, tenant_id, mfa_enabled };
  },

  async setupInitialAdmin({ email, password, username, tenant_id, setup_token }) {
    const response = await api.post('/auth/setup', {
      email,
      password,
      username: username || undefined,
      tenant_id: tenant_id || undefined,
      setup_token,
    });
    return response.data;
  },

  async logout() {
    try {
      await api.post('/auth/logout', {});
    } catch (e) {
      // Best-effort remote logout notify
    } finally {
      setAccessToken(null);
      localStorage.removeItem('netriq_refresh_token');
      localStorage.removeItem('netriq_access_token');
    }
  },

  async refresh() {
    const response = await api.post('/auth/refresh', {});
    const { access_token } = response.data;

    setAccessToken(access_token);
    return access_token;
  },

  async getCurrentUser() {
    const response = await api.get('/auth/me');
    return response.data;
  },

  async setupMfa() {
    const response = await api.post('/auth/mfa/setup');
    return response.data;
  },

  async enableMfa(code) {
    const response = await api.post('/auth/mfa/enable', { code: code.trim() });
    return response.data;
  },

  async disableMfa(password, code) {
    const response = await api.post('/auth/mfa/disable', {
      password,
      code: code.trim(),
    });
    return response.data;
  },
};
