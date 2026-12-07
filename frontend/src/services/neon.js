import { createAuthClient } from '@neon/auth';
import { createRealtimeClient } from '@neon/realtime/client';
import api from './api';

const neonAuthUrl = import.meta.env.VITE_NEON_AUTH_URL;
const neonRealtimeUrl = import.meta.env.VITE_NEON_REALTIME_URL;

export const neonAuthClient = neonAuthUrl ? createAuthClient(neonAuthUrl) : null;

export const neonRealtimeClient = neonRealtimeUrl
  ? createRealtimeClient({ url: neonRealtimeUrl })
  : null;

export const neonService = {
  isAuthConfigured() {
    return Boolean(neonAuthClient);
  },

  isRealtimeConfigured() {
    return Boolean(neonRealtimeClient);
  },

  async getConfig() {
    const response = await api.get('/neon/config');
    return response.data;
  },

  async getStatus() {
    const response = await api.get('/neon/status');
    return response.data;
  },

  async listAIModels() {
    const response = await api.get('/neon/ai/models');
    return response.data;
  },

  async triageWithAI(prompt, model = 'gpt-5-mini') {
    const response = await api.post('/neon/ai/triage', { prompt, model });
    return response.data;
  },

  async invokeHelloFunction() {
    const response = await api.get('/neon/functions/hello');
    return response.data;
  },
};

export default neonService;
