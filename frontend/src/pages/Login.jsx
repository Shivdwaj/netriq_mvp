import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { authService } from '../services/auth';
import { setAccessToken } from '../services/api';
import { Lock, User, ShieldAlert, ArrowRight, ShieldCheck, KeyRound, Building2 } from 'lucide-react';

export const Login = () => {
  const [mode, setMode] = useState('login'); // 'login' | 'setup'
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [setupUsername, setSetupUsername] = useState('');
  const [setupTenantId, setSetupTenantId] = useState('default');
  const [setupToken, setSetupToken] = useState('');
  const [setupSuccess, setSetupSuccess] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const { login } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    // Clear any stale/expired tokens so fresh login attempts aren't contaminated
    setAccessToken(null);
    localStorage.removeItem('netriq_access_token');
    localStorage.removeItem('netriq_refresh_token');
  }, []);

  const extractError = (err, fallbackMsg) => {
    const detail = err.response?.data?.detail;
    const message = err.response?.data?.message;
    if (typeof detail === 'string' && detail.trim()) return detail;
    if (typeof message === 'string' && message.trim()) return message;
    if (Array.isArray(detail) && detail.length > 0) {
      return detail.map((d) => d.msg || JSON.stringify(d)).join(', ');
    }
    if (err.code === 'ERR_NETWORK' || !err.response) {
      return 'Cannot reach backend server. Please ensure the backend is running on port 8000.';
    }
    return fallbackMsg;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!username || !password) {
      setError('Please provide both username/email and password.');
      return;
    }
    if (mfaRequired && !mfaCode.trim()) {
      setError('Please enter the 6-digit TOTP verification code from your authenticator app.');
      return;
    }

    try {
      setLoading(true);
      setError('');
      await login(username, password, mfaRequired ? mfaCode : undefined);
      navigate('/dashboard');
    } catch (err) {
      console.error('Login failed:', err);
      const mfaHeader = err.response?.headers?.['x-mfa-required'];
      const detail = String(err.response?.data?.detail || '');
      if (
        err.response?.status === 401 &&
        (mfaHeader === 'true' || detail.toLowerCase().includes('mfa'))
      ) {
        setMfaRequired(true);
        setError(
          mfaRequired
            ? detail || 'Invalid authenticator code. Please try again.'
            : 'Two-factor authentication is enabled on this account. Enter your 6-digit code.'
        );
        return;
      }
      setError(extractError(err, 'Authentication failed. Please verify credentials.'));
    } finally {
      setLoading(false);
    }
  };

  const handleInitialSetup = async (e) => {
    e.preventDefault();
    if (!username || !password || !setupToken) {
      setError('Admin email, password, and provisioning token are required.');
      return;
    }
    try {
      setLoading(true);
      setError('');
      setSetupSuccess('');
      await authService.setupInitialAdmin({
        email: username,
        password,
        username: setupUsername || undefined,
        tenant_id: setupTenantId || undefined,
        setup_token: setupToken,
      });
      setSetupSuccess('Initial administrator account created. You can now sign in.');
      setMode('login');
      setSetupToken('');
    } catch (err) {
      setError(extractError(err, 'Initial setup failed. Verify the provisioning token.'));
    } finally {
      setLoading(false);
    }
  };

  const handleQuickFill = (userType) => {
    if (!import.meta.env.DEV) return;
    setMfaRequired(false);
    setMfaCode('');
    if (userType === 'admin') {
      setUsername(import.meta.env.VITE_DEV_ADMIN_EMAIL || 'admin@netriq.local');
      setPassword(import.meta.env.VITE_DEV_ADMIN_PASSWORD || '');
    } else if (userType === 'analyst') {
      setUsername(import.meta.env.VITE_DEV_ANALYST_EMAIL || 'analyst@netriq.local');
      setPassword(import.meta.env.VITE_DEV_ANALYST_PASSWORD || '');
    }
  };

  return (
    <div className="min-h-screen bg-[#030712] flex flex-col justify-center items-center p-4 relative select-none overflow-hidden">
      {/* Ambient Blurry Logo Background Accent */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none flex items-center justify-center">
        {/* Ambient cyan depth aura */}
        <div className="absolute w-[700px] h-[700px] rounded-full bg-cyan-500/20 blur-[90px]" />
        {/* Optically centered N and Eye emblem - smoothly blended behind and around the card */}
        <div className="relative w-[650px] h-[650px] sm:w-[860px] sm:h-[860px] [mask-image:radial-gradient(circle_at_center,black_45%,transparent_80%)] filter blur-[18px] sm:blur-[22px] opacity-60 mix-blend-screen pointer-events-none">
          <img
            src="/logo.jpeg"
            alt="NetrIQ Ambient Emblem"
            className="w-full h-full object-cover"
          />
        </div>
        {/* Subtle radial vignette darkening around outer edges */}
        <div className="absolute inset-0 bg-radial from-transparent via-[#030712]/30 to-[#030712]" />
      </div>

      {/* Login Card: Modern Glassmorphic Dark Cyber Panel */}
      <div className="w-full max-w-md bg-[#071324]/75 border border-[#1b365d] rounded-2xl p-8 shadow-[0_0_60px_-10px_rgba(0,180,255,0.22)] backdrop-blur-md relative z-10">
        {/* Header with NetrIQ Logo */}
        <div className="text-center mb-8">
          <div className="w-16 h-16 rounded-2xl bg-[#091b36] border border-[#1f4273] mx-auto mb-4 p-1.5 flex items-center justify-center overflow-hidden shadow-[0_0_25px_-5px_rgba(0,200,255,0.3)]">
            <img
              src="/logo.jpeg"
              alt="NetrIQ Logo"
              className="w-full h-full object-cover rounded-xl block"
            />
          </div>
          <div className="flex items-center justify-center font-corpta text-2xl tracking-[0.16em] uppercase select-none pl-1">
            <span className="text-white drop-shadow-sm">NETR</span>
            <span className="text-[#00e5ff] drop-shadow-[0_0_12px_rgba(0,229,255,0.5)]">IQ</span>
          </div>
          <p className="text-xs text-slate-400 mt-1.5 font-sans font-medium">
            Security Operations Console
          </p>
        </div>

        {/* Success Alert */}
        {setupSuccess && (
          <div role="status" className="mb-6 p-3 rounded-xl bg-emerald-950/40 border border-emerald-500/40 text-emerald-300 text-xs flex items-start gap-2.5 shadow-sm">
            <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" aria-hidden="true" />
            <p>{setupSuccess}</p>
          </div>
        )}

        {/* Error Alert */}
        {error && (
          <div role="alert" aria-live="assertive" className="mb-6 p-3 rounded-xl bg-red-950/40 border border-red-500/40 text-red-300 text-xs flex items-start gap-2.5 shadow-sm">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-400" aria-hidden="true" />
            <p>{error}</p>
          </div>
        )}

        {mode === 'login' ? (
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div>
              <label htmlFor="login-username" className="block text-xs font-sans font-medium text-slate-300 mb-1.5">
                USERNAME / EMAIL
              </label>
              <div className="relative">
                <User className="w-4 h-4 absolute left-3.5 top-3.5 text-slate-400" aria-hidden="true" />
                <input
                  id="login-username"
                  name="username"
                  type="text"
                  autoComplete="username"
                  aria-required="true"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="analyst / admin"
                  className="w-full pl-10 pr-3.5 py-2.5 bg-[#040b17]/90 border border-[#1d3a63] rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff] focus:ring-1 focus:ring-[#00e5ff]/50 transition-all font-sans"
                />
              </div>
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-sans font-medium text-slate-300 mb-1.5">
                PASSWORD
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 absolute left-3.5 top-3.5 text-slate-400" aria-hidden="true" />
                <input
                  id="login-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  aria-required="true"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full pl-10 pr-3.5 py-2.5 bg-[#040b17]/90 border border-[#1d3a63] rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff] focus:ring-1 focus:ring-[#00e5ff]/50 transition-all font-sans"
                />
              </div>
            </div>

            {mfaRequired && (
              <div>
                <label htmlFor="login-mfa-code" className="block text-xs font-sans font-medium text-[#00e5ff] mb-1.5">
                  AUTHENTICATOR CODE (TOTP)
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 absolute left-3.5 top-3.5 text-[#00e5ff]" aria-hidden="true" />
                  <input
                    id="login-mfa-code"
                    name="mfa_code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={8}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder="6-digit code"
                    className="w-full pl-10 pr-3.5 py-2.5 bg-[#040b17]/90 border border-[#00e5ff]/60 rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff] focus:ring-1 focus:ring-[#00e5ff]/50 transition-all font-mono tracking-widest"
                  />
                </div>
              </div>
            )}

            {/* Login Button: Radiant Cyan / Cobalt Gradient */}
            <button
              type="submit"
              disabled={loading}
              aria-label={loading ? "Authenticating security credentials" : "Sign In to NetrIQ Security Operations Console"}
              className="w-full mt-2 py-2.5 bg-gradient-to-r from-[#0066ff] via-[#00a8ff] to-[#00f0ff] hover:from-[#0052cc] hover:via-[#0094e0] hover:to-[#00d8e8] text-slate-950 font-sans font-bold text-xs rounded-xl transition-all flex items-center justify-center gap-2 group disabled:opacity-50 cursor-pointer shadow-[0_0_20px_rgba(0,168,255,0.35)]"
            >
              {loading ? (
                <span>Authenticating...</span>
              ) : (
                <>
                  <span>{mfaRequired ? 'Verify Code & Sign In' : 'Sign In'}</span>
                  <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" aria-hidden="true" />
                </>
              )}
            </button>
          </form>
        ) : (
          <form onSubmit={handleInitialSetup} className="space-y-3" noValidate>
            <div>
              <label htmlFor="setup-email" className="block text-xs font-sans font-medium text-slate-300 mb-1">
                ADMIN EMAIL
              </label>
              <div className="relative">
                <User className="w-4 h-4 absolute left-3.5 top-3 text-slate-400" aria-hidden="true" />
                <input
                  id="setup-email"
                  type="email"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="admin@company.com"
                  className="w-full pl-10 pr-3.5 py-2 bg-[#040b17]/90 border border-[#1d3a63] rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff]"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label htmlFor="setup-username" className="block text-[11px] font-sans font-medium text-slate-300 mb-1">
                  USERNAME
                </label>
                <input
                  id="setup-username"
                  type="text"
                  value={setupUsername}
                  onChange={(e) => setSetupUsername(e.target.value)}
                  placeholder="soc-admin"
                  className="w-full px-3 py-2 bg-[#040b17]/90 border border-[#1d3a63] rounded-xl text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff]"
                />
              </div>
              <div>
                <label htmlFor="setup-tenant" className="block text-[11px] font-sans font-medium text-slate-300 mb-1">
                  ORGANIZATION / TENANT
                </label>
                <div className="relative">
                  <Building2 className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" aria-hidden="true" />
                  <input
                    id="setup-tenant"
                    type="text"
                    value={setupTenantId}
                    onChange={(e) => setSetupTenantId(e.target.value)}
                    placeholder="default"
                    className="w-full pl-8 pr-2.5 py-2 bg-[#040b17]/90 border border-[#1d3a63] rounded-xl text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff]"
                  />
                </div>
              </div>
            </div>

            <div>
              <label htmlFor="setup-password" className="block text-xs font-sans font-medium text-slate-300 mb-1">
                ADMIN PASSWORD (12+ CHARS, COMPLEX)
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 absolute left-3.5 top-3 text-slate-400" aria-hidden="true" />
                <input
                  id="setup-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full pl-10 pr-3.5 py-2 bg-[#040b17]/90 border border-[#1d3a63] rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff]"
                />
              </div>
            </div>

            <div>
              <label htmlFor="setup-token" className="block text-xs font-sans font-medium text-[#00e5ff] mb-1">
                PROVISIONING TOKEN (NETRIQ_SETUP_TOKEN)
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 absolute left-3.5 top-3 text-[#00e5ff]" aria-hidden="true" />
                <input
                  id="setup-token"
                  type="password"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  placeholder="Provisioning secret from deployment env"
                  className="w-full pl-10 pr-3.5 py-2 bg-[#040b17]/90 border border-[#1d3a63] rounded-xl text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-[#00e5ff]"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 py-2.5 bg-gradient-to-r from-[#0066ff] via-[#00a8ff] to-[#00f0ff] hover:from-[#0052cc] hover:via-[#0094e0] hover:to-[#00d8e8] text-slate-950 font-sans font-bold text-xs rounded-xl transition-all flex items-center justify-center gap-2 disabled:opacity-50 cursor-pointer"
            >
              {loading ? 'Provisioning Administrator...' : 'Initialize Administrator Account'}
            </button>
          </form>
        )}

        <div className="mt-4 text-center">
          <button
            type="button"
            onClick={() => {
              setMode(mode === 'login' ? 'setup' : 'login');
              setError('');
              setSetupSuccess('');
              setMfaRequired(false);
            }}
            className="text-xs text-slate-400 hover:text-[#00e5ff] transition-colors cursor-pointer"
          >
            {mode === 'login'
              ? 'First-Time Deployment? Initialize Administrator Account'
              : 'Back to Sign In'}
          </button>
        </div>

        {/* Quick Fill Preset Buttons strictly gated to development builds */}
        {import.meta.env.DEV && mode === 'login' && (
          <div className="mt-6 pt-5 border-t border-[#162e52] text-center">
            <p className="text-[11px] font-sans font-medium text-slate-400 mb-2.5 tracking-wider">
              QUICK FILL DEMO ACCOUNTS (DEV ONLY)
            </p>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => handleQuickFill('admin')}
                aria-label="Quick fill Admin account credentials"
                className="py-1.5 px-2 bg-[#061224] hover:bg-[#0c1f3d] border border-[#19355e] hover:border-[#00e5ff]/60 text-slate-300 hover:text-white rounded-lg text-xs font-sans transition-all text-center cursor-pointer shadow-2xs"
              >
                Admin
              </button>
              <button
                type="button"
                onClick={() => handleQuickFill('analyst')}
                aria-label="Quick fill Analyst account credentials"
                className="py-1.5 px-2 bg-[#061224] hover:bg-[#0c1f3d] border border-[#19355e] hover:border-[#00e5ff]/60 text-slate-300 hover:text-white rounded-lg text-xs font-sans transition-all text-center cursor-pointer shadow-2xs"
              >
                Analyst
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Footer System Info & Terms Link */}
      <footer className="mt-6 text-center text-xs text-slate-400 font-sans flex flex-col sm:flex-row items-center gap-2 relative z-10">
        <div className="flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5 text-[#00e5ff]" aria-hidden="true" />
          <span>Strict Security Control • Authorized Personnel Only</span>
        </div>
        <span className="hidden sm:inline text-slate-600">•</span>
        <Link
          to="/terms"
          className="text-slate-400 hover:text-[#00e5ff] underline underline-offset-2 transition-colors cursor-pointer"
        >
          Terms of Service &amp; SOC Compliance
        </Link>
      </footer>
    </div>
  );
};

export default Login;
