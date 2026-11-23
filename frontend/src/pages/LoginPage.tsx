import { useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";

import { apiErrorMessage, API_ORIGIN } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { homePath } from "../auth/jwt";

export function LoginPage() {
  const { login, loginWithMfa } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [challengeId, setChallengeId] = useState(
    (location.state as { challengeId?: string } | null)?.challengeId ?? "",
  );
  const [mfaCode, setMfaCode] = useState("");

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setPending(true);
    try {
      const result = await login(email, password);
      if ("mfa_required" in result) {
        setChallengeId(result.challenge_id);
        setPending(false);
        return;
      }
      const profile = result;
      navigate(homePath(profile.role));
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    } finally {
      setPending(false);
    }
  }

  async function handleMfaSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setPending(true);
    try {
      const profile = await loginWithMfa(challengeId, mfaCode);
      navigate(homePath(profile.role));
    } catch (submitError) {
      setError(apiErrorMessage(submitError));
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="auth-layout">
      <form className="card stack" onSubmit={challengeId ? handleMfaSubmit : handleSubmit}>
        <h1>Sign in</h1>
        {challengeId ? (
          <>
            <p>Enter the 6-digit code from your authenticator app or a recovery code.</p>
            <label>
              Verification code
              <input
                value={mfaCode}
                onChange={(event) => setMfaCode(event.target.value)}
                required
                autoComplete="one-time-code"
              />
            </label>
          </>
        ) : (
          <>
        <label>
          Email
          <input
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
            autoComplete="username"
          />
        </label>
        <label>
          Password
          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            autoComplete="current-password"
          />
        </label>
          </>
        )}
        {error && <p className="error">{error}</p>}
        <button className="button" type="submit" disabled={pending}>
          {pending ? "Signing in…" : challengeId ? "Verify" : "Sign in"}
        </button>
        {!challengeId && (
          <a className="button" href={`${API_ORIGIN}/api/auth/google/start`}>
            Continue with Google
          </a>
        )}
        <p className="muted">
          New client? <Link to="/register">Create an account</Link>
        </p>
      </form>
    </main>
  );
}
