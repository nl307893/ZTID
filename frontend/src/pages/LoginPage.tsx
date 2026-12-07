import axios from "axios";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";

import { getPasskeyLoginOptions, getWebAuthnLoginOptions } from "../api/auth";
import { apiErrorMessage, API_ORIGIN } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { homePath } from "../auth/jwt";
import {
  getWebAuthnCredential,
  isWebAuthnSupported,
  webAuthnErrorMessage,
} from "../auth/webauthn";
import type { MfaMethod } from "../types";

interface LoginLocationState {
  challengeId?: string;
  methods?: MfaMethod[];
}

export function LoginPage() {
  const { login, loginWithMfa, loginWithWebAuthn, loginWithPasskey } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const locationState = location.state as LoginLocationState | null;

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [challengeId, setChallengeId] = useState(locationState?.challengeId ?? "");
  const [mfaMethods, setMfaMethods] = useState<MfaMethod[]>(
    locationState?.methods ?? ["totp"],
  );
  const [mfaCode, setMfaCode] = useState("");
  const abortControllerRef = useRef(new AbortController());

  const hasWebAuthn = mfaMethods.includes("webauthn");
  const hasTotp = mfaMethods.includes("totp");
  const webAuthnSupported = isWebAuthnSupported();

  async function passkeyAutofill(ac: AbortController) {
    try {
      const { options, webauthn_challenge_id } = await getPasskeyLoginOptions();
      if (ac.signal.aborted) return;
      const credential = await getWebAuthnCredential(options, {
        mediation: "conditional",
        signal: ac.signal,
      });
      try {
        const profile = await loginWithPasskey(
          webauthn_challenge_id,
          credential,
        );
        navigate(homePath(profile.role));
      } catch (submitError) {
        setError(
          axios.isAxiosError(submitError)
            ? apiErrorMessage(submitError)
            : webAuthnErrorMessage(submitError),
        );
      }
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") return;
      console.error("Autofill error", e);
    }
  }

  async function passkeyAutofillOnload(ac: AbortController) {
    if (isWebAuthnSupported() &&
      typeof PublicKeyCredential.isConditionalMediationAvailable === "function" &&
      (await PublicKeyCredential.isConditionalMediationAvailable()) &&
      ac.signal.aborted === false
    ) {
      await passkeyAutofill(ac);
    }
  }

  useEffect(() => {
    if (challengeId) return;
    const ac = new AbortController();
    abortControllerRef.current = ac;
    passkeyAutofillOnload(ac);
    return () => {
      ac.abort();
    };
  }, [challengeId]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setPending(true);
    try {
      const result = await login(email, password);
      if ("mfa_required" in result) {
        setChallengeId(result.challenge_id);
        setMfaMethods(result.methods ?? ["totp"]);
        setPending(false);
        return;
      }
      navigate(homePath(result.role));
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

  async function handleWebAuthnMfa() {
    setError("");
    setPending(true);
    abortControllerRef.current.abort("MFA security key login");
    try {
      const { webauthn_challenge_id, options } =
        await getWebAuthnLoginOptions(challengeId);
      const credential = await getWebAuthnCredential(options);
      const profile = await loginWithWebAuthn(
        challengeId,
        webauthn_challenge_id,
        credential,
      );
      navigate(homePath(profile.role));
    } catch (submitError) {
      setError(
        axios.isAxiosError(submitError)
          ? apiErrorMessage(submitError)
          : webAuthnErrorMessage(submitError),
      );
    } finally {
      setPending(false);
    }
  }

  async function handleExplicitPasskey() {
    setError("");
    setPending(true);
    abortControllerRef.current.abort("Explicit passkey login");
    try {
      const { webauthn_challenge_id, options } =
        await getPasskeyLoginOptions();
      const credential = await getWebAuthnCredential(options);
      const profile = await loginWithPasskey(
        webauthn_challenge_id,
        credential,
      );
      navigate(homePath(profile.role));
    } catch (submitError) {
      setError(
        axios.isAxiosError(submitError)
          ? apiErrorMessage(submitError)
          : webAuthnErrorMessage(submitError),
      );
    } finally {
      setPending(false);
    }
  }

  function resetMfaStep() {
    setChallengeId("");
    setMfaCode("");
    setError("");
  }

  const mfaPrompt =
    hasWebAuthn && hasTotp
      ? "Use your security key, or enter a 6-digit authenticator code or recovery code."
      : hasWebAuthn
        ? "Use your security key, or enter a recovery code."
        : "Enter the 6-digit code from your authenticator app or a recovery code.";

  return (
    <main className="auth-layout">
      <form className="card stack" onSubmit={challengeId ? handleMfaSubmit : handleSubmit}>
        <h1>Sign in</h1>
        {challengeId ? (
          <>
            <p>{mfaPrompt}</p>
            {hasWebAuthn && (
              <div className="stack">
                <button
                  className="button"
                  type="button"
                  disabled={pending || !webAuthnSupported}
                  onClick={handleWebAuthnMfa}
                >
                  {pending ? "Waiting for security key…" : "Use security key"}
                </button>
                {!webAuthnSupported && (
                  <p className="muted">
                    Security keys are not supported in this browser. Use a recovery code instead.
                  </p>
                )}
              </div>
            )}
            <label>
              {hasTotp ? "Verification code" : "Recovery code"}
              <input
                value={mfaCode}
                onChange={(event) => setMfaCode(event.target.value)}
                required
                maxLength={64}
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
                maxLength={255}
                autoComplete="username webauthn"
              />
            </label>
            <label>
              Password
              <input
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
                maxLength={128}
                autoComplete="current-password"
              />
            </label>
          </>
        )}
        {error && <p className="error">{error}</p>}
        <div className="button-row">
          <button className="button" type="submit" disabled={pending}>
            {pending
              ? "Signing in…"
              : challengeId
                ? hasTotp
                  ? "Verify code"
                  : "Verify recovery code"
                : "Sign in"}
          </button>
          {challengeId && (
            <button
              className="button secondary"
              type="button"
              disabled={pending}
              onClick={resetMfaStep}
            >
              Back
            </button>
          )}
        </div>
        {!challengeId && (
          <>
            <button
              className="button"
              type="button"
              disabled={pending}
              onClick={handleExplicitPasskey}
            >Sign in using passkey</button>
            <a className="button" href={`${API_ORIGIN}/api/auth/google/start`}>
              Continue with Google
            </a>
          </>
        )}
        <p className="muted">
          New client? <Link to="/register">Create an account</Link>
        </p>
      </form>
    </main>
  );
}
